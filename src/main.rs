#![allow(dead_code)]

use std::collections::HashMap;
use std::hash::Hash;

use bincode::{Decode, Encode, config, encode_to_vec};
use chacha20poly1305::{
    AeadCore, ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, OsRng, Payload},
};
use sha3::{Digest, digest::generic_array::GenericArray};
use split_owned::SplitOwned;
use x25519_dalek::{PublicKey, ReusableSecret, SharedSecret};

fn main() {
    let priv_key_bob = ReusableSecret::random();
    let pub_key_bob = PublicKey::from(&priv_key_bob);

    let priv_key_alice = ReusableSecret::random();

    let shared_secret = priv_key_alice.diffie_hellman(&pub_key_bob);

    let mut alice =
        DoubleRatchetState::<X25519Ratchet>::init_send_first(shared_secret.to_bytes(), pub_key_bob);
    let mut bob = DoubleRatchetState::<X25519Ratchet>::init_recv_first(
        shared_secret.to_bytes(),
        (priv_key_bob, pub_key_bob),
    );

    let (header, nonce, cyphertext) = alice.encrypt(b"Hiiii,,", ());
    let plaintext = bob.decrypt(header, nonce, &cyphertext, ());
    println!("{} ({:?})", String::from_utf8_lossy(&plaintext), &plaintext);

    let (header, nonce, cyphertext) = bob.encrypt(b"Hello,,", ());
    let plaintext = alice.decrypt(header, nonce, &cyphertext, ());
    println!("{} ({:?})", String::from_utf8_lossy(&plaintext), &plaintext);
}

const MAX_SKIP: usize = 1000;

type KdfKey = [u8; 32];

trait DoubleRatchet {
    type DhPair: Clone;
    type DhPub: Clone;
    type DhPriv: Clone;
    type DhShared;

    const CHAIN_INPUT: [u8; 32];

    fn generate_dh() -> Self::DhPair;

    fn dh(dh_pair: Self::DhPair, dh_pub: Self::DhPub) -> Self::DhShared;

    fn kdf_root(root_key: KdfKey, dh_shared: Self::DhShared) -> (KdfKey, KdfKey);

    fn kdf_chain(chain_key: KdfKey) -> (KdfKey, KdfKey);

    fn encrypt(message_key: KdfKey, plaintext: &[u8], assoc_data: &[u8]) -> (Vec<u8>, Nonce);

    fn decrypt(message_key: KdfKey, cyphertext: &[u8], nonce: Nonce, assoc_data: &[u8]) -> Vec<u8>;

    fn header(dh_pair: Self::DhPair, pn: usize, n: usize) -> Header<Self>;

    fn encode_pubkey(key: &Self::DhPub) -> Vec<u8>;
    fn decode_pubkey(key: Vec<u8>) -> Self::DhPub;
}

struct Header<R: DoubleRatchet + ?Sized> {
    dh_pub: R::DhPub,
    prev_chain_len: usize,
    cur_chain_len: usize,
}

impl<R: DoubleRatchet + ?Sized> Clone for Header<R> {
    fn clone(&self) -> Self {
        Header {
            dh_pub: self.dh_pub.clone(),
            prev_chain_len: self.prev_chain_len,
            cur_chain_len: self.cur_chain_len,
        }
    }
}

impl<R: DoubleRatchet + ?Sized> Encode for Header<R> {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        bincode::Encode::encode(&R::encode_pubkey(&self.dh_pub), encoder)?;
        bincode::Encode::encode(&self.prev_chain_len, encoder)?;
        bincode::Encode::encode(&self.cur_chain_len, encoder)?;
        Ok(())
    }
}

impl<R: DoubleRatchet + ?Sized, Context> Decode<Context> for Header<R> {
    fn decode<D: bincode::de::Decoder<Context = Context>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        Ok(Self {
            dh_pub: R::decode_pubkey(bincode::Decode::decode(decoder)?),
            prev_chain_len: bincode::Decode::decode(decoder)?,
            cur_chain_len: bincode::Decode::decode(decoder)?,
        })
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    const BLOCK_SIZE: usize = 72;

    let bs_key = if key.len() > BLOCK_SIZE {
        sha3::Sha3_512::digest(key)
    } else {
        let mut arr = [0; 64];
        arr[0..key.len()].copy_from_slice(key);
        GenericArray::from(arr)
    };

    let mut o_key_pad = bs_key.clone();
    o_key_pad.iter_mut().for_each(|b| *b ^= 0x5c);
    let mut i_key_pad = bs_key.clone();
    i_key_pad.iter_mut().for_each(|b| *b ^= 0x36);

    let mut hasher = sha3::Sha3_512::new();
    hasher.update(i_key_pad);
    hasher.update(data);
    let inner = hasher.finalize_reset();

    hasher.update(o_key_pad);
    hasher.update(inner);

    hasher.finalize().into()
}

struct DoubleRatchetState<R: DoubleRatchet + ?Sized> {
    dh_pair_self: R::DhPair,
    dh_pub_other: Option<R::DhPub>,
    root_key: KdfKey,
    send_chain_key: Option<KdfKey>,
    recv_chain_key: Option<KdfKey>,
    cur_send_chain_len: usize,
    cur_recv_chain_len: usize,
    prev_send_chain_len: usize,
    skipped: HashMap<(R::DhPub, usize), KdfKey>,
}

impl<DhPub: Eq + Hash + Clone, R: DoubleRatchet<DhPub = DhPub> + ?Sized> DoubleRatchetState<R> {
    fn init_send_first(shared_secret: KdfKey, recv_pub_key: R::DhPub) -> Self {
        let dh_pair_self = R::generate_dh();
        let (root_key, send_chain_key) = R::kdf_root(
            shared_secret,
            R::dh(dh_pair_self.clone(), recv_pub_key.clone()),
        );
        Self {
            dh_pair_self,
            dh_pub_other: Some(recv_pub_key),
            root_key,
            send_chain_key: Some(send_chain_key),
            recv_chain_key: None,
            cur_send_chain_len: 0,
            cur_recv_chain_len: 0,
            prev_send_chain_len: 0,
            skipped: HashMap::new(),
        }
    }

    fn init_recv_first(shared_secret: KdfKey, dh_pair_self: R::DhPair) -> Self {
        Self {
            dh_pair_self,
            dh_pub_other: None,
            root_key: shared_secret,
            send_chain_key: None,
            recv_chain_key: None,
            cur_send_chain_len: 0,
            cur_recv_chain_len: 0,
            prev_send_chain_len: 0,
            skipped: HashMap::new(),
        }
    }

    fn encrypt<AD: Encode>(&mut self, plaintext: &[u8], ad: AD) -> (Header<R>, Nonce, Vec<u8>) {
        let (send_chain_key, message_key) = R::kdf_chain(
            self.send_chain_key
                .expect("This function cannot be called if we don't have a send chain key yet"),
        );
        self.send_chain_key = Some(send_chain_key);
        let header = R::header(
            self.dh_pair_self.clone(),
            self.prev_send_chain_len,
            self.cur_send_chain_len,
        );
        self.cur_send_chain_len += 1;

        let mut assoc_data = encode_to_vec(ad, config::standard()).unwrap();
        assoc_data.extend(encode_to_vec(&header, config::standard()).unwrap());
        let (cyphertext, nonce) = R::encrypt(message_key, plaintext, &assoc_data);

        (header, nonce, cyphertext)
    }

    fn decrypt<AD: Encode>(
        &mut self,
        header: Header<R>,
        nonce: Nonce,
        cyphertext: &[u8],
        ad: AD,
    ) -> Vec<u8> {
        if let Some(plaintext) = self.try_skipped_keys(&header, nonce, cyphertext, &ad) {
            return plaintext;
        }

        if Some(&header.dh_pub) != self.dh_pub_other.as_ref() {
            self.skip_message_keys(header.prev_chain_len);
            self.dh_ratchet(&header);
        }
        self.skip_message_keys(header.cur_chain_len);
        let (recv_chain_key, message_key) = R::kdf_chain(self.recv_chain_key.unwrap());
        self.recv_chain_key = Some(recv_chain_key);
        self.cur_recv_chain_len += 1;

        let mut assoc_data = encode_to_vec(ad, config::standard()).unwrap();
        assoc_data.extend(encode_to_vec(&header, config::standard()).unwrap());
        let plaintext = R::decrypt(message_key, cyphertext, nonce, &assoc_data);
        plaintext
    }

    fn try_skipped_keys<AD: Encode>(
        &mut self,
        header: &Header<R>,
        nonce: Nonce,
        cyphertext: &[u8],
        ad: AD,
    ) -> Option<Vec<u8>> {
        self.skipped
            .remove(&(header.dh_pub.clone(), header.cur_chain_len))
            .map(|k| {
                let mut assoc_data = encode_to_vec(ad, config::standard()).unwrap();
                assoc_data.extend(encode_to_vec(header, config::standard()).unwrap());
                R::decrypt(k, cyphertext, nonce, &assoc_data)
            })
    }

    fn skip_message_keys(&mut self, until: usize) {
        if self.cur_recv_chain_len + MAX_SKIP < until {
            panic!()
        }
        if self.recv_chain_key.is_some() {
            while self.cur_recv_chain_len < until {
                let (recv_chain_key, message_key) = R::kdf_chain(self.recv_chain_key.unwrap());
                self.recv_chain_key = Some(recv_chain_key);
                self.skipped.insert(
                    (self.dh_pub_other.clone().unwrap(), self.cur_recv_chain_len),
                    message_key,
                );
                self.cur_recv_chain_len += 1;
            }
        }
    }

    fn dh_ratchet(&mut self, header: &Header<R>) {
        self.prev_send_chain_len = self.cur_send_chain_len;
        self.cur_send_chain_len = 0;
        self.cur_recv_chain_len = 0;
        self.dh_pub_other = Some(header.dh_pub.clone());
        let (root_key, recv_chain_key) = R::kdf_root(
            self.root_key,
            R::dh(
                self.dh_pair_self.clone(),
                self.dh_pub_other.clone().unwrap(),
            ),
        );
        self.recv_chain_key = Some(recv_chain_key);
        self.dh_pair_self = R::generate_dh();
        let (root_key, send_chain_key) = R::kdf_root(
            root_key,
            R::dh(
                self.dh_pair_self.clone(),
                self.dh_pub_other.clone().unwrap(),
            ),
        );
        self.root_key = root_key;
        self.send_chain_key = Some(send_chain_key);
    }
}

struct X25519Ratchet;

impl DoubleRatchet for X25519Ratchet {
    type DhPair = (ReusableSecret, PublicKey);

    type DhPub = PublicKey;

    type DhPriv = ReusableSecret;

    type DhShared = SharedSecret;

    const CHAIN_INPUT: [u8; 32] = [
        0x3, 0x6b, 0xfb, 0xcd, 0x7a, 0x88, 0xef, 0xac, 0xa5, 0x5e, 0x58, 0xeb, 0xc6, 0xcf, 0xfc,
        0x7, 0xa4, 0x35, 0x29, 0xb5, 0xe1, 0x54, 0x93, 0xf5, 0xbd, 0xca, 0x4c, 0xa3, 0xdd, 0x64,
        0x2, 0x3a,
    ];

    fn generate_dh() -> Self::DhPair {
        let priv_key = ReusableSecret::random();
        let pub_key = PublicKey::from(&priv_key);
        (priv_key, pub_key)
    }

    fn dh(dh_pair: Self::DhPair, dh_pub: Self::DhPub) -> Self::DhShared {
        dh_pair.0.diffie_hellman(&dh_pub)
    }

    fn kdf_root(root_key: KdfKey, dh_shared: Self::DhShared) -> (KdfKey, KdfKey) {
        let pair = hmac_sha512(&root_key, &dh_shared.to_bytes());
        pair.split_owned()
    }

    fn kdf_chain(chain_key: KdfKey) -> (KdfKey, KdfKey) {
        let pair = hmac_sha512(&chain_key, &Self::CHAIN_INPUT);
        pair.split_owned()
    }

    fn encrypt(message_key: KdfKey, plaintext: &[u8], assoc_data: &[u8]) -> (Vec<u8>, Nonce) {
        let cypher = ChaCha20Poly1305::new(&message_key.into());
        let nonce = ChaCha20Poly1305::generate_nonce(OsRng);
        let cyphertext = cypher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: assoc_data,
                },
            )
            .unwrap();
        (cyphertext, nonce)
    }

    fn decrypt(message_key: KdfKey, cyphertext: &[u8], nonce: Nonce, assoc_data: &[u8]) -> Vec<u8> {
        let cypher = ChaCha20Poly1305::new(&message_key.into());
        let plaintext = cypher
            .decrypt(
                &nonce,
                Payload {
                    msg: cyphertext,
                    aad: assoc_data,
                },
            )
            .unwrap();
        plaintext
    }

    fn header(dh_pair: Self::DhPair, pn: usize, n: usize) -> Header<Self> {
        Header {
            dh_pub: dh_pair.1,
            prev_chain_len: pn,
            cur_chain_len: n,
        }
    }

    fn encode_pubkey(key: &Self::DhPub) -> Vec<u8> {
        key.to_bytes().to_vec()
    }
    fn decode_pubkey(key: Vec<u8>) -> Self::DhPub {
        assert_eq!(key.len(), 32);
        let mut key_arr = [0; 32];
        key_arr.copy_from_slice(&key);
        Self::DhPub::from(key_arr)
    }
}
