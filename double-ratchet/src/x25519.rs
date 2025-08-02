use std::marker::PhantomData;

use aead::{Aead, KeyInit, KeySizeUser, Nonce, generic_array::GenericArray};
use x25519_dalek::{PublicKey, ReusableSecret, SharedSecret};

use crate::{
    DoubleRatchet, Header,
    kdf::{Kdf, KdfKey},
};

pub struct X25519Ratchet<K: Kdf, E: Aead + KeyInit>(PhantomData<(K, E)>);

impl<K: Kdf, E: Aead + KeyInit> DoubleRatchet for X25519Ratchet<K, E>
where
    GenericArray<u8, <E as KeySizeUser>::KeySize>: From<[u8; 32]>,
{
    type DhPair = (Self::DhPriv, Self::DhPub);
    type DhPub = PublicKey;
    type DhPriv = ReusableSecret;
    type DhShared = SharedSecret;

    type Nonce = Nonce<E>;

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
        K::kdf(root_key, dh_shared.as_bytes())
    }

    fn kdf_chain(chain_key: KdfKey) -> (KdfKey, KdfKey) {
        K::kdf(chain_key, &Self::CHAIN_INPUT)
    }

    fn encrypt(message_key: KdfKey, plaintext: &[u8], assoc_data: &[u8]) -> (Vec<u8>, Self::Nonce) {
        let cypher = E::new(&message_key.into());
        let nonce = E::generate_nonce(aead::OsRng);
        let cyphertext = cypher
            .encrypt(
                &nonce,
                aead::Payload {
                    msg: plaintext,
                    aad: assoc_data,
                },
            )
            .unwrap();
        (cyphertext, nonce)
    }

    fn decrypt(
        message_key: KdfKey,
        cyphertext: &[u8],
        nonce: Self::Nonce,
        assoc_data: &[u8],
    ) -> Vec<u8> {
        let cypher = E::new(&message_key.into());
        let plaintext = cypher
            .decrypt(
                &nonce,
                aead::Payload {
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

    fn encode_nonce(nonce: &Self::Nonce) -> Vec<u8> {
        nonce.to_vec()
    }
    fn decode_nonce(nonce: Vec<u8>) -> Self::Nonce {
        GenericArray::clone_from_slice(&nonce)
    }
}
