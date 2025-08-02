use std::marker::PhantomData;

use aead::{Aead, KeyInit, KeySizeUser, Nonce, OsRng, generic_array::GenericArray};
use k256::{
    PublicKey, SecretKey,
    ecdh::{SharedSecret, diffie_hellman},
};

use crate::{
    DoubleRatchet, Header,
    kdf::{Kdf, KdfKey},
};

pub struct K256Ratchet<K: Kdf, E: Aead + KeyInit>(PhantomData<(K, E)>);

impl<K: Kdf, E: Aead + KeyInit> DoubleRatchet for K256Ratchet<K, E>
where
    GenericArray<u8, <E as KeySizeUser>::KeySize>: From<[u8; 32]>,
{
    type DhPair = (Self::DhPriv, Self::DhPub);

    type DhPub = PublicKey;

    type DhPriv = SecretKey;

    type DhShared = SharedSecret;

    type Nonce = Nonce<E>;

    const CHAIN_INPUT: [u8; 32] = [
        0xf8, 0xef, 0xc2, 0x67, 0xd3, 0xf7, 0x8d, 0x17, 0x7a, 0xb9, 0x1d, 0xac, 0xe7, 0x71, 0xe8,
        0xb7, 0xa9, 0x60, 0xc, 0x67, 0xb2, 0xee, 0xcf, 0xb5, 0xe0, 0x84, 0xf1, 0x25, 0xbc, 0x20,
        0x65, 0x6,
    ];

    fn generate_dh() -> Self::DhPair {
        let priv_key = SecretKey::random(&mut OsRng);
        let pub_key = priv_key.public_key();
        (priv_key, pub_key)
    }

    fn dh(dh_pair: Self::DhPair, dh_pub: Self::DhPub) -> Self::DhShared {
        diffie_hellman(dh_pair.0.to_nonzero_scalar(), dh_pub.as_affine())
    }

    fn kdf_root(root_key: KdfKey, dh_shared: Self::DhShared) -> (KdfKey, KdfKey) {
        K::kdf(root_key, dh_shared.raw_secret_bytes())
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
        key.to_sec1_bytes().to_vec()
    }

    fn decode_pubkey(key: Vec<u8>) -> Self::DhPub {
        PublicKey::from_sec1_bytes(&key).unwrap()
    }
}
