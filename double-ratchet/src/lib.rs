use bincode::{BorrowDecode, Decode, Encode};

use crate::kdf::KdfKey;

pub mod kdf;
mod state;

#[cfg(feature = "k256")]
pub mod k256;
#[cfg(feature = "x25519")]
pub mod x25519;

pub use state::DoubleRatchetState;

pub trait DoubleRatchet {
    type DhPair: Clone;
    type DhPub: Clone;
    type DhPriv: Clone;
    type DhShared;

    type Nonce: Clone;

    const CHAIN_INPUT: [u8; 32];

    fn generate_dh() -> Self::DhPair;

    fn dh(dh_pair: Self::DhPair, dh_pub: Self::DhPub) -> Self::DhShared;

    fn kdf_root(root_key: KdfKey, dh_shared: Self::DhShared) -> (KdfKey, KdfKey);

    fn kdf_chain(chain_key: KdfKey) -> (KdfKey, KdfKey);

    fn encrypt(message_key: KdfKey, plaintext: &[u8], assoc_data: &[u8]) -> (Vec<u8>, Self::Nonce);

    fn decrypt(
        message_key: KdfKey,
        cyphertext: &[u8],
        nonce: Self::Nonce,
        assoc_data: &[u8],
    ) -> Vec<u8>;

    fn header(dh_pair: Self::DhPair, pn: usize, n: usize) -> Header<Self>;

    fn encode_pubkey(key: &Self::DhPub) -> Vec<u8>;
    fn decode_pubkey(key: Vec<u8>) -> Self::DhPub;

    fn encode_nonce(nonce: &Self::Nonce) -> Vec<u8>;
    fn decode_nonce(nonce: Vec<u8>) -> Self::Nonce;
}

pub struct Header<R: DoubleRatchet + ?Sized> {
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

impl<'a, R: DoubleRatchet + ?Sized, Context> BorrowDecode<'a, Context> for Header<R> {
    fn borrow_decode<D: bincode::de::BorrowDecoder<'a, Context = Context>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        Ok(Self {
            dh_pub: R::decode_pubkey(bincode::BorrowDecode::borrow_decode(decoder)?),
            prev_chain_len: bincode::BorrowDecode::borrow_decode(decoder)?,
            cur_chain_len: bincode::BorrowDecode::borrow_decode(decoder)?,
        })
    }
}
