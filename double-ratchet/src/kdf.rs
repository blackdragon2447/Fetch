#[cfg(feature = "sha3_kdfs")]
use hmac::{Hmac, Mac, digest::FixedOutput};
#[cfg(feature = "sha3_kdfs")]
use sha3::Sha3_512;
#[cfg(feature = "sha3_kdfs")]
use split_owned::SplitOwned;

pub type KdfKey = [u8; 32];

pub trait Kdf {
    fn kdf(key: KdfKey, data: &[u8]) -> (KdfKey, KdfKey);
}

#[cfg(feature = "sha3_kdfs")]
pub struct Sha3_512HmacKdf;

#[cfg(feature = "sha3_kdfs")]
impl Kdf for Sha3_512HmacKdf {
    fn kdf(key: KdfKey, data: &[u8]) -> (KdfKey, KdfKey) {
        let mut mac = Hmac::<Sha3_512>::new_from_slice(&key).unwrap();
        mac.update(data);
        let out: [u8; 64] = mac.finalize_fixed().into();
        out.split_owned()
    }
}
