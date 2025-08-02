use std::collections::HashMap;
use std::hash::Hash;

use bincode::{Encode, config, encode_to_vec};

use crate::{DoubleRatchet, Header, KdfKey};

pub struct DoubleRatchetState<R: DoubleRatchet + ?Sized> {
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
    pub fn init_send_first(shared_secret: KdfKey, recv_pub_key: R::DhPub) -> Self {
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

    pub fn init_recv_first(shared_secret: KdfKey, dh_pair_self: R::DhPair) -> Self {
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

    pub fn encrypt<AD: Encode>(
        &mut self,
        plaintext: &[u8],
        ad: AD,
    ) -> (Header<R>, R::Nonce, Vec<u8>) {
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

    pub fn decrypt<AD: Encode>(
        &mut self,
        header: Header<R>,
        nonce: R::Nonce,
        cyphertext: &[u8],
        ad: AD,
        max_skip: usize,
    ) -> Vec<u8> {
        if let Some(plaintext) = self.try_skipped_keys(&header, nonce.clone(), cyphertext, &ad) {
            return plaintext;
        }

        if Some(&header.dh_pub) != self.dh_pub_other.as_ref() {
            self.skip_message_keys(header.prev_chain_len, max_skip);
            self.dh_ratchet(&header);
        }
        self.skip_message_keys(header.cur_chain_len, max_skip);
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
        nonce: R::Nonce,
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

    fn skip_message_keys(&mut self, until: usize, max_skip: usize) {
        if self.cur_recv_chain_len + max_skip < until {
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
