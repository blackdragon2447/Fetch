use std::{
    io::{Write, stdout},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
};

use bincode::{Decode, Encode, config};
use chacha20poly1305::ChaCha20Poly1305;
use double_ratchet::{
    DoubleRatchet, DoubleRatchetState, kdf::Sha3_512HmacKdf, x25519::X25519Ratchet,
};
use rand::random_range;

use crate::{AppState, EvalError, Packet};

#[derive(Encode, Decode, Debug)]
pub enum PeerMessageType {
    CreateChat,
    Text(String),
    Disconnect,
}

// #[derive(Encode, Decode, Debug)]
// pub struct PeerMessage {
//
// }

#[derive(Encode, Decode)]
pub struct Meta {
    timestamp: u64,
}

pub fn listen_thread(mut conn: TcpStream, state: Arc<Mutex<AppState>>) {
    loop {
        let Ok(Packet {
            header,
            nonce,
            cyphertext,
        }) = bincode::decode_from_std_read(&mut conn, config::standard())
        else {
            let state = state.lock().unwrap();
            let AppState::Unconnected = *state else {
                panic!()
            };
            return;
        };

        let mut state = state.lock().unwrap();
        let AppState::PeerConnected(_, ref mut ratchet_state) = *state else {
            panic!()
        };

        let plaintext = ratchet_state.decrypt(
            header,
            X25519Ratchet::<Sha3_512HmacKdf, ChaCha20Poly1305>::decode_nonce(nonce),
            &cyphertext,
            (),
            100,
        );

        let (message, _) =
            bincode::decode_from_slice::<PeerMessageType, _>(&plaintext, config::standard())
                .unwrap();

        match message {
            PeerMessageType::CreateChat => unreachable!(),
            PeerMessageType::Text(m) => {
                print!("\x0D  {m}\n> ");
                stdout().flush().unwrap();
            }
            PeerMessageType::Disconnect => {
                print!("\x0D  Peer disconnected\n> ");
                stdout().flush().unwrap();
                *state = AppState::Unconnected;
                return;
            }
        }
    }
}

pub fn listen_for_peer() -> Result<TcpStream, EvalError> {
    let port = random_range(49152..=65535);

    println!("Port is {port}");

    let listener = TcpListener::bind(("0.0.0.0", port))?;
    let (conn, _) = listener.accept()?;
    Ok(conn)
}

pub fn connect_to_peer(ip: &str, port: u16) -> Result<TcpStream, EvalError> {
    Ok(TcpStream::connect((ip, port))?)
}

pub enum PeerReplResult {
    Continue,
    Disconnect,
}

pub fn peer_repl(
    input: &str,
    conn: &mut TcpStream,
    ratchet_state: &mut DoubleRatchetState<X25519Ratchet<Sha3_512HmacKdf, ChaCha20Poly1305>>,
) -> Result<PeerReplResult, EvalError> {
    if input.starts_with(':') {
        let mut input = input.split(' ');
        match input.next() {
            Some(":disconnect") => {
                let (h, n, c) = ratchet_state.encrypt(
                    &bincode::encode_to_vec(PeerMessageType::Disconnect, config::standard())
                        .unwrap(),
                    (),
                );

                let packet = Packet {
                    header: h,
                    nonce: X25519Ratchet::<Sha3_512HmacKdf, ChaCha20Poly1305>::encode_nonce(&n),
                    cyphertext: c,
                };

                bincode::encode_into_std_write(packet, conn, config::standard()).unwrap();
                Ok(PeerReplResult::Disconnect)
            }
            Some(_) => todo!(),
            None => unreachable!(),
        }
    } else {
        let (h, n, c) = ratchet_state.encrypt(
            &bincode::encode_to_vec(PeerMessageType::Text(input.to_string()), config::standard())
                .unwrap(),
            (),
        );

        let packet = Packet {
            header: h,
            nonce: X25519Ratchet::<Sha3_512HmacKdf, ChaCha20Poly1305>::encode_nonce(&n),
            cyphertext: c,
        };

        bincode::encode_into_std_write(packet, conn, config::standard()).unwrap();
        Ok(PeerReplResult::Continue)
    }
}
