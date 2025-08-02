use std::{
    fmt::Debug,
    io::{self, Read, Write},
    net::TcpStream,
    sync::{Arc, Mutex},
};

use bincode::{Decode, Encode, config};
use chacha20poly1305::ChaCha20Poly1305;
use double_ratchet::{
    DoubleRatchet, DoubleRatchetState, Header, kdf::Sha3_512HmacKdf, x25519::X25519Ratchet,
};
use simple_repl::{EvalResult, ReplError, ReplResult, repl};
use x25519_dalek::{EphemeralSecret, PublicKey, ReusableSecret};

use crate::peer::{PeerMessageType, PeerReplResult, connect_to_peer, peer_repl};

mod peer;

fn main() {
    let state = Arc::new(Mutex::new(AppState::Unconnected));
    match repl(|i| eval_statefull(i, state.clone())) {
        Ok(ReplResult::ExitRepl) => return,
        Ok(ReplResult::Passthrough(_)) => todo!(),
        Err(ReplError::ReadlineError) => return,
        Err(ReplError::EvaluatorError(e)) => panic!("{e:?}"),
    }
}

pub enum AppState {
    Unconnected,
    PeerConnected(
        TcpStream,
        DoubleRatchetState<X25519Ratchet<Sha3_512HmacKdf, ChaCha20Poly1305>>,
    ),
}

impl Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppState::Unconnected => write!(f, "AppState::Unconnected"),
            AppState::PeerConnected(_, _) => write!(f, "AppState::PeerConnected"),
        }
    }
}

#[derive(Encode, Decode)]
pub struct Packet {
    header: Header<X25519Ratchet<Sha3_512HmacKdf, ChaCha20Poly1305>>,
    nonce: Vec<u8>,
    cyphertext: Vec<u8>,
}

#[derive(Debug)]
pub enum EvalError {
    IoError(io::Error),
}

impl From<io::Error> for EvalError {
    fn from(value: io::Error) -> Self {
        Self::IoError(value)
    }
}

fn eval_statefull(input: &str, state: Arc<Mutex<AppState>>) -> Result<EvalResult<()>, EvalError> {
    let mut state_ref = state.lock().unwrap();
    match *state_ref {
        AppState::Unconnected => {
            let mut input = input.split(' ');
            let Some(cmd) = input.next() else {
                return Ok(EvalResult::Continue);
            };
            match cmd {
                ":listen" => {
                    let mut conn = peer::listen_for_peer()?;
                    let priv_key = ReusableSecret::random();
                    let pub_key = PublicKey::from(&priv_key);

                    conn.write_all(pub_key.as_bytes())?;
                    let mut buf = [0u8; 32];
                    conn.read_exact(&mut buf)?;

                    let peer_key = PublicKey::from(buf);
                    let shared_secret = priv_key.diffie_hellman(&peer_key);

                    let mut ratchet_state = DoubleRatchetState::<
                        X25519Ratchet<Sha3_512HmacKdf, ChaCha20Poly1305>,
                    >::init_recv_first(
                        shared_secret.to_bytes(), (priv_key, pub_key)
                    );

                    let Packet {
                        header,
                        nonce,
                        cyphertext,
                    } = bincode::decode_from_std_read(&mut conn, config::standard()).unwrap();

                    let plaintext = ratchet_state.decrypt(
                        header,
                        X25519Ratchet::<Sha3_512HmacKdf, ChaCha20Poly1305>::decode_nonce(nonce),
                        &cyphertext,
                        (),
                        100,
                    );

                    let (message, _) = bincode::decode_from_slice::<PeerMessageType, _>(
                        &plaintext,
                        config::standard(),
                    )
                    .unwrap();

                    assert!(matches!(message, PeerMessageType::CreateChat));

                    let listen_conn = conn.try_clone().unwrap();
                    let listen_state = state.clone();
                    std::thread::spawn(move || peer::listen_thread(listen_conn, listen_state));
                    *state_ref = AppState::PeerConnected(conn, ratchet_state);
                    println!("connected!");
                    Ok(EvalResult::Continue)
                }
                ":connect" => match input.next() {
                    Some("peer") => {
                        let Some(ip) = input.next() else {
                            println!("Missing an ip address and port");
                            println!("Usage :connect peer [ip] [port]");
                            return Ok(EvalResult::Continue);
                        };
                        let Some(port) = input.next() else {
                            println!("Missing a port");
                            println!("Usage :connect peer [ip] [port]");
                            return Ok(EvalResult::Continue);
                        };
                        let Ok(port): Result<u16, _> = port.parse() else {
                            println!(
                                "Invalid port, port needs to be a number between 0 and {}",
                                u16::MAX
                            );
                            return Ok(EvalResult::Continue);
                        };
                        let mut conn = connect_to_peer(ip, port)?;

                        let priv_key = EphemeralSecret::random();
                        let pub_key = PublicKey::from(&priv_key);

                        conn.write_all(pub_key.as_bytes())?;
                        let mut buf = [0u8; 32];
                        conn.read_exact(&mut buf)?;

                        let peer_key = PublicKey::from(buf);
                        let shared_secret = priv_key.diffie_hellman(&peer_key);

                        let mut ratchet_state = DoubleRatchetState::<
                            X25519Ratchet<Sha3_512HmacKdf, ChaCha20Poly1305>,
                        >::init_send_first(
                            shared_secret.to_bytes(), peer_key
                        );

                        let (h, n, c) = ratchet_state.encrypt(
                            &bincode::encode_to_vec(
                                PeerMessageType::CreateChat,
                                config::standard(),
                            )
                            .unwrap(),
                            (),
                        );

                        let packet = Packet {
                            header: h,
                            nonce: X25519Ratchet::<Sha3_512HmacKdf, ChaCha20Poly1305>::encode_nonce(
                                &n,
                            ),
                            cyphertext: c,
                        };

                        bincode::encode_into_std_write(packet, &mut conn, config::standard())
                            .unwrap();

                        let listen_conn = conn.try_clone().unwrap();
                        let listen_state = state.clone();
                        std::thread::spawn(move || peer::listen_thread(listen_conn, listen_state));
                        *state_ref = AppState::PeerConnected(conn, ratchet_state);
                        drop(state_ref);

                        println!("connected!");
                        Ok(EvalResult::Continue)
                    }
                    _ => {
                        println!("Unknown or missing subcommand");
                        print_unconnected_help();
                        Ok(EvalResult::Continue)
                    }
                },
                _ => {
                    print_unconnected_help();
                    Ok(EvalResult::Continue)
                }
            }
        }
        AppState::PeerConnected(ref mut conn, ref mut ratchet_state) => {
            match peer_repl(input, conn, ratchet_state)? {
                PeerReplResult::Continue => Ok(EvalResult::Continue),
                PeerReplResult::Disconnect => {
                    *state_ref = AppState::Unconnected;
                    println!("Disconnected!");
                    Ok(EvalResult::Continue)
                }
            }
        }
    }
}

fn print_unconnected_help() {
    println!("Available commands");
    println!("");
    println!(":listen");
    println!("\tListen for a connection from a peer on this");
    println!("\tdevices ip and the printed port");
    println!("");
    println!(":connect peer [ip] [port]");
    println!("\tConnect to a peer on [ip] and [port]");
    println!("");
}
