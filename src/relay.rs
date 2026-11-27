//! Untrusted WebSocket relay.
//!
//! It stores public prekey bundles and forwards opaque envelopes between
//! connected users. It never holds any secret key material, and sets the
//! `from` field of every delivery itself so users cannot spoof each other
//! at the transport level. (A malicious relay can still drop or delay
//! messages, or hand out wrong bundles; clients detect the latter via
//! signature checks, key pinning and safety numbers.)

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::accept_async_with_config;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

use crate::wire::{valid_username, ClientMsg, ServerMsg};
use crate::x3dh::PreKeyBundle;

/// Largest frame the relay accepts.
const MAX_FRAME: usize = 64 * 1024;

type Tx = mpsc::UnboundedSender<Message>;

struct Peer {
    bundle: PreKeyBundle,
    tx: Tx,
}

type State = Arc<Mutex<HashMap<String, Peer>>>;

/// Optional tap that receives every text frame the relay handles. Used by tests
/// to prove that nothing readable ever crosses the relay.
pub type Tap = mpsc::UnboundedSender<String>;

pub async fn run(listener: TcpListener, tap: Option<Tap>) -> std::io::Result<()> {
    let state: State = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(handle(stream, state.clone(), tap.clone()));
    }
}

fn reply(tx: &Tx, msg: &ServerMsg) {
    if let Ok(s) = serde_json::to_string(msg) {
        let _ = tx.send(Message::Text(s));
    }
}

fn err(tx: &Tx, m: &str) {
    reply(
        tx,
        &ServerMsg::Error {
            message: m.to_string(),
        },
    );
}

async fn handle(stream: TcpStream, state: State, tap: Option<Tap>) {
    let config = WebSocketConfig {
        max_message_size: Some(MAX_FRAME),
        max_frame_size: Some(MAX_FRAME),
        ..Default::default()
    };
    let ws = match accept_async_with_config(stream, Some(config)).await {
        Ok(ws) => ws,
        Err(_) => return,
    };
    let (mut sink, mut incoming) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if sink.send(m).await.is_err() {
                break;
            }
        }
    });

    let mut me: Option<String> = None;

    while let Some(Ok(frame)) = incoming.next().await {
        let text = match frame {
            Message::Text(t) => t,
            Message::Close(_) => break,
            _ => continue,
        };
        if let Some(t) = &tap {
            let _ = t.send(text.clone());
        }
        let msg: ClientMsg = match serde_json::from_str(&text) {
            Ok(m) => m,
            Err(_) => {
                err(&tx, "malformed message");
                continue;
            }
        };
        match msg {
            ClientMsg::Register { user, bundle } => {
                if me.is_some() {
                    err(&tx, "already registered on this connection");
                    continue;
                }
                if !valid_username(&user) {
                    err(
                        &tx,
                        "invalid username (1-32 chars: letters, digits, _ or -)",
                    );
                    continue;
                }
                let mut peers = state.lock().unwrap();
                if peers.get(&user).map(|p| !p.tx.is_closed()).unwrap_or(false) {
                    drop(peers);
                    err(&tx, "username already taken");
                    continue;
                }
                peers.insert(
                    user.clone(),
                    Peer {
                        bundle,
                        tx: tx.clone(),
                    },
                );
                drop(peers);
                me = Some(user);
                reply(&tx, &ServerMsg::Registered);
            }
            ClientMsg::Fetch { user } => {
                let found = state.lock().unwrap().get(&user).map(|p| p.bundle.clone());
                match found {
                    Some(bundle) => reply(&tx, &ServerMsg::Bundle { user, bundle }),
                    None => err(&tx, "unknown user"),
                }
            }
            ClientMsg::Send { to, envelope } => {
                let Some(from) = me.clone() else {
                    err(&tx, "register first");
                    continue;
                };
                let target = state.lock().unwrap().get(&to).map(|p| p.tx.clone());
                match target {
                    Some(t) if !t.is_closed() => {
                        reply(&t, &ServerMsg::Deliver { from, envelope });
                    }
                    _ => err(&tx, "recipient offline"),
                }
            }
        }
    }

    if let Some(user) = me {
        let mut peers = state.lock().unwrap();
        if peers
            .get(&user)
            .map(|p| p.tx.same_channel(&tx))
            .unwrap_or(false)
        {
            peers.remove(&user);
        }
    }
    writer.abort();
}
