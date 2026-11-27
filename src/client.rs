//! Client: owns the long-term identity, one Double Ratchet session per peer,
//! and talks to the relay over a WebSocket.
//!
//! Limitations (documented in the README): state is in-memory only, and TOFU
//! key pinning is per process.

use std::collections::{HashMap, VecDeque};

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

use crate::ratchet::Ratchet;
use crate::wire::{valid_username, ClientMsg, Envelope, ServerMsg};
use crate::x3dh::{self, Identity, IdentityPublic, InitHeader, SignedPreKey};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Message {
        from: String,
        text: String,
    },
    /// Something the user should know about (decrypt failure, relay error, key change).
    Warn(String),
}

pub struct Client {
    user: String,
    identity: Identity,
    spk: SignedPreKey,
    sink: SplitSink<Ws, Message>,
    stream: SplitStream<Ws>,
    backlog: VecDeque<ServerMsg>,
    sessions: HashMap<String, Ratchet>,
    ads: HashMap<String, Vec<u8>>,
    /// Handshake header re-sent on every message until the peer answers.
    pending_init: HashMap<String, InitHeader>,
    /// Trust-on-first-use pins of peers' identity keys.
    pinned: HashMap<String, IdentityPublic>,
}

impl Client {
    pub async fn connect(url: &str, user: &str) -> Result<Client> {
        if !valid_username(user) {
            return Err("invalid username (1-32 chars: letters, digits, _ or -)".into());
        }
        let (ws, _) = connect_async(url).await?;
        let (sink, stream) = ws.split();
        let identity = Identity::generate();
        let (spk, bundle) = x3dh::create_bundle(&identity);
        let mut c = Client {
            user: user.to_string(),
            identity,
            spk,
            sink,
            stream,
            backlog: VecDeque::new(),
            sessions: HashMap::new(),
            ads: HashMap::new(),
            pending_init: HashMap::new(),
            pinned: HashMap::new(),
        };
        c.send(&ClientMsg::Register {
            user: user.to_string(),
            bundle,
        })
        .await?;
        loop {
            match c.read_server().await? {
                ServerMsg::Registered => return Ok(c),
                ServerMsg::Error { message } => return Err(format!("relay: {message}").into()),
                other => c.backlog.push_back(other),
            }
        }
    }

    pub fn username(&self) -> &str {
        &self.user
    }

    async fn send(&mut self, m: &ClientMsg) -> Result<()> {
        self.sink
            .send(Message::Text(serde_json::to_string(m)?))
            .await?;
        Ok(())
    }

    async fn read_server(&mut self) -> Result<ServerMsg> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(t))) => return Ok(serde_json::from_str(&t)?),
                Some(Ok(Message::Close(_))) | None => return Err("connection closed".into()),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e.into()),
            }
        }
    }

    /// Fetch the peer's bundle, verify it, pin the identity and start a session.
    async fn start_session(&mut self, to: &str) -> Result<()> {
        self.send(&ClientMsg::Fetch {
            user: to.to_string(),
        })
        .await?;
        let bundle = loop {
            match self.read_server().await? {
                ServerMsg::Bundle { user, bundle } if user == to => break bundle,
                ServerMsg::Error { message } => return Err(format!("relay: {message}").into()),
                other => self.backlog.push_back(other),
            }
        };
        if let Some(pinned) = self.pinned.get(to) {
            if *pinned != bundle.identity {
                return Err(format!(
                    "IDENTITY KEY FOR {to} CHANGED - refusing to talk (possible MITM). \
                     Verify the safety number out-of-band."
                )
                .into());
            }
        }
        let init = x3dh::initiate(&self.identity, &bundle)?;
        self.pinned.insert(to.to_string(), bundle.identity.clone());
        self.sessions.insert(
            to.to_string(),
            Ratchet::init_initiator(init.sk, init.remote_spk),
        );
        self.ads.insert(to.to_string(), init.ad);
        self.pending_init.insert(to.to_string(), init.init);
        Ok(())
    }

    /// Encrypt and send a text message (starting a session first if needed).
    pub async fn send_text(&mut self, to: &str, text: &str) -> Result<()> {
        if !self.sessions.contains_key(to) {
            self.start_session(to).await?;
        }
        let ad = self.ads.get(to).cloned().ok_or("missing session data")?;
        let ratchet = self.sessions.get_mut(to).ok_or("missing session")?;
        let (header, ct) = ratchet.encrypt(text.as_bytes(), &ad)?;
        let init = self.pending_init.get(to).cloned();
        self.send(&ClientMsg::Send {
            to: to.to_string(),
            envelope: Envelope { init, header, ct },
        })
        .await
    }

    /// Wait for the next thing worth reporting. Cancel-safe.
    pub async fn next_event(&mut self) -> Result<Event> {
        loop {
            let msg = match self.backlog.pop_front() {
                Some(m) => m,
                None => self.read_server().await?,
            };
            match msg {
                ServerMsg::Deliver { from, envelope } => {
                    return Ok(match self.open_envelope(&from, &envelope) {
                        Ok(text) => Event::Message { from, text },
                        Err(e) => Event::Warn(format!("message from {from} rejected: {e}")),
                    });
                }
                ServerMsg::Error { message } => {
                    return Ok(Event::Warn(format!("relay: {message}")))
                }
                ServerMsg::Registered | ServerMsg::Bundle { .. } => continue,
            }
        }
    }

    fn open_envelope(&mut self, from: &str, env: &Envelope) -> Result<String> {
        if !self.sessions.contains_key(from) {
            // First contact: we are the responder.
            let init = env
                .init
                .as_ref()
                .ok_or("no session and no handshake header")?;
            if let Some(pinned) = self.pinned.get(from) {
                if *pinned != init.identity {
                    return Err(format!(
                        "identity key for {from} changed - possible impersonation, dropped"
                    )
                    .into());
                }
            }
            let (sk, ad) = x3dh::respond(&self.identity, &self.spk, init)?;
            let mut ratchet = Ratchet::init_responder(sk, self.spk.secret());
            // Only commit the session if the first message authenticates.
            let pt = ratchet.decrypt(&env.header, &env.ct, &ad)?;
            self.pinned.insert(from.to_string(), init.identity.clone());
            self.sessions.insert(from.to_string(), ratchet);
            self.ads.insert(from.to_string(), ad);
            return Ok(String::from_utf8(pt)?);
        }
        let ad = self.ads.get(from).cloned().ok_or("missing session data")?;
        let ratchet = self.sessions.get_mut(from).ok_or("missing session")?;
        let pt = ratchet.decrypt(&env.header, &env.ct, &ad)?;
        // A reply proves the peer has the session; stop re-sending the handshake.
        self.pending_init.remove(from);
        Ok(String::from_utf8(pt)?)
    }

    /// Safety number for a peer we have a session with; compare out-of-band.
    pub fn safety_number(&self, peer: &str) -> Option<String> {
        let theirs = self.pinned.get(peer)?;
        Some(x3dh::safety_number(&self.identity.public(), theirs))
    }
}
