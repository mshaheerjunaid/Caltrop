//! quinn's crypto traits implemented over the Caltrop state machines.
//!
//! quinn hands the session CRYPTO-frame bytes one encryption level at a time
//! and asks it for bytes to send and keys to install. The core state machine
//! already reports its progress as an ordered list of events, so this module
//! is mostly bookkeeping: buffer incoming bytes until a whole message is
//! there, feed it in, and queue what comes out in the order quinn needs.
//!
//! One rule from TLS over QUIC is kept strictly: a handshake message may not
//! straddle a change of keys. Bytes left in the buffer when the level moves
//! on end the connection.

use crate::keys;
use caltrop_core::handshake::{Event, Level};
use caltrop_core::hash::Hash;
use caltrop_core::messages::Message;
use caltrop_core::schedule::{self, ApplicationSecrets};
use caltrop_core::{Error, Severity, TierId};
use quinn_proto::crypto::{
    self, AeadKey, CryptoError, ExportKeyingMaterialError, HandshakeTokenKey, HeaderKey, HmacKey,
    KeyPair, Keys, PacketKey, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Most bytes a peer may make one session buffer before a message completes.
pub const MAX_BUFFERED: usize = caltrop_core::messages::MAX_MESSAGE_LEN + 4;

/// What [`quinn::Connection::handshake_data`] returns for a Caltrop session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeData {
    pub tier: TierId,
    pub server_name: String,
    /// Time this side has spent computing handshake messages so far, not
    /// counting any wait for a slot in the heavy-work lane or the network.
    pub compute: std::time::Duration,
}

/// What [`quinn::Connection::peer_identity`] returns on the client once the
/// server has proved itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub tier: TierId,
    pub server_name: String,
    /// True once the server's key confirmation arrived (always true in the
    /// signed tiers; in KEM tiers it follows the first round trip).
    pub key_confirmed: bool,
}

enum Machine {
    Client(caltrop_core::Client),
    Server(caltrop_core::Server),
}

enum Out {
    Bytes(Level, Vec<u8>),
    Keys(Keys),
}

/// A Caltrop handshake running inside one QUIC connection.
pub struct CaltropSession {
    side: Side,
    machine: Machine,
    rx: Vec<u8>,
    rx_level: Level,
    out: VecDeque<Out>,
    write_level: Level,
    tier: Option<TierId>,
    server_name: Option<String>,
    signalled_handshake_data: bool,
    peer_params: Option<Vec<u8>>,
    application: Option<ApplicationSecrets>,
    application_generation: Option<(Hash, Hash)>,
    complete: bool,
    failure: Option<Error>,
    rng: UnwrapErr<SysRng>,
    compute: std::time::Duration,
}

fn crypto_alert(e: &Error) -> u8 {
    // TLS alert numbers, which is what QUIC's CRYPTO_ERROR space carries.
    match e {
        Error::Decode(_) | Error::MessageTooLarge(_) | Error::Duplicate(_) => 50,
        Error::UnexpectedMessage { .. } | Error::WrongState(_) => 10,
        Error::BadCertificate(_)
        | Error::NameMismatch
        | Error::UnknownLandmark(_)
        | Error::BadInclusionProof
        | Error::LandmarkFamilies
        | Error::LandmarkEquivocation(_) => 42,
        Error::BadSignature(_) | Error::BadFinished => 51,
        Error::BelowPin { .. } | Error::TierNotOffered(_) => 71,
        Error::NoCommonTier | Error::MissingCredential(_) | Error::MissingKeyShare(_) => 40,
        Error::UnknownAlgorithm(_)
        | Error::UnknownTier(_)
        | Error::InvalidKey(_)
        | Error::InvalidCiphertext(_)
        | Error::LowOrderPoint
        | Error::BadServerName => 47,
        Error::SigningFailed(_) | Error::Integrity(_) => 80,
    }
}

/// The reason string carried in CONNECTION_CLOSE starts with the alarm
/// severity, so the client's ledger can sort failures without parsing prose.
pub fn transport_error(e: &Error) -> TransportError {
    let (severity, meaning) = e.alarm();
    TransportError {
        code: TransportErrorCode::crypto(crypto_alert(e)),
        frame: None,
        reason: format!("caltrop {}: {meaning} ({e})", severity.label()),
    }
}

/// Recovers the severity from a close reason written by [`transport_error`].
pub fn severity_of_reason(reason: &str) -> Option<Severity> {
    let rest = reason.strip_prefix("caltrop ")?;
    [Severity::Critical, Severity::Warning, Severity::Notice]
        .into_iter()
        .find(|s| rest.starts_with(&format!("{}:", s.label())))
}

impl CaltropSession {
    fn new(side: Side, machine: Machine) -> CaltropSession {
        CaltropSession {
            side,
            machine,
            rx: Vec::new(),
            rx_level: Level::Initial,
            out: VecDeque::new(),
            write_level: Level::Initial,
            tier: None,
            server_name: None,
            signalled_handshake_data: false,
            peer_params: None,
            application: None,
            application_generation: None,
            complete: false,
            failure: None,
            rng: UnwrapErr(SysRng),
            compute: std::time::Duration::ZERO,
        }
    }

    fn fail(&mut self, e: Error) -> TransportError {
        let te = transport_error(&e);
        self.failure = Some(e);
        te
    }

    fn keys_for(&self, client: &Hash, server: &Hash) -> Keys {
        match self.side {
            Side::Client => keys::caltrop_keys(client, server),
            Side::Server => keys::caltrop_keys(server, client),
        }
    }

    fn absorb(&mut self, events: Vec<Event>) {
        for e in events {
            match e {
                Event::Send(level, bytes) => self.out.push_back(Out::Bytes(level, bytes)),
                Event::HandshakeSecrets(t) => {
                    let k = self.keys_for(&t.client, &t.server);
                    self.out.push_back(Out::Keys(k));
                    self.rx_level = Level::Handshake;
                }
                Event::ApplicationSecrets(s) => {
                    let k =
                        self.keys_for(&s.client_application_traffic, &s.server_application_traffic);
                    self.out.push_back(Out::Keys(k));
                    self.application_generation =
                        Some((s.client_application_traffic, s.server_application_traffic));
                    self.application = Some(s);
                    if matches!(self.side, Side::Client) {
                        // KEM tiers: the server's key confirmation arrives in
                        // a 1-RTT CRYPTO frame after quinn has moved on.
                        self.rx_level = Level::Application;
                    }
                }
                Event::Complete(s) => {
                    self.complete = true;
                    self.tier = Some(s.tier);
                }
            }
        }
    }

    fn note_progress(&mut self) -> bool {
        let (tier, name) = match &self.machine {
            Machine::Client(c) => (c.selected(), Some(c.server_name().to_string())),
            Machine::Server(s) => (s.selected(), s.requested_name().map(str::to_string)),
        };
        if self.peer_params.is_none() {
            self.peer_params = match &self.machine {
                Machine::Client(c) => c.peer_transport_parameters().map(<[u8]>::to_vec),
                Machine::Server(s) => s.peer_transport_parameters().map(<[u8]>::to_vec),
            };
        }
        if let Some(t) = tier {
            self.tier = Some(t);
            self.server_name = name;
            if !self.signalled_handshake_data {
                self.signalled_handshake_data = true;
                return true;
            }
        }
        false
    }

    fn feed(&mut self, buf: &[u8]) -> Result<bool, Error> {
        if self.rx.len() + buf.len() > MAX_BUFFERED {
            return Err(Error::MessageTooLarge(self.rx.len() + buf.len()));
        }
        self.rx.extend_from_slice(buf);
        let mut ready = false;
        while let Some(n) = Message::frame_len(&self.rx)? {
            let level_before = self.rx_level;
            let raw: Vec<u8> = self.rx.drain(..n).collect();
            let msg = Message::decode_one(&raw)?;
            // A message can cost a SQIsign-V signature or an eFrodoKEM
            // decapsulation, so it runs in the heavy-work lane.
            let (machine, rng) = (&mut self.machine, &mut self.rng);
            let (output, took) = crate::lane::run(|| {
                let started = std::time::Instant::now();
                let output = match machine {
                    Machine::Client(c) => c.process_message(msg, &raw, rng),
                    Machine::Server(s) => s.process_message(msg, &raw, rng),
                };
                (output, started.elapsed())
            });
            self.compute += took;
            let output = output?;
            self.absorb(output.events);
            ready |= self.note_progress();
            if self.rx_level != level_before && !self.rx.is_empty() {
                return Err(Error::Decode(
                    "a handshake message that straddles a key change",
                ));
            }
        }
        Ok(ready)
    }
}

impl crypto::Session for CaltropSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        keys::initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        let tier = self.tier?;
        Some(Box::new(HandshakeData {
            tier,
            server_name: self.server_name.clone().unwrap_or_default(),
            compute: self.compute,
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        match &self.machine {
            Machine::Client(c) if c.has_application_keys() => Some(Box::new(PeerIdentity {
                tier: self.tier?,
                server_name: c.server_name().to_string(),
                key_confirmed: c.is_done(),
            })),
            _ => None,
        }
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        match &self.machine {
            // The client is done handshaking once it holds keys in both
            // directions; in KEM tiers that is one round trip before the
            // server's Finished, exactly as KEMTLS intends.
            Machine::Client(c) => !c.has_application_keys(),
            Machine::Server(_) => !self.complete,
        }
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        if let Some(e) = self.failure.clone() {
            return Err(transport_error(&e));
        }
        match self.feed(buf) {
            Ok(ready) => Ok(ready),
            Err(e) => Err(self.fail(e)),
        }
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let Some(raw) = &self.peer_params else {
            return Ok(None);
        };
        TransportParameters::read(self.side, &mut &raw[..])
            .map(Some)
            .map_err(|_| TransportError {
                code: TransportErrorCode::TRANSPORT_PARAMETER_ERROR,
                frame: None,
                reason: "caltrop warning: malformed transport parameters".into(),
            })
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        loop {
            match self.out.front() {
                Some(Out::Bytes(level, _)) if *level == self.write_level => {
                    if let Some(Out::Bytes(_, bytes)) = self.out.pop_front() {
                        buf.extend_from_slice(&bytes);
                    }
                }
                Some(Out::Keys(_)) => {
                    let Some(Out::Keys(k)) = self.out.pop_front() else {
                        unreachable!("front was keys")
                    };
                    self.write_level = match self.write_level {
                        Level::Initial => Level::Handshake,
                        _ => Level::Application,
                    };
                    return Some(k);
                }
                // Bytes for a later level wait until its keys are handed out.
                _ => return None,
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (client, server) = self.application_generation?;
        let next_client = schedule::next_traffic_secret(&client);
        let next_server = schedule::next_traffic_secret(&server);
        self.application_generation = Some((next_client, next_server));
        let (local, remote) = match self.side {
            Side::Client => (next_client, next_server),
            Side::Server => (next_server, next_client),
        };
        Some(KeyPair {
            local: Box::new(keys::caltrop_packet_key(&local)),
            remote: Box::new(keys::caltrop_packet_key(&remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        keys::is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let s = self.application.as_ref().ok_or(ExportKeyingMaterialError)?;
        schedule::export(&s.exporter, label, context, output).map_err(|_| ExportKeyingMaterialError)
    }
}

fn encode_params(params: &TransportParameters) -> Vec<u8> {
    let mut v = Vec::new();
    params.write(&mut v);
    v
}

/// Client-side Caltrop settings: which tiers to offer, the pin and the
/// trust store. The server name comes from each `connect` call.
#[derive(Clone, Debug)]
pub struct CaltropClientConfig {
    pub offered: Vec<TierId>,
    pub pin: Option<TierId>,
    pub trust: Arc<caltrop_core::pki::TrustStore>,
}

impl crypto::ClientConfig for CaltropClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != keys::QUIC_V1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        let cfg = caltrop_core::ClientConfig {
            server_name: server_name.to_string(),
            offered: self.offered.clone(),
            trust: self.trust.clone(),
            pin: self.pin,
            transport_parameters: encode_params(params),
        };
        let mut rng = UnwrapErr(SysRng);
        // Key shares for Tier 4 include an eFrodoKEM-1344 key pair, several
        // milliseconds of work, so they too are made in the heavy-work lane.
        let (made, took) = crate::lane::run(|| {
            let started = std::time::Instant::now();
            (caltrop_core::Client::new(cfg, &mut rng), started.elapsed())
        });
        // quinn has no error for a handshake that this side refuses to start,
        // such as one whose tiers all lie below the pin, so the reason
        // travels with the name.
        let (client, hello) = made.map_err(|e| {
            ConnectError::InvalidServerName(match e {
                Error::BadServerName => server_name.to_string(),
                e => format!("{server_name}, {e}"),
            })
        })?;
        let mut session = CaltropSession::new(Side::Client, Machine::Client(client));
        session.compute = took;
        session.out.push_back(Out::Bytes(Level::Initial, hello));
        Ok(Box::new(session))
    }
}

/// Server-side Caltrop settings: credentials and supported tiers.
#[derive(Clone, Debug)]
pub struct CaltropServerConfig {
    pub core: caltrop_core::ServerConfig,
}

impl crypto::ServerConfig for CaltropServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        if version != keys::QUIC_V1 {
            return Err(UnsupportedVersion);
        }
        Ok(keys::initial_keys(dst_cid, Side::Server))
    }

    fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        keys::retry_tag(orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let server = caltrop_core::Server::with_transport_parameters(
            self.core.clone(),
            encode_params(params),
        );
        Box::new(CaltropSession::new(Side::Server, Machine::Server(server)))
    }
}

/// HMAC-SHA3-512 for stateless reset tokens and connection ID checks.
pub struct Sha3HmacKey(Zeroizing<[u8; TAG_LEN]>);

const TAG_LEN: usize = 64;

impl Sha3HmacKey {
    pub fn random() -> Sha3HmacKey {
        use rand::TryRng as _;
        let mut k = Zeroizing::new([0u8; TAG_LEN]);
        SysRng
            .try_fill_bytes(k.as_mut())
            .expect("the system generator works");
        Sha3HmacKey(k)
    }

    fn tag(&self, data: &[u8]) -> [u8; TAG_LEN] {
        use hmac::{KeyInit, Mac};
        let mut mac =
            <hmac::SimpleHmac<sha3::Sha3_512> as KeyInit>::new_from_slice(self.0.as_ref())
                .expect("any key length");
        mac.update(data);
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(&mac.finalize().into_bytes());
        out
    }
}

impl HmacKey for Sha3HmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let t = self.tag(data);
        let n = signature_out.len().min(t.len());
        signature_out[..n].copy_from_slice(&t[..n]);
    }

    fn signature_len(&self) -> usize {
        TAG_LEN
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        use subtle::ConstantTimeEq;
        if signature.len() != TAG_LEN {
            return Err(CryptoError);
        }
        if bool::from(self.tag(data).ct_eq(signature)) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

/// Keys for Retry and NEW_TOKEN tokens: a fresh ChaCha20-Poly1305 key per
/// token, derived from a master key and the token's random bytes.
pub struct TokenKey(Zeroizing<[u8; 32]>);

impl TokenKey {
    pub fn random() -> TokenKey {
        use rand::TryRng as _;
        let mut k = Zeroizing::new([0u8; 32]);
        SysRng
            .try_fill_bytes(k.as_mut())
            .expect("the system generator works");
        TokenKey(k)
    }
}

struct TokenAead(chacha20poly1305::ChaCha20Poly1305);

impl HandshakeTokenKey for TokenKey {
    fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn AeadKey> {
        use chacha20poly1305::aead::KeyInit;
        let mut key = Zeroizing::new([0u8; 32]);
        let hk = hkdf::SimpleHkdf::<sha3::Sha3_512>::new(Some(random_bytes), self.0.as_ref());
        hk.expand(b"caltrop quic token", key.as_mut())
            .expect("32 bytes is within HKDF limits");
        Box::new(TokenAead(
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key"),
        ))
    }
}

impl AeadKey for TokenAead {
    fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), CryptoError> {
        use chacha20poly1305::aead::AeadInOut;
        let nonce = [0u8; 12];
        let tag = self
            .0
            .encrypt_inout_detached(&nonce.into(), additional_data, data.as_mut_slice().into())
            .map_err(|_| CryptoError)?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(
        &self,
        data: &'a mut [u8],
        additional_data: &[u8],
    ) -> Result<&'a mut [u8], CryptoError> {
        use chacha20poly1305::aead::AeadInOut;
        if data.len() < 16 {
            return Err(CryptoError);
        }
        let nonce = [0u8; 12];
        let split = data.len() - 16;
        let (body, tag) = data.split_at_mut(split);
        let tag =
            chacha20poly1305::aead::Tag::<chacha20poly1305::ChaCha20Poly1305>::try_from(&tag[..])
                .map_err(|_| CryptoError)?;
        self.0
            .decrypt_inout_detached(&nonce.into(), additional_data, (&mut *body).into(), &tag)
            .map_err(|_| CryptoError)?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_reasons_carry_the_alarm_severity() {
        let e = Error::BelowPin {
            pinned: 4,
            selected: 0,
        };
        let te = transport_error(&e);
        assert!(te.reason.starts_with("caltrop critical: downgrade"));
        assert_eq!(severity_of_reason(&te.reason), Some(Severity::Critical));
        assert_eq!(
            severity_of_reason(&transport_error(&Error::Decode("x")).reason),
            Some(Severity::Warning)
        );
        assert_eq!(severity_of_reason("idle timeout"), None);
    }

    #[test]
    fn tokens_seal_and_open_and_reject_other_contexts() {
        let k = TokenKey::random();
        let a = k.aead_from_hkdf(b"random one");
        let mut data = b"address token".to_vec();
        a.seal(&mut data, b"ad").unwrap();
        let mut copy = data.clone();
        assert_eq!(a.open(&mut copy, b"ad").unwrap(), b"address token");
        let mut copy = data.clone();
        assert!(a.open(&mut copy, b"other").is_err());
        let b = k.aead_from_hkdf(b"random two");
        let mut copy = data.clone();
        assert!(b.open(&mut copy, b"ad").is_err());
    }

    #[test]
    fn hmac_key_verifies_in_constant_time_and_rejects_forgeries() {
        let k = Sha3HmacKey::random();
        let mut sig = [0u8; TAG_LEN];
        k.sign(b"reset", &mut sig);
        assert!(k.verify(b"reset", &sig).is_ok());
        sig[0] ^= 1;
        assert!(k.verify(b"reset", &sig).is_err());
        assert!(k.verify(b"reset", &sig[..16]).is_err());
    }
}
