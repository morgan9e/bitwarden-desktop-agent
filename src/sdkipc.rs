use std::collections::HashMap;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use serde_json::{json, Value};
use snow::params::{CipherChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::Cipher;
use zeroize::Zeroizing;

use crate::bridge::Bridge;
use crate::ipc::Outbox;

const IPC_MESSAGE: &str = "bitwarden-ipc-message";
const FORWARDED_IPC_MESSAGE: &str = "forwarded-bitwarden-ipc-message";
const RPC_REQUEST_TOPIC: &str = "RpcRequestMessage";
const FRAGMENT_TOPIC: &str = "IpcFragment";
const NOISE_MAX_MESSAGE_LEN: usize = 65535;
const TAG_LEN: usize = 16;

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn is_ipc_message(msg: &Value) -> bool {
    msg.get("type").and_then(|t| t.as_str()) == Some(IPC_MESSAGE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
enum CipherSuite {
    Noise_NN_25519_ChaChaPoly_BLAKE2s,
    Noise_NN_25519_AESGCM_SHA256,
    Noise_NN_P256_AESGCM_SHA256,
}

impl CipherSuite {
    fn params(self) -> NoiseParams {
        let name = match self {
            Self::Noise_NN_25519_ChaChaPoly_BLAKE2s => "Noise_NN_25519_ChaChaPoly_BLAKE2s",
            Self::Noise_NN_25519_AESGCM_SHA256 => "Noise_NN_25519_AESGCM_SHA256",
            Self::Noise_NN_P256_AESGCM_SHA256 => "Noise_NN_P256_AESGCM_SHA256",
        };
        name.parse().expect("supported Noise parameters")
    }

    fn cipher(self) -> CipherChoice {
        match self {
            Self::Noise_NN_25519_ChaChaPoly_BLAKE2s => CipherChoice::ChaChaPoly,
            Self::Noise_NN_25519_AESGCM_SHA256 | Self::Noise_NN_P256_AESGCM_SHA256 => {
                CipherChoice::AESGCM
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct HandshakeStart {
    ciphersuite: CipherSuite,
    noise_frame: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct HandshakeFinish {
    noise_frame: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct TransportFrame {
    payload: ByteBuf,
    nonce: u64,
}

#[derive(Serialize, Deserialize)]
enum Frame {
    HandshakeStart(HandshakeStart),
    HandshakeFinish(HandshakeFinish),
    TransportFrame(TransportFrame),
    CryptoInvalidated,
}

impl Frame {
    fn to_cbor(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf).expect("CBOR encoding to memory cannot fail");
        buf
    }

    fn from_cbor(buf: &[u8]) -> Option<Self> {
        ciborium::from_reader(buf).ok()
    }
}

#[derive(Deserialize)]
struct RpcRequest {
    #[serde(default)]
    request: Value,
    request_id: String,
    request_type: String,
    response_topic: String,
}

struct Transport {
    send: Box<dyn Cipher>,
    recv: Box<dyn Cipher>,
    send_nonce: u64,
    recv_nonce: u64,
}

impl Transport {
    fn new(choice: CipherChoice, send_key: &[u8; 32], recv_key: &[u8; 32]) -> Self {
        let cipher = |key: &[u8; 32]| {
            let mut c = DefaultResolver
                .resolve_cipher(&choice)
                .expect("the default resolver has every Noise cipher");
            c.set(key);
            c
        };
        Self {
            send: cipher(send_key),
            recv: cipher(recv_key),
            send_nonce: 0,
            recv_nonce: 0,
        }
    }

    fn seal(&mut self, plaintext: &[u8]) -> Option<TransportFrame> {
        if plaintext.len() > NOISE_MAX_MESSAGE_LEN - TAG_LEN {
            return None;
        }
        self.send_nonce = self.send_nonce.checked_add(1)?;
        let mut out = vec![0u8; plaintext.len() + TAG_LEN];
        let n = self.send.encrypt(self.send_nonce, &[], plaintext, &mut out);
        out.truncate(n);
        Some(TransportFrame {
            payload: ByteBuf::from(out),
            nonce: self.send_nonce,
        })
    }

    fn open(&mut self, frame: &TransportFrame) -> Option<Vec<u8>> {
        if frame.nonce <= self.recv_nonce || frame.payload.len() < TAG_LEN {
            return None;
        }
        let mut out = vec![0u8; frame.payload.len()];
        let n = self
            .recv
            .decrypt(frame.nonce, &[], &frame.payload, &mut out)
            .ok()?;
        self.recv_nonce = frame.nonce;
        out.truncate(n);
        Some(out)
    }
}

fn respond(start: &HandshakeStart) -> Result<(Transport, HandshakeFinish), snow::Error> {
    let mut hs = snow::Builder::new(start.ciphersuite.params()).build_responder()?;
    let mut buf = vec![0u8; NOISE_MAX_MESSAGE_LEN];
    hs.read_message(&start.noise_frame, &mut buf)?;
    let n = hs.write_message(&[], &mut buf)?;
    let (i2r, r2i) = hs.dangerously_get_raw_split();
    let (i2r, r2i) = (Zeroizing::new(i2r), Zeroizing::new(r2i));
    let transport = Transport::new(start.ciphersuite.cipher(), &r2i, &i2r);
    let finish = HandshakeFinish {
        noise_frame: buf[..n].to_vec(),
    };
    Ok((transport, finish))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Local {
    Main,
    Renderer,
}

impl Local {
    fn parse(destination: &Value) -> Option<Self> {
        match destination.as_str()? {
            "DesktopMain" => Some(Self::Main),
            "DesktopRenderer" => Some(Self::Renderer),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Main => "DesktopMain",
            Self::Renderer => "DesktopRenderer",
        }
    }
}

fn bytes(value: &Value) -> Option<Vec<u8>> {
    value
        .as_array()?
        .iter()
        .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
        .collect()
}

fn ok(value: Value) -> String {
    json!({ "Ok": value }).to_string()
}

const NO_HANDLER: &str = r#"{"Err":"NoHandlerFound"}"#;
const NO_KEY: &str = r#"{"Ok":{"user_key":null}}"#;

static NEXT_CLIENT_ID: AtomicI32 = AtomicI32::new(1);

#[derive(Clone)]
pub struct Peer {
    bridge: Arc<Bridge>,
    client_id: i32,
    sessions: Arc<Mutex<HashMap<Local, Transport>>>,
}

impl Peer {
    pub fn new(bridge: Arc<Bridge>) -> Self {
        Self {
            bridge,
            client_id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn sessions(&self) -> MutexGuard<'_, HashMap<Local, Transport>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn handle(&self, msg: &Value, out: &Outbox) {
        let Some(message) = msg.get("message") else {
            return;
        };
        let destination = message.get("destination").unwrap_or(&Value::Null);
        let Some(local) = Local::parse(destination) else {
            crate::log::warn(&format!("ipc: ignored a message for {destination}"));
            return;
        };
        let Some(frame) = message
            .get("payload")
            .and_then(bytes)
            .and_then(|p| Frame::from_cbor(&p))
        else {
            crate::log::warn("ipc: ignored a malformed message");
            return;
        };
        let topic = message.get("topic").and_then(|t| t.as_str());

        match frame {
            Frame::HandshakeStart(start) => self.handshake(local, &start, out),
            Frame::TransportFrame(frame) => self.transport(local, &frame, topic, out),
            Frame::CryptoInvalidated => {
                self.sessions().remove(&local);
                crate::log::info(&format!("ipc: {} session invalidated", local.name()));
            }
            Frame::HandshakeFinish(_) => {}
        }
    }

    fn handshake(&self, local: Local, start: &HandshakeStart, out: &Outbox) {
        match respond(start) {
            Ok((transport, finish)) => {
                let mut sessions = self.sessions();
                sessions.insert(local, transport);
                self.send(out, local, &Frame::HandshakeFinish(finish), None);
                crate::log::info(&format!(
                    "ipc: {} session established ({:?})",
                    local.name(),
                    start.ciphersuite
                ));
            }
            Err(e) => crate::log::warn(&format!("ipc: handshake failed: {e}")),
        }
    }

    fn transport(&self, local: Local, frame: &TransportFrame, topic: Option<&str>, out: &Outbox) {
        let plaintext = {
            let mut sessions = self.sessions();
            let Some(session) = sessions.get_mut(&local) else {
                self.send(out, local, &Frame::CryptoInvalidated, None);
                crate::log::info(&format!(
                    "ipc: no {} session, asked for a new handshake",
                    local.name()
                ));
                return;
            };
            match session.open(frame) {
                Some(p) => Zeroizing::new(p),
                None => {
                    crate::log::warn("ipc: dropped a replayed or undecryptable frame");
                    return;
                }
            }
        };

        match topic {
            Some(RPC_REQUEST_TOPIC) => self.rpc(local, &plaintext, out),
            Some(t) if t == FRAGMENT_TOPIC || t.starts_with("IpcFragment/") => {
                crate::log::warn("ipc: fragmented messages are not supported, dropped")
            }
            t => crate::log::info(&format!(
                "ipc: ignored a {} message to {}",
                t.unwrap_or("topicless"),
                local.name()
            )),
        }
    }

    fn rpc(&self, local: Local, plaintext: &[u8], out: &Outbox) {
        let Ok(req) = serde_json::from_slice::<RpcRequest>(plaintext) else {
            crate::log::warn("ipc: malformed RPC request");
            return;
        };
        crate::log::info(&format!("<- {} ({})", req.request_type, local.name()));

        match (local, req.request_type.as_str()) {
            (_, "DiscoverRequest") => {
                self.reply(out, local, &req, &ok(json!({ "version": VERSION })));
            }
            (Local::Renderer, "GetBiometricsStatus") => {
                let status = if self.owns(&req) {
                    crate::log::info("-> biometrics available");
                    "Available"
                } else {
                    crate::log::info("-> not enrolled for this account");
                    "NotEnabled"
                };
                self.reply(out, local, &req, &ok(json!(status)));
            }
            (Local::Renderer, "UnlockBiometrics") => {
                let (peer, out) = (self.clone(), out.clone());
                thread::spawn(move || peer.unlock(&out, &req));
            }
            (Local::Renderer, "AuthenticateBiometrics") => {
                let (peer, out) = (self.clone(), out.clone());
                thread::spawn(move || {
                    let verified = peer.bridge.verify_user();
                    crate::log::info(if verified {
                        "-> authenticated"
                    } else {
                        "-> authentication failed"
                    });
                    peer.reply(&out, Local::Renderer, &req, &ok(json!(verified)));
                });
            }
            _ => {
                crate::log::info("-> no handler");
                self.reply(out, local, &req, NO_HANDLER);
            }
        }
    }

    fn owns(&self, req: &RpcRequest) -> bool {
        req.request
            .get("user_id")
            .and_then(|u| u.as_str())
            .is_some_and(|id| self.bridge.owns_user(Some(id)))
    }

    fn unlock(&self, out: &Outbox, req: &RpcRequest) {
        if !self.owns(req) {
            crate::log::warn("unlock requested for a different account, refusing");
            self.reply(out, Local::Renderer, req, NO_KEY);
            return;
        }
        match self.bridge.unseal_key().map(Zeroizing::new) {
            Some(key) => {
                let result = Zeroizing::new(format!(r#"{{"Ok":{{"user_key":"{}"}}}}"#, *key));
                crate::log::info("-> unlock granted");
                self.reply(out, Local::Renderer, req, &result);
            }
            None => {
                crate::log::warn("unlock denied or failed");
                self.reply(out, Local::Renderer, req, NO_KEY);
            }
        }
    }

    fn reply(&self, out: &Outbox, local: Local, req: &RpcRequest, result: &str) {
        let payload = Zeroizing::new(format!(
            r#"{{"result":{result},"request_id":{},"request_type":{}}}"#,
            Value::from(req.request_id.as_str()),
            Value::from(req.request_type.as_str()),
        ));
        let mut sessions = self.sessions();
        let Some(frame) = sessions
            .get_mut(&local)
            .and_then(|s| s.seal(payload.as_bytes()))
        else {
            crate::log::warn(&format!(
                "ipc: {} session gone, {} reply dropped",
                local.name(),
                req.request_type
            ));
            return;
        };
        self.send(
            out,
            local,
            &Frame::TransportFrame(frame),
            Some(&req.response_topic),
        );
    }

    fn send(&self, out: &Outbox, from: Local, frame: &Frame, topic: Option<&str>) {
        let mut message = json!({
            "destination": { "BrowserBackground": { "id": { "Id": self.client_id } } },
            "payload": frame.to_cbor(),
        });
        if let Some(t) = topic {
            message["topic"] = json!(t);
        }
        out.send(&match from {
            Local::Renderer => json!({
                "type": FORWARDED_IPC_MESSAGE,
                "message": message,
                "originalSource": "DesktopRenderer",
            }),
            Local::Main => json!({ "type": IPC_MESSAGE, "message": message }),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::{Duration, Instant};

    use base64::{engine::general_purpose::STANDARD as B64, Engine};

    use super::*;
    use crate::device::Device;
    use crate::testutil::{scripted, KeyServer, StateDir};
    use crate::unlock::Unlocker;

    const USER: &str = "6f1e2d3c-4b5a-4987-8a1b-2c3d4e5f6a7b";

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct Browser {
        peer: Peer,
        out: Outbox,
        sink: Sink,
        read: usize,
        sessions: HashMap<&'static str, Transport>,
    }

    impl Browser {
        fn new(bridge: Arc<Bridge>) -> Self {
            let sink = Sink::default();
            Self {
                peer: Peer::new(bridge),
                out: Outbox::new(sink.clone()),
                sink,
                read: 0,
                sessions: HashMap::new(),
            }
        }

        fn post(&self, destination: &str, frame: &Frame, topic: Option<&str>) {
            let mut message = json!({ "destination": destination, "payload": frame.to_cbor() });
            if let Some(t) = topic {
                message["topic"] = json!(t);
            }
            self.peer
                .handle(&json!({ "type": IPC_MESSAGE, "message": message }), &self.out);
        }

        fn next(&mut self) -> Option<Value> {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                {
                    let buf = self.sink.0.lock().unwrap();
                    let mut rest = &buf[self.read..];
                    if rest.len() >= 4 {
                        let before = rest.len();
                        let msg = crate::ipc::read_message(&mut rest).expect("framed message");
                        self.read += before - rest.len();
                        return Some(msg);
                    }
                }
                if Instant::now() > deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn next_frame(&mut self, from: &str) -> (Frame, Option<String>) {
            let envelope = self.next().expect("a reply");
            match from {
                "DesktopRenderer" => {
                    assert_eq!(envelope["type"], FORWARDED_IPC_MESSAGE);
                    assert_eq!(envelope["originalSource"], "DesktopRenderer");
                }
                _ => {
                    assert_eq!(envelope["type"], IPC_MESSAGE);
                    assert!(envelope.get("originalSource").is_none());
                }
            }
            let message = &envelope["message"];
            assert_eq!(
                message["destination"]["BrowserBackground"]["id"]["Id"],
                self.peer.client_id
            );
            let frame = Frame::from_cbor(&bytes(&message["payload"]).unwrap()).unwrap();
            (frame, message["topic"].as_str().map(str::to_owned))
        }

        fn handshake(&mut self, destination: &'static str, suite: CipherSuite) {
            let mut hs = snow::Builder::new(suite.params()).build_initiator().unwrap();
            let mut buf = vec![0u8; NOISE_MAX_MESSAGE_LEN];
            let n = hs.write_message(&[], &mut buf).unwrap();
            let start = HandshakeStart {
                ciphersuite: suite,
                noise_frame: buf[..n].to_vec(),
            };
            self.post(destination, &Frame::HandshakeStart(start), None);

            let (Frame::HandshakeFinish(finish), None) = self.next_frame(destination) else {
                panic!("expected HandshakeFinish without a topic");
            };
            hs.read_message(&finish.noise_frame, &mut buf).unwrap();
            let (i2r, r2i) = hs.dangerously_get_raw_split();
            self.sessions
                .insert(destination, Transport::new(suite.cipher(), &i2r, &r2i));
        }

        fn send_request(&mut self, destination: &'static str, kind: &str, request: Value) -> TransportFrame {
            let body = json!({
                "request": request,
                "request_id": "req-1",
                "request_type": kind,
                "response_topic": "RpcResponseMessage:req-1",
            });
            let frame = self
                .sessions
                .get_mut(destination)
                .unwrap()
                .seal(body.to_string().as_bytes())
                .unwrap();
            let wire = TransportFrame {
                payload: frame.payload.clone(),
                nonce: frame.nonce,
            };
            self.post(destination, &Frame::TransportFrame(frame), Some(RPC_REQUEST_TOPIC));
            wire
        }

        fn response(&mut self, destination: &'static str) -> Value {
            let (Frame::TransportFrame(frame), Some(topic)) = self.next_frame(destination) else {
                panic!("expected a TransportFrame with a topic");
            };
            assert_eq!(topic, "RpcResponseMessage:req-1");
            let plain = self.sessions.get_mut(destination).unwrap().open(&frame).unwrap();
            let response: Value = serde_json::from_slice(&plain).unwrap();
            assert_eq!(response["request_id"], "req-1");
            response
        }

        fn rpc(&mut self, destination: &'static str, kind: &str, request: Value) -> Value {
            self.send_request(destination, kind, request);
            let response = self.response(destination);
            assert_eq!(response["request_type"], kind);
            response["result"].clone()
        }
    }

    fn unenrolled(name: &str) -> (StateDir, Arc<Bridge>) {
        let state = StateDir::new(name);
        let device = Device {
            device_id: "00".repeat(16),
            user_id: USER.into(),
            email: "a@example.com".into(),
            label: "test".into(),
            server: None,
            server_pub: None,
        };
        (state, Arc::new(Bridge::new(Unlocker::new(device, scripted(&[])))))
    }

    const USER_KEY: [u8; 64] = [0x5a; 64];

    fn enrolled(name: &str) -> (StateDir, KeyServer) {
        let state = StateDir::new(name);
        let server = KeyServer::start(name);
        crate::enroll::seal(
            &USER_KEY,
            USER,
            "a@example.com",
            "test",
            Some(server.enrollment("laptop")),
            &scripted(&["11111111", "11111111"]),
        )
        .unwrap();
        (state, server)
    }

    fn enrolled_bridge(prompt: crate::askpass::Prompter) -> Arc<Bridge> {
        let device = Device::load(&bw_proto::paths::device_path()).unwrap();
        Arc::new(Bridge::new(Unlocker::new(device, prompt)))
    }

    #[test]
    fn every_cipher_suite_handshakes_and_answers_discover_on_both_endpoints() {
        let (_state, bridge) = unenrolled("sdkipc-discover");
        for suite in [
            CipherSuite::Noise_NN_25519_ChaChaPoly_BLAKE2s,
            CipherSuite::Noise_NN_25519_AESGCM_SHA256,
            CipherSuite::Noise_NN_P256_AESGCM_SHA256,
        ] {
            for endpoint in ["DesktopRenderer", "DesktopMain"] {
                let mut browser = Browser::new(bridge.clone());
                browser.handshake(endpoint, suite);
                let result = browser.rpc(endpoint, "DiscoverRequest", Value::Null);
                assert_eq!(result, json!({ "Ok": { "version": VERSION } }), "{suite:?} {endpoint}");
            }
        }
    }

    #[test]
    fn status_reflects_the_enrolled_account() {
        let (_state, bridge) = unenrolled("sdkipc-status");
        let mut browser = Browser::new(bridge);
        browser.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);

        let upper = USER.to_uppercase();
        for (user, status) in [(USER, "Available"), (upper.as_str(), "Available"), ("someone-else", "NotEnabled")] {
            let result = browser.rpc("DesktopRenderer", "GetBiometricsStatus", json!({ "user_id": user }));
            assert_eq!(result, json!({ "Ok": status }));
        }
    }

    #[test]
    fn unknown_requests_and_biometrics_on_main_have_no_handler() {
        let (_state, bridge) = unenrolled("sdkipc-nohandler");
        let mut browser = Browser::new(bridge);
        browser.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);
        browser.handshake("DesktopMain", CipherSuite::Noise_NN_P256_AESGCM_SHA256);

        let no_handler = json!({ "Err": "NoHandlerFound" });
        assert_eq!(browser.rpc("DesktopRenderer", "SharedUnlockRequest", Value::Null), no_handler);
        assert_eq!(
            browser.rpc("DesktopMain", "UnlockBiometrics", json!({ "user_id": USER })),
            no_handler
        );
    }

    #[test]
    fn a_frame_without_a_session_asks_for_a_new_handshake() {
        let (_state, bridge) = unenrolled("sdkipc-stale");
        let mut browser = Browser::new(bridge.clone());
        browser.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);

        let stale = browser.sessions.remove("DesktopRenderer").unwrap();
        let mut fresh = Browser::new(bridge);
        fresh.sessions.insert("DesktopRenderer", stale);
        fresh.send_request("DesktopRenderer", "DiscoverRequest", Value::Null);
        let (frame, topic) = fresh.next_frame("DesktopRenderer");
        assert!(matches!(frame, Frame::CryptoInvalidated));
        assert!(topic.is_none());

        fresh.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);
        assert!(fresh.rpc("DesktopRenderer", "DiscoverRequest", Value::Null)["Ok"].is_object());
    }

    #[test]
    fn replayed_frames_are_dropped() {
        let (_state, bridge) = unenrolled("sdkipc-replay");
        let mut browser = Browser::new(bridge);
        browser.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);
        let frame = browser.send_request("DesktopRenderer", "DiscoverRequest", Value::Null);
        browser.response("DesktopRenderer");

        browser.post("DesktopRenderer", &Frame::TransportFrame(frame), Some(RPC_REQUEST_TOPIC));
        thread::sleep(Duration::from_millis(100));
        assert_eq!(browser.sink.0.lock().unwrap().len(), browser.read, "no reply to a replay");
    }

    #[test]
    fn invalidation_from_the_extension_drops_the_session() {
        let (_state, bridge) = unenrolled("sdkipc-invalidate");
        let mut browser = Browser::new(bridge);
        browser.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);
        browser.post("DesktopRenderer", &Frame::CryptoInvalidated, None);
        browser.send_request("DesktopRenderer", "DiscoverRequest", Value::Null);
        assert!(matches!(browser.next_frame("DesktopRenderer").0, Frame::CryptoInvalidated));
    }

    #[test]
    fn unlock_returns_the_user_key_only_for_the_right_pin_and_account() {
        let (_state, _server) = enrolled("sdkipc-unlock");

        let browser_with = |pins: &[&str]| {
            let mut b = Browser::new(enrolled_bridge(scripted(pins)));
            b.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);
            b
        };
        let unlock = |b: &mut Browser, user: &str| {
            b.rpc("DesktopRenderer", "UnlockBiometrics", json!({ "user_id": user }))
        };

        let result = unlock(&mut browser_with(&["11111111"]), USER);
        let key = result["Ok"]["user_key"].as_str().expect("a user key");
        assert_eq!(B64.decode(key).unwrap(), USER_KEY);

        assert_eq!(unlock(&mut browser_with(&["99999999"]), USER), json!({ "Ok": { "user_key": null } }));
        assert_eq!(unlock(&mut browser_with(&[]), USER), json!({ "Ok": { "user_key": null } }));
        assert_eq!(
            unlock(&mut browser_with(&["11111111"]), "someone-else"),
            json!({ "Ok": { "user_key": null } })
        );

        let mut b = browser_with(&["11111111"]);
        assert_eq!(b.rpc("DesktopRenderer", "AuthenticateBiometrics", Value::Null), json!({ "Ok": true }));
    }

    #[test]
    fn the_connection_keeps_answering_while_an_unlock_waits_for_the_pin() {
        let (_state, _server) = enrolled("sdkipc-concurrent");
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let rx = Mutex::new(rx);
        let prompt: crate::askpass::Prompter = Box::new(move |_: &str| {
            rx.lock().unwrap().recv().ok();
            None
        });
        let mut browser = Browser::new(enrolled_bridge(prompt));
        browser.handshake("DesktopRenderer", CipherSuite::Noise_NN_P256_AESGCM_SHA256);

        browser.send_request("DesktopRenderer", "UnlockBiometrics", json!({ "user_id": USER }));
        let status = browser.rpc("DesktopRenderer", "GetBiometricsStatus", json!({ "user_id": USER }));
        assert_eq!(status, json!({ "Ok": "Available" }));

        tx.send(()).unwrap();
        assert_eq!(
            browser.response("DesktopRenderer")["result"],
            json!({ "Ok": { "user_key": null } })
        );
    }

    #[test]
    fn frames_have_the_sdk_cbor_shape() {
        use ciborium::Value as Cbor;
        let decode = |f: &Frame| -> Cbor { ciborium::from_reader(&f.to_cbor()[..]).unwrap() };

        assert_eq!(decode(&Frame::CryptoInvalidated), Cbor::Text("CryptoInvalidated".into()));

        let start = decode(&Frame::HandshakeStart(HandshakeStart {
            ciphersuite: CipherSuite::Noise_NN_P256_AESGCM_SHA256,
            noise_frame: vec![1, 2],
        }));
        let expected = Cbor::Map(vec![(
            Cbor::Text("HandshakeStart".into()),
            Cbor::Map(vec![
                (Cbor::Text("ciphersuite".into()), Cbor::Text("Noise_NN_P256_AESGCM_SHA256".into())),
                (
                    Cbor::Text("noise_frame".into()),
                    Cbor::Array(vec![Cbor::Integer(1.into()), Cbor::Integer(2.into())]),
                ),
            ]),
        )]);
        assert_eq!(start, expected);

        let finish = decode(&Frame::HandshakeFinish(HandshakeFinish { noise_frame: vec![7] }));
        assert_eq!(
            finish,
            Cbor::Map(vec![(Cbor::Text("HandshakeFinish".into()), Cbor::Array(vec![Cbor::Integer(7.into())]))])
        );

        let transport = decode(&Frame::TransportFrame(TransportFrame {
            payload: ByteBuf::from(vec![9]),
            nonce: 3,
        }));
        assert_eq!(
            transport,
            Cbor::Map(vec![(
                Cbor::Text("TransportFrame".into()),
                Cbor::Map(vec![
                    (Cbor::Text("payload".into()), Cbor::Bytes(vec![9])),
                    (Cbor::Text("nonce".into()), Cbor::Integer(3.into())),
                ]),
            )])
        );
    }
}
