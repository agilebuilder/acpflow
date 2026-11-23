//! Production Mac control codec, independent of native PoC framing and ACP.
//! Parsing a Grant never creates a journal permit or enables dispatch.
use super::macos_model::{self as model, Network, RequestMetadata};
use crate::{Error, Result, definition::Runtime};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// No Debug or Clone. Each successfully decoded value owns its zeroizing storage,
/// including when decoding a later map entry or enclosing field fails.
pub struct SecretValue(Zeroizing<String>);
impl SecretValue {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl Serialize for SecretValue {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(self.expose())
    }
}
impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestAuthorization {
    pub protocol: String,
    pub nonce: String,
    #[serde(deserialize_with = "model::required_runtime")]
    pub runtime: Runtime,
    pub workspace: PathBuf,
    pub references: BTreeMap<String, String>,
    pub values: BTreeMap<String, SecretValue>,
}
impl GuestAuthorization {
    fn matches(&self, request: &RequestMetadata) -> Result<()> {
        request.validate()?;
        let valid = self.protocol == model::EXECUTOR
            && self.nonce == request.nonce
            && self.workspace.to_str() == Some("/workspace")
            && self.references == request.references
            && self.values.keys().eq(request.references.keys())
            && crate::event::canonical_encode(&self.runtime)?
                == crate::event::canonical_encode(&request.guest_runtime)?
            && self.values.values().all(|v| {
                !v.expose().contains('\0')
                    && v.expose().chars().count() >= 8
                    && v.expose().len() <= 16 * 1024
            });
        if valid { Ok(()) } else { Err(Error::Corrupt) }
    }
}

/// Exact tagged schema; never format this enum in diagnostics.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Ready {
        protocol: String,
        nonce: String,
        profile_sha256: String,
        seq: u32,
        manifest_sha256: String,
        bootstrap_sha256: String,
        guest_abi: String,
        network: Network,
        closure_verified: bool,
    },
    Grant {
        protocol: String,
        nonce: String,
        profile_sha256: String,
        seq: u32,
        runtime_sha256: String,
        host_scope_sha256: String,
        request_sha256: String,
        authorization: Box<GuestAuthorization>,
    },
    Granted {
        protocol: String,
        nonce: String,
        profile_sha256: String,
        seq: u32,
        accepted: bool,
        request_sha256: String,
    },
    Revoke {
        protocol: String,
        nonce: String,
        profile_sha256: String,
        seq: u32,
    },
    Failed {
        protocol: String,
        nonce: String,
        profile_sha256: String,
        seq: u32,
        code: FailureCode,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCode {
    Protocol,
    Closure,
    RuntimeStart,
    RuntimeExit,
    Network,
}

// An internally tagged Deserialize derive buffers fields as generic Content,
// leaving secret String copies outside our guard on error. Decode directly into
// typed slots instead, independent of key order, and reject null as well as absent
// required fields. No serde_json::Value or unguarded authorization map is built.
#[derive(Default)]
enum Slot<T> {
    #[default]
    Missing,
    Present(T),
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Slot<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        T::deserialize(d).map(Self::Present)
    }
}
impl<T> Slot<T> {
    fn take<E: serde::de::Error>(&mut self) -> std::result::Result<T, E> {
        match std::mem::take(self) {
            Self::Present(v) => Ok(v),
            Self::Missing => Err(E::custom("missing control field")),
        }
    }
    fn missing(&self) -> bool {
        matches!(self, Self::Missing)
    }
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct Fields {
    kind: String,
    protocol: Slot<String>,
    nonce: Slot<String>,
    profile_sha256: Slot<String>,
    seq: Slot<u32>,
    manifest_sha256: Slot<String>,
    bootstrap_sha256: Slot<String>,
    guest_abi: Slot<String>,
    network: Slot<Network>,
    closure_verified: Slot<bool>,
    runtime_sha256: Slot<String>,
    host_scope_sha256: Slot<String>,
    request_sha256: Slot<String>,
    authorization: Slot<Box<GuestAuthorization>>,
    accepted: Slot<bool>,
    code: Slot<FailureCode>,
}
impl Fields {
    fn empty(&self) -> bool {
        self.protocol.missing()
            && self.nonce.missing()
            && self.profile_sha256.missing()
            && self.seq.missing()
            && self.manifest_sha256.missing()
            && self.bootstrap_sha256.missing()
            && self.guest_abi.missing()
            && self.network.missing()
            && self.closure_verified.missing()
            && self.runtime_sha256.missing()
            && self.host_scope_sha256.missing()
            && self.request_sha256.missing()
            && self.authorization.missing()
            && self.accepted.missing()
            && self.code.missing()
    }
}
impl<'de> Deserialize<'de> for Message {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let mut f = Fields::deserialize(d)?;
        let protocol = f.protocol.take()?;
        let nonce = f.nonce.take()?;
        let profile_sha256 = f.profile_sha256.take()?;
        let seq = f.seq.take()?;
        let message = match f.kind.as_str() {
            "ready" => Self::Ready {
                protocol,
                nonce,
                profile_sha256,
                seq,
                manifest_sha256: f.manifest_sha256.take()?,
                bootstrap_sha256: f.bootstrap_sha256.take()?,
                guest_abi: f.guest_abi.take()?,
                network: f.network.take()?,
                closure_verified: f.closure_verified.take()?,
            },
            "grant" => Self::Grant {
                protocol,
                nonce,
                profile_sha256,
                seq,
                runtime_sha256: f.runtime_sha256.take()?,
                host_scope_sha256: f.host_scope_sha256.take()?,
                request_sha256: f.request_sha256.take()?,
                authorization: f.authorization.take()?,
            },
            "granted" => Self::Granted {
                protocol,
                nonce,
                profile_sha256,
                seq,
                accepted: f.accepted.take()?,
                request_sha256: f.request_sha256.take()?,
            },
            "revoke" => Self::Revoke {
                protocol,
                nonce,
                profile_sha256,
                seq,
            },
            "failed" => Self::Failed {
                protocol,
                nonce,
                profile_sha256,
                seq,
                code: f.code.take()?,
            },
            _ => return Err(serde::de::Error::custom("unknown control kind")),
        };
        if !f.empty() {
            return Err(serde::de::Error::custom("unexpected control field"));
        }
        Ok(message)
    }
}
impl Message {
    fn header(&self) -> (&str, &str, &str, u32) {
        match self {
            Self::Ready {
                protocol,
                nonce,
                profile_sha256,
                seq,
                ..
            }
            | Self::Grant {
                protocol,
                nonce,
                profile_sha256,
                seq,
                ..
            }
            | Self::Granted {
                protocol,
                nonce,
                profile_sha256,
                seq,
                ..
            }
            | Self::Revoke {
                protocol,
                nonce,
                profile_sha256,
                seq,
            }
            | Self::Failed {
                protocol,
                nonce,
                profile_sha256,
                seq,
                ..
            } => (protocol, nonce, profile_sha256, *seq),
        }
    }
    fn validate_shape(&self) -> Result<()> {
        let (protocol, nonce, profile, seq) = self.header();
        if protocol != model::GUEST_PROTOCOL
            || !super::valid_nonce(nonce)
            || !model::valid_digest(profile)
        {
            return Err(Error::Corrupt);
        }
        let valid = match self {
            Self::Ready {
                manifest_sha256,
                bootstrap_sha256,
                guest_abi,
                closure_verified,
                ..
            } => {
                seq == 0
                    && *closure_verified
                    && guest_abi == "linux-aarch64"
                    && model::valid_digest(manifest_sha256)
                    && model::valid_digest(bootstrap_sha256)
            }
            Self::Grant {
                runtime_sha256,
                host_scope_sha256,
                request_sha256,
                authorization,
                ..
            } => {
                seq == 0
                    && model::valid_digest(runtime_sha256)
                    && model::valid_digest(host_scope_sha256)
                    && model::valid_digest(request_sha256)
                    && authorization.protocol == model::EXECUTOR
                    && authorization.nonce == nonce
                    && {
                        let request = RequestMetadata {
                            executor: model::EXECUTOR.into(),
                            nonce: nonce.into(),
                            profile_sha256: profile.into(),
                            runtime_sha256: runtime_sha256.clone(),
                            host_scope_sha256: host_scope_sha256.clone(),
                            guest_runtime: authorization.runtime.clone(),
                            guest_workspace: "/workspace".into(),
                            references: authorization.references.clone(),
                        };
                        authorization.matches(&request)?;
                        request.fingerprint()? == *request_sha256
                    }
            }
            Self::Granted {
                accepted,
                request_sha256,
                ..
            } => seq == 1 && *accepted && model::valid_digest(request_sha256),
            Self::Revoke { .. } => seq == 1,
            Self::Failed { .. } => seq <= 2,
        };
        if valid { Ok(()) } else { Err(Error::Corrupt) }
    }
}

pub fn decode(bytes: &[u8]) -> Result<Message> {
    let message: Message =
        model::parse_integer_json(bytes, MAX_FRAME_BYTES).map_err(|_| Error::Corrupt)?;
    message.validate_shape()?;
    Ok(message)
}
fn frame_size(header: [u8; 4]) -> Result<usize> {
    let size = u32::from_le_bytes(header) as usize;
    if size == 0 || size > MAX_FRAME_BYTES {
        Err(Error::Corrupt)
    } else {
        Ok(size)
    }
}
pub fn read_frame(reader: &mut impl Read) -> Result<Message> {
    let mut header = [0; 4];
    reader.read_exact(&mut header).map_err(|_| Error::Storage)?;
    let mut body = Zeroizing::new(vec![0; frame_size(header)?]);
    reader.read_exact(&mut body).map_err(|_| Error::Storage)?;
    decode(&body)
}
struct Frame(Zeroizing<Vec<u8>>);
impl Write for Frame {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .is_none_or(|n| n > MAX_FRAME_BYTES)
        {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn encode(message: &Message) -> Result<Frame> {
    let mut frame = Frame(Zeroizing::new(Vec::new()));
    serde_json::to_writer(&mut frame, message).map_err(|_| Error::Corrupt)?;
    message.validate_shape()?;
    Ok(frame)
}
pub fn write_frame(writer: &mut impl Write, message: &Message) -> Result<()> {
    let frame = encode(message)?;
    writer
        .write_all(&(frame.0.len() as u32).to_le_bytes())
        .and_then(|_| writer.write_all(&frame.0))
        .and_then(|_| writer.flush())
        .map_err(|_| Error::Storage)
}
/// The one deadline covers header, body and validation; partial input never
/// resets the allowance. GuestReady has a separate outer startup deadline.
pub async fn read_frame_async(reader: &mut (impl AsyncRead + Unpin)) -> Result<Message> {
    let deadline = tokio::time::Instant::now() + FRAME_TIMEOUT;
    tokio::time::timeout_at(deadline, async {
        let mut header = [0; 4];
        reader
            .read_exact(&mut header)
            .await
            .map_err(|_| Error::Storage)?;
        let mut body = Zeroizing::new(vec![0; frame_size(header)?]);
        reader
            .read_exact(&mut body)
            .await
            .map_err(|_| Error::Storage)?;
        let result = decode(&body);
        if tokio::time::Instant::now() >= deadline {
            Err(Error::AgentTimeout)
        } else {
            result
        }
    })
    .await
    .map_err(|_| Error::AgentTimeout)?
}
pub async fn write_frame_async(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &Message,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + FRAME_TIMEOUT;
    let frame = encode(message)?;
    tokio::time::timeout_at(deadline, async {
        writer
            .write_all(&(frame.0.len() as u32).to_le_bytes())
            .await
            .map_err(|_| Error::Storage)?;
        writer
            .write_all(&frame.0)
            .await
            .map_err(|_| Error::Storage)?;
        writer.flush().await.map_err(|_| Error::Storage)?;
        // Timeout may poll an immediately-ready inner future before its timer.
        // Completion after the original deadline is still unknown/failed, even
        // when all bytes reached the peer. The exchange nonce stays consumed.
        if tokio::time::Instant::now() >= deadline {
            Err(Error::AgentTimeout)
        } else {
            Ok(())
        }
    })
    .await
    .map_err(|_| Error::AgentTimeout)?
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitReady,
    Ready,
    GrantAttempted,
    Running,
    Stopped,
}
/// Controller-side protocol ordering only. Durable authorization and the shared
/// cancel/Store/Scope send gate are additional requirements at the call site.
pub struct Exchange {
    request: RequestMetadata,
    request_sha256: String,
    manifest: String,
    bootstrap: String,
    network: Network,
    state: State,
}
impl Exchange {
    pub fn new(
        request: RequestMetadata,
        manifest: String,
        bootstrap: String,
        network: Network,
    ) -> Result<Self> {
        let request_sha256 = request.fingerprint()?;
        if !model::valid_digest(&manifest) || !model::valid_digest(&bootstrap) {
            return Err(Error::Configuration);
        }
        Ok(Self {
            request,
            request_sha256,
            manifest,
            bootstrap,
            network,
            state: State::AwaitReady,
        })
    }
    fn bound(&self, message: &Message) -> Result<()> {
        message.validate_shape()?;
        let (_, nonce, profile, _) = message.header();
        if nonce != self.request.nonce || profile != self.request.profile_sha256 {
            Err(Error::Corrupt)
        } else {
            Ok(())
        }
    }
    pub fn observe_guest(&mut self, message: &Message) -> Result<()> {
        let prior = self.state;
        self.state = State::Stopped;
        self.bound(message)?;
        self.state = match message {
            Message::Ready {
                manifest_sha256,
                bootstrap_sha256,
                network,
                ..
            } if prior == State::AwaitReady
                && manifest_sha256 == &self.manifest
                && bootstrap_sha256 == &self.bootstrap
                && network == &self.network =>
            {
                State::Ready
            }
            Message::Granted { request_sha256, .. }
                if prior == State::GrantAttempted && request_sha256 == &self.request_sha256 =>
            {
                State::Running
            }
            Message::Failed { seq, .. }
                if *seq
                    == match prior {
                        State::AwaitReady => 0,
                        State::Ready | State::GrantAttempted => 1,
                        State::Running => 2,
                        State::Stopped => return Err(Error::Transition),
                    } =>
            {
                State::Stopped
            }
            _ => return Err(Error::Transition),
        };
        Ok(())
    }
    /// Call before the first write, after the real send gate linearizes. Even a
    /// partial/failed write consumes this nonce and cannot be retried.
    pub fn grant_attempt(&mut self, message: &Message) -> Result<()> {
        let prior = self.state;
        self.state = State::Stopped;
        self.bound(message)?;
        let Message::Grant {
            runtime_sha256,
            host_scope_sha256,
            request_sha256,
            authorization,
            ..
        } = message
        else {
            return Err(Error::Transition);
        };
        if prior != State::Ready
            || runtime_sha256 != &self.request.runtime_sha256
            || host_scope_sha256 != &self.request.host_scope_sha256
            || request_sha256 != &self.request_sha256
        {
            return Err(Error::Transition);
        }
        authorization.matches(&self.request)?;
        self.state = State::GrantAttempted;
        Ok(())
    }
    pub fn revoke(&mut self) -> Message {
        self.state = State::Stopped;
        Message::Revoke {
            protocol: model::GUEST_PROTOCOL.into(),
            nonce: self.request.nonce.clone(),
            profile_sha256: self.request.profile_sha256.clone(),
            seq: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../tests/support/fixtures/macos_profile_v1.json"
        ))
        .unwrap()
    }
    fn setup() -> (Exchange, Message, Message) {
        let v = vector();
        let request: RequestMetadata =
            model::parse_metadata(&serde_json::to_vec(&v["request_metadata"]).unwrap()).unwrap();
        let ready = Message::Ready {
            protocol: model::GUEST_PROTOCOL.into(),
            nonce: request.nonce.clone(),
            profile_sha256: request.profile_sha256.clone(),
            seq: 0,
            manifest_sha256: v["profile"]["guest"]["manifest_sha256"]
                .as_str()
                .unwrap()
                .into(),
            bootstrap_sha256: v["profile"]["guest"]["bootstrap_sha256"]
                .as_str()
                .unwrap()
                .into(),
            guest_abi: "linux-aarch64".into(),
            network: Network::None,
            closure_verified: true,
        };
        let exchange = Exchange::new(
            request,
            v["profile"]["guest"]["manifest_sha256"]
                .as_str()
                .unwrap()
                .into(),
            v["profile"]["guest"]["bootstrap_sha256"]
                .as_str()
                .unwrap()
                .into(),
            Network::None,
        )
        .unwrap();
        let grant = decode(&serde_json::to_vec(&v["grant"]).unwrap()).unwrap();
        (exchange, ready, grant)
    }
    #[test]
    fn exact_le_framing_and_no_retry_after_partial_write() {
        let (mut exchange, ready, grant) = setup();
        exchange.observe_guest(&ready).unwrap();
        exchange.grant_attempt(&grant).unwrap();
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(write_frame(&mut Broken, &grant).is_err());
        assert!(exchange.grant_attempt(&grant).is_err());
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &grant).unwrap();
        assert_eq!(
            u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize,
            bytes.len() - 4
        );
        assert!(matches!(
            read_frame(&mut bytes.as_slice()).unwrap(),
            Message::Grant { .. }
        ));
        for size in [0u32, (MAX_FRAME_BYTES + 1) as u32, u32::MAX] {
            assert!(read_frame(&mut size.to_le_bytes().as_slice()).is_err());
        }
        assert!(read_frame(&mut bytes[..bytes.len() - 1].as_ref()).is_err());
    }
    #[test]
    fn late_ack_and_wrong_role_never_reopen_exchange() {
        let (mut exchange, ready, grant) = setup();
        exchange.observe_guest(&ready).unwrap();
        exchange.grant_attempt(&grant).unwrap();
        let v = vector();
        let ack = Message::Granted {
            protocol: model::GUEST_PROTOCOL.into(),
            nonce: v["request_metadata"]["nonce"].as_str().unwrap().into(),
            profile_sha256: v["profile_sha256"].as_str().unwrap().into(),
            seq: 1,
            accepted: true,
            request_sha256: v["request_sha256"].as_str().unwrap().into(),
        };
        exchange.observe_guest(&ack).unwrap();
        exchange.revoke();
        assert!(exchange.observe_guest(&ack).is_err());
        assert!(exchange.grant_attempt(&grant).is_err());
        let (mut exchange, _, grant) = setup();
        assert!(exchange.observe_guest(&grant).is_err());
    }
    #[test]
    fn duplicate_null_unknown_and_bad_bound_value_are_rejected() {
        let v = vector();
        let original = serde_json::to_string(&v["grant"]).unwrap();
        let duplicate = original.replacen('{', "{\"kind\":\"grant\",", 1);
        assert!(decode(duplicate.as_bytes()).is_err());
        for edit in ["null", "false", "0"] {
            let mut bad = v["grant"].clone();
            bad["authorization"] = serde_json::from_str(edit).unwrap();
            assert!(decode(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
        let mut bad = v["grant"].clone();
        bad["accepted"] = serde_json::Value::Null;
        assert!(decode(&serde_json::to_vec(&bad).unwrap()).is_err());
        bad = v["grant"].clone();
        bad["authorization"]["values"]["DEMO_KEY"] = "short".into();
        assert!(decode(&serde_json::to_vec(&bad).unwrap()).is_err());
        bad = v["grant"].clone();
        bad["seq"] = serde_json::json!(0.0);
        assert!(decode(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    #[test]
    fn exact_max_body_and_truncated_header_are_bounded() {
        let (_, ready, _) = setup();
        let mut body = serde_json::to_vec(&ready).unwrap();
        body.resize(MAX_FRAME_BYTES, b' ');
        let mut frame = (MAX_FRAME_BYTES as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(&body);
        assert!(matches!(
            read_frame(&mut frame.as_slice()).unwrap(),
            Message::Ready { .. }
        ));
        for count in 0..4 {
            assert!(read_frame(&mut frame[..count].as_ref()).is_err());
        }
    }
    #[test]
    fn ready_requires_every_original_binding_and_failure_consumes_exchange() {
        let (mut exchange, ready, grant) = setup();
        exchange.observe_guest(&ready).unwrap();
        exchange.grant_attempt(&grant).unwrap();
        for field in [
            "nonce",
            "profile_sha256",
            "manifest_sha256",
            "bootstrap_sha256",
            "network",
            "seq",
            "closure_verified",
        ] {
            let (mut exchange, ready, grant) = setup();
            let mut bad = serde_json::to_value(&ready).unwrap();
            bad[field] = match field {
                "nonce" => "22222222-2222-4222-8222-222222222222".into(),
                "network" => "user".into(),
                "seq" => 1.into(),
                "closure_verified" => false.into(),
                _ => "f".repeat(64).into(),
            };
            assert_ne!(bad[field], serde_json::to_value(&ready).unwrap()[field]);
            let message: Message = serde_json::from_value(bad).unwrap();
            assert!(exchange.observe_guest(&message).is_err(), "{field}");
            assert!(exchange.grant_attempt(&grant).is_err(), "{field}");
            assert!(exchange.observe_guest(&ready).is_err(), "{field}");
        }
    }
}
