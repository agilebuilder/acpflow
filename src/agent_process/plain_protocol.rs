//! Closed plain-custody wire metadata. Decoding never authenticates native
//! objects, constructs a permit, or enables the still-disabled dispatcher.
use super::{Container, Credential, Ready, macos_model, plain_model};
use crate::{Error, Result, definition::Runtime};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

pub const PURPOSE: &str = "plain-agent-custody/v1";
pub const WINDOWS_PROTOCOL: &str = "agent-plain-v1/windows-job-v1";
pub const LINUX_PROTOCOL: &str = "agent-plain-v1/linux-cgroup-v1";
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Internal closed Prepare metadata. Parsing does not prove Started, a native
/// peer or a permission. The controller can send it only from actual custody.
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlainPrepare {
    pub(super) v: u32,
    pub(super) protocol: String,
    pub(super) nonce: String,
    #[serde(deserialize_with = "metadata")]
    pub(super) origin: super::Origin,
}
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
impl PlainPrepare {
    #[cfg(windows)]
    pub(super) fn new(origin: &super::LaunchOrigin) -> Result<Self> {
        let value = Self {
            v: 1,
            protocol: origin.0.protocol().into(),
            nonce: origin.0.nonce.clone(),
            origin: origin.0.clone(),
        };
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> Result<()> {
        bounded(&self.origin)?;
        let purpose = self.origin.purpose.as_ref().ok_or(Error::Corrupt)?;
        purpose.validate()?;
        let mut native = self.origin.clone();
        native.purpose = None;
        native.validate()?;
        require(
            self.v == 1
                && protocol(&self.protocol)
                && self.origin.macos.is_none()
                && self.origin.protocol() == self.protocol
                && self.nonce == self.origin.nonce,
        )
    }
    pub(super) fn read_frame(reader: &mut impl Read) -> Result<Self> {
        let value: Self = macos_model::parse_integer_json(&frame(reader)?, MAX_FRAME_BYTES)?;
        value.validate()?;
        Ok(value)
    }
    #[cfg(windows)]
    pub(super) fn write_frame(&self, writer: &mut impl Write) -> Result<()> {
        self.validate()?;
        super::write_frame(writer, self)
    }
}

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Corrupt) }
}
fn protocol(value: &str) -> bool {
    matches!(value, WINDOWS_PROTOCOL | LINUX_PROTOCOL)
}
fn metadata<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    d: D,
) -> std::result::Result<T, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    macos_model::parse_metadata(raw.get().as_bytes()).map_err(serde::de::Error::custom)
}
/// Presence-only native record field. Absence is handled by serde's field
/// default; a present null is never equivalent to an old unmarked record.
pub(super) fn required_binding<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<PlainOriginBinding>, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    PlainOriginBinding::parse(raw.get().as_bytes())
        .map(Some)
        .map_err(serde::de::Error::custom)
}
fn runtime<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Runtime, D::Error> {
    #[derive(Deserialize)]
    struct Required(#[serde(deserialize_with = "macos_model::required_runtime")] Runtime);
    metadata::<D, Required>(d).map(|value| value.0)
}
// Count before canonicalization, without allocating an oversized metadata value.
fn bounded(value: &impl Serialize) -> Result<()> {
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or(std::io::ErrorKind::InvalidData)?;
            if self.0 > plain_model::MAX_METADATA_BYTES {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Count(0), value).map_err(|_| Error::Corrupt)
}
fn positive(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|n| n > 0 && n.to_string() == value)
}
fn physical(flow: &str, node: &str) -> bool {
    let Some(key) = node.strip_prefix(flow).and_then(|s| s.strip_prefix(':')) else {
        return false;
    };
    crate::definition::identifier(key)
        || crate::loop_region::occurrence(key).is_ok_and(|value| value.is_some())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainOriginBinding {
    pub v: u32,
    pub purpose: String,
    pub operation_id: String,
    pub root_flow_id: String,
    pub birth_flow_id: String,
    pub physical_node_id: String,
    pub attempt: u32,
    pub controller_epoch: u64,
    pub descriptor_hash: String,
    pub definition_hash: String,
}
impl PlainOriginBinding {
    pub fn validate(&self) -> Result<()> {
        bounded(self)?;
        require(
            self.v == 1
                && self.purpose == PURPOSE
                && self.operation_id.strip_prefix("op_").is_some_and(|s| {
                    s.len() == 32
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                && crate::definition::identifier(&self.root_flow_id)
                && crate::definition::identifier(&self.birth_flow_id)
                && physical(&self.birth_flow_id, &self.physical_node_id)
                && self.attempt > 0
                && self.controller_epoch > 0
                && macos_model::valid_digest(&self.descriptor_hash)
                && macos_model::valid_digest(&self.definition_hash),
        )
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = macos_model::parse_metadata(bytes)?;
        value.validate()?;
        Ok(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainReady {
    pub v: u32,
    pub protocol: String,
    pub nonce: String,
    #[serde(deserialize_with = "metadata")]
    pub purpose: PlainOriginBinding,
    #[serde(deserialize_with = "metadata")]
    pub native: Ready,
}
impl PlainReady {
    pub fn validate(&self) -> Result<()> {
        self.purpose.validate()?;
        bounded(&self.native)?;
        require(
            self.v == 1
                && protocol(&self.protocol)
                && super::valid_nonce(&self.nonce)
                && self.native.protocol == self.protocol
                && self.native.nonce == self.nonce
                && self.native.pid > 0,
        )?;
        match (
            &self.native.container,
            &self.native.credential,
            self.protocol.as_str(),
        ) {
            (Container::WindowsJob { name }, Credential::Windows { .. }, WINDOWS_PROTOCOL) => {
                require(
                    *name == format!("Global\\acpflow-agent-{}", self.nonce)
                        && self
                            .native
                            .creation
                            .strip_prefix("windows:")
                            .is_some_and(positive),
                )
            }
            (
                Container::LinuxCgroup { root, group, name },
                Credential::Linux { changed_ns, .. },
                LINUX_PROTOCOL,
            ) => {
                let valid_identity = |id: &super::LinuxIdentity| {
                    super::valid_nonce(&id.boot) && id.mount > 0 && id.inode > 0
                };
                require(
                    valid_identity(&root.identity)
                        && valid_identity(group)
                        && root.identity.boot == group.boot
                        && posix(&root.path)
                        && *changed_ns > 0
                        && *name == super::linux_group_name(&self.nonce)?
                        && self
                            .native
                            .creation
                            .strip_prefix(&format!("linux:{}:", group.boot))
                            .is_some_and(positive),
                )
            }
            _ => Err(Error::Corrupt),
        }
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = macos_model::parse_integer_json(bytes, MAX_FRAME_BYTES)?;
        value.validate()?;
        Ok(value)
    }
    /// Close commits the full ready object, without a domain or journal wrapper.
    pub fn close_hash(&self) -> Result<String> {
        self.validate()?;
        Ok(crate::event::digest(
            crate::event::canonical_encode(self)?.as_bytes(),
        ))
    }
    pub fn read_frame(reader: &mut impl Read) -> Result<Self> {
        Self::parse(&frame(reader)?)
    }
    pub fn write_frame(&self, writer: &mut impl Write) -> Result<()> {
        self.validate()?;
        super::write_frame(writer, self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainAuthorization {
    pub v: u32,
    pub protocol: String,
    pub nonce: String,
    #[serde(deserialize_with = "metadata")]
    pub origin: PlainOriginBinding,
    #[serde(deserialize_with = "metadata")]
    pub descriptor: plain_model::NodeBinding,
    #[serde(deserialize_with = "metadata")]
    pub deployment: plain_model::Deployment,
    #[serde(deserialize_with = "runtime")]
    pub original_runtime: Runtime,
    #[serde(deserialize_with = "runtime")]
    pub execution_runtime: Runtime,
    pub execution_workspace: String,
    pub request_hash: String,
}
#[derive(Serialize)]
struct Request<'a> {
    v: u32,
    protocol: &'a str,
    nonce: &'a str,
    origin: &'a PlainOriginBinding,
    descriptor: &'a plain_model::NodeBinding,
    deployment: &'a plain_model::Deployment,
    original_runtime: &'a Runtime,
    execution_runtime: &'a Runtime,
    execution_workspace: &'a str,
}
impl PlainAuthorization {
    fn validate_fields(&self) -> Result<()> {
        self.origin.validate()?;
        self.descriptor.validate()?;
        self.deployment.validate_shape()?;
        bounded(&self.descriptor)?;
        bounded(&self.deployment)?;
        bounded(&self.original_runtime)?;
        bounded(&self.execution_runtime)?;
        bounded(&self.execution_workspace)?;
        let runtime = &self.original_runtime;
        require(
            !runtime.command.trim().is_empty()
                && !runtime.command.contains('\0')
                && runtime.args.iter().all(|s| !s.contains('\0'))
                && !runtime.idle_ttl.is_empty()
                && !runtime.idle_ttl.contains('\0'),
        )?;
        crate::vault::bindings::validate_allowlist(&runtime.secret_env_allowlist)?;
        require(
            self.v == 1
                && protocol(&self.protocol)
                && super::valid_nonce(&self.nonce)
                && self.descriptor.executor == self.deployment.executor()
                && matches!(
                    (&self.descriptor.executor, self.protocol.as_str()),
                    (plain_model::Executor::WindowsJob, WINDOWS_PROTOCOL)
                        | (plain_model::Executor::LinuxCgroup, LINUX_PROTOCOL)
                )
                && self.descriptor.deployment_sha256 == self.deployment.fingerprint()?
                && self.descriptor.runtime_sha256 == plain_model::runtime_fingerprint(runtime)?
                && self.origin.descriptor_hash == self.descriptor.fingerprint()?
                && crate::event::canonical_encode(runtime)?
                    == crate::event::canonical_encode(&self.execution_runtime)?
                && workspace(&self.execution_workspace, self.descriptor.executor),
        )
    }
    /// Computes an integrity digest only; this is not a send authorization.
    pub fn fingerprint(&self) -> Result<String> {
        self.validate_fields()?;
        let request = Request {
            v: self.v,
            protocol: &self.protocol,
            nonce: &self.nonce,
            origin: &self.origin,
            descriptor: &self.descriptor,
            deployment: &self.deployment,
            original_runtime: &self.original_runtime,
            execution_runtime: &self.execution_runtime,
            execution_workspace: &self.execution_workspace,
        };
        let mut hash = Sha256::new();
        hash.update(b"plain-agent-request/v1\0");
        hash.update(crate::event::canonical_encode(&request)?.as_bytes());
        Ok(format!("{:x}", hash.finalize()))
    }
    pub fn validate(&self) -> Result<()> {
        require(
            macos_model::valid_digest(&self.request_hash)
                && self.request_hash == self.fingerprint()?,
        )
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = macos_model::parse_integer_json(bytes, MAX_FRAME_BYTES)?;
        value.validate()?;
        Ok(value)
    }
    pub fn read_frame(reader: &mut impl Read) -> Result<Self> {
        Self::parse(&frame(reader)?)
    }
    pub fn write_frame(&self, writer: &mut impl Write) -> Result<()> {
        self.validate()?;
        super::write_frame(writer, self)
    }
}
fn posix(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\0')
        && path
            .split('/')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."))
}
fn workspace(path: &str, executor: plain_model::Executor) -> bool {
    // Reuse the deployment's platform-specific absolute path grammar without
    // opening files or implying a launcher exists at this synthetic location.
    let launcher = plain_model::Asset {
        path: path.into(),
        sha256: "0".repeat(64),
        bytes: 1,
    };
    let deployment = match executor {
        plain_model::Executor::WindowsJob => plain_model::Deployment::WindowsJob { launcher },
        plain_model::Executor::LinuxCgroup => plain_model::Deployment::LinuxCgroup {
            launcher,
            cgroup_root: "/synthetic".into(),
        },
    };
    deployment.validate_shape().is_ok()
}
fn frame(reader: &mut impl Read) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut header = [0; 4];
    reader.read_exact(&mut header).map_err(|_| Error::Storage)?;
    let size = u32::from_le_bytes(header) as usize;
    require((1..=MAX_FRAME_BYTES).contains(&size))?;
    let mut bytes = zeroize::Zeroizing::new(vec![0; size]);
    reader.read_exact(&mut bytes).map_err(|_| Error::Storage)?;
    Ok(bytes)
}

/// Closed persistent representation. It deliberately has no Deref, AsRef or
/// cross-type equality: old consumers must explicitly refuse a plain identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredReady {
    Legacy(Box<Ready>),
    Plain(Box<PlainReady>),
}
impl StoredReady {
    /// Bounded byte-entry parser. Generic serde decoding retains the existing
    /// caller's storage envelope; new untrusted byte callers use this entry.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        require((1..=MAX_FRAME_BYTES).contains(&bytes.len()))?;
        serde_json::from_slice(bytes).map_err(|_| Error::Corrupt)
    }
    pub fn legacy(&self) -> Result<&Ready> {
        match self {
            Self::Legacy(ready) if super::known_protocol(&ready.protocol) => Ok(ready),
            _ => Err(Error::Corrupt),
        }
    }
    pub fn plain(&self) -> Result<&PlainReady> {
        match self {
            Self::Plain(ready) => {
                ready.validate()?;
                Ok(ready)
            }
            _ => Err(Error::Corrupt),
        }
    }
    pub fn close_hash(&self) -> Result<String> {
        match self {
            Self::Legacy(_) => Ok(crate::event::digest(
                crate::event::canonical_encode(self.legacy()?)?.as_bytes(),
            )),
            Self::Plain(ready) => ready.close_hash(),
        }
    }
}
impl From<Ready> for StoredReady {
    fn from(value: Ready) -> Self {
        Self::Legacy(Box::new(value))
    }
}
impl Serialize for StoredReady {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Legacy(_) => self
                .legacy()
                .map_err(serde::ser::Error::custom)?
                .serialize(s),
            Self::Plain(ready) => {
                ready
                    .validate()
                    .and_then(|_| bounded(ready))
                    .map_err(serde::ser::Error::custom)?;
                #[derive(Serialize)]
                struct Tagged<'a> {
                    plain_v1: &'a PlainReady,
                }
                Tagged { plain_v1: ready }.serialize(s)
            }
        }
    }
}
impl<'de> Deserialize<'de> for StoredReady {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
        // This peek selects a parser only; its map is not used as authority.
        // Both actual parsers consume the original bytes and reject duplicates.
        let keys: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
            serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
        if keys.contains_key("plain_v1") {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Tagged {
                #[serde(deserialize_with = "metadata")]
                plain_v1: PlainReady,
            }
            let tagged: Tagged =
                macos_model::parse_integer_json(raw.get().as_bytes(), MAX_FRAME_BYTES)
                    .map_err(serde::de::Error::custom)?;
            tagged
                .plain_v1
                .validate()
                .map_err(serde::de::Error::custom)?;
            Ok(Self::Plain(Box::new(tagged.plain_v1)))
        } else {
            let ready: Ready = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
            if !super::known_protocol(&ready.protocol) {
                return Err(serde::de::Error::custom("unknown legacy protocol"));
            }
            Ok(Self::Legacy(Box::new(ready)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ready() -> PlainReady {
        let nonce = "00112233-4455-6677-8899-aabbccddeeff".to_owned();
        PlainReady {
            v: 1,
            protocol: WINDOWS_PROTOCOL.into(),
            nonce: nonce.clone(),
            purpose: PlainOriginBinding {
                v: 1,
                purpose: PURPOSE.into(),
                operation_id: format!("op_{}", "a".repeat(32)),
                root_flow_id: "root".into(),
                birth_flow_id: "child".into(),
                physical_node_id: "child:@loop/review/1/agent".into(),
                attempt: 1,
                controller_epoch: u64::MAX,
                descriptor_hash: "b".repeat(64),
                definition_hash: "c".repeat(64),
            },
            native: Ready {
                protocol: WINDOWS_PROTOCOL.into(),
                nonce: nonce.clone(),
                pid: 7,
                creation: "windows:9".into(),
                container: Container::WindowsJob {
                    name: format!("Global\\acpflow-agent-{nonce}"),
                },
                credential: Credential::Windows {
                    volume: 1,
                    index: 2,
                },
            },
        }
    }
    #[test]
    fn developer_ready_roundtrip_and_purpose_isolation() {
        let value = ready();
        let mut frame = Vec::new();
        value.write_frame(&mut frame).unwrap();
        let copy = PlainReady::read_frame(&mut frame.as_slice()).unwrap();
        assert_eq!(value, copy);
        assert_eq!(value.close_hash().unwrap(), copy.close_hash().unwrap());
        let mut old = value;
        old.native.protocol = super::super::PROTOCOL.into();
        assert!(old.validate().is_err());
        let mut sink = Vec::new();
        assert!(old.write_frame(&mut sink).is_err());
        assert!(sink.is_empty());
    }
    #[test]
    fn developer_stored_ready_preserves_legacy_bytes_and_hashes_plain_inner() {
        assert!(StoredReady::parse(&[]).is_err());
        assert!(StoredReady::parse(&vec![b' '; MAX_FRAME_BYTES + 1]).is_err());
        let value = ready();
        let plain = StoredReady::Plain(Box::new(value.clone()));
        let raw = serde_json::to_vec(&plain).unwrap();
        assert!(
            serde_json::from_slice::<StoredReady>(&raw)
                .unwrap()
                .legacy()
                .is_err()
        );
        assert_eq!(plain.close_hash().unwrap(), value.close_hash().unwrap());
        assert_ne!(
            plain.close_hash().unwrap(),
            crate::event::digest(crate::event::canonical_encode(&plain).unwrap().as_bytes())
        );
        let mut old = value.native;
        old.protocol = super::super::PROTOCOL.into();
        let bytes = serde_json::to_vec(&old).unwrap();
        let legacy = StoredReady::Legacy(Box::new(old));
        assert_eq!(serde_json::to_vec(&legacy).unwrap(), bytes);
        assert!(legacy.plain().is_err());
        assert_eq!(
            serde_json::to_vec(&serde_json::from_slice::<StoredReady>(&bytes).unwrap()).unwrap(),
            bytes
        );
    }
    #[test]
    fn developer_raw_metadata_and_header_limits() {
        let encoded = serde_json::to_string(&ready()).unwrap();
        let oversized = encoded.replacen(
            "\"purpose\":{",
            &format!("\"purpose\":{{{}", " ".repeat(1024 * 1024)),
            1,
        );
        assert_ne!(oversized, encoded);
        assert!(PlainReady::parse(oversized.as_bytes()).is_err());
        assert!(
            PlainReady::parse(encoded.replacen("\"v\":1", "\"v\":1,\"v\":1", 1).as_bytes())
                .is_err()
        );
        for header in [0u32, MAX_FRAME_BYTES as u32 + 1, u32::MAX] {
            assert!(PlainReady::read_frame(&mut header.to_le_bytes().as_slice()).is_err());
        }
    }
}
