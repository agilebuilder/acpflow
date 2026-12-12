//! Durable launch responsibility, stored in the existing event log/outbox.
//! No values are accepted by these APIs. Uncertain commits never yield permits.
use super::{Accepted, LaunchOrigin, LaunchPermit, Origin, PROTOCOL, Ready, request_hash};
use crate::{
    Error, Result,
    definition::{FrozenDefinition, Node},
    event::{Event, NewEvent},
    state::{FlowStatus, NodeStatus},
    store::{self, Store},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
#[path = "plain_authorized.rs"]
mod plain_authorized;
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
#[path = "plain_lifecycle.rs"]
mod plain_lifecycle;
#[cfg(feature = "integration")]
#[path = "plain_session.rs"]
mod plain_session;
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
#[path = "plain_started.rs"]
mod plain_started;
#[cfg(all(feature = "integration", any(windows, target_os = "linux"), test))]
pub(crate) use plain_authorized::{
    lose_plain_authorize_observation, lose_plain_sending_observation,
};
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
pub(crate) use plain_lifecycle::PlainFact;
#[cfg(all(feature = "integration", any(windows, target_os = "linux"), test))]
pub(crate) use plain_lifecycle::lose_plain_close_observation;
#[cfg(all(feature = "integration", any(windows, target_os = "linux"), test))]
pub(crate) use plain_started::lose_next_commit_observation;

#[cfg(feature = "integration")]
fn validate_plain_origin(
    origin: &Origin,
    request: &super::plain_protocol::PlainAuthorization,
) -> Result<()> {
    if origin.purpose.as_ref() != Some(&request.origin)
        || origin.nonce != request.nonce
        || origin.macos.is_some()
    {
        return Err(Error::Corrupt);
    }
    // Shape-only legacy projection, not Accepted, a send permit or an admitted
    // legacy origin. Every original secret entry still rejects purpose presence.
    let mut native = origin.clone();
    native.purpose = None;
    native.validate()?;
    if origin.protocol() != request.protocol {
        return Err(Error::Corrupt);
    }
    if let super::plain_model::Deployment::LinuxCgroup { cgroup_root, .. } = &request.deployment
        && origin
            .linux
            .as_ref()
            .is_none_or(|linux| linux.root.path != *cgroup_root)
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

fn plain_ready_origin(
    origin: &Origin,
    nonce: &str,
    ready: &super::plain_protocol::PlainReady,
) -> Result<()> {
    ready.validate()?;
    if origin.macos.is_some()
        || origin.purpose.as_ref() != Some(&ready.purpose)
        || ready.protocol != origin.protocol()
        || ready.nonce != nonce
        || nonce != origin.nonce
        || ready.native.credential != origin.credential
        || ready.native.pid == origin.parent_pid
    {
        return Err(Error::Corrupt);
    }
    match (&origin.linux, &ready.native.container) {
        (Some(linux), super::Container::LinuxCgroup { root, group, name })
            if ready.protocol == super::plain_protocol::LINUX_PROTOCOL
                && root == &linux.root
                && group == &linux.group
                && *name == super::linux_group_name(nonce)? =>
        {
            Ok(())
        }
        (None, super::Container::WindowsJob { .. })
            if ready.protocol == super::plain_protocol::WINDOWS_PROTOCOL =>
        {
            Ok(())
        }
        _ => Err(Error::Corrupt),
    }
}

fn validate_plain_ready(
    record: &LaunchRecord,
    ready: &super::plain_protocol::PlainReady,
) -> Result<()> {
    if record.purpose.as_ref() != Some(&ready.purpose) || record.origin.purpose != record.purpose {
        return Err(Error::Corrupt);
    }
    plain_ready_origin(&record.origin, &record.nonce, ready)
}

pub(crate) fn validate_frozen(frozen: &FrozenDefinition) -> Result<()> {
    if let Some(protocol) = &frozen.agent_executor
        && (!super::known_protocol(protocol)
            || frozen.engine_semantics.as_deref() != Some(crate::outputs::SEMANTICS)
            || !frozen
                .definition
                .nodes
                .iter()
                .any(|node| matches!(node, Node::Agent(agent) if !agent.secrets.is_empty())))
    {
        return Err(crate::code::CodeError::IncompatibleExecutor.into());
    }
    Ok(())
}
fn windows_birth(text: &str) -> bool {
    text.strip_prefix("windows:").is_some_and(|birth| {
        birth
            .parse::<u64>()
            .is_ok_and(|n| n > 0 && n.to_string() == birth)
    })
}
impl Origin {
    pub(super) fn validate(&self) -> Result<()> {
        // Schema recognition must not dispatch through a legacy helper. Plain
        // native admission is a separate, still-unqualified implementation.
        if self.purpose.is_some() {
            return Err(Error::Transition);
        }
        if let Some(mac) = &self.macos {
            mac.validate(super::macos_model::Mode::Production)
                .map_err(|_| Error::Corrupt)?;
            if self.linux.is_some()
                || self.nonce != mac.request.nonce
                || self.parent_pid != mac.controller.pid
                || self.parent_creation != mac.controller.creation()
                || self.credential
                    != (super::Credential::Macos {
                        device: mac.credential.device,
                        inode: mac.credential.inode,
                    })
            {
                return Err(Error::Corrupt);
            }
            return Ok(());
        }
        if let Some(linux) = &self.linux {
            linux.root.identity.validate()?;
            linux.group.validate()?;
            if !super::valid_nonce(&self.nonce)
                || self.parent_pid == 0
                || linux.uid == 0
                || !posix_path(&linux.root.path)
                || !posix_path(&linux.credential_path)
                || linux.root.identity.boot != linux.group.boot
                || !linux_birth(&self.parent_creation, &linux.root.identity.boot)
                || !matches!(self.credential, super::Credential::Linux { changed_ns, .. } if changed_ns > 0)
            {
                return Err(Error::Corrupt);
            }
            return Ok(());
        }
        if !super::valid_nonce(&self.nonce)
            || self.parent_pid == 0
            || !windows_birth(&self.parent_creation)
            || !matches!(self.credential, super::Credential::Windows { .. })
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
fn posix_path(text: &str) -> bool {
    text.starts_with('/')
        && !text.starts_with("//")
        && !text.contains('\0')
        && text
            .split('/')
            .skip(1)
            .all(|part| !matches!(part, "" | "." | ".."))
}
fn linux_birth(text: &str, boot: &str) -> bool {
    text.strip_prefix(&format!("linux:{boot}:"))
        .is_some_and(|ticks| {
            ticks
                .parse::<u64>()
                .is_ok_and(|n| n > 0 && n.to_string() == ticks)
        })
}
impl super::LinuxIdentity {
    fn validate(&self) -> Result<()> {
        if !super::valid_nonce(&self.boot) || self.mount == 0 || self.inode == 0 {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
fn ready_shape(ready: &Ready) -> Result<()> {
    if ready.protocol == super::macos_model::EXECUTOR {
        let super::Container::MacosHvf {
            profile_sha256,
            witness,
            credential,
        } = &ready.container
        else {
            return Err(Error::Corrupt);
        };
        witness.validate().map_err(|_| Error::Corrupt)?;
        credential.validate().map_err(|_| Error::Corrupt)?;
        if !super::valid_nonce(&ready.nonce)
            || !super::macos_model::valid_digest(profile_sha256)
            || ready.pid != witness.pid
            || ready.creation != witness.creation()
            || ready.credential
                != (super::Credential::Macos {
                    device: credential.device,
                    inode: credential.inode,
                })
        {
            return Err(Error::Corrupt);
        }
        return Ok(());
    }
    if ready.protocol == super::LINUX_PROTOCOL {
        let super::Container::LinuxCgroup { root, group, name } = &ready.container else {
            return Err(Error::Corrupt);
        };
        root.identity.validate()?;
        group.validate()?;
        if !super::valid_nonce(&ready.nonce)
            || ready.pid == 0
            || !posix_path(&root.path)
            || root.identity.boot != group.boot
            || !linux_birth(&ready.creation, &root.identity.boot)
            || name != &super::linux_group_name(&ready.nonce)?
            || !matches!(ready.credential, super::Credential::Linux { changed_ns, .. } if changed_ns > 0)
        {
            return Err(Error::Corrupt);
        }
        return Ok(());
    }
    if ready.protocol != PROTOCOL
        || !super::valid_nonce(&ready.nonce)
        || ready.pid == 0
        || !windows_birth(&ready.creation)
        || !matches!(ready.credential, super::Credential::Windows { .. })
        || ready.container
            != (super::Container::WindowsJob {
                name: format!("Global\\acpflow-agent-{}", ready.nonce),
            })
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
fn origin_ready_matches(origin: &Origin, ready: &Ready) -> bool {
    if ready.protocol != origin.protocol() {
        return false;
    }
    if let Some(mac) = &origin.macos {
        return matches!(&ready.container,super::Container::MacosHvf{profile_sha256,witness,credential}
            if origin.linux.is_none() && profile_sha256==&mac.request.profile_sha256
            && credential==&mac.credential && witness.boot==mac.boot
            && witness.pid!=mac.controller.pid && witness.audit[1..5]==mac.controller.audit[1..5]);
    }
    match (&origin.linux, &ready.container) {
        (Some(linux), super::Container::LinuxCgroup { root, group, .. }) => {
            root == &linux.root && group == &linux.group
        }
        (None, super::Container::WindowsJob { .. }) => true,
        _ => false,
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, try_from = "LaunchRecordFields")]
pub struct LaunchRecord {
    pub nonce: String,
    pub birth_node_id: String,
    pub birth_attempt: u32,
    pub request_hash: String,
    origin: Origin,
    pub ready: Option<super::plain_protocol::StoredReady>,
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<super::plain_protocol::PlainOriginBinding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchRecordFields {
    nonce: String,
    birth_node_id: String,
    birth_attempt: u32,
    request_hash: String,
    origin: Origin,
    ready: Option<super::plain_protocol::StoredReady>,
    authorized: bool,
    #[serde(default)]
    revoked: bool,
    #[serde(default)]
    closed: bool,
    #[serde(default, deserialize_with = "super::plain_protocol::required_binding")]
    purpose: Option<super::plain_protocol::PlainOriginBinding>,
}
impl TryFrom<LaunchRecordFields> for LaunchRecord {
    type Error = &'static str;
    fn try_from(value: LaunchRecordFields) -> std::result::Result<Self, Self::Error> {
        if value.purpose != value.origin.purpose
            || (value.purpose.is_none()
                && value
                    .ready
                    .as_ref()
                    .is_some_and(|ready| ready.legacy().is_err()))
            || value.purpose.as_ref().is_some_and(|purpose| {
                purpose.physical_node_id != value.birth_node_id
                    || purpose.attempt != value.birth_attempt
                    || value.nonce != value.origin.nonce
                    || value.origin.macos.is_some()
                    // Windows/Linux custody carry their exact tagged identity and
                    // closure. Metadata decoding never creates native proof.
                    || value.ready.as_ref().is_some_and(|ready| match ready.plain() {
                        Ok(ready) => plain_ready_origin(&value.origin,&value.nonce,ready).is_err(),
                        Err(_) => true,
                    })
                    || (value.authorized && value.ready.is_none())
                    || value.revoked
            })
        {
            return Err("inconsistent launch purpose");
        }
        Ok(Self {
            nonce: value.nonce,
            birth_node_id: value.birth_node_id,
            birth_attempt: value.birth_attempt,
            request_hash: value.request_hash,
            origin: value.origin,
            ready: value.ready,
            authorized: value.authorized,
            revoked: value.revoked,
            closed: value.closed,
            purpose: value.purpose,
        })
    }
}
fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(test)]
#[path = "../../tests/support/m3_plain_record_independent.rs"]
mod plain_record_independent;

#[cfg(test)]
#[path = "../../tests/support/m3_linux_plain_record_completion_independent.rs"]
mod linux_plain_record_completion_independent;

#[cfg(test)]
#[path = "../../tests/support/m3_agent_change_independent.rs"]
mod agent_change_independent;

#[cfg(test)]
mod plain_record_development_tests {
    use super::*;
    #[test]
    fn developer_legacy_owned_change_roundtrip_keeps_raw_ready_decoder() {
        let ready = Ready {
            protocol: PROTOCOL.into(),
            nonce: "00112233-4455-6677-8899-aabbccddeeff".into(),
            pid: 8,
            creation: "windows:10".into(),
            container: super::super::Container::WindowsJob {
                name: "Global\\acpflow-agent-00112233-4455-6677-8899-aabbccddeeff".into(),
            },
            credential: super::super::Credential::Windows {
                volume: 1,
                index: 2,
            },
        };
        let change = Change::Own {
            nonce: ready.nonce.clone(),
            ready: Box::new(ready.into()),
        };
        let raw = serde_json::to_value(change).unwrap();
        assert!(serde_json::from_value::<Change>(raw).is_ok());
    }
    fn old() -> LaunchRecord {
        LaunchRecord {
            nonce: "00112233-4455-6677-8899-aabbccddeeff".into(),
            birth_node_id: "flow:agent".into(),
            birth_attempt: 1,
            request_hash: "a".repeat(64),
            origin: Origin {
                nonce: "00112233-4455-6677-8899-aabbccddeeff".into(),
                parent_pid: 7,
                parent_creation: "windows:9".into(),
                credential: super::super::Credential::Windows {
                    volume: 1,
                    index: 2,
                },
                linux: None,
                macos: None,
                purpose: None,
            },
            ready: None,
            authorized: false,
            revoked: false,
            closed: false,
            purpose: None,
        }
    }
    #[test]
    fn developer_legacy_roundtrip_omits_both_purpose_fields() {
        let record = old();
        let raw = serde_json::to_string(&record).unwrap();
        assert!(!raw.contains("purpose"));
        let copy: LaunchRecord = serde_json::from_str(&raw).unwrap();
        assert_eq!(record, copy);
        copy.origin.validate().unwrap();
        assert_eq!(serde_json::to_string(&copy).unwrap(), raw);
    }
    #[test]
    fn developer_consistent_plain_record_remains_ineligible_for_legacy_dispatch() {
        let mut record = old();
        let purpose = super::super::plain_protocol::PlainOriginBinding {
            v: 1,
            purpose: super::super::plain_protocol::PURPOSE.into(),
            operation_id: format!("op_{}", "b".repeat(32)),
            root_flow_id: "flow".into(),
            birth_flow_id: "flow".into(),
            physical_node_id: "flow:agent".into(),
            attempt: 1,
            controller_epoch: 1,
            descriptor_hash: "c".repeat(64),
            definition_hash: "d".repeat(64),
        };
        record.purpose = Some(purpose.clone());
        record.origin.purpose = Some(purpose);
        let raw = serde_json::to_vec(&record).unwrap();
        let copy: LaunchRecord = serde_json::from_slice(&raw).unwrap();
        assert_eq!(record, copy);
        assert!(copy.origin.validate().is_err());
        let mut mismatched = serde_json::to_value(&copy).unwrap();
        mismatched["purpose"]["attempt"] = 2.into();
        assert!(serde_json::from_value::<LaunchRecord>(mismatched).is_err());
        let mut null = serde_json::to_value(old()).unwrap();
        null["purpose"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<LaunchRecord>(null).is_err());
    }
}
impl LaunchRecord {
    /// Plain is an error, never None: old cleanup must not mistake it for an
    /// empty Pending launch or erase a different purpose's native obligation.
    pub fn legacy_ready(&self) -> Result<Option<&Ready>> {
        if self.purpose.is_some() || self.origin.purpose.is_some() {
            return Err(Error::Corrupt);
        }
        self.ready
            .as_ref()
            .map(super::plain_protocol::StoredReady::legacy)
            .transpose()
    }
    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(super) fn origin(&self) -> &Origin {
        &self.origin
    }
}
#[derive(Clone, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Change {
    Start {
        record: Box<LaunchRecord>,
    },
    Own {
        nonce: String,
        ready: Box<super::plain_protocol::StoredReady>,
    },
    Authorize {
        nonce: String,
    },
    Revoke {
        nonce: String,
    },
    Close {
        nonce: String,
        ready_hash: Option<String>,
        callbacks: String,
    },
}
// Internally tagged derive buffers a generic Serde Content tree. That erases
// serde_json's raw-token support before nested presence-only/StoredReady fields
// decode. Preserve the original JSON and dispatch to closed ordinary structs;
// serialization and every durable event byte/hash retain their existing form.
impl<'de> Deserialize<'de> for Change {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
        #[derive(Deserialize)]
        struct Action {
            action: String,
        }
        let action: Action = serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Start {
            #[serde(rename = "action")]
            _action: String,
            record: Box<LaunchRecord>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Own {
            #[serde(rename = "action")]
            _action: String,
            nonce: String,
            ready: Box<super::plain_protocol::StoredReady>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Nonce {
            #[serde(rename = "action")]
            _action: String,
            nonce: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Close {
            #[serde(rename = "action")]
            _action: String,
            nonce: String,
            ready_hash: Option<String>,
            callbacks: String,
        }
        macro_rules! body {
            ($ty:ty) => {
                serde_json::from_str::<$ty>(raw.get()).map_err(serde::de::Error::custom)?
            };
        }
        match action.action.as_str() {
            "start" => {
                let value = body!(Start);
                Ok(Self::Start {
                    record: value.record,
                })
            }
            "own" => {
                let value = body!(Own);
                Ok(Self::Own {
                    nonce: value.nonce,
                    ready: value.ready,
                })
            }
            "authorize" => {
                let value = body!(Nonce);
                Ok(Self::Authorize { nonce: value.nonce })
            }
            "revoke" => {
                let value = body!(Nonce);
                Ok(Self::Revoke { nonce: value.nonce })
            }
            "close" => {
                let value = body!(Close);
                Ok(Self::Close {
                    nonce: value.nonce,
                    ready_hash: value.ready_hash,
                    callbacks: value.callbacks,
                })
            }
            _ => Err(serde::de::Error::custom("unknown agent control action")),
        }
    }
}
impl Change {
    fn nonce(&self) -> &str {
        match self {
            Self::Start { record } => &record.nonce,
            Self::Own { nonce, .. }
            | Self::Authorize { nonce }
            | Self::Revoke { nonce }
            | Self::Close { nonce, .. } => nonce,
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Self::Start { .. } => "AgentLaunchStarted",
            Self::Own { .. } => "AgentLaunchOwned",
            Self::Authorize { .. } => "AgentLaunchAuthorized",
            Self::Revoke { .. } => "AgentLaunchRevoked",
            Self::Close { .. } => "AgentLaunchClosed",
        }
    }
    fn new_event(&self, flow: &str, node: &str) -> Result<NewEvent> {
        Ok(NewEvent {
            event_id: format!("agent:{}:{}", self.nonce(), self.kind()),
            flow_instance_id: flow.into(),
            node_instance_id: Some(node.into()),
            kind: self.kind().into(),
            payload: json!({"agent_control":self}),
        })
    }
}
fn spec(connection: &Connection, flow: &str, node_id: &str, origin: &Origin) -> Result<String> {
    if origin.purpose.is_some() {
        return Err(Error::Transition);
    }
    let flow = store::get_flow(connection, flow)?;
    crate::vault::bindings::verify(connection, &flow)?;
    validate_frozen(&flow.definition)?;
    if !flow
        .definition
        .agent_executor
        .as_deref()
        .is_some_and(super::known_protocol)
    {
        return Err(Error::Transition);
    }
    let node = store::get_node(connection, node_id)?;
    if node.flow_instance_id != flow.id {
        return Err(Error::Corrupt);
    }
    let agent = flow
        .definition
        .definition
        .nodes
        .iter()
        .find_map(|n| match n {
            Node::Agent(a)
                if a.id == node.node_id && !a.secrets.is_empty() && a.fan_out.is_none() =>
            {
                Some(a)
            }
            _ => None,
        })
        .ok_or(Error::Transition)?;
    let bindings = flow
        .definition
        .secret_bindings
        .as_ref()
        .ok_or(Error::Corrupt)?;
    let refs = bindings.nodes.get(&agent.id).ok_or(Error::Corrupt)?;
    let runtime = flow
        .definition
        .runtimes
        .get(&agent.runtime)
        .ok_or(Error::Corrupt)?;
    if let Some(mac) = &origin.macos {
        super::macos_bindings::validate_shape(&flow.definition)?;
        let binding = flow
            .definition
            .agent_vm_profiles
            .as_ref()
            .and_then(|m| m.get(&agent.runtime))
            .ok_or(Error::Corrupt)?;
        let scope = super::macos_model::host_scope(&flow.definition, agent, &flow.workspace)?;
        let mut allowed = runtime.secret_env_allowlist.clone();
        allowed.sort();
        if flow.definition.agent_executor.as_deref() != Some(super::macos_model::EXECUTOR)
            || mac.request.runtime_sha256 != binding.runtime_sha256
            || binding.runtime_sha256
                != super::macos_model::runtime_fingerprint(&agent.runtime, runtime)?
            || mac.request.profile_sha256 != binding.profile_sha256
            || mac.request.host_scope_sha256 != scope.fingerprint()?
            || &mac.request.references != refs
            || mac.request.guest_runtime.secret_env_allowlist != allowed
            || mac.request.guest_runtime.idle_ttl != runtime.idle_ttl
        {
            return Err(Error::Corrupt);
        }
        return mac.request.fingerprint();
    }
    request_hash(runtime, &flow.workspace, refs)
}
struct Replay {
    records: BTreeMap<String, LaunchRecord>,
    running: bool,
    nodes: BTreeMap<String, (u32, NodeStatus)>,
}
impl Replay {
    fn eligible(&self, node: &str, attempt: u32) -> bool {
        self.running && self.nodes.get(node) == Some(&(attempt, NodeStatus::Running))
    }
}
fn replay(connection: &Connection, flow: &str) -> Result<Replay> {
    let version = store::sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    let events = store::verified_events(connection, version)?;
    replay_verified(connection, flow, &events)
}
fn replay_verified(connection: &Connection, flow: &str, events: &[Event]) -> Result<Replay> {
    store::get_flow(connection, flow)?;
    let mut records = BTreeMap::<String, LaunchRecord>::new();
    let mut running = false;
    let mut nodes = BTreeMap::<String, (u32, NodeStatus)>::new();
    for event in events.iter().filter(|event| event.flow_instance_id == flow) {
        let launch_kind = matches!(
            event.kind.as_str(),
            "AgentLaunchStarted"
                | "AgentLaunchOwned"
                | "AgentLaunchAuthorized"
                | "AgentLaunchRevoked"
                | "AgentLaunchClosed"
        );
        if !launch_kind {
            if event.kind == "AgentSecretGuardStarted" {
                let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
                let node = store::get_node(connection, id)?;
                let (attempt, status) = nodes.get(id).ok_or(Error::Corrupt)?;
                let expected = guard_event(connection, &node, *attempt)?;
                if !running
                    || *status != NodeStatus::Running
                    || event.payload["_engine_audit_only"] == true
                    || !event.same_content(&expected)
                {
                    return Err(Error::Corrupt);
                }
            }
            if event.kind == "SessionReady" && event.payload["_engine_audit_only"] != true {
                let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
                let current_node = store::get_node(connection, id)?;
                let required = requires_session_link(connection, &current_node)?;
                if required != event.payload.get("agent_launch_nonce").is_some() {
                    return Err(Error::Corrupt);
                }
                if let Some(nonce) = event.payload.get("agent_launch_nonce") {
                    let nonce = nonce.as_str().ok_or(Error::Corrupt)?;
                    let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
                    let node = store::get_node(connection, id)?;
                    let (attempt, status) = nodes.get(id).ok_or(Error::Corrupt)?;
                    if *status != NodeStatus::Running {
                        return Err(Error::Corrupt);
                    }
                    let record = records.get(nonce).ok_or(Error::Corrupt)?;
                    let transfer = events
                        .iter()
                        .find(|previous| previous.seq + 1 == event.seq)
                        .filter(|previous| {
                            previous.kind == "LoopSessionTransfer"
                                && previous.flow_instance_id == flow
                        });
                    let historical = if let Some(transfer) = transfer {
                        let source_id = transfer.payload["old_node_id"]
                            .as_str()
                            .ok_or(Error::Corrupt)?;
                        let source_attempt = transfer.payload["old_attempt"]
                            .as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or(Error::Corrupt)?;
                        let source = events
                            .iter()
                            .rev()
                            .find(|source| {
                                source.seq < transfer.seq
                                    && source.node_instance_id.as_deref() == Some(source_id)
                                    && source.kind == "SessionReady"
                                    && source.payload["_engine_audit_only"] != true
                                    && source.event_id.starts_with(&format!(
                                        "{source_id}:{source_attempt}:SessionReady:"
                                    ))
                            })
                            .ok_or(Error::Corrupt)?;
                        if nodes.get(source_id) != Some(&(source_attempt, NodeStatus::Succeeded))
                            || source.payload["agent_launch_nonce"]
                                != event.payload["agent_launch_nonce"]
                            || source.payload["session_id"] != event.payload["session_id"]
                            || transfer.node_instance_id != event.node_instance_id
                        {
                            return Err(Error::Corrupt);
                        }
                        true
                    } else {
                        false
                    };
                    validate_record_link(
                        connection, &node, *attempt, record, historical, events, event.seq,
                    )?;
                }
            }
            if event.payload["_engine_audit_only"] != true {
                match event.kind.as_str() {
                    "Start" | "HumanResumed" | "HumanInput" => running = true,
                    "CancelRequested"
                    | "FlowFailed"
                    | "FlowOutputsEvaluated"
                    | "FlowOutputFailed"
                    | "HumanRequested" => running = false,
                    _ => {}
                }
                if let Some(id) = &event.node_instance_id {
                    if event.kind == "NodeStart" {
                        let attempt = event
                            .event_id
                            .strip_prefix(&format!("{id}:"))
                            .and_then(|id| id.strip_suffix(":NodeStart"))
                            .and_then(|id| id.parse::<u32>().ok())
                            .filter(|n| *n > 0)
                            .ok_or(Error::Corrupt)?;
                        nodes.insert(id.clone(), (attempt, NodeStatus::Running));
                    } else if let Some((attempt, status)) = nodes.get_mut(id) {
                        match event.kind.as_str() {
                            "NodeComplete" => *status = NodeStatus::Succeeded,
                            "NodeFailed" => *status = NodeStatus::Failed,
                            "NodeCancelled" => *status = NodeStatus::Cancelled,
                            "HumanRequested" => *status = NodeStatus::AwaitingHuman,
                            "HumanResumed" | "HumanInput" => *status = NodeStatus::Running,
                            "RetryScheduled" => {
                                *attempt = u32::try_from(
                                    event.payload["next_attempt"]
                                        .as_u64()
                                        .ok_or(Error::Corrupt)?,
                                )
                                .map_err(|_| Error::Corrupt)?;
                                *status = NodeStatus::Pending;
                            }
                            _ => {}
                        }
                    }
                }
            }
            continue;
        }
        let change: Change = serde_json::from_value(event.payload["agent_control"].clone())
            .map_err(|_| Error::Corrupt)?;
        let node_id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
        let expected = change.new_event(flow, node_id)?;
        if event.kind != change.kind() || !event.same_content(&expected) {
            return Err(Error::Corrupt);
        }
        match change {
            Change::Start { record } => {
                let record = *record;
                if record.purpose != record.origin.purpose {
                    return Err(Error::Corrupt);
                }
                let expected_hash = if let Some(purpose) = &record.purpose {
                    #[cfg(feature = "integration")]
                    {
                        if purpose.physical_node_id != node_id
                            || purpose.birth_flow_id != flow
                            || purpose.attempt != record.birth_attempt
                        {
                            return Err(Error::Corrupt);
                        }
                        let request = crate::integration::plain_history::request(
                            connection,
                            purpose,
                            &record.nonce,
                        )?;
                        validate_plain_origin(&record.origin, &request)?;
                        request.request_hash
                    }
                    #[cfg(not(feature = "integration"))]
                    {
                        let _ = purpose;
                        return Err(Error::Corrupt);
                    }
                } else {
                    record.origin.validate()?;
                    if store::get_flow(connection, flow)?
                        .definition
                        .agent_executor
                        .as_deref()
                        != Some(record.origin.protocol())
                    {
                        return Err(Error::Corrupt);
                    }
                    spec(connection, flow, node_id, &record.origin)?
                };
                let node = store::get_node(connection, node_id)?;
                if record.birth_node_id != node_id
                    || record.birth_attempt == 0
                    || record.birth_attempt > node.attempt
                    || record.nonce != record.origin.nonce
                    || record.ready.is_some()
                    || record.authorized
                    || record.revoked
                    || record.closed
                    || !running
                    || nodes.get(node_id) != Some(&(record.birth_attempt, NodeStatus::Running))
                    || event.payload["_engine_audit_only"] == true
                    || record.request_hash != expected_hash
                    || records.contains_key(&record.nonce)
                {
                    return Err(Error::Corrupt);
                }
                records.insert(record.nonce.clone(), record);
            }
            Change::Own { nonce, ready } => {
                if records
                    .get(&nonce)
                    .is_some_and(|record| record.purpose.is_some())
                {
                    let plain = ready.plain()?;
                    let record = records.get_mut(&nonce).ok_or(Error::Corrupt)?;
                    validate_plain_ready(record, plain)?;
                    if record.birth_node_id != node_id || record.ready.is_some() || record.closed {
                        return Err(Error::Corrupt);
                    }
                    record.ready = Some(*ready);
                    continue;
                }
                let ready = ready.legacy()?.clone();
                ready_shape(&ready)?;
                let record = records.get_mut(&nonce).ok_or(Error::Corrupt)?;
                if record.purpose.is_some()
                    || record.birth_node_id != node_id
                    || record.ready.is_some()
                    || record.closed
                    || ready.nonce != nonce
                    || ready.credential != record.origin.credential
                    || ready.pid == record.origin.parent_pid
                    || !origin_ready_matches(&record.origin, &ready)
                {
                    return Err(Error::Corrupt);
                }
                record.ready = Some(ready.into());
            }
            Change::Authorize { nonce } => {
                let record = records.get_mut(&nonce).ok_or(Error::Corrupt)?;
                if let Some(purpose) = &record.purpose {
                    #[cfg(feature = "integration")]
                    {
                        let request = crate::integration::plain_history::request(
                            connection, purpose, &nonce,
                        )?;
                        validate_plain_origin(&record.origin, &request)?;
                        validate_plain_ready(
                            record,
                            record.ready.as_ref().ok_or(Error::Corrupt)?.plain()?,
                        )?;
                        if request.request_hash != record.request_hash
                            || events.iter().any(|previous| {
                                previous.seq < event.seq
                                    && previous.flow_instance_id == purpose.root_flow_id
                                    && matches!(
                                        previous.kind.as_str(),
                                        "IntegrationDriverQuiescing" | "IntegrationDriverDetached"
                                    )
                                    && previous.payload["operation_id"].as_str()
                                        == Some(purpose.operation_id.as_str())
                                    && previous.payload["controller_epoch"].as_u64()
                                        == Some(purpose.controller_epoch)
                            })
                        {
                            return Err(Error::Corrupt);
                        }
                    }
                    #[cfg(not(feature = "integration"))]
                    {
                        let _ = purpose;
                        return Err(Error::Corrupt);
                    }
                }
                if record.birth_node_id != node_id
                    || record.ready.is_none()
                    || record.authorized
                    || record.revoked
                    || record.closed
                    || !running
                    || nodes.get(node_id) != Some(&(record.birth_attempt, NodeStatus::Running))
                    || event.payload["_engine_audit_only"] == true
                {
                    return Err(Error::Corrupt);
                }
                record.authorized = true;
            }
            Change::Revoke { nonce } => {
                let record = records.get_mut(&nonce).ok_or(Error::Corrupt)?;
                if record.purpose.is_some()
                    || record.birth_node_id != node_id
                    || record.revoked
                    || record.closed
                    || (record.origin.linux.is_none() && record.origin.macos.is_none())
                {
                    return Err(Error::Corrupt);
                }
                record.revoked = true;
            }
            Change::Close {
                nonce,
                ready_hash,
                callbacks,
            } => {
                let record = records.get_mut(&nonce).ok_or(Error::Corrupt)?;
                let expected = record
                    .ready
                    .as_ref()
                    .map(super::plain_protocol::StoredReady::close_hash)
                    .transpose()?;
                if (record.purpose.is_some()
                    && (record.origin.linux.is_some() || record.origin.macos.is_some()))
                    || record.birth_node_id != node_id
                    || record.closed
                    || ((record.origin.linux.is_some() || record.origin.macos.is_some())
                        && !record.revoked)
                    || ready_hash != expected
                    || !matches!(callbacks.as_str(), "scope" | "parent_exited")
                {
                    return Err(Error::Corrupt);
                }
                record.closed = true;
            }
        }
    }
    Ok(Replay {
        records,
        running,
        nodes,
    })
}
fn validate_record_link(
    connection: &Connection,
    node: &crate::store::NodeInstance,
    attempt: u32,
    record: &LaunchRecord,
    historical: bool,
    events: &[Event],
    through: i64,
) -> Result<()> {
    #[cfg(not(feature = "integration"))]
    let _ = (events, through);
    #[cfg(feature = "integration")]
    if record.purpose.is_some() {
        return plain_session::record_link(
            connection, node, attempt, record, historical, events, through,
        );
    }
    if requires_plain_session_link(connection, node)? {
        return Err(Error::Corrupt);
    }
    if !record.authorized
        || record.ready.is_none()
        || ((record.closed || record.revoked) && !historical)
        || record.request_hash
            != spec(connection, &node.flow_instance_id, &node.id, &record.origin)?
    {
        return Err(Error::Corrupt);
    }
    let born = store::get_node(connection, &record.birth_node_id)?;
    if born.flow_instance_id != node.flow_instance_id || born.node_id != node.node_id {
        return Err(Error::Corrupt);
    }
    if born.id == node.id {
        if record.birth_attempt != attempt {
            return Err(Error::Corrupt);
        }
    } else if born.region_id.is_none()
        || born.region_id != node.region_id
        || born
            .iteration
            .is_none_or(|iteration| node.iteration.is_none_or(|current| iteration >= current))
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
fn requires_secret_session_link(
    connection: &Connection,
    node: &crate::store::NodeInstance,
) -> Result<bool> {
    let flow = store::get_flow(connection, &node.flow_instance_id)?;
    Ok(flow.definition.event_privacy.as_deref()==Some(super::privacy::FORMAT)
        && flow.definition.definition.nodes.iter().any(|kind|matches!(kind,Node::Agent(agent) if agent.id==node.node_id&&!agent.secrets.is_empty())))
}
fn requires_plain_session_link(
    connection: &Connection,
    node: &crate::store::NodeInstance,
) -> Result<bool> {
    let flow = store::get_flow(connection, &node.flow_instance_id)?;
    Ok(flow
        .definition
        .plain_agent_custody
        .as_ref()
        .is_some_and(|descriptor| descriptor.nodes.contains_key(&node.node_id)))
}
fn requires_session_link(
    connection: &Connection,
    node: &crate::store::NodeInstance,
) -> Result<bool> {
    Ok(requires_secret_session_link(connection, node)?
        || requires_plain_session_link(connection, node)?)
}

pub(crate) fn validate_session_link(
    connection: &Connection,
    node: &crate::store::NodeInstance,
    nonce: Option<&str>,
) -> Result<()> {
    if !requires_session_link(connection, node)? {
        return if nonce.is_none() {
            Ok(())
        } else {
            Err(Error::Transition)
        };
    }
    let nonce = nonce.ok_or(Error::Transition)?;
    let history = replay(connection, &node.flow_instance_id)?;
    let record = history.records.get(nonce).ok_or(Error::Corrupt)?;
    let events = store::events_for(connection, &node.flow_instance_id)?;
    validate_record_link(
        connection,
        node,
        node.attempt,
        record,
        false,
        &events,
        i64::MAX,
    )?;
    #[cfg(feature = "integration")]
    if record.purpose.is_some() {
        plain_session::current(connection, node, record)?;
    }
    Ok(())
}
fn guard_event(
    connection: &Connection,
    node: &crate::store::NodeInstance,
    attempt: u32,
) -> Result<NewEvent> {
    if !requires_secret_session_link(connection, node)? {
        return Err(Error::Corrupt);
    }
    let flow = store::get_flow(connection, &node.flow_instance_id)?;
    let bindings = flow
        .definition
        .secret_bindings
        .as_ref()
        .ok_or(Error::Corrupt)?;
    let refs = bindings.nodes.get(&node.node_id).ok_or(Error::Corrupt)?;
    Ok(NewEvent {
        event_id: format!("{}:{attempt}:AgentSecretGuardStarted", node.id),
        flow_instance_id: flow.id.clone(),
        node_instance_id: Some(node.id.clone()),
        kind: "AgentSecretGuardStarted".into(),
        payload: json!({"references_hash":crate::event::digest(crate::event::canonical_encode(&(&bindings.vault_uuid,refs))?.as_bytes())}),
    })
}
impl Store {
    pub(crate) fn start_agent_secret_guard(&mut self, id: &str) -> Result<()> {
        self.apply_events(
            |tx| {
                let node = store::get_node(tx, id)?;
                let flow = store::get_flow(tx, &node.flow_instance_id)?;
                if flow.status != FlowStatus::Running || node.status != NodeStatus::Running {
                    return Err(Error::AgentCancelled);
                }
                Ok(vec![guard_event(tx, &node, node.attempt)?])
            },
            None,
            |_, _| Ok(false),
        )?;
        Ok(())
    }
    /// Read-only reconstruction; records remain outstanding until the later
    /// native-exit AND callback-drain cleanup integration confirms closure.
    pub fn agent_launches(&self, flow: &str) -> Result<Vec<LaunchRecord>> {
        self.consistent_read(|store| {
            Ok(replay(&store.connection, flow)?
                .records
                .into_values()
                .collect())
        })
    }
    /// Must return successfully BEFORE spawning the trusted helper. Native
    /// preparation and credential file I/O must happen outside Store locks.
    pub fn start_agent_launch(&mut self, node_id: &str, origin: &LaunchOrigin) -> Result<()> {
        if origin.0.purpose.is_some() {
            return Err(Error::Transition);
        }
        origin.0.validate()?;
        let node = self.node(node_id)?;
        let flow_id = node.flow_instance_id.clone();
        self.apply_events(
            |tx| {
                let history = replay(tx, &flow_id)?;
                let records = &history.records;
                let node = store::get_node(tx, node_id)?;
                let record = LaunchRecord {
                    purpose: None,
                    nonce: origin.0.nonce.clone(),
                    birth_node_id: node_id.into(),
                    birth_attempt: node.attempt,
                    request_hash: spec(tx, &flow_id, node_id, &origin.0)?,
                    origin: origin.0.clone(),
                    ready: None,
                    authorized: false,
                    revoked: false,
                    closed: false,
                };
                if let Some(old) = records.get(&record.nonce) {
                    let mut original = old.clone();
                    original.ready = None;
                    original.authorized = false;
                    original.revoked = false;
                    original.closed = false;
                    return if original == record {
                        Ok(vec![])
                    } else {
                        Err(Error::Conflict)
                    };
                }
                if store::get_flow_status(tx, &flow_id)? != FlowStatus::Running
                    || node.status != NodeStatus::Running
                    || records
                        .values()
                        .any(|r| r.birth_node_id == node_id && !r.closed)
                {
                    return Err(Error::Transition);
                }
                if !history.eligible(node_id, node.attempt) {
                    return Err(Error::Corrupt);
                }
                if store::get_flow(tx, &flow_id)?
                    .definition
                    .agent_executor
                    .as_deref()
                    != Some(origin.0.protocol())
                {
                    return Err(Error::Corrupt);
                }
                Ok(vec![
                    Change::Start {
                        record: Box::new(record),
                    }
                    .new_event(&flow_id, node_id)?,
                ])
            },
            None,
            |_, _| Ok(false),
        )?;
        Ok(())
    }
    /// Accepts an identity authenticated by a live Control. This remains legal
    /// after cancellation: recording an already-born helper is cleanup evidence,
    /// never permission to execute the third-party runtime.
    pub fn own_agent_launch(&mut self, flow: &str, accepted: &Accepted) -> Result<()> {
        #[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
        {
            let authority = self
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone();
            if let Some(authority) = authority
                && !authority.live.load(std::sync::atomic::Ordering::Acquire)
            {
                return crate::integration::cleanup::own_native(self, &authority, flow, accepted);
            }
        }
        self.apply_events(
            |tx| native_own_event(tx, flow, accepted),
            None,
            |_, _| Ok(false),
        )?;
        Ok(())
    }
    /// A permit is issued ONLY for a freshly committed event. Repeated calls,
    /// cancellation, or an uncertain prior commit cannot reconstruct a permit.
    pub fn authorize_agent_launch(
        &mut self,
        flow: &str,
        nonce: &str,
    ) -> Result<Option<LaunchPermit>> {
        let planned = std::cell::RefCell::new(None);
        let result = self.apply_events(
            |tx| {
                let history = replay(tx, flow)?;
                let records = &history.records;
                let record = records.get(nonce).ok_or(Error::Transition)?;
                let ready = record.legacy_ready()?.cloned().ok_or(Error::Transition)?;
                if record.authorized || record.closed || record.revoked {
                    return Ok(vec![]);
                }
                let node = store::get_node(tx, &record.birth_node_id)?;
                if store::get_flow_status(tx, flow)? != FlowStatus::Running
                    || node.status != NodeStatus::Running
                    || node.attempt != record.birth_attempt
                {
                    return Ok(vec![]);
                }
                if !history.eligible(&record.birth_node_id, record.birth_attempt) {
                    return Err(Error::Corrupt);
                }
                *planned.borrow_mut() = Some(LaunchPermit {
                    ready,
                    request_hash: record.request_hash.clone(),
                });
                Ok(vec![
                    Change::Authorize {
                        nonce: nonce.into(),
                    }
                    .new_event(flow, &record.birth_node_id)?,
                ])
            },
            None,
            |_, _| Ok(true),
        )?;
        Ok(if result.inserted {
            crate::engine::fault_hook("agent-launch-authorize-postcommit", nonce);
            planned.into_inner()
        } else {
            None
        })
    }
    /// Final sending permission, distinct from the earlier fresh authorization.
    /// IMMEDIATE also orders external cancel writers with the in-memory marker;
    /// a deferred snapshot alone could let cancellation commit before the mark.
    /// The callback only takes Scope's short state lock and marks Sending.
    pub fn with_agent_send_authority<T>(
        &self,
        flow: &str,
        node_id: &str,
        permit: &LaunchPermit,
        mark: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if !self.connection.is_autocommit() {
            return Err(Error::Transition);
        }
        #[cfg(feature = "integration")]
        let authority = self
            .integration_context
            .lock()
            .map_err(|_| Error::Storage)?
            .clone();
        #[cfg(feature = "integration")]
        let _gate = authority
            .as_ref()
            .map(|authority| authority.callback_gate.lock().map_err(|_| Error::Storage))
            .transpose()?;
        let tx = store::sql(rusqlite::Transaction::new_unchecked(
            &self.connection,
            rusqlite::TransactionBehavior::Immediate,
        ))?;
        #[cfg(feature = "integration")]
        if self.schema_version >= 10 {
            crate::integration::guard::check(&tx, flow)?;
        }
        let history = replay(&tx, flow)?;
        let record = history
            .records
            .get(&permit.ready.nonce)
            .ok_or(Error::Corrupt)?;
        let node = store::get_node(&tx, node_id)?;
        if record.birth_node_id != node_id
            || node.flow_instance_id != flow
            || record.legacy_ready()? != Some(&permit.ready)
            || record.request_hash != permit.request_hash
        {
            return Err(Error::Conflict);
        }
        if !record.authorized || node.attempt < record.birth_attempt {
            return Err(Error::Corrupt);
        }
        if node.attempt > record.birth_attempt
            || node.status != NodeStatus::Running
            || store::get_flow_status(&tx, flow)? != FlowStatus::Running
            || record.revoked
            || record.closed
        {
            return Err(Error::AgentCancelled);
        }
        if !history.eligible(node_id, node.attempt) {
            return Err(Error::Corrupt);
        }
        let result = mark()?;
        store::sql(tx.commit())?;
        Ok(result)
    }
    /// Linux/Mac retirement is durable before any native kill/confirmation. This
    /// never changes historical Windows v1 records or issues execution permits.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn revoke_agent_launch(&mut self, flow: &str, nonce: &str) -> Result<()> {
        #[cfg(all(feature = "integration", target_os = "linux"))]
        {
            let authority = self
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone();
            if let Some(authority) = authority
                && !authority.live.load(std::sync::atomic::Ordering::Acquire)
            {
                return crate::integration::cleanup::revoke_native(self, &authority, flow, nonce);
            }
        }
        self.apply_events(
            |tx| {
                let history = replay(tx, flow)?;
                let record = history.records.get(nonce).ok_or(Error::Transition)?;
                if record.origin.linux.is_none() && record.origin.macos.is_none() {
                    return Ok(vec![]);
                }
                let (revoked, event) = native_revoke_fact(tx, flow, nonce)?;
                Ok(if revoked { vec![] } else { vec![event] })
            },
            None,
            |_, _| Ok(false),
        )?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    pub fn revoke_mac_agent_launch(&mut self, flow: &str, nonce: &str) -> Result<()> {
        self.revoke_agent_launch(flow, nonce)
    }
    #[cfg(any(windows, target_os = "linux"))]
    pub(crate) fn close_agent_launch(
        &mut self,
        flow: &str,
        receipt: &super::CleanupReceipt,
    ) -> Result<()> {
        #[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
        {
            let authority = self
                .integration_context
                .lock()
                .map_err(|_| Error::Storage)?
                .clone();
            if let Some(authority) = authority
                && !authority.live.load(std::sync::atomic::Ordering::Acquire)
            {
                return crate::integration::cleanup::close_native(self, &authority, flow, receipt);
            }
        }
        self.apply_events(
            |tx| native_close_event(tx, flow, receipt),
            None,
            |_, _| Ok(false),
        )?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    pub fn close_mac_agent_launch(
        &mut self,
        flow: &str,
        receipt: &super::macos_recovery::CheckedClose<'_>,
    ) -> Result<()> {
        self.apply_events(
            |tx| {
                let history = replay(tx, flow)?;
                let record = history
                    .records
                    .get(&receipt.origin().nonce)
                    .ok_or(Error::Transition)?;
                if record.origin() != receipt.origin()
                    || &record.legacy_ready()?.cloned() != receipt.ready()
                {
                    return Err(Error::Corrupt);
                }
                if record.closed {
                    return Ok(vec![]);
                }
                if record.origin.macos.is_none() || !record.revoked {
                    return Err(Error::Transition);
                }
                let ready_hash = record
                    .ready
                    .as_ref()
                    .map(super::plain_protocol::StoredReady::close_hash)
                    .transpose()?;
                Ok(vec![
                    Change::Close {
                        nonce: record.nonce.clone(),
                        ready_hash,
                        callbacks: receipt.callbacks().into(),
                    }
                    .new_event(flow, &record.birth_node_id)?,
                ])
            },
            None,
            |_, _| Ok(false),
        )?;
        Ok(())
    }
}

pub(crate) fn verify_events(connection: &Connection, events: &[Event]) -> Result<()> {
    for event in events.iter().filter(|event| {
        event.kind == "NodeFailed" && event.payload.get("secret_preparation_failed").is_some()
    }) {
        let id = event.node_instance_id.as_deref().ok_or(Error::Corrupt)?;
        let node = store::get_node(connection, id)?;
        if event.kind != "NodeFailed"
            || event.payload["secret_preparation_failed"] != true
            || event.payload["code"] != "secret_preparation"
            || !requires_secret_session_link(connection, &node)?
            || events.iter().any(|old| {
                old.flow_instance_id == event.flow_instance_id
                    && old.seq < event.seq
                    && matches!(
                        old.kind.as_str(),
                        "AgentSecretGuardStarted" | "AgentLaunchAuthorized"
                    )
            })
        {
            return Err(Error::Corrupt);
        }
    }
    let mut flows = events
        .iter()
        .filter(|e| {
            matches!(
                e.kind.as_str(),
                "AgentLaunchStarted"
                    | "AgentLaunchOwned"
                    | "AgentLaunchAuthorized"
                    | "AgentLaunchRevoked"
                    | "AgentLaunchClosed"
            )
        })
        .map(|e| e.flow_instance_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    for event in events {
        if event.kind == "AgentSecretGuardStarted" {
            flows.insert(event.flow_instance_id.as_str());
        }
        if event.kind == "SessionReady" && event.payload.get("agent_launch_nonce").is_some() {
            flows.insert(event.flow_instance_id.as_str());
        }
        if event.kind == "Start" {
            let frozen = store::get_flow(connection, &event.flow_instance_id)?.definition;
            if frozen.event_privacy.is_some() || frozen.plain_agent_custody.is_some() {
                flows.insert(event.flow_instance_id.as_str());
            }
        }
    }
    for flow in flows {
        replay_verified(connection, flow, events)?;
    }
    Ok(())
}

// Append unchanged to an isolated src/agent_process/journal.rs.
// Real approval/Store transactions only; no secret, process, worker or VM.
/// The sealed native receipt is the sole input to a close fact. This shared
/// builder neither authorizes execution nor accepts events from its caller.
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn native_close_event(
    connection: &Connection,
    flow: &str,
    receipt: &super::CleanupReceipt,
) -> Result<Vec<NewEvent>> {
    let (closed, event) = native_close_fact(connection, flow, receipt)?;
    Ok(if closed { vec![] } else { vec![event] })
}
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn native_close_fact(
    connection: &Connection,
    flow: &str,
    receipt: &super::CleanupReceipt,
) -> Result<(bool, NewEvent)> {
    let history = replay(connection, flow)?;
    let record = history
        .records
        .get(&receipt.origin.nonce)
        .ok_or(Error::Transition)?;
    if record.origin != receipt.origin || record.legacy_ready()?.cloned() != receipt.ready {
        return Err(Error::Corrupt);
    }
    if !record.closed && record.origin.linux.is_some() && !record.revoked {
        return Err(Error::Transition);
    }
    let ready_hash = record
        .ready
        .as_ref()
        .map(super::plain_protocol::StoredReady::close_hash)
        .transpose()?;
    let event = Change::Close {
        nonce: record.nonce.clone(),
        ready_hash,
        callbacks: receipt.callbacks.into(),
    }
    .new_event(flow, &record.birth_node_id)?;
    Ok((record.closed, event))
}
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
pub(crate) fn verify_native_closed_receipt(
    connection: &Connection,
    flow: &str,
    receipt: &super::CleanupReceipt,
) -> Result<()> {
    let (closed, expected) = native_close_fact(connection, flow, receipt)?;
    let actual = store::find_event(connection, &expected.event_id)?.ok_or(Error::Busy)?;
    if !closed || !actual.same_content(&expected) {
        return Err(Error::Busy);
    }
    Ok(())
}

pub(crate) fn native_own_fact(
    connection: &Connection,
    flow: &str,
    accepted: &Accepted,
) -> Result<(bool, NewEvent)> {
    let ready = accepted.ready();
    ready_shape(ready)?;
    let history = replay(connection, flow)?;
    let record = history.records.get(&ready.nonce).ok_or(Error::Transition)?;
    if record.closed {
        return Err(Error::Transition);
    }
    if accepted.controller_pid != record.origin.parent_pid
        || accepted.controller_creation != record.origin.parent_creation
    {
        return Err(Error::Corrupt);
    }
    if let Some(old) = record.legacy_ready()? {
        if old != ready {
            return Err(Error::Conflict);
        }
    } else if ready.credential != record.origin.credential
        || ready.pid == record.origin.parent_pid
        || !origin_ready_matches(&record.origin, ready)
    {
        return Err(Error::Corrupt);
    }
    Ok((
        record.ready.is_some(),
        Change::Own {
            nonce: ready.nonce.clone(),
            ready: Box::new(ready.clone().into()),
        }
        .new_event(flow, &record.birth_node_id)?,
    ))
}
pub(crate) fn native_own_event(
    connection: &Connection,
    flow: &str,
    accepted: &Accepted,
) -> Result<Vec<NewEvent>> {
    let (owned, event) = native_own_fact(connection, flow, accepted)?;
    Ok(if owned { vec![] } else { vec![event] })
}
#[cfg(all(feature = "integration", any(windows, target_os = "linux")))]
pub(crate) fn verify_native_owned_receipt(
    connection: &Connection,
    flow: &str,
    accepted: &Accepted,
) -> Result<()> {
    let (owned, expected) = native_own_fact(connection, flow, accepted)?;
    if !owned
        || !store::find_event(connection, &expected.event_id)?
            .is_some_and(|actual| actual.same_content(&expected))
    {
        return Err(Error::Busy);
    }
    Ok(())
}

/// Exact incurred Linux/Mac revocation; never grants execution permission.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn native_revoke_fact(
    connection: &Connection,
    flow: &str,
    nonce: &str,
) -> Result<(bool, NewEvent)> {
    let history = replay(connection, flow)?;
    let record = history.records.get(nonce).ok_or(Error::Transition)?;
    if record.origin.linux.is_none() && record.origin.macos.is_none() {
        return Err(Error::Transition);
    }
    Ok((
        record.revoked || record.closed,
        Change::Revoke {
            nonce: nonce.into(),
        }
        .new_event(flow, &record.birth_node_id)?,
    ))
}

#[cfg(test)]
mod independent_approval_human_input_replay {
    use super::*;
    use crate::{definition::LoadedDefinition, engine::Engine};
    use std::{path::PathBuf, sync::Arc};

    fn history(store: &Store, flow: &str) -> Vec<(String, String, String, String)> {
        store.connection.prepare("SELECT event_id,payload,prev_hash,hash FROM event_log WHERE flow_instance_id=?1 ORDER BY seq")
            .unwrap().query_map([flow], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))
            .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
    }

    async fn exercise(approved: bool) {
        let root = std::env::var_os("ACPF_APPROVAL_REPLAY_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        assert!(root.is_absolute());
        let case = tempfile::Builder::new()
            .prefix("approval-replay-")
            .tempdir_in(root)
            .unwrap()
            .keep();
        let file = case.join("definition.json");
        std::fs::write(&file, serde_json::to_vec(&json!({
            "acpflow_version":"1", "flow":{"id":"approval-replay","contract_version":"1"}, "runtimes":{},
            "nodes":[
                {"type":"approval","id":"review","input":{"template":"public review"},"approve_edge":"yes","reject_edge":"no"},
                {"type":"code","id":"after","input":{"source":"flow.input"},"code":"return {ok:true};"}
            ],
            "edges":[{"id":"entry","from":"start","to":"review"},
                {"id":"yes","from":"review","to":"after"},{"id":"no","from":"review","to":"after"},
                {"id":"done","from":"after","to":"end"}]
        })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&file).unwrap();
        let db = case.join("ordinary.sqlite3");
        let engine = Engine::new(Store::open(&db).unwrap(), Arc::new(|_| Ok(())));
        let id = if approved {
            "approved-flow"
        } else {
            "rejected-flow"
        };
        engine.create(id, &definition, &json!({}), &case).unwrap();
        assert_eq!(
            engine.drive(id).await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let mut store = Store::open(&db).unwrap();
        let node = store
            .nodes(id)
            .unwrap()
            .into_iter()
            .find(|n| n.node_id == "review")
            .unwrap();
        let request = store.node_request(&node.id).unwrap().unwrap();
        assert_eq!(node.status, NodeStatus::AwaitingHuman);
        let before = replay(&store.connection, id).unwrap();
        assert!(!before.running);
        assert!(!before.eligible(&node.id, node.attempt));
        assert_eq!(
            before.nodes.get(&node.id),
            Some(&(node.attempt, NodeStatus::AwaitingHuman))
        );
        let frozen: String = store
            .connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        let prefix = history(&store, id);
        assert!(
            store
                .decide(
                    &node.id,
                    Some(&request.request_id),
                    approved,
                    "public decision"
                )
                .unwrap()
                .inserted
        );
        assert_eq!(store.flow(id).unwrap().status, FlowStatus::Running);
        assert_eq!(store.node(&node.id).unwrap().status, NodeStatus::Running);
        let after = replay(&store.connection, id).unwrap();
        assert!(after.running);
        assert!(after.eligible(&node.id, node.attempt));
        assert_eq!(
            after.nodes.get(&node.id),
            Some(&(node.attempt, NodeStatus::Running))
        );
        let events = store.events(Some(id)).unwrap();
        assert_eq!(events.iter().filter(|e| e.kind == "HumanInput").count(), 1);
        assert_eq!(
            events.iter().filter(|e| e.kind == "HumanResumed").count(),
            0
        );
        let input = events.iter().find(|e| e.kind == "HumanInput").unwrap();
        assert_eq!(input.payload["approved"], json!(approved));
        assert_ne!(input.payload["_engine_audit_only"], json!(true));
        assert_eq!(&history(&store, id)[..prefix.len()], prefix.as_slice());
        let fixed: String = store
            .connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(frozen, fixed);
        let decided = history(&store, id);
        assert!(
            !store
                .decide(
                    &node.id,
                    Some(&request.request_id),
                    approved,
                    "public decision"
                )
                .unwrap()
                .inserted
        );
        assert_eq!(decided, history(&store, id));
        drop(store);
        engine.cancel(id).unwrap();
        let store = Store::open(&db).unwrap();
        let cancelled = replay(&store.connection, id).unwrap();
        assert!(!cancelled.running);
        assert!(!cancelled.eligible(&node.id, node.attempt));
        assert_eq!(store.flow(id).unwrap().status, FlowStatus::Cancelled);
        assert!(!store.events(Some(id)).unwrap().iter().any(|e| matches!(
            e.kind.as_str(),
            "CodeEpisodeStarted" | "AgentLaunchStarted" | "prompt_dispatch"
        )));
        drop(store);
        engine.shutdown().await;
    }

    #[tokio::test]
    async fn independent_approve_human_input_restores_both_replay_projections_then_cancel_disables_eligibility()
     {
        exercise(true).await;
    }
    #[tokio::test]
    async fn independent_reject_human_input_restores_both_replay_projections_then_cancel_disables_eligibility()
     {
        exercise(false).await;
    }
}
