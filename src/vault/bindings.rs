//! Creation-time references. Binding never opens a keyring or resolves a value.
use crate::{
    Error, Result,
    definition::{AgentNode, FrozenDefinition, Node, Runtime},
    event::{self, NewEvent},
    store::{self, FlowInstance, Store, sql},
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingSet {
    pub version: u32,
    pub vault_uuid: String,
    pub nodes: BTreeMap<String, BTreeMap<String, String>>,
}

fn invalid() -> Error {
    Error::Definition("invalid or unavailable secret declaration".into())
}
fn env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_uppercase() || b == b'_' || (i > 0 && b.is_ascii_digit()))
        && ![
            "PATH",
            "SYSTEMROOT",
            "COMSPEC",
            "HOME",
            "USERPROFILE",
            "TEMP",
            "TMP",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "PYTHONHOME",
            "SHELL",
            "PWD",
            "OLDPWD",
            "PS1",
            "PS2",
            "PS4",
            "PROMPT",
            "USER",
            "USERNAME",
            "LOGNAME",
            "HOMEDRIVE",
            "HOMEPATH",
            "HOMESHARE",
            "PYTHONSTARTUP",
            "PYTHONINSPECT",
            "PYTHONBREAKPOINT",
            "PYTHONWARNINGS",
            "PYTHONUSERBASE",
            "PYTHONPLATLIBDIR",
            "PYTHONPYCACHEPREFIX",
            "PYTHONEXECUTABLE",
            "PYTHONIOENCODING",
            "NODE_PATH",
            "NODE_EXTRA_CA_CERTS",
            "NODE_ICU_DATA",
            "NODE_REPL_HISTORY",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "NODE_V8_COVERAGE",
            "WINDIR",
            "SYSTEMDRIVE",
            "PATHEXT",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "ALLUSERSPROFILE",
            "PSMODULEPATH",
            "ENV",
            "BASH_ENV",
            "SHELLOPTS",
            "BASHOPTS",
            "CDPATH",
            "IFS",
            "RUBYOPT",
            "RUBYLIB",
            "PERL5OPT",
            "PERL5LIB",
            "JAVA_TOOL_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "_JAVA_OPTIONS",
        ]
        .contains(&name)
        && !["LD_", "DYLD_", "GIT_", "SSH_", "DOTNET_", "COMPLUS_"]
            .iter()
            .any(|p| name.starts_with(p))
}
pub(crate) fn validate_allowlist(names: &[String]) -> Result<()> {
    if names.len() > 64
        || names.iter().any(|name| !env_name(name))
        || names.iter().collect::<BTreeSet<_>>().len() != names.len()
    {
        return Err(invalid());
    }
    Ok(())
}
pub(crate) fn validate_agent(
    agent: &AgentNode,
    runtimes: &BTreeMap<String, Runtime>,
) -> Result<()> {
    validate_allowlist(&agent.secrets)?;
    let runtime = runtimes.get(&agent.runtime).ok_or_else(invalid)?;
    if agent
        .secrets
        .iter()
        .any(|name| !runtime.secret_env_allowlist.contains(name))
    {
        return Err(invalid());
    }
    Ok(())
}
fn declarations(frozen: &FrozenDefinition) -> BTreeMap<String, BTreeSet<String>> {
    frozen
        .definition
        .nodes
        .iter()
        .filter_map(|node| {
            let names = match node {
                Node::Agent(agent) => &agent.secrets,
                Node::Code(code) => &code.secrets,
                _ => return None,
            };
            (!names.is_empty()).then(|| (node.id().to_owned(), names.iter().cloned().collect()))
        })
        .collect()
}
fn uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
}
pub(crate) fn validate_shape(frozen: &FrozenDefinition) -> Result<()> {
    if let Some(bindings) = &frozen.secret_bindings {
        let declared = declarations(frozen);
        if bindings.version != 1
            || !uuid(&bindings.vault_uuid)
            || declared.is_empty()
            || bindings.nodes.len() != declared.len()
            || declared.iter().any(|(id, names)| {
                bindings.nodes.get(id).is_none_or(|refs| {
                    refs.keys().cloned().collect::<BTreeSet<_>>() != *names
                        || refs.values().any(|revision| !uuid(revision))
                })
            })
        {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

/// Caller owns the creation transaction; names and Start see the same revision.
pub(crate) fn freeze(connection: &Connection, frozen: &mut FrozenDefinition) -> Result<()> {
    let declared = declarations(frozen);
    if declared.is_empty() {
        return Ok(());
    }
    let vault = super::registry::read(connection)?.ok_or_else(invalid)?;
    let mut nodes = BTreeMap::new();
    for (id, names) in declared {
        let mut refs = BTreeMap::new();
        for name in names {
            let revision = vault
                .metadata
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .ok_or_else(invalid)?
                .revision
                .clone();
            refs.insert(name, revision);
        }
        nodes.insert(id, refs);
    }
    frozen.secret_bindings = Some(BindingSet {
        version: 1,
        vault_uuid: vault.metadata.vault_uuid,
        nodes,
    });
    validate_shape(frozen)
}

pub(crate) fn frozen_event(flow: &str, frozen: &FrozenDefinition) -> Result<Option<NewEvent>> {
    frozen.secret_bindings.as_ref().map(|bindings| {
        Ok(NewEvent {
            event_id: format!("{flow}:SecretBindingsFrozen"), flow_instance_id: flow.into(),
            node_instance_id: None, kind: "SecretBindingsFrozen".into(),
            payload: json!({"bindings_hash":event::digest(event::encode(bindings)?.as_bytes()),"snapshot_hash":event::digest(event::encode(frozen)?.as_bytes())}),
        })
    }).transpose()
}
pub(crate) fn insert(connection: &Connection, flow: &str, frozen: &FrozenDefinition) -> Result<()> {
    if let Some(bindings) = &frozen.secret_bindings {
        for (node, refs) in &bindings.nodes {
            for (name, revision) in refs {
                sql(connection.execute("INSERT INTO secret_bindings(flow_instance_id,node_id,name,vault_uuid,revision) VALUES(?1,?2,?3,?4,?5)", params![flow,node,name,bindings.vault_uuid,revision]))?;
                sql(connection.execute("INSERT OR IGNORE INTO secret_pins(flow_instance_id,revision,released) VALUES(?1,?2,0)",params![flow,revision]))?;
            }
        }
    }
    Ok(())
}

/// A child inherits the already authenticated parent revision; never reads latest.
pub(crate) fn inherit(parent: &FrozenDefinition, child: &mut FrozenDefinition) -> Result<()> {
    child.event_privacy = child
        .event_privacy
        .as_ref()
        .and(parent.event_privacy.as_ref())
        .cloned();
    child.agent_executor = child
        .agent_executor
        .as_ref()
        .and(parent.agent_executor.as_ref())
        .cloned();
    let Some(bindings) = &parent.secret_bindings else {
        return Ok(());
    };
    let mut nodes = BTreeMap::new();
    for (node, names) in declarations(child) {
        let refs = bindings.nodes.get(&node).ok_or(Error::Corrupt)?;
        if refs.keys().cloned().collect::<BTreeSet<_>>() != names {
            return Err(Error::Corrupt);
        }
        nodes.insert(node, refs.clone());
    }
    if !nodes.is_empty() {
        child.secret_bindings = Some(BindingSet {
            version: 1,
            vault_uuid: bindings.vault_uuid.clone(),
            nodes,
        });
    }
    validate_shape(child)
}

pub(crate) fn verify(connection: &Connection, flow: &FlowInstance) -> Result<()> {
    validate_shape(&flow.definition)?;
    let mut query = sql(connection.prepare("SELECT node_id,input_snapshot FROM node_instances WHERE flow_instance_id=?1 AND input_snapshot IS NOT NULL"))?;
    let snapshots = sql(query.query_map([&flow.id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }))?;
    for snapshot in snapshots {
        let (physical, input) = sql(snapshot)?;
        let logical = crate::loop_region::occurrence(&physical)?
            .map(|(_, _, node)| node)
            .unwrap_or(physical);
        if let Some(Node::Code(code)) = flow
            .definition
            .definition
            .nodes
            .iter()
            .find(|node| node.id() == logical)
        {
            validate_code_source(&flow.definition, code, &event::decode(&input)?)?;
        }
    }
    let events = store::events_for(connection, &flow.id)?;
    let released = i64::from(super::pins::released(flow, &events)?);
    let actual: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "SecretBindingsFrozen")
        .collect();
    let Some(expected) = frozen_event(&flow.id, &flow.definition)? else {
        if !actual.is_empty()
            || flow
                .definition
                .definition
                .nodes
                .iter()
                .any(|n| matches!(n,Node::Agent(a) if !a.secrets.is_empty()))
        {
            return Err(Error::Corrupt);
        }
        let version: u32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
        if version >= 8 {
            for table in ["secret_bindings", "secret_pins"] {
                let exists: bool = sql(connection.query_row(
                    &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE flow_instance_id=?1)"),
                    [&flow.id],
                    |r| r.get(0),
                ))?;
                if exists {
                    return Err(Error::Corrupt);
                }
            }
        }
        return Ok(());
    };
    if actual.len() != 1
        || !actual[0].same_content(&expected)
        || events.get(1).map(|e| &e.event_id) != Some(&expected.event_id)
    {
        return Err(Error::Corrupt);
    }
    let bindings = flow
        .definition
        .secret_bindings
        .as_ref()
        .ok_or(Error::Corrupt)?;
    let vault = super::registry::read(connection)?.ok_or(Error::Corrupt)?;
    if vault.metadata.vault_uuid != bindings.vault_uuid {
        return Err(Error::Corrupt);
    }
    let mut expected_rows = BTreeSet::new();
    let mut expected_pins = BTreeSet::new();
    for (node, refs) in &bindings.nodes {
        for (name, revision) in refs {
            if !(vault
                .revisions
                .get(revision)
                .is_some_and(|(n, _, _)| n == name)
                || (released == 1 && vault.tombstones.get(revision) == Some(name)))
            {
                return Err(Error::Corrupt);
            }
            expected_rows.insert((
                node.clone(),
                name.clone(),
                bindings.vault_uuid.clone(),
                revision.clone(),
            ));
            expected_pins.insert((revision.clone(), released));
        }
    }
    let mut query = sql(connection.prepare(
        "SELECT node_id,name,vault_uuid,revision FROM secret_bindings WHERE flow_instance_id=?1",
    ))?;
    let rows = sql(query.query_map([&flow.id], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    }))?;
    let rows = sql(rows.collect::<rusqlite::Result<BTreeSet<(String, String, String, String)>>>())?;
    let mut query =
        sql(connection
            .prepare("SELECT revision,released FROM secret_pins WHERE flow_instance_id=?1"))?;
    let pins = sql(query.query_map([&flow.id], |r| Ok((r.get(0)?, r.get(1)?))))?;
    let pins = sql(pins.collect::<rusqlite::Result<BTreeSet<(String, i64)>>>())?;
    if rows != expected_rows || pins != expected_pins {
        return Err(Error::Corrupt);
    }
    Ok(())
}

pub(crate) fn validate_code_source(
    definition: &FrozenDefinition,
    code: &crate::definition::CodeNode,
    input: &crate::code::frozen::FrozenInputs,
) -> Result<()> {
    let binding = definition
        .secret_bindings
        .as_ref()
        .filter(|_| !code.secrets.is_empty());
    if input.vault_uuid.as_deref() != binding.map(|b| b.vault_uuid.as_str()) {
        return Err(Error::Corrupt);
    }
    if let Some(binding) = binding
        && input.preparation_error.is_none()
        && binding.nodes.get(&code.id) != Some(&input.secret_refs)
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// Keep control-plane failures outside the recoverable CodeResult channel.
pub(crate) fn resolve_code(
    input: &crate::code::frozen::FrozenInputs,
    legacy: &dyn crate::code::SecretProvider,
    vault: Option<&dyn super::Resolver>,
    mut remember: impl FnMut(&str) -> Result<()>,
) -> Result<crate::code::CodeResult<BTreeMap<String, String>>> {
    let Some(vault_uuid) = &input.vault_uuid else {
        let mut values = BTreeMap::new();
        for (name, revision) in &input.secret_refs {
            let one = BTreeMap::from([(name.clone(), revision.clone())]);
            let resolved = match crate::code::resolve_secrets(&one, legacy) {
                Ok(values) => values,
                Err(error) => return Ok(Err(error)),
            };
            for (name, value) in resolved {
                remember(&value)?;
                values.insert(name, value);
            }
        }
        return Ok(Ok(values));
    };
    let Some(vault) = vault else {
        return Ok(Err(crate::code::CodeError::ProviderMissing));
    };
    let mut values = BTreeMap::new();
    for (name, revision) in &input.secret_refs {
        let reference = super::SecretReference {
            vault_uuid: vault_uuid.clone(),
            name: name.clone(),
            revision: revision.clone(),
        };
        let value = match vault.resolve(&reference) {
            Ok(value) => value,
            Err(super::VaultError::Control(error)) => return Err(error),
            Err(_) => return Ok(Err(crate::code::CodeError::ProviderMissing)),
        };
        let value = std::str::from_utf8(&value)
            .map_err(|_| Error::Corrupt)?
            .to_owned();
        if value.chars().count() < 8 || value.len() > 16 * 1024 {
            return Err(Error::Corrupt);
        }
        remember(&value)?;
        values.insert(name.clone(), value);
    }
    Ok(Ok(values))
}
#[cfg(any(windows, target_os = "linux"))]
pub(crate) fn resolve_agent(
    frozen: &FrozenDefinition,
    agent: &crate::definition::AgentNode,
    vault: Option<&dyn super::Resolver>,
    mut remember: impl FnMut(&str) -> Result<()>,
) -> Result<crate::code::CodeResult<BTreeMap<String, String>>> {
    if frozen.event_privacy.as_deref() != Some(crate::agent_process::privacy::FORMAT) {
        return Err(crate::code::CodeError::IncompatibleExecutor.into());
    }
    let binding = frozen.secret_bindings.as_ref().ok_or(Error::Corrupt)?;
    let refs = binding.nodes.get(&agent.id).ok_or(Error::Corrupt)?;
    if refs.keys().cloned().collect::<BTreeSet<_>>() != agent.secrets.iter().cloned().collect() {
        return Err(Error::Corrupt);
    }
    let Some(vault) = vault else {
        return Ok(Err(crate::code::CodeError::ProviderMissing));
    };
    let mut values = BTreeMap::new();
    for (name, revision) in refs {
        let reference = super::SecretReference {
            vault_uuid: binding.vault_uuid.clone(),
            name: name.clone(),
            revision: revision.clone(),
        };
        let bytes = match vault.resolve(&reference) {
            Ok(value) => value,
            Err(super::VaultError::Control(error)) => return Err(error),
            Err(_) => return Ok(Err(crate::code::CodeError::ProviderMissing)),
        };
        let value = std::str::from_utf8(&bytes).map_err(|_| Error::Corrupt)?;
        if value.chars().count() < 8 || value.len() > 16 * 1024 {
            return Err(Error::Corrupt);
        }
        remember(value)?;
        if value.contains('\0') {
            return Ok(Err(crate::code::CodeError::InvalidSecret));
        }
        values.insert(name.clone(), value.to_owned());
    }
    Ok(Ok(values))
}
impl Store {
    pub(crate) fn verify_secret_bindings(&self, flow: &FlowInstance) -> Result<()> {
        self.consistent_read(|store| verify(&store.connection, flow))
    }
}
