//! Versioned Agent event privacy. Machine facts and legacy streams keep their
//! original fingerprint; only the explicitly frozen protected producer changes.
use crate::{
    Error, Result,
    definition::{FrozenDefinition, Node},
    event::{self, NewEvent},
    store::{self},
};
use rusqlite::Connection;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub const FORMAT: &str = "agent-redacted/v1";
pub const SCOPE: &str = "redacted/v1";
pub const SCOPE_KEY: &str = "_engine_content_hash_scope";
pub(crate) struct Context {
    values: Zeroizing<Vec<String>>,
}
pub(crate) type Contexts = BTreeMap<String, Context>;
pub(crate) fn validate_frozen(frozen: &FrozenDefinition) -> Result<()> {
    if let Some(format) = &frozen.event_privacy
        && (format != FORMAT
            || !frozen
                .agent_executor
                .as_deref()
                .is_some_and(super::known_protocol)
            || !frozen
                .definition
                .nodes
                .iter()
                .any(|node| matches!(node,Node::Agent(agent) if !agent.secrets.is_empty())))
    {
        return Err(crate::code::CodeError::IncompatibleExecutor.into());
    }
    Ok(())
}
pub(crate) fn bind_fingerprint(
    frozen: &FrozenDefinition,
    agent: &crate::definition::AgentNode,
    original: &str,
) -> Result<String> {
    if agent.secrets.is_empty() || frozen.event_privacy.is_none() {
        return Ok(original.into());
    }
    validate_frozen(frozen)?;
    let binding = frozen.secret_bindings.as_ref().ok_or(Error::Corrupt)?;
    let refs = binding.nodes.get(&agent.id).ok_or(Error::Corrupt)?;
    let runtime = frozen.runtimes.get(&agent.runtime).ok_or(Error::Corrupt)?;
    Ok(event::digest(
        event::canonical_encode(&(
            "agent-env/v1",
            FORMAT,
            original,
            &binding.vault_uuid,
            refs,
            &runtime.secret_env_allowlist,
        ))?
        .as_bytes(),
    ))
}
pub(crate) fn protected_node(connection: &Connection, event: &NewEvent) -> Result<Option<String>> {
    if !matches!(event.kind.as_str(), "session_update" | "node_progress") {
        return Ok(None);
    }
    let flow = store::get_flow(connection, &event.flow_instance_id)?;
    validate_frozen(&flow.definition)?;
    if flow.definition.event_privacy.is_none() {
        return Ok(None);
    }
    let id = event.node_instance_id.as_deref().ok_or(Error::Transition)?;
    let node = store::get_node(connection, id)?;
    if node.flow_instance_id != flow.id {
        return Err(Error::Corrupt);
    }
    Ok(flow.definition.definition.nodes.iter().any(|kind|
        matches!(kind, Node::Agent(agent) if agent.id == node.node_id && !agent.secrets.is_empty()))
        .then(||id.to_owned()))
}
fn sanitize(value: &serde_json::Value, values: &[String]) -> serde_json::Value {
    fn short_masks(value: serde_json::Value) -> serde_json::Value {
        match value {
            serde_json::Value::String(text) => {
                serde_json::Value::String(text.replace("[REDACTED]", "***"))
            }
            serde_json::Value::Array(items) => {
                serde_json::Value::Array(items.into_iter().map(short_masks).collect())
            }
            serde_json::Value::Object(items) => serde_json::Value::Object(
                items
                    .into_iter()
                    .map(|(key, value)| (key, short_masks(value)))
                    .collect(),
            ),
            value => value,
        }
    }
    // A marker shorter than the minimum secret cannot itself contain a value
    // such as the otherwise valid eight-character credential "REDACTED".
    short_masks(event::redact(value, values))
}
pub(crate) fn prepare(
    connection: &Connection,
    mut event: NewEvent,
    contexts: &Contexts,
) -> Result<NewEvent> {
    let Some(id) = protected_node(connection, &event)? else {
        return Ok(event);
    };
    let context = contexts.get(&id).ok_or(Error::Transition)?;
    let mut values = Zeroizing::new(event::secret_values(
        &store::get_flow(connection, &event.flow_instance_id)?.input,
    ));
    values.extend(context.values.iter().cloned());
    let mut redacted = sanitize(&event.payload, &values);
    redacted
        .as_object_mut()
        .ok_or(Error::Transition)?
        .remove("_engine_audit_only");
    let mut business = redacted.clone();
    for key in ["progress_hash", "attempt", "turn_id", SCOPE_KEY] {
        business
            .as_object_mut()
            .ok_or(Error::Transition)?
            .remove(key);
    }
    if crate::code::contains_secret(&business, &values.iter().map(String::as_str).collect()) {
        return Err(Error::Corrupt);
    }
    // Same exact, engine-generated control fields as the append boundary.
    for key in ["progress_hash", "attempt", "turn_id"] {
        if let Some(value) = event.payload.get(key) {
            redacted[key] = value.clone();
        }
    }
    redacted[SCOPE_KEY] = serde_json::json!(SCOPE);
    event.payload = redacted;
    Ok(event)
}
impl store::Store {
    /// Atomically install a complete resolved guard, including a cached Session
    /// guard on loop owner transfer. This operation never calls a provider.
    #[cfg(any(target_os = "macos", test))]
    pub fn install_mac_agent_privacy(
        &mut self,
        node_id: &str,
        guard: &crate::acp::macos_send::PrivacyGuard,
    ) -> Result<()> {
        self.consistent_read(|store| {
            let node = store.node(node_id)?;
            let flow = store.flow(&node.flow_instance_id)?;
            validate_frozen(&flow.definition)?;
            crate::vault::bindings::verify(&store.connection, &flow)?;
            let binding = flow
                .definition
                .secret_bindings
                .as_ref()
                .ok_or(Error::Corrupt)?;
            let refs = binding.nodes.get(&node.node_id).ok_or(Error::Corrupt)?;
            if flow.definition.agent_executor.as_deref() != Some(super::macos_model::EXECUTOR)
                || flow.definition.event_privacy.as_deref() != Some(FORMAT)
                || guard.vault_uuid() != binding.vault_uuid
                || guard.references() != refs
                || guard.values().len() != refs.len()
                || guard.values().is_empty()
                || guard
                    .values()
                    .iter()
                    .any(|v| v.contains('\0') || v.chars().count() < 8 || v.len() > 16 * 1024)
            {
                return Err(Error::Corrupt);
            }
            Ok(())
        })?;
        let mut values = Zeroizing::new(Vec::with_capacity(guard.values().len()));
        values.extend(guard.values().iter().cloned());
        self.agent_privacy
            .insert(node_id.into(), Context { values });
        Ok(())
    }
    #[cfg(any(not(target_os = "macos"), test))]
    pub(crate) fn install_agent_privacy(
        &mut self,
        node_id: &str,
        values: &BTreeMap<String, String>,
    ) -> Result<()> {
        self.consistent_read(|store| {
            let node = store.node(node_id)?;
            let flow = store.flow(&node.flow_instance_id)?;
            validate_frozen(&flow.definition)?;
            crate::vault::bindings::verify(&store.connection, &flow)?;
            if flow.definition.event_privacy.as_deref() != Some(FORMAT) {
                return Err(Error::Transition);
            }
            let refs = flow
                .definition
                .secret_bindings
                .as_ref()
                .and_then(|b| b.nodes.get(&node.node_id))
                .ok_or(Error::Corrupt)?;
            if refs.keys().ne(values.keys())
                || values.is_empty()
                || values.len() > 64
                || values.values().any(|value| {
                    value.chars().count() < 8 || value.len() > 16 * 1024 || value.contains('\0')
                })
            {
                return Err(Error::Corrupt);
            }
            Ok(())
        })?;
        self.agent_privacy.insert(
            node_id.into(),
            Context {
                values: Zeroizing::new(values.values().cloned().collect()),
            },
        );
        Ok(())
    }
    pub(crate) fn protected_progress(
        &self,
        event: &NewEvent,
        progress: &crate::progress::ProgressSnapshot,
    ) -> Result<crate::progress::ProgressSnapshot> {
        let Some(id) = protected_node(&self.connection, event)? else {
            return Ok(progress.clone());
        };
        let context = self.agent_privacy.get(&id).ok_or(Error::Transition)?;
        let value = sanitize(
            &serde_json::to_value(progress).map_err(|_| Error::Corrupt)?,
            &context.values,
        );
        serde_json::from_value(value).map_err(|_| Error::Corrupt)
    }
}

pub(crate) fn verify_events(connection: &Connection, events: &[event::Event]) -> Result<()> {
    for event in events {
        let mut new = NewEvent {
            event_id: event.event_id.clone(),
            flow_instance_id: event.flow_instance_id.clone(),
            node_instance_id: event.node_instance_id.clone(),
            kind: event.kind.clone(),
            payload: event.payload.clone(),
        };
        if protected_node(connection, &new)?.is_none() {
            continue;
        }
        if new.payload[SCOPE_KEY] != SCOPE {
            return Err(Error::Corrupt);
        }
        if let Some(audit) = new.payload.get("_engine_audit_only") {
            if audit != true {
                return Err(Error::Corrupt);
            }
            new.payload
                .as_object_mut()
                .ok_or(Error::Corrupt)?
                .remove("_engine_audit_only");
        }
        let mut normalized = sanitize(&new.payload, &[]);
        for key in ["progress_hash", "attempt", "turn_id", SCOPE_KEY] {
            if let Some(value) = new.payload.get(key) {
                normalized[key] = value.clone();
            }
        }
        if normalized != new.payload || new.content_hash()? != event.content_hash {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{definition::LoadedDefinition, event::NewEvent, store::Store, vault::Vault};
    use serde_json::json;
    const VALUE: &str = "PublicCanary7Ab9";
    fn definition(root: &std::path::Path, declared: bool) -> LoadedDefinition {
        let node = json!({"id":"a","type":"agent","runtime":"r","input":{"template":"hello"},
            "output_contract":{"structured":"none"},"secrets":if declared { vec!["ONE_TOKEN"] } else { vec![] }});
        let yaml = serde_yaml::to_string(&json!({"acpflow_version":"1","flow":{"id":"privacy","contract_version":"1"},
            "runtimes":{"r":{"command":"unused-runtime","secret_env_allowlist":["ONE_TOKEN"]}},"nodes":[node],
            "edges":[{"id":"enter","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]})).unwrap();
        let path = root.join(if declared {
            "protected.yaml"
        } else {
            "plain.yaml"
        });
        std::fs::write(&path, yaml).unwrap();
        LoadedDefinition::load(&path).unwrap()
    }
    fn notification(flow: &str, node: &str, index: usize, text: &str) -> NewEvent {
        NewEvent {
            event_id: format!("{node}:1:turn:{index}"),
            flow_instance_id: flow.into(),
            node_instance_id: Some(node.into()),
            kind: "session_update".into(),
            payload: json!({"attempt":1,"turn_id":"public-turn","sessionId":"public-session",
                "update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":text}}}),
        }
    }
    fn create_protected_flow(store: &mut Store, root: &std::path::Path) {
        let definition = definition(root, true);
        #[cfg(target_os = "macos")]
        {
            // Metadata-only fixture. It neither authenticates executable files
            // nor manufactures a qualification, native owner or send permit.
            use crate::agent_process::{macos_bindings, macos_model};
            let vectors: serde_json::Value = serde_json::from_str(include_str!(
                "../../tests/support/fixtures/macos_profile_v1.json"
            ))
            .unwrap();
            let mut profile: macos_model::RuntimeProfile =
                serde_json::from_value(vectors["profile"].clone()).unwrap();
            profile.guest.allowed_env = vec!["ONE_TOKEN".into()];
            let profiles = macos_model::ProfileSet {
                format: macos_model::PROFILE_FORMAT.into(),
                runtimes: BTreeMap::from([("r".into(), profile)]),
            };
            store
                .create_flow_prepared("f", &definition, &json!({}), root, None, |snapshot| {
                    macos_bindings::freeze_new(snapshot, &profiles)
                })
                .unwrap();
        }
        #[cfg(not(target_os = "macos"))]
        store
            .create_flow("f", &definition, &json!({}), root)
            .unwrap();
    }
    #[test]
    fn normalized_fingerprint_hides_chunks_and_snapshot_before_persistence() {
        let directory = tempfile::tempdir().unwrap();
        let canonical = directory.path().canonicalize().unwrap();
        let root = dunce::simplified(&canonical);
        let database = root.join("db.sqlite");
        let mut store = Store::open(&database).unwrap();
        let vault = Vault::new(&database, &root.join("private/key.json")).unwrap();
        vault
            .initialize(b"public-privacy-fixture-passphrase")
            .unwrap();
        vault
            .register("ONE_TOKEN", VALUE, b"public-privacy-fixture-passphrase")
            .unwrap();
        create_protected_flow(&mut store, root);
        let node = store.flow("f").unwrap().current_node_ids[0].clone();
        store.start_node(&node, "hello").unwrap();
        let before = store.latest_sequence().unwrap();
        assert!(matches!(
            store.record(notification("f", &node, 0, "x")),
            Err(Error::Transition)
        ));
        assert_eq!(store.latest_sequence().unwrap(), before);
        store
            .install_agent_privacy(&node, &BTreeMap::from([("ONE_TOKEN".into(), VALUE.into())]))
            .unwrap();
        for (index, character) in VALUE.chars().enumerate() {
            let raw = notification("f", &node, index, &character.to_string());
            assert!(store.record(raw.clone()).unwrap().inserted);
            let stored = store.events(Some("f")).unwrap().pop().unwrap();
            assert_eq!(stored.payload["update"]["content"]["text"], "***");
            assert_eq!(stored.payload[SCOPE_KEY], SCOPE);
            let expected = NewEvent {
                payload: stored.payload.clone(),
                ..raw.clone()
            };
            assert_eq!(stored.content_hash, expected.content_hash().unwrap());
            let candidates = (b'0'..=b'9').chain(b'A'..=b'Z').chain(b'a'..=b'z');
            let mut raw_matches = 0;
            let mut normalized_matches = 0;
            for candidate in candidates {
                let mut guess = raw.clone();
                guess.payload["update"]["content"]["text"] = json!((candidate as char).to_string());
                guess.payload[SCOPE_KEY] = json!(SCOPE);
                if guess.content_hash().unwrap() == stored.content_hash {
                    raw_matches += 1;
                }
                let normalized = prepare(&store.connection, guess, &store.agent_privacy).unwrap();
                if normalized.content_hash().unwrap() == stored.content_hash {
                    normalized_matches += 1;
                }
            }
            assert_eq!(raw_matches, 0);
            assert_eq!(normalized_matches, 62);
            let mut equivalent = raw;
            equivalent.payload["update"]["content"]["text"] = json!("another original");
            assert!(!store.record(equivalent).unwrap().inserted);
        }
        let progress = crate::progress::ProgressSnapshot {
            last_message: VALUE.into(),
            files: vec![],
        };
        let mut event = notification("f", &node, 100, VALUE);
        event.kind = "node_progress".into();
        store.record_progress(event, &progress).unwrap();
        let snapshot = store.node(&node).unwrap().progress_snapshot.unwrap();
        assert_eq!(snapshot.last_message, "***");
        let event = store.events(Some("f")).unwrap().pop().unwrap();
        assert_eq!(
            event.payload["progress_hash"],
            event::digest(event::encode(&snapshot).unwrap().as_bytes())
        );
        assert_ne!(
            event.payload["progress_hash"],
            event::digest(event::encode(&progress).unwrap().as_bytes())
        );
        store.verify_chain().unwrap();
        drop(store);
        let reopened = Store::open_read_only(&database).unwrap();
        reopened.verify_chain().unwrap();
        assert_eq!(
            reopened
                .node(&node)
                .unwrap()
                .progress_snapshot
                .unwrap()
                .last_message,
            "***"
        );
    }
    #[test]
    fn uninjected_stream_keeps_original_hash_and_unknown_privacy_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let mut store = Store::open(&root.join("plain.sqlite")).unwrap();
        let loaded = definition(root, false);
        let frozen = loaded.freeze();
        assert!(frozen.event_privacy.is_none());
        assert!(!event::encode(&frozen).unwrap().contains("event_privacy"));
        store
            .create_flow("plain", &loaded, &json!({}), root)
            .unwrap();
        let node = store.flow("plain").unwrap().current_node_ids[0].clone();
        store.start_node(&node, "hello").unwrap();
        let raw = notification("plain", &node, 1, "public-text");
        let hash = raw.content_hash().unwrap();
        store.record(raw).unwrap();
        let event = store.events(Some("plain")).unwrap().pop().unwrap();
        assert_eq!(event.content_hash, hash);
        assert!(event.payload.get(SCOPE_KEY).is_none());
        let mut future = definition(root, true).freeze();
        future.event_privacy = Some("unknown-future".into());
        assert!(LoadedDefinition::from_frozen(future).is_err());
    }
}
