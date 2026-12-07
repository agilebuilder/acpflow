//! Read-only plain request binding for a trusted Rust host. No transport route,
//! native identity, process launch, send permit or cleanup proof is created here.
use super::facade::{Caller, ControllerPhase, Integration, read_view};
use crate::{
    Error, Result,
    agent_process::{plain_bindings, plain_model, plain_protocol},
    definition::Node,
    state::{FlowStatus, NodeStatus},
    store::{self, Store, sql},
};

/// Metadata checked in one database snapshot. It is intentionally neither
/// serializable nor a capability: a later launch must authenticate real native
/// resources and obtain its own fresh known-commit, one-use authorization.
pub struct PlainRequestMetadata {
    role: String,
    wire: plain_protocol::PlainAuthorization,
}

#[cfg(test)]
#[path = "../../tests/support/m3_plain_db_independent.rs"]
mod independent;
impl PlainRequestMetadata {
    pub fn role(&self) -> &str {
        &self.role
    }
    pub fn wire_metadata(&self) -> &plain_protocol::PlainAuthorization {
        &self.wire
    }
}
impl Integration {
    /// Inspect the current declared plain Agent's exact database-bound request.
    /// This Rust-only preview does not admit marked Start or core dispatch.
    /// Epoch transitions remain unavailable until attach history is implemented.
    pub fn plain_request_metadata(
        &self,
        caller: &Caller,
        operation: &str,
        physical_node: &str,
        nonce: &str,
    ) -> Result<PlainRequestMetadata> {
        self.store
            .consistent_read(|store| build(store, caller, operation, physical_node, nonce))
    }
}
fn build(
    store: &Store,
    caller: &Caller,
    operation: &str,
    physical_node: &str,
    nonce: &str,
) -> Result<PlainRequestMetadata> {
    caller.check(&store.connection, None)?;
    if super::guard::version(&store.connection)? != 2 || !crate::agent_process::valid_nonce(nonce) {
        return Err(Error::PermissionDenied);
    }
    let view = read_view(&store.connection, caller, operation)?;
    caller.check(&store.connection, Some((&view.workflow, &view.revision)))?;
    if view.status != FlowStatus::Running
        || view.controller_phase != ControllerPhase::Active
        || view.controller_epoch != 1
    {
        return Err(Error::Transition);
    }
    let controller_session: String = sql(store.connection.query_row(
        "SELECT session_id FROM integration_controllers WHERE operation_id=?1",
        [operation],
        |row| row.get(0),
    ))?;
    if controller_session != caller.session {
        return Err(Error::PermissionDenied);
    }
    // Verifies the complete immutable event chain and typed admission association.
    // It does not sample processes, reopen deployment assets or read credentials.
    store.verify_chain()?;
    let owner = super::controller_history::read(&store.connection, operation)?;
    if owner.epoch != view.controller_epoch
        || owner.session != caller.session
        || owner.phase != ControllerPhase::Active
    {
        return Err(Error::PermissionDenied);
    }
    let node = store.node(physical_node)?;
    let root: Option<String> = sql(store.connection.query_row(
        &format!("SELECT {}", super::guard2::root("?1")),
        [&node.flow_instance_id],
        |row| row.get(0),
    ))?;
    if root.as_deref() != Some(view.flow_id.as_str()) {
        return Err(Error::PermissionDenied);
    }
    let binding = store::find_event(
        &store.connection,
        &format!("{}:integration-bound", view.flow_id),
    )?
    .ok_or(Error::Corrupt)?;
    if binding.payload["session_id"].as_str() != Some(caller.session.as_str()) {
        return Err(Error::PermissionDenied);
    }
    let flow = store.flow(&node.flow_instance_id)?;
    crate::recovery::validate_snapshot(store, &flow)?;
    if flow.status != FlowStatus::Running
        || node.status != NodeStatus::Running
        || !flow.current_node_ids.contains(&node.id)
        || node.id != store::node_instance_id(&flow.id, &node.event_node_key())
    {
        return Err(Error::Transition);
    }
    let agent = flow
        .definition
        .definition
        .nodes
        .iter()
        .find_map(|node_definition| match node_definition {
            Node::Agent(agent)
                if agent.id == node.node_id
                    && agent.secrets.is_empty()
                    && agent.fan_out.is_none() =>
            {
                Some(agent)
            }
            _ => None,
        })
        .ok_or(Error::PermissionDenied)?;
    if let Some(round) = store.loop_round(&node)? {
        if round.status != "active"
            || round
                .plan
                .get(&agent.id)
                .and_then(|plan| plan.instance_id.as_deref())
                != Some(node.id.as_str())
        {
            return Err(Error::Corrupt);
        }
    } else if node.region_id.is_some() || node.iteration.is_some() {
        return Err(Error::Corrupt);
    }
    plain_bindings::validate_scope(&flow.definition, &flow.workspace)?;
    let frozen = flow
        .definition
        .plain_agent_custody
        .as_ref()
        .ok_or(Error::PermissionDenied)?;
    let descriptor = frozen
        .nodes
        .get(&agent.id)
        .ok_or(Error::PermissionDenied)?
        .clone();
    let deployment = frozen
        .deployments
        .get(&descriptor.deployment_sha256)
        .ok_or(Error::Corrupt)?
        .clone();
    let runtime = flow
        .definition
        .runtimes
        .get(&agent.runtime)
        .ok_or(Error::Corrupt)?
        .clone();
    let snapshot: String = sql(store.connection.query_row(
        "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
        [&flow.id],
        |row| row.get(0),
    ))?;
    let start = store::find_event(&store.connection, &format!("{}:start", flow.id))?
        .ok_or(Error::Corrupt)?;
    if start.payload["snapshot_hash"].as_str()
        != Some(crate::event::digest(snapshot.as_bytes()).as_str())
    {
        return Err(Error::Corrupt);
    }
    let protocol = match descriptor.executor {
        plain_model::Executor::WindowsJob => plain_protocol::WINDOWS_PROTOCOL,
        plain_model::Executor::LinuxCgroup => plain_protocol::LINUX_PROTOCOL,
    };
    let origin = plain_protocol::PlainOriginBinding {
        v: 1,
        purpose: plain_protocol::PURPOSE.into(),
        operation_id: view.operation_id,
        root_flow_id: view.flow_id,
        birth_flow_id: flow.id,
        physical_node_id: node.id,
        attempt: node.attempt,
        controller_epoch: view.controller_epoch,
        descriptor_hash: descriptor.fingerprint()?,
        definition_hash: plain_model::definition_fingerprint(&snapshot)?,
    };
    let mut wire = plain_protocol::PlainAuthorization {
        v: 1,
        protocol: protocol.into(),
        nonce: nonce.into(),
        origin,
        descriptor,
        deployment,
        original_runtime: runtime.clone(),
        execution_runtime: runtime,
        execution_workspace: flow.workspace.to_str().ok_or(Error::Corrupt)?.into(),
        request_hash: String::new(),
    };
    wire.request_hash = wire.fingerprint()?;
    wire.validate()?;
    Ok(PlainRequestMetadata {
        role: agent.id.clone(),
        wire,
    })
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod development_tests {
    use super::*;
    use std::collections::BTreeMap;
    #[test]
    fn duplicate_creation_preserves_frozen_plain_map_and_raw_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let file = root.join("definition.json");
        std::fs::write(&file, r#"{"acpflow_version":"1","flow":{"id":"frozen-plain","contract_version":"1"},"runtimes":{"runtime":{"command":"synthetic-never-executed"}},"nodes":[{"id":"agent","type":"agent","runtime":"runtime","input":{"template":"unused"},"output_contract":{"structured":"none"}}],"edges":[{"id":"in","from":"start","to":"agent"},{"id":"out","from":"agent","to":"end"}]}"#).unwrap();
        let loaded = crate::definition::LoadedDefinition::load(&file).unwrap();
        let launcher = plain_model::Asset {
            path: if cfg!(windows) {
                "C:/synthetic/launcher.exe"
            } else {
                "/synthetic/launcher"
            }
            .into(),
            sha256: "a".repeat(64),
            bytes: 1,
        };
        let deployment = if cfg!(windows) {
            plain_model::Deployment::WindowsJob { launcher }
        } else {
            plain_model::Deployment::LinuxCgroup {
                launcher,
                cgroup_root: "/sys/fs/cgroup/synthetic".into(),
            }
        };
        let roles = BTreeMap::from([("agent".into(), deployment)]);
        let mut store = Store::open(&root.join("db.sqlite3")).unwrap();
        store
            .create_flow_prepared(
                "flow",
                &loaded,
                &serde_json::json!({}),
                &root,
                Some(crate::permission::ExecutionPolicy::default()),
                |frozen| plain_bindings::freeze_new(frozen, &roles, &root),
            )
            .unwrap();
        let before: String = store
            .connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id='flow'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            store
                .flow("flow")
                .unwrap()
                .definition
                .plain_agent_custody
                .is_some()
        );
        let outcome = store
            .create_flow_prepared(
                "flow",
                &loaded,
                &serde_json::json!({}),
                &root,
                Some(crate::permission::ExecutionPolicy::default()),
                |_| panic!("retry must not refreeze"),
            )
            .unwrap();
        assert!(!outcome.inserted);
        let after: String = store
            .connection
            .query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id='flow'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(before, after);
    }
}
