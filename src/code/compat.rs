//! Check execution compatibility before a writable connection can migrate data.
use crate::{
    Error, Result,
    definition::{FrozenDefinition, Node},
    state::{FlowStatus, NodeStatus},
    store::sql,
};
use rusqlite::Connection;
use std::collections::BTreeMap;

pub(crate) fn preflight(connection: &Connection, writing: bool) -> Result<()> {
    let version: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    if !(0..=crate::store::MAX_SCHEMA_VERSION).contains(&version) {
        return Err(Error::Corrupt);
    }
    #[cfg(feature = "integration")]
    if version >= 10 {
        crate::integration::storage::preflight(connection)?;
    }
    if version == 0 {
        return Ok(());
    }
    let incompatible = || Error::Code(super::CodeError::IncompatibleExecutor);
    if version < 9 {
        let future:bool=sql(connection.query_row("SELECT EXISTS(SELECT 1 FROM event_log WHERE json_extract(payload,'$.failure_fact_version')=1 OR json_extract(payload,'$.role_history_version')=1)",[],|r|r.get(0)))?;
        if future {
            return Err(incompatible());
        }
    }
    let mut query =
        sql(connection.prepare("SELECT id,status,definition_snapshot FROM flow_instances"))?;
    let mut rows = sql(query.query([]))?;
    while let Some(row) = sql(rows.next())? {
        let id: String = sql(row.get(0))?;
        let status: String = sql(row.get(1))?;
        let status: FlowStatus = serde_json::from_value(serde_json::Value::String(status))
            .map_err(|_| Error::Corrupt)?;
        let encoded: String = sql(row.get(2))?;
        let frozen: FrozenDefinition =
            serde_json::from_str(&encoded).map_err(|_| incompatible())?;
        crate::agent_process::journal::validate_frozen(&frozen).map_err(|_| incompatible())?;
        crate::agent_process::privacy::validate_frozen(&frozen).map_err(|_| incompatible())?;
        if writing
            && !status.terminal()
            && frozen
                .agent_executor
                .as_deref()
                .is_some_and(|protocol| !crate::agent_process::native_supported_protocol(protocol))
        {
            return Err(incompatible());
        }
        if frozen
            .engine_semantics
            .as_deref()
            .is_some_and(|s| s != crate::outputs::SEMANTICS)
            || (version < 8 && frozen.engine_semantics.is_some())
        {
            return Err(incompatible());
        }
        let code = frozen
            .definition
            .nodes
            .iter()
            .filter_map(|n| match n {
                Node::Code(c) => Some(c),
                _ => None,
            })
            .collect::<Vec<_>>();
        if code.is_empty() {
            if frozen.code_executor.is_some() {
                return Err(incompatible());
            }
            continue;
        }
        let executor = frozen.code_executor.as_deref().ok_or_else(incompatible)?;
        if version < 4 || !super::known_executor(executor) {
            return Err(incompatible());
        }
        let mut nodes_query = sql(connection.prepare(
            "SELECT node_id,status,input_snapshot FROM node_instances WHERE flow_instance_id=?1",
        ))?;
        let nodes = sql(nodes_query.query_map([&id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        }))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Storage)?;
        let nodes = nodes
            .into_iter()
            .map(|(id, status, input)| {
                let state: NodeStatus = serde_json::from_value(serde_json::Value::String(status))
                    .map_err(|_| Error::Corrupt)?;
                Ok((id, (state, input)))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        for node in code {
            let record = nodes.get(&node.id);
            let terminal = status.terminal()
                || record.is_some_and(|(state, _)| {
                    matches!(
                        state,
                        NodeStatus::Succeeded
                            | NodeStatus::Failed
                            | NodeStatus::Cancelled
                            | NodeStatus::Skipped
                    )
                });
            if writing && !terminal && executor != super::EXECUTOR_VERSION {
                return Err(incompatible());
            }
            if let Some((_, Some(input))) = record {
                let input: super::frozen::FrozenInputs =
                    serde_json::from_str(input).map_err(|_| incompatible())?;
                input.validate_audit(node)?;
                if writing && !terminal && input.executor != super::EXECUTOR_VERSION {
                    return Err(incompatible());
                }
            }
        }
    }
    Ok(())
}
