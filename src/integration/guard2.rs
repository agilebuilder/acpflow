//! Exact opt-in guard2 storage fence. Unimplemented typed scopes fail closed.
use crate::{Error, Result, store::sql};
use rusqlite::{Connection, OptionalExtension, functions::FunctionFlags};
use std::collections::BTreeSet;

pub(super) const TABLE: &str = "CREATE TABLE integration_guard_format(singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL CHECK(version=2)) STRICT";
const BASE_TABLES: &[&str] = &[
    "flow_instances",
    "node_instances",
    "event_log",
    "engine_meta",
    "outbox_consumers",
    "outbox",
    "human_requests",
    "code_runs",
    "fan_out_children",
    "fan_out_failures",
    "loop_rounds",
    "loop_role_owners",
    "failure_resolutions",
    "flow_results",
    "loop_role_reset_fences",
    "vault_meta",
    "vault_epochs",
    "vault_revisions",
    "vault_names",
    "secret_bindings",
    "secret_pins",
    "vault_rotation",
    "vault_audit",
    "node_failure_facts",
    "loop_session_history",
    "integration_installation",
    "integration_principals",
    "integration_catalog",
    "integration_scopes",
    "integration_sessions",
    "integration_operations",
    "integration_controllers",
    "integration_guard_format",
];
pub(super) fn tables(schema: i32) -> Result<BTreeSet<String>> {
    if !matches!(schema, 10 | 11) {
        return Err(Error::Corrupt);
    }
    let mut result = BASE_TABLES
        .iter()
        .map(|s| (*s).to_owned())
        .collect::<BTreeSet<_>>();
    if schema == 11 {
        result.extend(
            [
                "integration_questions",
                "integration_question_answers",
                "integration_interaction_slots",
            ]
            .map(str::to_owned),
        );
    }
    Ok(result)
}
pub(super) fn register(connection: &Connection) -> Result<()> {
    sql(connection.create_scalar_function(
        "acpflow_guard_format2",
        0,
        FunctionFlags::SQLITE_UTF8,
        |_| Ok(2i32),
    ))?;
    sql(connection.create_scalar_function(
        "acpflow_bytes_digest",
        1,
        FunctionFlags::SQLITE_UTF8,
        |ctx| Ok(crate::event::digest(ctx.get_raw(0).as_str()?.as_bytes())),
    ))?;
    // No API currently mints birth/cleanup authority. Merely knowing a function
    // name or opening a capable connection can never acquire either scope.
    sql(connection.create_scalar_function(
        "acpflow_birth_expected",
        4,
        FunctionFlags::SQLITE_UTF8,
        |_| Ok(false),
    ))?;
    sql(connection.create_scalar_function(
        "acpflow_cleanup_expected",
        -1,
        FunctionFlags::SQLITE_UTF8,
        |_| Ok(false),
    ))?;
    sql(connection.create_scalar_function(
        "acpflow_cleanup_applied",
        -1,
        FunctionFlags::SQLITE_UTF8,
        |_| Ok(false),
    ))?;
    sql(connection.create_scalar_function(
        "acpflow_cleanup_mode",
        0,
        FunctionFlags::SQLITE_UTF8,
        |_| Ok(false),
    ))?;
    Ok(())
}
fn chain(flow: &str) -> String {
    format!(
        "WITH RECURSIVE family(id,path,cycle) AS (SELECT {flow},'|'||{flow}||'|',0 UNION ALL SELECT n.flow_instance_id,f.path||n.flow_instance_id||'|',instr(f.path,'|'||n.flow_instance_id||'|')>0 FROM family f JOIN fan_out_children c ON c.child_flow_id=f.id JOIN node_instances n ON n.id=c.parent_node_id WHERE f.cycle=0)"
    )
}
fn invalid() -> &'static str {
    "EXISTS(SELECT 1 FROM family WHERE cycle=1 OR id IS NULL OR id='' OR length(CAST(id AS BLOB))>128 OR id GLOB '*[^A-Za-z0-9_-]*') OR (SELECT count(*) FROM integration_operations WHERE flow_id IN (SELECT id FROM family))>1 OR EXISTS(SELECT 1 FROM family x JOIN fan_out_children c ON c.child_flow_id=x.id WHERE NOT EXISTS(SELECT 1 FROM node_instances n JOIN flow_instances f ON f.id=c.child_flow_id WHERE n.id=c.parent_node_id AND c.child_flow_id='fan-'||acpflow_bytes_digest(c.parent_node_id||':'||c.parent_attempt||':'||c.item_index) AND EXISTS(SELECT 1 FROM event_log e WHERE e.event_id=c.parent_node_id||':'||c.parent_attempt||':FanOutChildStarted:'||c.item_index AND e.flow_instance_id=n.flow_instance_id AND e.node_instance_id=n.id AND e.kind='FanOutChildStarted' AND json_extract(e.payload,'$.child_flow_id')=c.child_flow_id AND json_extract(e.payload,'$.index')=c.item_index) AND EXISTS(SELECT 1 FROM event_log s WHERE s.event_id=f.id||':start' AND s.flow_instance_id=f.id AND s.node_instance_id IS NULL AND s.kind='Start' AND json_extract(s.payload,'$.input_hash')=acpflow_bytes_digest(f.input) AND json_extract(s.payload,'$.snapshot_hash')=acpflow_bytes_digest(f.definition_snapshot) AND json_extract(s.payload,'$.workspace_hash')=acpflow_bytes_digest(f.workspace))))"
}
pub(super) fn valid(flow: &str) -> String {
    format!("({} SELECT NOT ({}))", chain(flow), invalid())
}
pub(super) fn call(flow: &str) -> String {
    format!(
        "({} SELECT CASE WHEN {} THEN 0 ELSE COALESCE((SELECT acpflow_controller(o.principal_id,COALESCE(c.session_id,''),o.operation_id,o.flow_id,COALESCE(c.epoch,0),COALESCE(c.phase,''),COALESCE(p.enabled,0),COALESCE(s.phase,''),EXISTS(SELECT 1 FROM integration_scopes z WHERE z.principal_id=o.principal_id AND z.workflow_id=o.workflow_id AND z.revision=o.revision),(SELECT installation_id FROM integration_installation WHERE singleton=1)) FROM integration_operations o LEFT JOIN integration_controllers c ON c.operation_id=o.operation_id AND c.principal_id=o.principal_id LEFT JOIN integration_principals p ON p.principal_id=o.principal_id LEFT JOIN integration_sessions s ON s.session_id=c.session_id AND s.principal_id=o.principal_id WHERE o.flow_id IN (SELECT id FROM family)),1) END)",
        chain(flow),
        invalid()
    )
}
pub(super) fn root(flow: &str) -> String {
    format!(
        "({} SELECT CASE WHEN {} THEN NULL ELSE (SELECT flow_id FROM integration_operations WHERE flow_id IN (SELECT id FROM family)) END)",
        chain(flow),
        invalid()
    )
}
fn handshake(table: &str, timing: &str) -> (String, String) {
    let name = format!(
        "integration_handshake_{table}_{}",
        timing.to_ascii_lowercase()
    );
    (
        name.clone(),
        format!(
            "CREATE TRIGGER {name} BEFORE {timing} ON {table} BEGIN SELECT CASE WHEN acpflow_guard_format2() IS NOT 2 THEN RAISE(ABORT,'integration format required') END; END"
        ),
    )
}
pub(super) fn install_handshakes(connection: &Connection) -> Result<()> {
    let schema: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    for table in tables(schema)? {
        for timing in ["INSERT", "UPDATE", "DELETE"] {
            let (name, expected) = handshake(&table, timing);
            let actual: Option<String> = sql(connection
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?1",
                    [&name],
                    |r| r.get(0),
                )
                .optional())?;
            match actual {
                None => sql(connection.execute_batch(&expected))?,
                Some(actual) if actual == expected => {}
                _ => return Err(Error::Corrupt),
            }
        }
    }
    Ok(())
}
fn columns(connection: &Connection, table: &str) -> Result<Vec<String>> {
    let mut statement = sql(connection.prepare(&format!("PRAGMA table_xinfo('{table}')")))?;
    sql(statement.query_map([], |row| row.get::<_, String>(1)))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|_| Error::Corrupt)
}
fn row_call(connection: &Connection, table: &str, timing: &str, function: &str) -> Result<String> {
    let columns = columns(connection, table)?;
    if columns.is_empty() {
        return Err(Error::Corrupt);
    }
    let insert = timing == "INSERT";
    let delete = timing == "DELETE";
    let mut args = vec![
        format!("'{table}'"),
        format!("'{timing}'"),
        i32::from(!insert).to_string(),
        i32::from(!delete).to_string(),
    ];
    for (row, absent) in [("OLD", insert), ("NEW", delete)] {
        for column in &columns {
            args.push(if absent {
                "NULL".into()
            } else {
                format!("{row}.\"{}\"", column.replace('"', "\"\""))
            });
        }
    }
    Ok(format!("{function}({})", args.join(",")))
}
fn authority_triggers(connection: &Connection) -> Result<Vec<(String, String)>> {
    let mut result = Vec::new();
    for (name, table, timing, flow, condition) in [
        (
            "event_insert",
            "event_log",
            "INSERT",
            "NEW.flow_instance_id",
            "WHEN NEW.kind NOT IN ('OutboxDeadLettered','OutboxRetried')",
        ),
        ("flow_insert", "flow_instances", "INSERT", "NEW.id", ""),
        (
            "flow_update",
            "flow_instances",
            "UPDATE OF def_id,def_version,contract_version,definition_snapshot,input,workspace,status,current_node_ids,started_at",
            "OLD.id",
            "",
        ),
        ("flow_delete", "flow_instances", "DELETE", "OLD.id", ""),
        (
            "node_insert",
            "node_instances",
            "INSERT",
            "NEW.flow_instance_id",
            "",
        ),
        (
            "node_update",
            "node_instances",
            "UPDATE",
            "OLD.flow_instance_id",
            "",
        ),
        (
            "node_delete",
            "node_instances",
            "DELETE",
            "OLD.flow_instance_id",
            "",
        ),
        (
            "human_insert",
            "human_requests",
            "INSERT",
            "(SELECT flow_instance_id FROM node_instances WHERE id=NEW.node_instance_id)",
            "",
        ),
        (
            "human_update",
            "human_requests",
            "UPDATE",
            "(SELECT flow_instance_id FROM node_instances WHERE id=OLD.node_instance_id)",
            "",
        ),
        (
            "human_delete",
            "human_requests",
            "DELETE",
            "(SELECT flow_instance_id FROM node_instances WHERE id=OLD.node_instance_id)",
            "",
        ),
    ] {
        let name = format!("integration_guard_{name}");
        let action = timing.split_whitespace().next().ok_or(Error::Corrupt)?;
        let cleanup = row_call(connection, table, action, "acpflow_cleanup_expected")?;
        result.push((name.clone(),format!("CREATE TRIGGER {name} BEFORE {timing} ON {table} {condition} BEGIN SELECT CASE WHEN {} IS NOT 1 AND {cleanup} IS NOT 1 THEN RAISE(ABORT,'integration authority required') END; END",call(flow))));
    }
    for (table, label) in [
        ("integration_catalog", "catalog"),
        ("integration_operations", "operation"),
    ] {
        for timing in ["UPDATE", "DELETE"] {
            let name = format!("integration_guard_{label}_{}", timing.to_ascii_lowercase());
            result.push((name.clone(),format!("CREATE TRIGGER {name} BEFORE {timing} ON {table} BEGIN SELECT RAISE(ABORT,'immutable integration record'); END")));
        }
    }
    for timing in ["INSERT", "UPDATE", "DELETE"] {
        let name = format!("integration_guard_lineage_{}", timing.to_ascii_lowercase());
        let row = if timing == "INSERT" { "NEW" } else { "OLD" };
        let parent =
            format!("(SELECT flow_instance_id FROM node_instances WHERE id={row}.parent_node_id)");
        // Existing controlled linkage is immutable even to its active owner.
        // An unknown typed birth is refused; legacy unmarked families retain
        // their existing behavior on capable format2 connections.
        let old_child = format!("{row}.child_flow_id");
        let mut condition = format!(
            "{} IS NOT 1 OR {} IS NOT 1",
            valid(&parent),
            valid(&old_child)
        );
        let ownership = if timing == "INSERT" {
            format!(
                "({} IS NOT NULL OR {} IS NOT NULL) AND acpflow_birth_expected(NEW.parent_node_id,NEW.parent_attempt,NEW.item_index,NEW.child_flow_id) IS NOT 1",
                root(&parent),
                root(&old_child)
            )
        } else {
            format!(
                "{} IS NOT NULL OR {} IS NOT NULL",
                root(&parent),
                root(&old_child)
            )
        };
        condition.push_str(&format!(" OR ({ownership})"));
        if timing == "UPDATE" {
            let new_parent =
                "(SELECT flow_instance_id FROM node_instances WHERE id=NEW.parent_node_id)";
            condition.push_str(&format!(
                " OR {} IS NOT 1 OR {} IS NOT 1 OR {} IS NOT NULL OR {} IS NOT NULL",
                valid(new_parent),
                valid("NEW.child_flow_id"),
                root(new_parent),
                root("NEW.child_flow_id")
            ));
        }
        if timing != "DELETE" {
            let new_parent =
                "(SELECT flow_instance_id FROM node_instances WHERE id=NEW.parent_node_id)";
            condition.push_str(&format!(
                " OR ({} SELECT EXISTS(SELECT 1 FROM family WHERE id=NEW.child_flow_id))",
                chain(new_parent)
            ));
            condition.push_str(" OR NOT EXISTS(SELECT 1 FROM node_instances n JOIN flow_instances f ON f.id=NEW.child_flow_id WHERE n.id=NEW.parent_node_id AND NEW.child_flow_id='fan-'||acpflow_bytes_digest(NEW.parent_node_id||':'||NEW.parent_attempt||':'||NEW.item_index) AND EXISTS(SELECT 1 FROM event_log e WHERE e.event_id=NEW.parent_node_id||':'||NEW.parent_attempt||':FanOutChildStarted:'||NEW.item_index AND e.flow_instance_id=n.flow_instance_id AND e.node_instance_id=n.id AND e.kind='FanOutChildStarted' AND json_extract(e.payload,'$.child_flow_id')=NEW.child_flow_id AND json_extract(e.payload,'$.index')=NEW.item_index) AND EXISTS(SELECT 1 FROM event_log s WHERE s.event_id=f.id||':start' AND s.flow_instance_id=f.id AND s.node_instance_id IS NULL AND s.kind='Start' AND json_extract(s.payload,'$.input_hash')=acpflow_bytes_digest(f.input) AND json_extract(s.payload,'$.snapshot_hash')=acpflow_bytes_digest(f.definition_snapshot) AND json_extract(s.payload,'$.workspace_hash')=acpflow_bytes_digest(f.workspace)))");
        }
        result.push((name.clone(),format!("CREATE TRIGGER {name} BEFORE {timing} ON fan_out_children WHEN {condition} BEGIN SELECT RAISE(ABORT,'immutable integration lineage'); END")));
    }
    Ok(result)
}
fn cleanup_triggers(
    connection: &Connection,
    table: &str,
    timing: &str,
) -> Result<Vec<(String, String)>> {
    let mut result = Vec::new();
    for (phase, function) in [
        ("BEFORE", "acpflow_cleanup_expected"),
        ("AFTER", "acpflow_cleanup_applied"),
    ] {
        let name = format!(
            "integration_cleanup_{table}_{}_{}",
            timing.to_ascii_lowercase(),
            phase.to_ascii_lowercase()
        );
        let call = row_call(connection, table, timing, function)?;
        result.push((name.clone(),format!("CREATE TRIGGER {name} {phase} {timing} ON {table} WHEN acpflow_cleanup_mode() IS 1 BEGIN SELECT CASE WHEN {call} IS NOT 1 THEN RAISE(ABORT,'integration cleanup plan required') END; END")));
    }
    Ok(result)
}
pub(super) fn install(connection: &Connection) -> Result<()> {
    for (name, _) in super::guard::triggers() {
        sql(connection.execute_batch(&format!("DROP TRIGGER {name}")))?;
    }
    sql(connection.execute_batch(&format!("DROP TABLE integration_guard_format; {TABLE}; INSERT INTO integration_guard_format VALUES(1,2);")))?;
    for (_, statement) in authority_triggers(connection)? {
        sql(connection.execute_batch(&statement))?;
    }
    install_table_gates(connection)?;
    Ok(())
}
pub(super) fn install_table_gates(connection: &Connection) -> Result<()> {
    install_handshakes(connection)?;
    let schema: i32 = sql(connection.query_row("PRAGMA user_version", [], |row| row.get(0)))?;
    for table in tables(schema)? {
        for timing in ["INSERT", "UPDATE", "DELETE"] {
            for (name, statement) in cleanup_triggers(connection, &table, timing)? {
                let actual: Option<String> = sql(connection
                    .query_row(
                        "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?1",
                        [name],
                        |row| row.get(0),
                    )
                    .optional())?;
                match actual {
                    None => sql(connection.execute_batch(&statement))?,
                    Some(actual) if actual == statement => {}
                    _ => return Err(Error::Corrupt),
                }
            }
        }
    }
    Ok(())
}
pub(super) fn verify(connection: &Connection) -> Result<()> {
    super::upgrade_schema::verify(connection, 2)?;
    let table: String = sql(connection.query_row(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='integration_guard_format'",
        [],
        |r| r.get(0),
    ))?;
    if table != TABLE {
        return Err(Error::Corrupt);
    }
    let schema: i32 = sql(connection.query_row("PRAGMA user_version", [], |r| r.get(0)))?;
    let expected_tables = tables(schema)?;
    let actual_tables = {
        let mut statement = sql(connection.prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'",
        ))?;
        sql(statement.query_map([], |r| r.get::<_, String>(0)))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .map_err(|_| Error::Corrupt)?
    };
    if expected_tables != actual_tables {
        return Err(Error::Corrupt);
    }
    let mut expected = authority_triggers(connection)?;
    for table in &expected_tables {
        for timing in ["INSERT", "UPDATE", "DELETE"] {
            expected.push(handshake(table, timing));
            expected.extend(cleanup_triggers(connection, table, timing)?);
        }
    }
    for (name, statement) in &expected {
        let actual: Option<String> = sql(connection
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?1",
                [name],
                |r| r.get(0),
            )
            .optional())?;
        if actual.as_deref() != Some(statement) {
            return Err(Error::Corrupt);
        }
    }
    let actual_names = {
        let mut statement=sql(connection.prepare("SELECT name FROM sqlite_master WHERE type='trigger' AND (name GLOB 'integration_guard_*' OR name GLOB 'integration_handshake_*' OR name GLOB 'integration_cleanup_*')"))?;
        sql(statement.query_map([], |r| r.get::<_, String>(0)))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .map_err(|_| Error::Corrupt)?
    };
    if actual_names != expected.into_iter().map(|(name, _)| name).collect() {
        return Err(Error::Corrupt);
    }
    Ok(())
}
