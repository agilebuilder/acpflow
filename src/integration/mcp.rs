//! Caller-scoped MCP tool exports. Tool names do not confer caller authority.
use super::{
    facade::{Bundle, Caller, Integration},
    profile::CatalogEntry,
};
use crate::{Error, Result, event};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};

fn name(entry: &CatalogEntry) -> Result<String> {
    let identity = event::canonical_encode(&json!([entry.workflow, entry.revision]))?;
    Ok(format!("flow_{}", event::digest(identity.as_bytes())))
}

fn supported(bundle: &Bundle) -> bool {
    bundle.profile == "read_only_v1"
        && bundle.definition.definition.nodes.iter().all(|node| {
            matches!(
                node,
                crate::definition::Node::Code(_) | crate::definition::Node::Gate(_)
            )
        })
}

fn success(operation: &str, flow: &str, outputs: Value) -> Result<Value> {
    let structured = json!({"version":1,"operationId":operation,"flowId":flow,
        "status":"succeeded","outputs":outputs});
    let text = serde_json::to_string(&structured).map_err(|_| Error::Corrupt)?;
    Ok(json!({"structuredContent":structured,"content":[{"type":"text","text":text}]}))
}

pub(super) fn pending(operation: &str) -> Result<Value> {
    failure(operation, "operation_pending")
}

pub(super) fn failure(operation: &str, code: &str) -> Result<Value> {
    let text = serde_json::to_string(&json!({"version":1,"code":code,"operationId":operation}))
        .map_err(|_| Error::Corrupt)?;
    Ok(json!({"isError":true,"content":[{"type":"text","text":text}]}))
}

pub enum Call {
    Ready(Value),
    Running(Driver),
}

/// Export exactly the owner's configured, currently authorized revisions.
pub fn tools(api: &Integration, caller: &Caller, catalog: &[CatalogEntry]) -> Result<Vec<Value>> {
    api.store.consistent_read(|store| {
        caller.check(&store.connection, None)?;
        catalog.iter().filter_map(|entry| {
            let read = || -> Result<Option<Value>> {
            caller.check(&store.connection, Some((&entry.workflow, &entry.revision)))?;
            let bundle = Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
            if !supported(&bundle) { return Ok(None); }
            Ok(Some(json!({"name":name(entry)?,
                "title":entry.workflow,
                "inputSchema":super::mcp_schema::input(bundle.definition.input_schema.as_ref())?,
                "outputSchema":super::mcp_schema::output(bundle.definition.schemas.get("@flow_outputs"))?,
                "execution":{"taskSupport":"forbidden"}})))
            };
            read().transpose()
        }).collect()
    })
}

/// An active transport call retains its Engine independently of its async task.
/// Stop joins local work; it does not certify native closure or detach.
pub struct Driver {
    pub operation_id: String,
    pub flow_id: String,
    control: super::control::Control,
    engine: Arc<crate::engine::Engine>,
    task: tokio::task::JoinHandle<Result<Value>>,
    joined: bool,
}

impl Driver {
    pub async fn result(&mut self) -> Result<Value> {
        let result = (&mut self.task).await.map_err(|_| Error::Busy);
        self.joined = true;
        result?
    }

    pub async fn stop(&mut self) -> Result<()> {
        let _ = self.control.quarantine();
        if !self.joined {
            self.task.abort();
            let _ = (&mut self.task).await;
            self.joined = true;
        }
        self.control
            .stop_retained_runtime(Some(self.engine.clone()))
            .await
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        // The stdio owner must await stop on EOF/cancellation. This fallback
        // fences callbacks even if the owner itself unwinds.
        if !self.task.is_finished() {
            let _ = self.control.quarantine();
            self.task.abort();
        }
    }
}

/// Admit one noninteractive Code workflow. Broader MCP profiles remain gated.
pub fn start(
    api: &mut Integration,
    caller: &Caller,
    catalog: &[CatalogEntry],
    tool: &str,
    arguments: &Value,
    worker: Option<&Path>,
) -> Result<Call> {
    let entry = catalog
        .iter()
        .find(|entry| name(entry).is_ok_and(|name| name == tool))
        .ok_or(Error::PermissionDenied)?;
    api.store.consistent_read(|store| {
        caller.check(&store.connection, Some((&entry.workflow, &entry.revision)))?;
        let bundle = Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
        if !supported(&bundle) {
            return Err(Error::PermissionDenied);
        }
        Ok(())
    })?;
    let object = arguments.as_object().ok_or(Error::Configuration)?;
    if object.len() != 2 || !object.contains_key("input") || !object.contains_key("idempotencyKey")
    {
        return Err(Error::Configuration);
    }
    let request = super::request::Request::parse(
        &serde_json::to_vec(&json!({"v":1,"action":"start",
        "workflow":entry.workflow,"revision":entry.revision,"input":object["input"],
        "idempotencyKey":object["idempotencyKey"]}))
        .map_err(|_| Error::Configuration)?,
    )
    .map_err(|_| Error::Configuration)?;
    let receipt = api.start(caller, &request)?;
    let Some(mut controller) = receipt.controller else {
        let snapshot = api.snapshot(caller, &receipt.view.operation_id)?;
        return Ok(Call::Ready(
            if snapshot.operation.status == crate::state::FlowStatus::Succeeded {
                success(
                    &snapshot.operation.operation_id,
                    &snapshot.operation.flow_id,
                    snapshot.output.ok_or(Error::Corrupt)?.structured,
                )?
            } else if snapshot.operation.status.terminal() {
                failure(&snapshot.operation.operation_id, "operation_failed")?
            } else {
                pending(&snapshot.operation.operation_id)?
            },
        ));
    };
    let control = controller.control();
    let engine = controller.make_engine(Arc::new(|_| Ok(())), worker)?;
    let driver_engine = engine.clone();
    let operation_id = receipt.view.operation_id;
    let flow_id = receipt.view.flow_id;
    let operation = operation_id.clone();
    let flow = flow_id.clone();
    let task = tokio::spawn(async move {
        let outcome = driver_engine.drive(&flow).await;
        driver_engine.shutdown().await;
        match outcome {
            Ok(outcome) if outcome.status.terminal() => {
                controller.finish_terminal()?;
                if outcome.status != crate::state::FlowStatus::Succeeded {
                    return failure(&operation, "operation_failed");
                }
                let outputs = outcome.output.ok_or(Error::Corrupt)?.structured;
                success(&operation, &flow, outputs)
            }
            _ => {
                let _ = controller.control().quarantine();
                Err(Error::Busy)
            }
        }
    });
    Ok(Call::Running(Driver {
        operation_id,
        flow_id,
        control,
        engine,
        task,
        joined: false,
    }))
}
