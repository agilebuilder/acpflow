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

fn supported(api: &Integration, bundle: &Bundle, forms: bool) -> Result<bool> {
    if bundle.definition.plain_agent_custody.is_some() {
        return Ok(forms && api.plain_mcp_supported(bundle)?);
    }
    Ok(
        (bundle.profile == "read_only_v1" || (forms && bundle.profile == "approval_v1"))
            && bundle.definition.definition.nodes.iter().all(|node| {
                matches!(
                    node,
                    crate::definition::Node::Code(_) | crate::definition::Node::Gate(_)
                ) || (forms
                    && bundle.profile == "approval_v1"
                    && matches!(node, crate::definition::Node::Approval(_)))
            }),
    )
}

pub(super) fn success(operation: &str, flow: &str, outputs: Value) -> Result<Value> {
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

pub(super) fn terminal_result(
    api: &Integration,
    caller: &Caller,
    operation: &str,
) -> Result<Option<Value>> {
    if super::mcp_observation::marked(api, caller, operation)? {
        return super::mcp_observation::completed(api, caller, operation);
    }
    let snapshot = api.snapshot(caller, operation)?;
    if snapshot.operation.status == crate::state::FlowStatus::Succeeded {
        return success(
            operation,
            &snapshot.operation.flow_id,
            snapshot.output.ok_or(Error::Corrupt)?.structured,
        )
        .map(Some);
    }
    if snapshot.operation.status.terminal() {
        return failure(operation, "operation_failed").map(Some);
    }
    Ok(None)
}

pub enum Call {
    Ready(Value),
    Running(Driver),
}

/// Export exactly the owner's configured, currently authorized revisions.
pub fn tools(api: &Integration, caller: &Caller, catalog: &[CatalogEntry]) -> Result<Vec<Value>> {
    tools_for(api, caller, catalog, false)
}

pub(crate) fn tools_for(
    api: &Integration,
    caller: &Caller,
    catalog: &[CatalogEntry],
    forms: bool,
) -> Result<Vec<Value>> {
    api.store.consistent_read(|store| {
        caller.check(&store.connection, None)?;
        catalog.iter().filter_map(|entry| {
            let read = || -> Result<Option<Value>> {
            caller.check(&store.connection, Some((&entry.workflow, &entry.revision)))?;
            let bundle = Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
            if !supported(api,&bundle,forms)? { return Ok(None); }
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

/// A call owns either its unchanged legacy driver or an actual marked Owner.
pub struct Driver {
    pub operation_id: String,
    pub flow_id: String,
    kind: DriverKind,
}
enum DriverKind {
    Legacy(LegacyDriver),
    #[cfg(windows)]
    Marked {
        owner: Arc<super::marked_owner::Owner>,
        stopped: bool,
        preparation_failed: bool,
    },
}
impl Driver {
    fn legacy(driver: LegacyDriver) -> Self {
        Self {
            operation_id: driver.operation_id.clone(),
            flow_id: driver.flow_id.clone(),
            kind: DriverKind::Legacy(driver),
        }
    }
    pub(crate) fn retains_lock(&self) -> bool {
        match &self.kind {
            DriverKind::Legacy(driver) => driver.retains_lock(),
            #[cfg(windows)]
            DriverKind::Marked { owner, .. } => !owner.released(),
        }
    }
    pub(crate) fn needs_completed_observation(&self) -> bool {
        match &self.kind {
            DriverKind::Legacy(_) => false,
            #[cfg(windows)]
            DriverKind::Marked { .. } => true,
        }
    }
    pub(crate) fn epoch(&self) -> u64 {
        match &self.kind {
            DriverKind::Legacy(driver) => driver.epoch(),
            #[cfg(windows)]
            DriverKind::Marked { owner, .. } => owner.control().authority.epoch,
        }
    }
    /// Fence/request only. No confirmation or native completion is inferred.
    pub(crate) fn request_stop(&self) {
        match &self.kind {
            DriverKind::Legacy(driver) => {
                let _ = driver.control.quarantine();
            }
            #[cfg(windows)]
            DriverKind::Marked { owner, .. } => owner.request_stop(),
        }
    }
    pub async fn result(&mut self) -> Result<Value> {
        match &mut self.kind {
            DriverKind::Legacy(driver) => driver.result().await,
            #[cfg(windows)]
            DriverKind::Marked {
                owner,
                preparation_failed,
                ..
            } => {
                if *preparation_failed {
                    return Err(Error::Busy);
                }
                owner.wait().await
            }
        }
    }
    pub async fn stop(&mut self) -> Result<()> {
        match &mut self.kind {
            DriverKind::Legacy(driver) => driver.stop().await,
            #[cfg(windows)]
            DriverKind::Marked { owner, stopped, .. } => {
                if owner.released() {
                    return Ok(());
                }
                if *stopped {
                    // Only a later explicit stop/lifetime-close confirms the
                    // original obligation; never a read or first-stop retry.
                    owner.confirm_cleanup().await?;
                } else {
                    *stopped = true;
                    owner.request_stop();
                }
                let _business = owner.wait().await;
                if owner.released() {
                    Ok(())
                } else {
                    Err(Error::Busy)
                }
            }
        }
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let DriverKind::Marked { owner, .. } = &self.kind {
            owner.request_stop();
        }
        // Legacy's unchanged Drop runs with its field. Marked work remains in
        // its original registry, independent of this dropped reply carrier.
    }
}

/// An active transport call retains its Engine independently of its async task.
/// Stop joins local work; it does not certify native closure or detach.
struct LegacyDriver {
    pub operation_id: String,
    pub flow_id: String,
    control: super::control::Control,
    engine: Arc<crate::engine::Engine>,
    task: tokio::task::JoinHandle<Result<Value>>,
    joined: bool,
}

impl LegacyDriver {
    pub(crate) fn retains_lock(&self) -> bool {
        // Only the sealed owner releases this handle after its terminal
        // cleanup transaction. Poisoned/unknown custody must be retained.
        self.control
            .authority
            .lock
            .lock()
            .map(|lock| lock.is_some())
            .unwrap_or(true)
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.control.authority.epoch
    }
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

impl Drop for LegacyDriver {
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
    let (profile, request) = prepare(api, caller, catalog, tool, arguments, false)?;
    let receipt = api.start(caller, &request)?;
    launch(api, caller, receipt, profile, worker, None)
}

pub(crate) async fn start_for(
    api: &mut Integration,
    caller: &Caller,
    catalog: &[CatalogEntry],
    tool: &str,
    arguments: &Value,
    worker: Option<&Path>,
    mut broker: Option<super::mcp_form::Broker>,
) -> Result<Call> {
    if let Some(broker) = &broker
        && (broker.caller.installation != caller.installation
            || broker.caller.principal != caller.principal
            || broker.caller.session != caller.session)
    {
        return Err(Error::PermissionDenied);
    }
    let (profile, request) = prepare(api, caller, catalog, tool, arguments, broker.is_some())?;
    let marked_broker = if profile == "interactive_v1" {
        Some(broker.take().ok_or(Error::PermissionDenied)?)
    } else {
        None
    };
    let receipt = api.start(caller, &request)?;
    if let Some(broker) = marked_broker {
        #[cfg(windows)]
        {
            // All accepted custody is registered synchronously before await.
            match register_marked(api, caller, receipt, &broker)? {
                Call::Ready(value) => return Ok(Call::Ready(value)),
                Call::Running(mut driver) => {
                    if let DriverKind::Marked {
                        owner,
                        preparation_failed,
                        ..
                    } = &mut driver.kind
                    {
                        *preparation_failed = owner.start_broker(broker).await.is_err();
                    }
                    return Ok(Call::Running(driver));
                }
            }
        }
        #[cfg(not(windows))]
        {
            let _ = broker;
            return Err(Error::PermissionDenied);
        }
    }
    launch(api, caller, receipt, profile, worker, broker)
}

#[cfg(windows)]
fn register_marked(
    api: &Integration,
    caller: &Caller,
    receipt: super::facade::StartReceipt,
    broker: &super::mcp_form::Broker,
) -> Result<Call> {
    let operation_id = receipt.view.operation_id;
    let flow_id = receipt.view.flow_id;
    let Some(controller) = receipt.controller else {
        return Ok(Call::Ready(
            terminal_result(api, caller, &operation_id)?.unwrap_or(pending(&operation_id)?),
        ));
    };
    // Register itself retains the original Controller before it can fail.
    let owner = match super::marked_owner::Owner::register(controller, broker.caller.clone()) {
        Ok(owner) => owner,
        Err(_) => {
            api.inspect(caller, &operation_id)?;
            return Ok(Call::Ready(pending(&operation_id)?));
        }
    };
    Ok(Call::Running(Driver {
        operation_id,
        flow_id,
        kind: DriverKind::Marked {
            owner,
            stopped: false,
            preparation_failed: false,
        },
    }))
}

fn prepare(
    api: &Integration,
    caller: &Caller,
    catalog: &[CatalogEntry],
    tool: &str,
    arguments: &Value,
    forms: bool,
) -> Result<(String, super::request::Request)> {
    let entry = catalog
        .iter()
        .find(|entry| name(entry).is_ok_and(|name| name == tool))
        .ok_or(Error::PermissionDenied)?;
    let profile = api.store.consistent_read(|store| {
        caller.check(&store.connection, Some((&entry.workflow, &entry.revision)))?;
        let bundle = Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
        if !supported(api, &bundle, forms)? {
            return Err(Error::PermissionDenied);
        }
        Ok(bundle.profile)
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
    Ok((profile, request))
}

pub(crate) fn replay_for(
    api: &Integration,
    caller: &Caller,
    catalog: &[CatalogEntry],
    tool: &str,
    arguments: &Value,
    forms: bool,
) -> Result<Value> {
    let (_, request) = prepare(api, caller, catalog, tool, arguments, forms)?;
    let view = api.replay_start(caller, &request)?.ok_or(Error::Busy)?;
    Ok(terminal_result(api, caller, &view.operation_id)?.unwrap_or(pending(&view.operation_id)?))
}

fn launch(
    api: &Integration,
    caller: &Caller,
    receipt: super::facade::StartReceipt,
    profile: String,
    worker: Option<&Path>,
    broker: Option<super::mcp_form::Broker>,
) -> Result<Call> {
    let Some(mut controller) = receipt.controller else {
        return Ok(Call::Ready(
            terminal_result(api, caller, &receipt.view.operation_id)?
                .unwrap_or(pending(&receipt.view.operation_id)?),
        ));
    };
    let control = controller.control();
    if profile == "approval_v1" {
        let broker = broker.ok_or(Error::PermissionDenied)?;
        if broker.caller.installation != caller.installation
            || broker.caller.principal != caller.principal
            || broker.caller.session != caller.session
        {
            return Err(Error::PermissionDenied);
        }
        let live = controller.into_live(caller, Arc::new(|_| Ok(())), worker)?;
        let engine = live.retained_engine();
        let path = api.store.database_path().to_path_buf();
        let operation_id = receipt.view.operation_id;
        let flow_id = receipt.view.flow_id;
        let task = tokio::spawn(super::mcp_form::drive(live, path, broker));
        return Ok(Call::Running(Driver::legacy(LegacyDriver {
            operation_id,
            flow_id,
            control,
            engine,
            task,
            joined: false,
        })));
    }
    let engine = controller.make_engine(Arc::new(|_| Ok(())), worker)?;
    let driver_engine = engine.clone();
    let operation_id = receipt.view.operation_id;
    let flow_id = receipt.view.flow_id;
    let operation = operation_id.clone();
    let flow = flow_id.clone();
    let task = tokio::spawn(async move {
        let outcome = driver_engine.drive(&flow).await;
        match outcome {
            Ok(outcome) if outcome.status.terminal() => {
                controller
                    .finish_owned_terminal(driver_engine.clone())
                    .await?;
                if outcome.status != crate::state::FlowStatus::Succeeded {
                    return failure(&operation, "operation_failed");
                }
                let outputs = outcome.output.ok_or(Error::Corrupt)?.structured;
                success(&operation, &flow, outputs)
            }
            _ => {
                driver_engine.shutdown().await;
                let _ = controller.control().quarantine();
                Err(Error::Busy)
            }
        }
    });
    Ok(Call::Running(Driver::legacy(LegacyDriver {
        operation_id,
        flow_id,
        control,
        engine,
        task,
        joined: false,
    })))
}
