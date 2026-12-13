//! Operator-selected Linux HTTP custody. Credentials carry no deployment rights.
use super::{Job, source};
use crate::integration::{
    facade::{Bundle, Caller, Integration},
    plain_host_file::StrictLinuxStartDeclaration,
    plain_local::{LinuxPlainController, LinuxPlainSession, LinuxPlainStart},
    profile::CatalogEntry,
    request::{Command, Request},
};
use crate::{Error, Result};
use axum::response::Response;
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot};

pub(super) struct Configuration {
    declaration: PathBuf,
    catalog: Vec<CatalogEntry>,
}
impl Configuration {
    pub(super) fn read(database: &std::path::Path, declaration: PathBuf) -> Result<Self> {
        if !database.is_absolute() || !declaration.is_absolute() {
            return Err(Error::Configuration);
        }
        let current = StrictLinuxStartDeclaration::read_current(&declaration)?;
        let api = Integration::open(database)?;
        let host = api.store.consistent_read(|store| {
            crate::integration::native::PlainAgentHost::linux_selected(store, &current)
        })?;
        let api = api.with_plain_agent_host(host)?;
        let catalog = api.store.consistent_read(|store| {
            let mut statement = crate::store::sql(store.connection.prepare(
                "SELECT workflow_id,revision FROM integration_catalog ORDER BY workflow_id,revision",
            ))?;
            let entries = crate::store::sql(statement.query_map([], |row| Ok(CatalogEntry {
                workflow: row.get(0)?, revision: row.get(1)?,
            })))?;
            let mut selected = Vec::new();
            for entry in entries {
                let entry = crate::store::sql(entry)?;
                let bundle = Bundle::read(&store.connection, &entry.workflow, &entry.revision)?;
                match api.linux_mcp_supported(&bundle) {
                    Ok(true) => selected.push(entry),
                    Ok(false) | Err(Error::PermissionDenied) => {},
                    Err(error) => return Err(error),
                }
            }
            if selected.is_empty() { return Err(Error::Configuration); }
            current.metadata().validate_catalog(store, &selected)?;
            Ok(selected)
        })?;
        Ok(Self {
            declaration,
            catalog,
        })
    }
    pub(super) fn selects(&self, request: &Request) -> bool {
        matches!(request.command(), Command::Start { workflow, revision, .. }
            if self.catalog.iter().any(|e| &e.workflow == workflow && &e.revision == revision))
    }
    pub(super) fn session(
        &self,
        api: Integration,
        caller: Arc<Caller>,
    ) -> Result<Arc<LinuxPlainSession>> {
        let current = StrictLinuxStartDeclaration::read_current(&self.declaration)?;
        let host = api.store.consistent_read(|store| {
            current.metadata().validate_catalog(store, &self.catalog)?;
            crate::integration::native::PlainAgentHost::linux_selected(store, &current)
        })?;
        Ok(Arc::new(LinuxPlainSession::paired(
            api.with_plain_agent_host(host)?,
            caller,
            self.declaration.clone(),
            self.catalog.clone(),
        )?))
    }
}

pub(super) struct Driver {
    pub(super) caller: Arc<Caller>,
    pub(super) controller: Arc<LinuxPlainController>,
    pub(super) commands: mpsc::Sender<Job>,
    // The service retains this entry before spawning. Dropped HTTP waiters never
    // own the only JoinHandle or the original opaque session/Owner.
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<Result<()>>>>,
    session: Arc<LinuxPlainSession>,
    ready: AtomicBool,
}
impl Driver {
    pub(super) fn retired(&self) -> bool {
        self.controller.released()
            && self
                .task
                .try_lock()
                .is_ok_and(|task| task.as_ref().is_none_or(|handle| handle.is_finished()))
    }
    pub(super) fn register(
        session: Arc<LinuxPlainSession>,
        caller: Arc<Caller>,
        controller: LinuxPlainController,
    ) -> (Arc<Self>, mpsc::Receiver<Job>) {
        let (commands, receive) = mpsc::channel(32);
        (
            Arc::new(Self {
                caller,
                controller: Arc::new(controller),
                commands,
                task: tokio::sync::Mutex::new(None),
                session,
                ready: AtomicBool::new(false),
            }),
            receive,
        )
    }
    pub(super) fn launch(self: &Arc<Self>, mut receive: mpsc::Receiver<Job>) -> Result<()> {
        let mut task = self.task.try_lock().map_err(|_| Error::Busy)?;
        if task.is_some() {
            return Err(Error::Busy);
        }
        let driver = self.clone();
        *task = Some(tokio::spawn(async move {
            let pending = Arc::new(Mutex::new(None::<oneshot::Sender<Result<()>>>));
            let terminal = pending.clone();
            let producer = driver.clone();
            let launched = driver
                .controller
                .start_acp_producer(
                    &driver.caller,
                    Arc::new(|_| Ok(())),
                    move |mut live| async move {
                        live.drive_initial().await?;
                        producer.ready.store(live.paused(), Ordering::Release);
                        while live.paused() {
                            let Some(job) = receive.recv().await else {
                                return Err(Error::Busy);
                            };
                            let control = live.control();
                            if let Err(error) =
                                control.check_queued_request(&job.caller, &job.request)
                            {
                                let _ = job.reply.send(Err(error));
                                producer.ready.store(true, Ordering::Release);
                                continue;
                            }
                            let result = if matches!(job.request.command(), Command::Cancel { .. })
                            {
                                live.finish_cancelled().await
                            } else {
                                live.continue_operation(&job.caller, &job.request).await
                            };
                            if !live.paused() {
                                *terminal.lock().map_err(|_| Error::Storage)? = Some(job.reply);
                                result?;
                                break;
                            }
                            producer.ready.store(true, Ordering::Release);
                            let _ = job.reply.send(result.map(|_| ()));
                        }
                        drop(producer);
                        Ok(Value::Null)
                    },
                )
                .await;
            let result = match launched {
                Ok(()) => driver.controller.acp_result().await.map(|_| ()),
                Err(error) => {
                    driver.session.fence();
                    Err(error)
                }
            };
            if let Some(reply) = pending.lock().map_err(|_| Error::Storage)?.take() {
                let _ = reply.send(result);
                Ok(())
            } else {
                result
            }
        }));
        Ok(())
    }
    pub(super) fn control(&self) -> Result<crate::integration::control::Control> {
        self.controller.acp_control(&self.caller)
    }
    pub(super) async fn join(&self) -> Result<()> {
        // Borrow the retained handle. A discarded waiter cannot detach it.
        // Producer/business errors are not cleanup evidence; session.close is
        // independently required to prove the original Owner's release.
        let mut task = self.task.lock().await;
        if let Some(handle) = task.as_mut() {
            let _ = handle.await.map_err(|_| Error::Busy)?;
        }
        task.take();
        Ok(())
    }
}

pub(super) fn start(
    service: &Arc<super::Service>,
    client: &Arc<super::Client>,
    request: &Request,
) -> Response {
    let result = (|| {
        let session = client
            .native
            .as_ref()
            .ok_or(Error::PermissionDenied)?
            .clone();
        service
            .native_drivers
            .lock()
            .map_err(|_| Error::Storage)?
            .retain(|_, driver| !driver.retired());
        let accepted = session.start_http(&client.caller, request)?;
        let view = match accepted {
            LinuxPlainStart::Replay(view) => view,
            LinuxPlainStart::Accepted { view, controller } => {
                let operation = controller.operation().to_owned();
                let (driver, receive) =
                    Driver::register(session.clone(), client.caller.clone(), controller);
                service
                    .native_drivers
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .insert(operation, driver.clone());
                if let Err(error) = driver.launch(receive) {
                    session.fence();
                    return Err(error);
                }
                view
            }
        };
        // Fresh authorization even for a replay. Start receipts contain only
        // actual durable metadata, never a native release claim/output.
        let api = Integration::open(&service.database)?;
        api.inspect(&client.caller, &view.operation_id)?;
        Ok(super::respond(
            axum::http::StatusCode::ACCEPTED,
            serde_json::json!({"v":1,"operation":view}),
        ))
    })();
    result.unwrap_or_else(source)
}

pub(super) fn read<T>(
    api: &Integration,
    caller: &Caller,
    operation: &str,
    body: impl FnOnce(bool) -> Result<T>,
) -> Result<T> {
    crate::integration::acp_native::read_linux_plain(
        api,
        caller,
        &[operation.to_owned()],
        None,
        |visible| body(visible.contains(operation)),
    )
}

pub(super) async fn action(
    service: &Arc<super::Service>,
    client: &Arc<super::Client>,
    api: Integration,
    operation: &str,
    request: Request,
) -> Response {
    let driver = service
        .native_drivers
        .lock()
        .ok()
        .and_then(|drivers| drivers.get(operation).cloned());
    let Some(driver) = driver.filter(|driver| Arc::ptr_eq(&driver.caller, &client.caller)) else {
        return source(Error::Busy);
    };
    let control = match driver.control() {
        Ok(control) => control,
        Err(error) => return source(error),
    };
    let result = match request.command() {
        Command::Decide { .. } => control
            .decide(&client.caller, &request)
            .and_then(|value| serde_json::to_value(value).map_err(|_| Error::Corrupt)),
        Command::AnswerQuestion { .. } => control
            .answer_question(&client.caller, &request)
            .and_then(|value| serde_json::to_value(value).map_err(|_| Error::Corrupt)),
        Command::Attach { .. } | Command::Detach { .. } => Err(Error::PermissionDenied),
        Command::Cancel { .. } => match control.cancel(&client.caller, &request) {
            Ok(_) => {
                let (reply, _) = oneshot::channel();
                let _ = driver.commands.try_send(Job {
                    caller: client.caller.clone(),
                    request,
                    reply,
                });
                super::snapshot_for(service, &api, &client.caller, operation)
            }
            Err(error) => Err(error),
        },
        Command::Continue { .. } => {
            if let Err(error) = control.check_queued_request(&client.caller, &request) {
                return source(error);
            }
            if driver
                .ready
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return source(Error::Busy);
            }
            let (reply, done) = oneshot::channel();
            if driver
                .commands
                .try_send(Job {
                    caller: client.caller.clone(),
                    request,
                    reply,
                })
                .is_err()
            {
                driver.ready.store(true, Ordering::Release);
                return source(Error::Busy);
            }
            match tokio::time::timeout(std::time::Duration::from_secs(30), done).await {
                Ok(Ok(Ok(()))) => super::snapshot_for(service, &api, &client.caller, operation),
                Ok(Ok(Err(error))) => Err(error),
                Ok(Err(_)) => Err(Error::Busy),
                Err(_) => Err(Error::AwaitingHuman),
            }
        }
        _ => Err(Error::Transition),
    };
    // A completed await is not authorization. Recheck actual operation scope
    // before publishing either business data or a bounded refusal.
    if let Err(error) = api.inspect(&client.caller, operation) {
        return source(error);
    }
    match result {
        Ok(value) => super::respond(axum::http::StatusCode::OK, value),
        Err(error) => source(error),
    }
}
