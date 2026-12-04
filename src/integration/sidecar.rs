//! Paired loopback HTTP carrier over the common integration authority.
mod credential;

use super::{
    control::Control,
    facade::{Caller, Integration},
    live::LiveController,
    request::{Command, Request},
};
use crate::{Error, Result};
use axum::{
    Router,
    body::to_bytes,
    extract::{ConnectInfo, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    task::JoinHandle,
};

pub async fn command(args: Vec<OsString>) -> Result<()> {
    let name = args
        .first()
        .and_then(|s| s.to_str())
        .ok_or(Error::Configuration)?;
    let mut flags = BTreeMap::new();
    if !(args.len() - 1).is_multiple_of(2) {
        return Err(Error::Configuration);
    }
    for pair in args[1..].as_chunks::<2>().0 {
        let key = pair[0].to_str().ok_or(Error::Configuration)?.to_owned();
        if !key.starts_with("--") || flags.insert(key, pair[1].clone()).is_some() {
            return Err(Error::Configuration);
        }
    }
    let database = PathBuf::from(flags.remove("--db").ok_or(Error::Configuration)?);
    match name {
        "pair" => credential::pair(&database, flags),
        "serve" => {
            let address: SocketAddr = flags
                .remove("--listen")
                .and_then(|s| s.into_string().ok())
                .ok_or(Error::Configuration)?
                .parse()
                .map_err(|_| Error::Configuration)?;
            if !matches!(address.ip(), IpAddr::V4(ip) if ip.is_loopback())
                && !matches!(address.ip(), IpAddr::V6(ip) if ip.is_loopback())
            {
                return Err(Error::Configuration);
            }
            if address.port() == 0 {
                return Err(Error::Configuration);
            }
            let worker = flags.remove("--worker").map(PathBuf::from);
            if !flags.is_empty()
                || !database.is_absolute()
                || worker
                    .as_ref()
                    .is_some_and(|p| !p.is_absolute() || !p.is_file())
            {
                return Err(Error::Configuration);
            }
            Integration::open(&database)?;
            let listener = tokio::net::TcpListener::bind(address)
                .await
                .map_err(|_| Error::Configuration)?;
            serve(database, worker, listener).await
        }
        _ => Err(Error::Configuration),
    }
}

struct Client {
    caller: Arc<Caller>,
}
struct Driver {
    principal: String,
    control: Control,
    commands: mpsc::Sender<Job>,
    task: Option<JoinHandle<()>>,
    retained: Option<Arc<crate::engine::Engine>>,
}
struct Job {
    request: Request,
    reply: oneshot::Sender<Result<()>>,
}
struct Service {
    database: PathBuf,
    worker: Option<PathBuf>,
    authority: String,
    clients: Mutex<BTreeMap<String, Arc<Client>>>,
    drivers: Mutex<BTreeMap<String, Driver>>,
    connections: Mutex<BTreeMap<SocketAddr, Weak<Semaphore>>>,
}
impl Service {
    fn caller(&self, headers: &HeaderMap) -> Result<Arc<Client>> {
        let (principal, token) = credential::authorization(headers)?;
        let mut api = Integration::open(&self.database)?;
        super::facade::verify_credential(&api.store.connection, &principal, &token)?;
        let mut clients = self.clients.lock().map_err(|_| Error::Storage)?;
        if let Some(client) = clients.get(&principal) {
            client.caller.check(&api.store.connection, None)?;
            return Ok(client.clone());
        }
        if clients.len() >= 1024 {
            return Err(Error::Busy);
        }
        let client = Arc::new(Client {
            caller: Arc::new(api.authenticate(&principal, &token)?),
        });
        clients.insert(principal, client.clone());
        Ok(client)
    }
    fn connection(&self, address: SocketAddr) -> Result<Arc<Semaphore>> {
        let mut connections = self.connections.lock().map_err(|_| Error::Storage)?;
        connections.retain(|_, value| value.strong_count() > 0);
        if let Some(gate) = connections.get(&address).and_then(Weak::upgrade) {
            return Ok(gate);
        }
        if connections.len() >= 1024 {
            return Err(Error::Busy);
        }
        let gate = Arc::new(Semaphore::new(32));
        connections.insert(address, Arc::downgrade(&gate));
        Ok(gate)
    }
    fn quarantine_principal(
        &self,
        principal: Option<&str>,
    ) -> Vec<(JoinHandle<()>, Option<Arc<crate::engine::Engine>>, Control)> {
        let mut owned = Vec::new();
        if let Ok(mut drivers) = self.drivers.lock() {
            for driver in drivers
                .values_mut()
                .filter(|d| principal.is_none_or(|p| d.principal == p))
            {
                let Some(task) = driver.task.take() else {
                    continue;
                };
                let _ = driver.control.quarantine();
                driver.retained = driver.control.quarantined_engine().ok().flatten();
                task.abort();
                owned.push((task, driver.retained.clone(), driver.control.clone()));
            }
        }
        owned
    }
    async fn stop_principal(&self, principal: Option<&str>) {
        let owned = self.quarantine_principal(principal);
        let _ = tokio::time::timeout(
            Duration::from_secs(30),
            futures_util::future::join_all(owned.into_iter().map(
                |(task, engine, control)| async move {
                    let _ = task.await;
                    let _ = control.stop_retained_runtime(engine).await;
                },
            )),
        )
        .await;
    }
    async fn revocations(&self) {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let invalid = {
                let api = Integration::open(&self.database);
                match self.clients.lock() {
                    Ok(clients) => clients
                        .iter()
                        .filter(|(_, client)| {
                            api.as_ref().ok().is_none_or(|api| {
                                client.caller.check(&api.store.connection, None).is_err()
                            })
                        })
                        .map(|(id, _)| id.clone())
                        .collect::<Vec<_>>(),
                    Err(_) => return,
                }
            };
            for principal in invalid {
                self.stop_principal(Some(&principal)).await;
            }
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.quarantine_principal(None);
    }
}

/// The supplied listener must already be bound to numeric loopback. Closing an
/// HTTP observer never ends a controller; service shutdown fences all drivers.
pub async fn serve(
    database: PathBuf,
    worker: Option<PathBuf>,
    listener: tokio::net::TcpListener,
) -> Result<()> {
    let address = listener.local_addr().map_err(|_| Error::Configuration)?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(Error::Configuration);
    }
    let service = Arc::new(Service {
        database,
        worker,
        authority: address.to_string(),
        clients: Mutex::default(),
        drivers: Mutex::default(),
        connections: Mutex::default(),
    });
    serve_until(service, listener, shutdown_signal()).await
}

async fn shutdown_signal() {
    #[cfg(windows)]
    {
        if let Ok(mut signal) = tokio::signal::windows::ctrl_break() {
            tokio::select! { _=signal.recv()=>{}, _=tokio::signal::ctrl_c()=>{} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

async fn serve_until(
    service: Arc<Service>,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let router = Router::new()
        .fallback(any(handle))
        .with_state(service.clone());
    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown);
    let result = tokio::select! {
        result=server=>result,
        ()=service.revocations()=>return Err(Error::Storage),
    };
    service.stop_principal(None).await;
    result.map_err(|_| Error::Storage)
}

fn failure(status: StatusCode, code: &'static str) -> Response {
    let body = json!({"v":1,"code":code,"correlationId":uuid::Uuid::new_v4().simple().to_string(),"retryable":false});
    respond(status, body)
}
fn respond(status: StatusCode, body: Value) -> Response {
    match serde_json::to_vec(&body) {
        Ok(bytes) if bytes.len() <= super::request::MAX_BODY_BYTES => (
            status,
            [
                ("content-type", "application/json"),
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
            ],
            bytes,
        )
            .into_response(),
        _ => failure(StatusCode::PAYLOAD_TOO_LARGE, "output_too_large"),
    }
}
fn source(error: Error) -> Response {
    let (status, code) = match error {
        Error::PermissionDenied => (StatusCode::FORBIDDEN, "permission_denied"),
        Error::Conflict => (StatusCode::CONFLICT, "conflict"),
        Error::Busy => (StatusCode::CONFLICT, "busy"),
        Error::AwaitingHuman => (StatusCode::CONFLICT, "operation_pending"),
        Error::InputSchema | Error::Transition => (StatusCode::BAD_REQUEST, "invalid_request"),
        Error::IntegrationOutputTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "output_too_large"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "request_failed"),
    };
    failure(status, code)
}
fn boundary(headers: &HeaderMap, authority: &str) -> bool {
    let size: usize = headers
        .iter()
        .map(|(key, value)| key.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    size <= 16 * 1024
        && headers.get_all("host").iter().count() == 1
        && headers
            .get("host")
            .is_some_and(|v| v.as_bytes() == authority.as_bytes())
        && !headers.contains_key("origin")
        && !headers.contains_key("forwarded")
        && !headers
            .keys()
            .any(|key| key.as_str().starts_with("x-forwarded-"))
}
fn snapshot(api: &Integration, caller: &Caller, operation: &str) -> Result<Value> {
    let view = api.inspect(caller, operation)?;
    if api.catalog_profile(caller, &view.workflow, &view.revision)? == "read_only_v1" {
        serde_json::to_value(api.snapshot(caller, operation)?).map_err(|_| Error::Corrupt)
    } else {
        api.approval_snapshot(caller, operation)
    }
}
async fn handle(
    State(service): State<Arc<Service>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Response {
    if request
        .headers()
        .iter()
        .map(|(key, value)| key.as_str().len() + value.as_bytes().len() + 4)
        .sum::<usize>()
        > 16 * 1024
    {
        return failure(StatusCode::PAYLOAD_TOO_LARGE, "headers_too_large");
    }
    if !boundary(request.headers(), &service.authority) {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let gate = match service.connection(peer) {
        Ok(gate) => gate,
        Err(error) => return source(error),
    };
    let _permit = match gate.try_acquire() {
        Ok(permit) => permit,
        Err(_) => return failure(StatusCode::TOO_MANY_REQUESTS, "admission_limit"),
    };
    let client = match service.caller(request.headers()) {
        Ok(client) => client,
        Err(_) => return failure(StatusCode::UNAUTHORIZED, "invalid_credential"),
    };
    let method = request.method().clone();
    let uri = request.uri().clone();
    let content_type = request.headers().get_all("content-type").iter().count() == 1
        && request
            .headers()
            .get("content-type")
            .is_some_and(|v| v.as_bytes() == b"application/json");
    let path: Vec<_> = uri.path().split('/').collect();
    if method == Method::GET {
        if request
            .headers()
            .get("content-length")
            .is_some_and(|v| v.as_bytes() != b"0")
            || request.headers().contains_key("transfer-encoding")
        {
            return failure(StatusCode::BAD_REQUEST, "invalid_request");
        }
        let api = match Integration::open(&service.database) {
            Ok(api) => api,
            Err(error) => return source(error),
        };
        if path.len() == 4 && path[1] == "v1" && path[2] == "operations" && uri.query().is_none() {
            return match snapshot(&api, &client.caller, path[3]) {
                Ok(value) => respond(StatusCode::OK, value),
                Err(Error::PermissionDenied) => failure(StatusCode::NOT_FOUND, "not_found"),
                Err(error) => source(error),
            };
        }
        if path.len() == 5 && path[1] == "v1" && path[2] == "operations" && path[4] == "events" {
            let after = match uri.query() {
                None => None,
                Some(value)
                    if value.starts_with("after=") && !value[6..].contains(['&', '%', '+']) =>
                {
                    Some(&value[6..])
                }
                _ => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
            };
            return match api.events(&client.caller, path[3], after, 128) {
                Ok(page) => respond(
                    StatusCode::OK,
                    serde_json::to_value(page).unwrap_or(Value::Null),
                ),
                Err(super::replay::ReplayError::Source(Error::PermissionDenied)) => {
                    failure(StatusCode::NOT_FOUND, "not_found")
                }
                Err(super::replay::ReplayError::CursorExpired(expired)) => respond(
                    StatusCode::CONFLICT,
                    json!({"v":1,"kind":"cursor_expired","error":{
                        "v":1,"code":"cursor_expired","correlationId":uuid::Uuid::new_v4().simple().to_string(),
                        "retryable":false,"operationId":expired.operation_id
                    },"view":expired}),
                ),
                Err(super::replay::ReplayError::OutputTooLarge) => {
                    failure(StatusCode::PAYLOAD_TOO_LARGE, "output_too_large")
                }
                Err(_) => failure(StatusCode::BAD_REQUEST, "invalid_cursor"),
            };
        }
        return failure(StatusCode::NOT_FOUND, "not_found");
    }
    if method != Method::POST || !content_type || uri.query().is_some() {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let bytes = match tokio::time::timeout(
        Duration::from_secs(30),
        to_bytes(request.into_body(), super::request::MAX_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) => return failure(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"),
        Err(_) => return failure(StatusCode::REQUEST_TIMEOUT, "request_timeout"),
    };
    let command = match Request::parse(&bytes) {
        Ok(value) => value,
        Err(_) => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if path.len() == 3
        && path[1] == "v1"
        && path[2] == "operations"
        && matches!(command.command(), Command::Start { .. })
    {
        return start(&service, &client, command);
    }
    if path.len() != 5 || path[1] != "v1" || path[2] != "operations" {
        return failure(StatusCode::NOT_FOUND, "not_found");
    }
    let (operation, action) = match command.command() {
        Command::Continue { operation_id, .. } => (operation_id, "continue"),
        Command::Cancel { operation_id, .. } => (operation_id, "cancel"),
        Command::Decide { operation_id, .. } => (operation_id, "decisions"),
        Command::AnswerQuestion { operation_id, .. } => (operation_id, "answers"),
        Command::Attach { operation_id, .. } => (operation_id, "attach"),
        Command::Detach { operation_id, .. } => (operation_id, "detach"),
        _ => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    if path[3] != operation || path[4] != action {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    action_request(&service, &client, command).await
}

fn start(service: &Arc<Service>, client: &Arc<Client>, request: Request) -> Response {
    let mut api = match Integration::open(&service.database) {
        Ok(api) => api,
        Err(error) => return source(error),
    };
    if let Ok(mut drivers) = service.drivers.lock() {
        drivers.retain(|operation, driver| {
            !driver.task.as_ref().is_some_and(JoinHandle::is_finished)
                || api
                    .inspect(&client.caller, operation)
                    .ok()
                    .is_none_or(|view| {
                        view.controller_phase != super::facade::ControllerPhase::Detached
                    })
        });
    }
    let receipt = match api.start(&client.caller, &request) {
        Ok(receipt) => receipt,
        Err(Error::Busy) => return failure(StatusCode::TOO_MANY_REQUESTS, "admission_limit"),
        Err(error) => return source(error),
    };
    let view = match serde_json::to_value(&receipt.view) {
        Ok(value) => value,
        Err(_) => return failure(StatusCode::INTERNAL_SERVER_ERROR, "request_failed"),
    };
    let Some(controller) = receipt.controller else {
        return respond(StatusCode::ACCEPTED, json!({"v":1,"operation":view}));
    };
    let operation = controller.operation_id().to_owned();
    let control = controller.control();
    let profile = match api.catalog_profile(
        &client.caller,
        &receipt.view.workflow,
        &receipt.view.revision,
    ) {
        Ok(profile) => profile,
        Err(error) => {
            let _ = control.quarantine();
            return source(error);
        }
    };
    let observer: crate::engine::Observer = Arc::new(|_| Ok(()));
    let mut controller = Some(controller);
    let mut live: Option<LiveController> = if profile == "read_only_v1" {
        None
    } else {
        match controller
            .take()
            .ok_or(Error::Corrupt)
            .and_then(|controller| {
                controller.into_live(&client.caller, observer.clone(), service.worker.as_deref())
            }) {
            Ok(live) => Some(live),
            Err(error) => {
                let _ = control.quarantine();
                return source(error);
            }
        }
    };
    let (send, mut receive) = mpsc::channel::<Job>(8);
    let caller = client.caller.clone();
    let worker = service.worker.clone();
    let task = if let Some(mut live) = live.take() {
        tokio::spawn(async move {
            match live.drive_initial().await {
                Ok(outcome) if !outcome.status.terminal() => {}
                _ => return,
            }
            while let Some(job) = receive.recv().await {
                let result = if matches!(job.request.command(), Command::Cancel { .. }) {
                    live.finish_cancelled().await
                } else {
                    live.continue_operation(&caller, &job.request).await
                };
                // A refused control request is not driver loss. In particular
                // continue-before-decision must retain the same waiting owner.
                // Real execution uncertainty already revokes live authority.
                let refused = matches!(
                    &result,
                    Err(Error::AwaitingHuman | Error::Conflict | Error::Busy | Error::Transition)
                );
                if result.is_err() && !refused {
                    let _ = live.control().quarantine();
                }
                let terminal = result
                    .as_ref()
                    .is_ok_and(|outcome| outcome.status.terminal())
                    || !live
                        .control()
                        .authority
                        .live
                        .load(std::sync::atomic::Ordering::Acquire);
                let _ = job.reply.send(result.map(|_| ()));
                if terminal {
                    break;
                }
            }
        })
    } else {
        tokio::spawn(async move {
            if let Some(mut controller) = controller {
                let _ = controller.drive(observer, worker.as_deref()).await;
            }
        })
    };
    match service.drivers.lock() {
        Ok(mut drivers) => {
            drivers.insert(
                operation,
                Driver {
                    principal: client.caller.principal.clone(),
                    control,
                    commands: send,
                    task: Some(task),
                    retained: None,
                },
            );
        }
        Err(_) => {
            let _ = control.quarantine();
            task.abort();
            return failure(StatusCode::INTERNAL_SERVER_ERROR, "request_failed");
        }
    }
    respond(StatusCode::ACCEPTED, json!({"v":1,"operation":view}))
}

async fn action_request(
    service: &Arc<Service>,
    client: &Arc<Client>,
    request: Request,
) -> Response {
    let operation = match request.command() {
        Command::Continue { operation_id, .. }
        | Command::Cancel { operation_id, .. }
        | Command::Decide { operation_id, .. }
        | Command::AnswerQuestion { operation_id, .. }
        | Command::Attach { operation_id, .. }
        | Command::Detach { operation_id, .. } => operation_id.clone(),
        _ => return failure(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let api = match Integration::open(&service.database) {
        Ok(api) => api,
        Err(error) => return source(error),
    };
    if let Err(error) = api.inspect(&client.caller, &operation) {
        return if matches!(error, Error::PermissionDenied) {
            failure(StatusCode::NOT_FOUND, "not_found")
        } else {
            source(error)
        };
    }
    if matches!(
        request.command(),
        Command::Attach { .. } | Command::Detach { .. }
    ) {
        return failure(StatusCode::CONFLICT, "unsupported_capability");
    }
    let (control, commands) = {
        let drivers = match service.drivers.lock() {
            Ok(drivers) => drivers,
            Err(_) => return failure(StatusCode::INTERNAL_SERVER_ERROR, "request_failed"),
        };
        let Some(driver) = drivers
            .get(&operation)
            .filter(|d| d.principal == client.caller.principal)
        else {
            return failure(StatusCode::CONFLICT, "busy");
        };
        (driver.control.clone(), driver.commands.clone())
    };
    match request.command() {
        Command::Decide { .. } => match control.decide(&client.caller, &request) {
            Ok(result) => respond(
                StatusCode::OK,
                serde_json::to_value(result).unwrap_or(Value::Null),
            ),
            Err(error) => source(error),
        },
        Command::AnswerQuestion { .. } => match control.answer_question(&client.caller, &request) {
            Ok(result) => respond(
                StatusCode::OK,
                serde_json::to_value(result).unwrap_or(Value::Null),
            ),
            Err(error) => source(error),
        },
        Command::Cancel { .. } => match control.cancel(&client.caller, &request) {
            Ok(view) => {
                let (reply, _) = oneshot::channel();
                let _ = commands.try_send(Job { request, reply });
                respond(StatusCode::OK, json!({"v":1,"operation":view}))
            }
            Err(error) => source(error),
        },
        Command::Continue { .. } => {
            let (reply, done) = oneshot::channel();
            if commands.try_send(Job { request, reply }).is_err() {
                return failure(StatusCode::CONFLICT, "busy");
            }
            match tokio::time::timeout(Duration::from_secs(30), done).await {
                Ok(Ok(Ok(()))) => match snapshot(&api, &client.caller, &operation) {
                    Ok(value) => respond(StatusCode::OK, value),
                    Err(error) => source(error),
                },
                Ok(Ok(Err(error))) => source(error),
                Ok(Err(_)) => failure(StatusCode::CONFLICT, "busy"),
                Err(_) => failure(StatusCode::CONFLICT, "operation_pending"),
            }
        }
        _ => failure(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}
