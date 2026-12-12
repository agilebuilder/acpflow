//! Paired loopback HTTP carrier over the common integration authority.
mod credential;
pub(in crate::integration) mod driver;
#[cfg(target_os = "linux")]
mod native;
mod recovery;
use driver::Driver;

use super::{
    facade::{Caller, Integration},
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
use tokio::sync::{Semaphore, oneshot};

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
            #[cfg(target_os = "linux")]
            let plain_host = flags.remove("--plain-agent-host").map(PathBuf::from);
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
            #[cfg(target_os = "linux")]
            if let Some(declaration) = plain_host {
                if worker.is_some() {
                    return Err(Error::Configuration);
                }
                return serve_with_plain_host(database, listener, declaration).await;
            }
            serve(database, worker, listener).await
        }
        _ => Err(Error::Configuration),
    }
}

struct Client {
    caller: Arc<Caller>,
    #[cfg(target_os = "linux")]
    native: Option<Arc<super::plain_local::LinuxPlainSession>>,
}
struct Job {
    caller: Arc<Caller>,
    request: Request,
    reply: oneshot::Sender<Result<()>>,
}
struct Service {
    database: PathBuf,
    worker: Option<PathBuf>,
    authority: String,
    clients: Mutex<BTreeMap<String, Arc<Client>>>,
    drivers: Mutex<BTreeMap<String, Arc<Driver>>>,
    connections: Mutex<BTreeMap<SocketAddr, Weak<Semaphore>>>,
    #[cfg(target_os = "linux")]
    native: Option<native::Configuration>,
    #[cfg(target_os = "linux")]
    native_drivers: Mutex<BTreeMap<String, Arc<native::Driver>>>,
    #[cfg(target_os = "linux")]
    admission: Mutex<bool>,
    #[cfg(target_os = "linux")]
    closing: std::sync::atomic::AtomicBool,
    #[cfg(target_os = "linux")]
    close_notice: tokio::sync::Notify,
    #[cfg(target_os = "linux")]
    close_deadline: Mutex<Option<tokio::time::Instant>>,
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
        let caller = Arc::new(api.authenticate(&principal, &token)?);
        #[cfg(target_os = "linux")]
        let native = self
            .native
            .as_ref()
            .map(|config| config.session(api, caller.clone()))
            .transpose()?;
        let client = Arc::new(Client {
            caller,
            #[cfg(target_os = "linux")]
            native,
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
    fn quarantine_principal(&self, principal: Option<&str>) -> Vec<Arc<Driver>> {
        let owned = self
            .drivers
            .lock()
            .map(|drivers| {
                drivers
                    .values()
                    .filter(|driver| principal.is_none_or(|p| driver.caller.principal == p))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for driver in &owned {
            driver.request_stop();
        }
        owned
    }
    async fn stop_principal(&self, principal: Option<&str>) {
        let owned = self.quarantine_principal(principal);
        #[cfg(target_os = "linux")]
        if self.native.is_some() {
            self.fence_native(principal, principal.is_none());
            self.join_native(principal, owned).await;
            return;
        }
        // This timeout discards only waiters. Entries own their transition,
        // JoinHandles, Engines and unknown attempts independently of this future.
        let _ = tokio::time::timeout(
            Duration::from_secs(30),
            futures_util::future::join_all(owned.iter().map(|driver| driver.wait_stopped())),
        )
        .await;
    }
    async fn revocations(&self) {
        loop {
            #[cfg(target_os = "linux")]
            if self.native.is_some() && self.closing.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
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
            #[cfg(target_os = "linux")]
            for principal in &invalid {
                self.fence_native(Some(principal), false);
                let _ = self.quarantine_principal(Some(principal));
            }
            for principal in invalid {
                self.stop_principal(Some(&principal)).await;
            }
        }
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        self.fence_native(None, true);
        let _ = self.quarantine_principal(None);
    }
}

#[cfg(target_os = "linux")]
impl Service {
    fn fence_native(&self, principal: Option<&str>, shutdown: bool) {
        // Same gate as synchronous durable Start; fence every original session,
        // including failed-Start prefixes without a Driver map entry.
        let mut admission = self.admission.lock().unwrap_or_else(|p| p.into_inner());
        if shutdown {
            *admission = false;
            self.close_deadline
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(30));
            self.closing
                .store(true, std::sync::atomic::Ordering::Release);
            self.close_notice.notify_one();
        }
        {
            let clients = self.clients.lock().unwrap_or_else(|p| p.into_inner());
            for client in clients
                .values()
                .filter(|c| principal.is_none_or(|p| c.caller.principal == p))
            {
                if let Some(session) = &client.native {
                    session.fence();
                }
            }
        }
    }
    fn native_group(
        &self,
        principal: Option<&str>,
        remaining: bool,
        legacy: Vec<Arc<Driver>>,
    ) -> NativeGroup {
        let selected = |id: &str| principal.is_none_or(|p| id == p) != remaining;
        // These locks protect service custody, not an authorization proof. A
        // poisoned registry still needs its actual remaining entries fenced.
        let sessions = self
            .clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|c| selected(&c.caller.principal))
            .filter_map(|c| c.native.clone())
            .collect();
        let drivers = self
            .native_drivers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|d| selected(&d.caller.principal))
            .cloned()
            .collect();
        NativeGroup {
            sessions,
            drivers,
            legacy,
        }
    }
    async fn join_native(&self, principal: Option<&str>, legacy: Vec<Arc<Driver>>) {
        let group = self.native_group(principal, false, legacy);
        let cleanup = group.close();
        tokio::pin!(cleanup);
        let deadline = self
            .close_deadline
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(30));
        let completed = tokio::select! {
            result=tokio::time::timeout_at(deadline, &mut cleanup)=>match result {
            Ok(true) => return,
            Ok(false) => Some(false),
            Err(_) => None,
            },
            ()=self.native_shutdown(), if principal.is_some()=>None,
        };
        // Escalation closes ALL admissions and synchronously fences ALL actual
        // keepers. Poll the previously unselected set as well, including Prefix
        // sessions with no Driver. Never restart the selected cleanup or clock.
        self.fence_native(None, true);
        let legacy = self
            .quarantine_principal(None)
            .into_iter()
            .filter(|driver| principal.is_some_and(|p| driver.caller.principal != p))
            .collect();
        let remaining = self.native_group(principal, true, legacy);
        let original = async {
            match completed {
                Some(done) => done,
                None => cleanup.await,
            }
        };
        let both = async { tokio::join!(original, remaining.close()) };
        tokio::pin!(both);
        // The remaining set joins the SAME original clock, never another30s.
        let (closed, rest) = match tokio::time::timeout_at(deadline, &mut both).await {
            Ok(done) => done,
            Err(_) => both.await,
        };
        if closed && rest {
            return;
        }
        // A completed error remains latched. Keep this SAME service/process
        // cleanup-only rather than inventing closure or retrying original work.
        std::future::pending::<()>().await;
    }
    async fn native_shutdown(&self) {
        if !self.closing.load(std::sync::atomic::Ordering::Acquire) {
            self.close_notice.notified().await;
        }
    }
}

#[cfg(target_os = "linux")]
struct NativeGroup {
    sessions: Vec<Arc<super::plain_local::LinuxPlainSession>>,
    drivers: Vec<Arc<native::Driver>>,
    legacy: Vec<Arc<Driver>>,
}
#[cfg(target_os = "linux")]
impl NativeGroup {
    async fn close(&self) -> bool {
        let (closed, joined, _) = tokio::join!(
            futures_util::future::join_all(self.sessions.iter().map(|session| session.close_acp())),
            futures_util::future::join_all(self.drivers.iter().map(|driver| driver.join())),
            futures_util::future::join_all(self.legacy.iter().map(|driver| driver.wait_stopped())),
        );
        closed.into_iter().all(|r| r.is_ok())
            && joined.into_iter().all(|r| r.is_ok())
            && self.legacy.iter().all(|driver| driver.released())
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
        #[cfg(target_os = "linux")]
        native: None,
        #[cfg(target_os = "linux")]
        native_drivers: Mutex::default(),
        #[cfg(target_os = "linux")]
        admission: Mutex::new(true),
        #[cfg(target_os = "linux")]
        closing: std::sync::atomic::AtomicBool::new(false),
        #[cfg(target_os = "linux")]
        close_notice: tokio::sync::Notify::new(),
        #[cfg(target_os = "linux")]
        close_deadline: Mutex::new(None),
    });
    serve_until(service, listener, shutdown_signal()).await
}

/// Explicit operator deployment; paired credentials never select this host.
#[cfg(target_os = "linux")]
pub async fn serve_with_plain_host(
    database: PathBuf,
    listener: tokio::net::TcpListener,
    declaration: PathBuf,
) -> Result<()> {
    let address = listener.local_addr().map_err(|_| Error::Configuration)?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(Error::Configuration);
    }
    let native = native::Configuration::read(&database, declaration)?;
    let service = Arc::new(Service {
        database,
        worker: None,
        authority: address.to_string(),
        clients: Mutex::default(),
        drivers: Mutex::default(),
        connections: Mutex::default(),
        native: Some(native),
        native_drivers: Mutex::default(),
        admission: Mutex::new(true),
        closing: std::sync::atomic::AtomicBool::new(false),
        close_notice: tokio::sync::Notify::new(),
        close_deadline: Mutex::new(None),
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
    .with_graceful_shutdown({
        let service = service.clone();
        async move {
            shutdown.await;
            #[cfg(target_os = "linux")]
            service.fence_native(None, true);
            let _ = service.quarantine_principal(None);
        }
    });
    let server = std::future::IntoFuture::into_future(server);
    let monitor = service.revocations();
    tokio::pin!(server, monitor);
    let (result, monitor_done) = tokio::select! {
        result=&mut server=>(result.map_err(|_| Error::Storage), false),
        ()=&mut monitor=>{
            #[cfg(target_os = "linux")]
            if service.native.is_some() && service.closing.load(std::sync::atomic::Ordering::Acquire) {
                (server.await.map_err(|_| Error::Storage), true)
            } else { (Err(Error::Storage), true) }
            #[cfg(not(target_os = "linux"))]
            { (Err(Error::Storage), true) }
        },
    };
    #[cfg(target_os = "linux")]
    if service.native.is_some() {
        service.fence_native(None, true);
        let _ = service.quarantine_principal(None);
        // Never discard a revocation's in-flight original cleanup when the
        // server finishes first. It admits the remaining global set on notice.
        if !monitor_done {
            monitor.await;
        }
    }
    let _ = monitor_done;
    service.stop_principal(None).await;
    result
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
fn snapshot_for(
    service: &Service,
    api: &Integration,
    caller: &Caller,
    operation: &str,
) -> Result<Value> {
    #[cfg(target_os = "linux")]
    if service.native.is_some() {
        return native::read(api, caller, operation, |visible| {
            let mut value = snapshot(api, caller, operation)?;
            if !visible {
                value["output"] = Value::Null;
            }
            Ok(value)
        });
    }
    let _ = service;
    snapshot(api, caller, operation)
}
fn events_for(
    service: &Service,
    api: &Integration,
    caller: &Caller,
    operation: &str,
    after: Option<&str>,
) -> std::result::Result<super::replay::ReplayPage, super::replay::ReplayError> {
    #[cfg(target_os = "linux")]
    if service.native.is_some() {
        return native::read(api, caller, operation, |visible| {
            let barrier = if visible {
                None
            } else {
                super::acp_native::barrier(api, caller, operation)?
            };
            let view = api.inspect(caller, operation)?;
            let floor = match api.retained_floor(caller, operation, &view.flow_id) {
                Ok(floor) => floor,
                Err(super::conversation::ConversationError::HistoryUnavailable) => {
                    return Ok(Err(super::replay::ReplayError::HistoryUnavailable));
                }
                Err(super::conversation::ConversationError::OutputTooLarge) => {
                    return Ok(Err(super::replay::ReplayError::OutputTooLarge));
                }
                Err(super::conversation::ConversationError::Source(error)) => return Err(error),
            };
            Ok(api.events_released(caller, operation, after, 128, (barrier, floor, visible)))
        })
        .map_err(super::replay::ReplayError::Source)?;
    }
    let _ = service;
    api.events(caller, operation, after, 128)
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
            return match snapshot_for(&service, &api, &client.caller, path[3]) {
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
            return match events_for(&service, &api, &client.caller, path[3], after) {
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
    #[cfg(target_os = "linux")]
    let _admission = match service.admission.lock() {
        Ok(gate) if *gate => gate,
        _ => return source(Error::Busy),
    };
    #[cfg(target_os = "linux")]
    if service
        .native
        .as_ref()
        .is_some_and(|config| config.selects(&request))
    {
        return native::start(service, client, &request);
    }
    let mut api = match Integration::open(&service.database) {
        Ok(api) => api,
        Err(error) => return source(error),
    };
    if let Ok(mut drivers) = service.drivers.lock() {
        drivers.retain(|_, driver| !driver.released());
    }
    let receipt = match api.start(&client.caller, &request) {
        Ok(receipt) => receipt,
        Err(Error::Busy) => return failure(StatusCode::TOO_MANY_REQUESTS, "admission_limit"),
        Err(error) => return source(error),
    };
    let Some(controller) = receipt.controller else {
        return match serde_json::to_value(&receipt.view) {
            Ok(view) => respond(StatusCode::ACCEPTED, json!({"v":1,"operation":view})),
            Err(_) => failure(StatusCode::INTERNAL_SERVER_ERROR, "request_failed"),
        };
    };
    let operation = controller.operation_id().to_owned();
    let driver = match Driver::register(controller, client.caller.clone()) {
        Ok(driver) => driver,
        Err(error) => return source(error),
    };
    match service.drivers.lock() {
        Ok(mut drivers) => {
            drivers.insert(operation, driver.clone());
        }
        Err(_) => {
            driver.request_stop();
            return failure(StatusCode::INTERNAL_SERVER_ERROR, "request_failed");
        }
    }
    let view = match serde_json::to_value(&receipt.view) {
        Ok(view) => view,
        Err(_) => {
            driver.request_stop();
            return failure(StatusCode::INTERNAL_SERVER_ERROR, "request_failed");
        }
    };
    let profile = match api.catalog_profile(
        &client.caller,
        &receipt.view.workflow,
        &receipt.view.revision,
    ) {
        Ok(profile) => profile,
        Err(error) => {
            driver.request_stop();
            return source(error);
        }
    };
    if let Err(error) = driver.launch(&profile, Arc::new(|_| Ok(())), service.worker.as_deref()) {
        driver.request_stop();
        return source(error);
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
    #[cfg(target_os = "linux")]
    if service.native.is_some() {
        match super::mcp_observation::marked(&api, &client.caller, &operation) {
            Ok(true) => return native::action(service, client, api, &operation, request).await,
            Ok(false) => {}
            Err(error) => return source(error),
        }
    }
    if matches!(
        request.command(),
        Command::Attach { .. } | Command::Detach { .. }
    ) {
        // Bound lock/admission waits as well as completion. Dropping this
        // waiter cannot drop the separately registered accepted responsibility.
        return match tokio::time::timeout(
            Duration::from_secs(30),
            recovery::request(service, client, api, &operation, &request),
        )
        .await
        {
            Ok(response) => response,
            Err(_) => failure(StatusCode::CONFLICT, "operation_pending"),
        };
    }
    let (control, commands) = {
        let drivers = match service.drivers.lock() {
            Ok(drivers) => drivers,
            Err(_) => return failure(StatusCode::INTERNAL_SERVER_ERROR, "request_failed"),
        };
        let Some(driver) = drivers
            .get(&operation)
            .filter(|d| d.caller.principal == client.caller.principal)
        else {
            return failure(StatusCode::CONFLICT, "busy");
        };
        // Cancel performs its own authenticated durable admission below; keep
        // its existing idempotent terminal acknowledgement before live checks.
        if matches!(request.command(), Command::Continue { .. })
            && let Err(error) = driver.admit_request(&client.caller, &request)
        {
            return source(error);
        }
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
                let _ = commands.try_send(Job {
                    caller: client.caller.clone(),
                    request,
                    reply,
                });
                respond(StatusCode::OK, json!({"v":1,"operation":view}))
            }
            Err(error) => source(error),
        },
        Command::Continue { .. } => {
            let (reply, done) = oneshot::channel();
            if commands
                .try_send(Job {
                    caller: client.caller.clone(),
                    request,
                    reply,
                })
                .is_err()
            {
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
