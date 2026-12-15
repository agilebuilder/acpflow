//! ACP v1 adapter for protected read-only and negotiated business-approval profiles.
//! Transport messages select data, never credentials, commands or workspaces.
use super::{
    control::Control,
    conversation::{Conversation, ConversationError, ConversationLoad},
    facade::{Caller, Integration},
    live::LiveController,
    profile::LaunchProfile,
    request::{Command, Request},
    wire::{Disconnect, EventSink, MAX_BYTES, Wire},
};
use agent_client_protocol::{Agent, Error, UntypedMessage, schema::ProtocolVersion, v1::schema::*};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Notify, mpsc, oneshot, watch},
    task::JoinHandle,
};

#[cfg(all(test, windows, feature = "test-hooks"))]
#[path = "acp_retained_owner_independent.rs"]
mod acp_retained_owner_independent;

const META: &str = "acpflow/integration";
const TURN_WAIT: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 64;
fn error(code: i32) -> Error {
    Error::new(code, "request_failed")
}
fn unavailable<T>(_: T) -> Error {
    error(-32015)
}
fn start_error(cause: crate::Error) -> Error {
    error(match cause {
        crate::Error::Conflict => -32016,
        crate::Error::Busy => -32010,
        crate::Error::PermissionDenied => -32014,
        crate::Error::InputSchema => -32602,
        crate::Error::IntegrationOutputTooLarge => -32013,
        crate::Error::AwaitingHuman => -32017,
        _ => -32015,
    })
}

#[derive(Clone)]
struct Completion {
    snapshot: Value,
    error: Option<i32>,
    pending_native: bool,
}
struct ContinueJob {
    request: Request,
    reply: oneshot::Sender<Completion>,
}
#[derive(Default)]
struct Slot {
    operation: Option<String>,
    active: bool,
    control: Option<Control>,
    done: Option<watch::Receiver<Option<Completion>>>,
    driver: Option<JoinHandle<()>>,
    commands: Option<mpsc::Sender<ContinueJob>>,
    cancel: Option<Arc<Notify>>,
    #[cfg(windows)]
    native_owners: Vec<Arc<super::marked_owner::Owner>>,
    #[cfg(target_os = "linux")]
    linux_controllers: Vec<Arc<super::plain_local::LinuxPlainController>>,
}
#[derive(Default)]
struct PublicationWake {
    signal: Notify,
    pending: AtomicBool,
}
impl PublicationWake {
    fn notify_one(&self) {
        self.pending.store(true, Ordering::Release);
        self.signal.notify_one();
    }

    // Called only under the delivery lock. A background task can consume a
    // permit and then queue behind the prompt. Do not re-render an oversized
    // bundle for that stale permit while the prompt waits to authorize its
    // error reply. Never clear a notification that arrived during the read.
    fn project<T>(
        &self,
        current: bool,
        read: impl FnOnce() -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        let pending = self.pending.swap(false, Ordering::AcqRel);
        if !current && !pending {
            return Ok(None);
        }
        let result = read();
        if current && pending && !matches!(&result, Err(e) if i32::from(e.code) == -32013) {
            self.pending.store(true, Ordering::Release);
        }
        result.map(Some)
    }
}
#[cfg(test)]
mod publication_wake_tests {
    use super::*;

    #[tokio::test]
    async fn queued_wake_is_covered_only_by_an_oversized_projection() {
        let wake = PublicationWake::default();
        wake.notify_one();
        wake.signal.notified().await;
        assert!(wake.project::<()>(true, || Err(error(-32013))).is_err());
        assert_eq!(wake.project(false, || Ok(1)).unwrap(), None);
        assert_eq!(wake.project(true, || Ok(2)).unwrap(), Some(2));

        for result in [Ok(()), Err(error(-32018)), Err(error(-32014))] {
            wake.notify_one();
            wake.signal.notified().await;
            let _ = wake.project(true, || result);
            assert_eq!(wake.project(false, || Ok(3)).unwrap(), Some(3));
        }
    }

    #[test]
    fn later_change_survives_an_oversized_projection() {
        let wake = PublicationWake::default();
        wake.notify_one();
        let result = wake.project::<()>(true, || {
            wake.notify_one();
            Err(error(-32013))
        });
        assert!(result.is_err());
        assert_eq!(wake.project(false, || Ok(1)).unwrap(), Some(1));
        wake.notify_one();
        assert_eq!(wake.project(false, || Ok(2)).unwrap(), Some(2));
    }
}

struct Session {
    caller: Arc<Caller>,
    native: bool,
    #[cfg(target_os = "linux")]
    linux: Option<Arc<super::plain_local::LinuxPlainSession>>,
    conversation: Conversation,
    api: Mutex<Integration>,
    slot: Mutex<Slot>,
    prompt: AtomicBool,
    delivery: tokio::sync::Mutex<i64>,
    changed: Arc<PublicationWake>,
    publisher: Mutex<Option<JoinHandle<()>>>,
}
impl Session {
    fn new(
        api: Integration,
        caller: Caller,
        conversation: Conversation,
        native: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            api: Mutex::new(api),
            caller: Arc::new(caller),
            native,
            #[cfg(target_os = "linux")]
            linux: None,
            conversation,
            slot: Mutex::default(),
            prompt: AtomicBool::new(false),
            delivery: tokio::sync::Mutex::new(0),
            changed: Arc::new(PublicationWake::default()),
            publisher: Mutex::default(),
        })
    }
    #[cfg(target_os = "linux")]
    fn new_linux(
        api: Integration,
        caller: Arc<Caller>,
        conversation: Conversation,
        linux: Arc<super::plain_local::LinuxPlainSession>,
    ) -> Arc<Self> {
        Arc::new(Self {
            api: Mutex::new(api),
            caller,
            native: true,
            linux: Some(linux),
            conversation,
            slot: Mutex::default(),
            prompt: AtomicBool::new(false),
            delivery: tokio::sync::Mutex::new(0),
            changed: Arc::new(PublicationWake::default()),
            publisher: Mutex::default(),
        })
    }
    /// Refresh actual Caller, Conversation membership and operation scopes
    /// immediately before enqueueing data after an async wait. This is only
    /// authorization; it never supplies a native release/cleanup receipt.
    fn authorize_publication(&self, operation: Option<&str>) -> Result<(), Error> {
        let api = self.api.lock().map_err(unavailable)?;
        api.authorize_conversation_publication(&self.caller, &self.conversation, operation)
            .map_err(start_error)
    }
    fn authorize_view(&self, view: &Value) -> Result<(), Error> {
        self.authorize_publication(
            view.pointer("/snapshot/operation/operationId")
                .and_then(Value::as_str),
        )
    }
    fn read_native<T>(
        &self,
        api: &Integration,
        ids: &[String],
        context: Option<&Conversation>,
        read: impl FnOnce(&std::collections::BTreeSet<String>) -> crate::Result<T>,
    ) -> crate::Result<T> {
        #[cfg(target_os = "linux")]
        if self.linux.is_some() {
            return super::acp_native::read_linux_plain(api, &self.caller, ids, context, read);
        }
        super::acp_native::read(api, &self.caller, ids, context, read)
    }
}
#[derive(Default)]
struct LinuxHost {
    #[cfg(target_os = "linux")]
    declaration: Option<std::path::PathBuf>,
}
#[cfg(target_os = "linux")]
impl LinuxHost {
    fn configured(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.declaration.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}
struct Adapter {
    profile: Arc<LaunchProfile>,
    plain_host: Option<Arc<super::plain_host_file::PlainHostFile>>,
    plain_code_host: Option<Arc<super::plain_code_host_file::PlainCodeHostFile>>,
    #[cfg(target_os = "linux")]
    linux_host: LinuxHost,
    ready: AtomicBool,
    approval: AtomicBool,
    permission: AtomicBool,
    question: AtomicBool,
    host_slots: Arc<tokio::sync::Semaphore>,
    sessions: Mutex<BTreeMap<String, Arc<Session>>>,
    sink: EventSink,
    open: Mutex<bool>,
}
impl Adapter {
    fn linux_configured(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.linux_host.configured()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
    fn connect_session(&self) -> Result<Arc<Session>, Error> {
        #[cfg(target_os = "linux")]
        if let Some(declaration) = &self.linux_host.declaration {
            let linux = Arc::new(
                super::profile::LinuxPlainLaunchProfile::connect_acp(&self.profile, declaration)
                    .map_err(|_| error(-32014))?,
            );
            let (api, caller) = linux.acp_context().map_err(|_| error(-32014))?;
            let conversation = api.new_conversation(&caller).map_err(start_error)?;
            return Ok(Session::new_linux(api, caller, conversation, linux));
        }
        let (api, caller) = if let Some(host) = &self.plain_host {
            self.profile
                .connect_with_plain_host(host)
                .map_err(|_| error(-32014))?
        } else if let Some(host) = &self.plain_code_host {
            self.profile
                .connect_with_plain_code_host(host)
                .map_err(|_| error(-32014))?
        } else {
            self.profile.connect().map_err(|_| error(-32014))?
        };
        let conversation = api.new_conversation(&caller).map_err(start_error)?;
        Ok(Session::new(
            api,
            caller,
            conversation,
            self.native_configured(),
        ))
    }
    fn native_configured(&self) -> bool {
        self.plain_host.is_some() || self.plain_code_host.is_some() || self.linux_configured()
    }
    fn session(&self, id: &SessionId) -> Result<Arc<Session>, Error> {
        if !self.ready.load(Ordering::Acquire) {
            return Err(error(-32011));
        }
        self.sessions
            .lock()
            .map_err(unavailable)?
            .get(&id.to_string())
            .cloned()
            .ok_or(error(-32014))
    }
    fn cancel(&self, notice: CancelNotification) -> Result<(), Disconnect> {
        let session = self
            .session(&notice.session_id)
            .map_err(|_| Disconnect::CancelRejected)?;
        let slot = session
            .slot
            .lock()
            .map_err(|_| Disconnect::CancelRejected)?;
        // A cancel without owned work is an idempotent no-op, never attach.
        if let (Some(control), Some(op)) = (&slot.control, &slot.operation) {
            let view = session
                .api
                .lock()
                .map_err(|_| Disconnect::CancelRejected)?
                .inspect(&session.caller, op)
                .map_err(|_| Disconnect::CancelRejected)?;
            let request = Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"cancel","operationId":op,"controllerEpoch":view.controller_epoch})).map_err(|_|Disconnect::CancelRejected)?)
                .map_err(|_|Disconnect::CancelRejected)?;
            control
                .cancel(&session.caller, &request)
                .map_err(|_| Disconnect::CancelRejected)?;
            if let Some(cancel) = &slot.cancel {
                cancel.notify_one();
            }
        }
        Ok(())
    }
    fn quarantine(&self) -> Vec<Control> {
        // Serialize revocation with every admission, including requests already
        // queued inside the SDK when the transport closes.
        *self.open.lock().unwrap_or_else(|p| p.into_inner()) = false;
        let sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        #[cfg(target_os = "linux")]
        for session in sessions.values() {
            if let Some(linux) = &session.linux {
                linux.fence();
            }
        }
        #[cfg(windows)]
        for session in sessions.values().filter(|session| session.native) {
            for owner in super::marked_owner::incurred(&session.caller) {
                owner.request_stop();
            }
        }
        let controls: Vec<_> = sessions
            .values()
            .filter(|session| !session.native)
            .filter_map(|s| {
                s.slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .control
                    .clone()
            })
            .collect();
        for control in &controls {
            let _ = control.quarantine();
        }
        controls
    }
    fn abort_drivers(&self) -> Vec<JoinHandle<()>> {
        let sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let mut drivers: Vec<_> = sessions
            .values()
            .filter_map(|s| {
                s.slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .driver
                    .take()
            })
            .collect();
        for session in sessions.values() {
            if let Some(publisher) = session
                .publisher
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                drivers.push(publisher);
            }
        }
        for driver in &drivers {
            driver.abort();
        }
        drivers
    }
}
struct Owner(Arc<Adapter>);
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.quarantine();
        self.0.abort_drivers();
    }
}
struct SdkOwner(tokio::task::AbortHandle);
impl Drop for SdkOwner {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct PromptGuard(Arc<Session>);
impl Drop for PromptGuard {
    fn drop(&mut self) {
        self.0.prompt.store(false, Ordering::Release);
    }
}

/// Serve one controller-bearing connection. Every exit revokes owned callbacks
/// before stopping drivers. This does not enable active detach or recovery.
pub async fn serve<R, W>(profile: LaunchProfile, input: R, output: W) -> Disconnect
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_inner(profile, None, None, LinuxHost::default(), input, output).await
}

/// Whole protected native carrier. Configuration cannot come from wire input.
/// Keeps the capable connector private and preserves the old serve operation.
pub async fn serve_with_plain_host<R, W>(
    profile: &std::path::Path,
    host: &std::path::Path,
    input: R,
    output: W,
) -> crate::Result<Disconnect>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    #[cfg(target_os = "linux")]
    {
        let (profile, declaration) =
            super::profile::LinuxPlainLaunchProfile::open(profile, host)?.into_acp();
        if profile.worker().is_some() {
            return Err(crate::Error::PermissionDenied);
        }
        Ok(serve_inner(
            profile,
            None,
            None,
            LinuxHost {
                declaration: Some(declaration),
            },
            input,
            output,
        )
        .await)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (profile, host) = LaunchProfile::open_with_plain_host(profile, host)?;
        if profile.worker().is_some() {
            return Err(crate::Error::PermissionDenied);
        }
        Ok(serve_inner(
            profile,
            Some(Arc::new(host)),
            None,
            LinuxHost::default(),
            input,
            output,
        )
        .await)
    }
}
/// Whole explicitly configured Agent-to-Code carrier; never selected over RPC.
pub async fn serve_with_plain_code_host<R, W>(
    profile: &std::path::Path,
    host: &std::path::Path,
    input: R,
    output: W,
) -> crate::Result<Disconnect>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (profile, host) = LaunchProfile::open_with_plain_code_host(profile, host)?;
    Ok(serve_inner(
        profile,
        None,
        Some(Arc::new(host)),
        LinuxHost::default(),
        input,
        output,
    )
    .await)
}
async fn serve_inner<R, W>(
    profile: LaunchProfile,
    plain_host: Option<Arc<super::plain_host_file::PlainHostFile>>,
    plain_code_host: Option<Arc<super::plain_code_host_file::PlainCodeHostFile>>,
    linux_host: LinuxHost,
    input: R,
    output: W,
) -> Disconnect
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (channel, sink, wire) = Wire::with_questions();
    #[cfg(not(target_os = "linux"))]
    let _ = linux_host;
    let adapter = Arc::new(Adapter {
        profile: Arc::new(profile),
        plain_host,
        plain_code_host,
        #[cfg(target_os = "linux")]
        linux_host,
        ready: AtomicBool::new(false),
        approval: AtomicBool::new(false),
        permission: AtomicBool::new(false),
        question: AtomicBool::new(false),
        host_slots: Arc::new(tokio::sync::Semaphore::new(32)),
        sessions: Mutex::new(BTreeMap::new()),
        sink,
        open: Mutex::new(true),
    });
    let _owner = Owner(adapter.clone());
    let initialize = adapter.clone();
    let new_session = adapter.clone();
    let load_session = adapter.clone();
    let prompt = adapter.clone();
    let cancel = adapter.clone();
    let extension = adapter.clone();
    let sdk = tokio::spawn(async move {
        Agent.v1()
        .on_receive_request(async move |request:InitializeRequest,responder,_cx| {
            let open = initialize.open.lock().map_err(unavailable)?;
            if !*open {return Err(error(-32015));}
            if initialize.ready.swap(true,Ordering::AcqRel) {return Err(error(-32600));}
            let supports=request.meta.as_ref().and_then(|meta|meta.get(META)).is_some_and(|meta|meta["v"]==1 && meta["workflowApproval"]==true && meta["explicitContinue"]==true);
            initialize.approval.store(supports,Ordering::Release);
            let permissions = supports && request.meta.as_ref().and_then(|m|m.get(META)).is_some_and(|m|m["toolPermissions"]==true);
            initialize.permission.store(permissions,Ordering::Release);
            let forms = serde_json::to_value(&request.client_capabilities).map_err(unavailable)?;
            let questions = permissions && forms.pointer("/elicitation/form").is_some_and(Value::is_object)
                && request.meta.as_ref().and_then(|m|m.get(META)).is_some_and(|m|m["interactions"]==true);
            initialize.question.store(questions,Ordering::Release);
            let mut response = InitializeResponse::new(ProtocolVersion::V1);
            response.agent_capabilities.load_session = !initialize.native_configured();
            response.meta = Some(serde_json::from_value(json!({META:{"v":1,"profile":"workflow_catalog_v1","catalog":initialize.profile.catalog(),"load":(!initialize.native_configured()),"conversationVersion":1,"interactions":questions,"activeRecovery":false,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true,"eventReplay":true,"projectionVersion":1}})).map_err(unavailable)?);
            responder.respond(response)
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async move |request:NewSessionRequest,responder,_cx| {
            let open = new_session.open.lock().map_err(unavailable)?;
            if !*open {return Err(error(-32015));}
            if !new_session.ready.load(Ordering::Acquire) {return Err(error(-32011));}
            if !request.mcp_servers.is_empty() {return Err(error(-32012));}
            let mut sessions = new_session.sessions.lock().map_err(unavailable)?;
            if sessions.len() >= MAX_SESSIONS {return Err(error(-32010));}
            let session=new_session.connect_session()?;
            let id=session.conversation.id().to_owned();
            start_publisher(&session,new_session.sink.clone())?;
            sessions.insert(id.clone(),session);
            // request.cwd deliberately grants no filesystem authority.
            responder.respond(NewSessionResponse::new(id))
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async move |request:LoadSessionRequest,responder,cx| {
            let adapter=load_session.clone();
            cx.spawn(async move {responder.respond_with_result(load(adapter,request).await)})?;
            Ok(())
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async move |request:PromptRequest,responder,cx| {
            // Keep the SDK incoming actor available for other requests. The
            // bounded wire ledger still caps all waiting responders at32.
            let prompt = prompt.clone();
            let connection=cx.clone();
            cx.spawn(async move {
                responder.respond_with_result(turn(prompt,request,connection).await)
            })?;
            Ok(())
        },agent_client_protocol::on_receive_request!())
        .on_receive_request(async move |request:ClientRequest,responder,_cx| {
            let ClientRequest::ExtMethodRequest(request)=request else {return Err(error(-32601));};
            let value=if request.method.as_ref()=="_acpflow/events" {
                read_events(&extension,request).await?
            } else {extension_request(&extension,request)?};
            responder.respond(value)
        },agent_client_protocol::on_receive_request!())
        .connect_to(channel).await
    });
    let _sdk_owner = SdkOwner(sdk.abort_handle());
    let reason = wire
        .run(input, output, move |notice| cancel.cancel(notice))
        .await;
    let controls = adapter.quarantine();
    #[cfg(windows)]
    let native_owners: Vec<_> = adapter
        .sessions
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .filter(|session| session.native)
        .flat_map(|session| super::marked_owner::incurred(&session.caller))
        .collect();
    #[cfg(target_os = "linux")]
    let linux_sessions: Vec<_> = adapter
        .sessions
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .values()
        .filter_map(|session| session.linux.clone())
        .collect();
    // Capture strong ownership before aborting LiveController/Engine callers.
    let engines: Vec<_> = controls
        .iter()
        .filter_map(|control| {
            control
                .quarantined_engine()
                .ok()
                .map(|engine| (control, engine))
        })
        .collect();
    for driver in adapter.abort_drivers() {
        let _ = driver.await;
    }
    // Bounded local join only; retained quiescing state is not native proof.
    // Poll every retained Engine so one blocked join cannot prevent another
    // session's stop gate or Runtime shutdown from being initiated.
    let closed = tokio::time::timeout(Duration::from_secs(30), async {
        let legacy = futures_util::future::join_all(
            engines
                .iter()
                .map(|(control, engine)| control.stop_retained_runtime(engine.clone())),
        );
        #[cfg(windows)]
        {
            let native = futures_util::future::join_all(
                native_owners.iter().map(|owner| owner.close_once()),
            );
            let _ = tokio::join!(legacy, native);
            true
        }
        #[cfg(target_os = "linux")]
        {
            let native = futures_util::future::join_all(
                linux_sessions.iter().map(|session| session.close_acp()),
            );
            let (_, native) = tokio::join!(legacy, native);
            native.into_iter().all(|result| result.is_ok())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = legacy.await;
            true
        }
    })
    .await;
    #[cfg(target_os = "linux")]
    if !linux_sessions.is_empty() && !matches!(closed, Ok(true)) {
        // Keep the original Session/Prefix/Controller and process in cleanup-
        // only custody. A local timer cannot confirm or kill its last keeper.
        std::future::pending::<()>().await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = closed;
    sdk.abort();
    let _ = sdk.await;
    reason
}

fn conversation_error(cause: ConversationError) -> Error {
    match cause {
        ConversationError::HistoryUnavailable => error(-32018),
        ConversationError::OutputTooLarge => error(-32013),
        ConversationError::Source(cause) => start_error(cause),
    }
}
fn start_publisher(session: &Arc<Session>, sink: EventSink) -> Result<(), Error> {
    let weak = Arc::downgrade(session);
    let changed = session.changed.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {_ = sink.closed()=>return, _ = changed.signal.notified()=>{}}
            let Some(session) = weak.upgrade() else {
                return;
            };
            if let Err(cause) = deliver(&session, &sink, false).await {
                // Rendering limits are reported by the owning prompt; do not
                // turn them into EOF before its fixed classification can flush.
                match i32::from(cause.code) {
                    // Wait for an actual new notification. In particular, a
                    // retained owner can finish while projection is in flight.
                    -32013 => continue,
                    -32018 => return,
                    _ => sink.disconnect(),
                }
                return;
            }
        }
    });
    *session.publisher.lock().map_err(unavailable)? = Some(task);
    Ok(())
}
fn bundle(session: &Session) -> Result<ConversationLoad, Error> {
    let api = session.api.lock().map_err(unavailable)?;
    let ids = api
        .conversation_operations(&session.caller, &session.conversation)
        .map_err(start_error)?
        .into_iter()
        .map(|operation| operation.operation_id)
        .collect::<Vec<_>>();
    session
        .read_native(&api, &ids, Some(&session.conversation), |visible| {
            Ok(api.conversation_load_released(&session.caller, &session.conversation, visible))
        })
        .map_err(start_error)?
        .map_err(conversation_error)
}

fn preflight_view(sid: &SessionId, view: &Value) -> Result<(), Error> {
    if serde_json::to_vec(&json!({"jsonrpc":"2.0","method":"_acpflow/view","params":{"sessionId":sid,"_meta":{META:view}}})).map_err(unavailable)?.len()+1>MAX_BYTES {return Err(error(-32013));}
    Ok(())
}
async fn deliver(session: &Session, sink: &EventSink, current: bool) -> Result<(), Error> {
    // A single bounded publisher per session; Engine observers only notify it.
    // The cursor advances after flush and is connection-local, never persisted.
    let mut after = session.delivery.lock().await;
    let Some(mut bundle) = session.changed.project(current, || bundle(session))? else {
        return Ok(());
    };
    let floor = bundle
        .history
        .excluded_through
        .values()
        .map(|s| s.parse::<i64>().map_err(unavailable))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .max()
        .unwrap_or(0);
    if *after < floor {
        return Err(error(-32018));
    }
    let sid = SessionId::new(session.conversation.id().to_owned());
    if current {
        let operation = bundle
            .view
            .pointer("/snapshot/operation/operationId")
            .and_then(Value::as_str);
        let slot = session.slot.lock().map_err(unavailable)?;
        bundle.view["readOnly"] =
            json!(slot.control.is_none() || slot.operation.as_deref() != operation);
        preflight_view(&sid, &bundle.view)?;
    }
    for item in &bundle.history.items {
        let seq = item.seq.parse::<i64>().map_err(unavailable)?;
        if seq > *after {
            session.authorize_publication(Some(&item.operation_id))?;
            sink.canonical(item)
                .map_err(unavailable)?
                .await
                .map_err(unavailable)?;
            *after = seq;
        }
    }
    *after = bundle
        .history
        .source_watermark
        .parse()
        .map_err(unavailable)?;
    if current {
        session.authorize_view(&bundle.view)?;
        sink.view(&sid, bundle.view)
            .map_err(unavailable)?
            .await
            .map_err(unavailable)?;
    }
    Ok(())
}
async fn load(
    adapter: Arc<Adapter>,
    request: LoadSessionRequest,
) -> Result<LoadSessionResponse, Error> {
    if adapter.native_configured() || !request.mcp_servers.is_empty() {
        return Err(error(-32012));
    }
    let id = request.session_id.to_string();
    let (session, mut bundle) = {
        let open = adapter.open.lock().map_err(unavailable)?;
        if !*open {
            return Err(error(-32015));
        }
        if !adapter.ready.load(Ordering::Acquire) {
            return Err(error(-32011));
        }
        let mut sessions = adapter.sessions.lock().map_err(unavailable)?;
        if let Some(existing) = sessions.get(&id) {
            if existing.prompt.load(Ordering::Acquire)
                || existing.slot.lock().map_err(unavailable)?.control.is_some()
            {
                return Err(error(-32010));
            }
        } else if sessions.len() >= MAX_SESSIONS {
            return Err(error(-32010));
        }
        let (api, caller) = adapter.profile.connect().map_err(start_error)?;
        let context = api.load_conversation(&caller, &id).map_err(start_error)?;
        for op in api
            .conversation_operations(&caller, &context)
            .map_err(start_error)?
        {
            if !adapter
                .profile
                .catalog()
                .iter()
                .any(|e| e.workflow == op.workflow && e.revision == op.revision)
            {
                return Err(error(-32014));
            }
        }
        let session = Session::new(api, caller, context, false);
        let mut bundle = bundle(&session)?;
        bundle
            .history
            .require_complete()
            .map_err(conversation_error)?;
        bundle.view["readOnly"] = json!(true);
        preflight_view(&request.session_id, &bundle.view)?;
        session.prompt.store(true, Ordering::Release);
        if let Some(old) = sessions.insert(id.clone(), session.clone())
            && let Some(task) = old.publisher.lock().map_err(unavailable)?.take()
        {
            task.abort();
        }
        (session, bundle)
    };
    let _guard = PromptGuard(session.clone());
    {
        let mut after = session.delivery.lock().await;
        for item in &bundle.history.items {
            session.authorize_publication(Some(&item.operation_id))?;
            adapter
                .sink
                .canonical(item)
                .map_err(unavailable)?
                .await
                .map_err(unavailable)?;
        }
        *after = bundle
            .history
            .source_watermark
            .parse()
            .map_err(unavailable)?;
        session.authorize_view(&bundle.view)?;
        adapter
            .sink
            .view(&request.session_id, bundle.view.take())
            .map_err(unavailable)?
            .await
            .map_err(unavailable)?;
    }
    session.authorize_publication(None)?;
    start_publisher(&session, adapter.sink.clone())?;
    let mut response = LoadSessionResponse::default();
    response.meta=Some(serde_json::from_value(json!({META:{"v":1,"readOnly":true,"conversationId":id,"sourceWatermark":bundle.history.source_watermark}})).map_err(unavailable)?);
    Ok(response)
}

type ClientConnection = agent_client_protocol::v1::ConnectionTo<agent_client_protocol::Client>;
async fn turn(
    adapter: Arc<Adapter>,
    request: PromptRequest,
    connection: ClientConnection,
) -> Result<PromptResponse, Error> {
    let session = adapter.session(&request.session_id)?;
    if session.prompt.swap(true, Ordering::AcqRel) {
        return Err(error(-32010));
    }
    let _prompt_guard = PromptGuard(session.clone());
    let [ContentBlock::Text(text)] = request.prompt.as_slice() else {
        return Err(error(-32012));
    };
    let invocation = Request::parse(text.text.as_bytes()).map_err(|_| error(-32602))?;
    if matches!(invocation.command(), Command::Continue { .. }) {
        return continue_turn(adapter, session, request.session_id, invocation).await;
    }
    let Command::Start {
        workflow, revision, ..
    } = invocation.command()
    else {
        return Err(error(-32012));
    };
    if !adapter
        .profile
        .catalog()
        .iter()
        .any(|e| &e.workflow == workflow && &e.revision == revision)
    {
        return Err(error(-32014));
    }
    let (operation, mut done) = {
        let open = adapter.open.lock().map_err(unavailable)?;
        if !*open {
            return Err(error(-32015));
        }
        let mut slot = session.slot.lock().map_err(unavailable)?;
        let mut api = session.api.lock().map_err(unavailable)?;
        let profile = api
            .catalog_profile(&session.caller, workflow, revision)
            .map_err(start_error)?;
        if profile == "approval_v1" && !adapter.approval.load(Ordering::Acquire) {
            return Err(error(-32012));
        }
        if profile == "permission_v1" && !adapter.permission.load(Ordering::Acquire) {
            return Err(error(-32012));
        }
        if profile == "interactive_v1" {
            let negotiated = if adapter.linux_configured() {
                adapter.permission.load(Ordering::Acquire)
            } else {
                adapter.question.load(Ordering::Acquire)
            };
            if !negotiated {
                return Err(error(-32012));
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(linux) = &session.linux {
            linux
                .acp_preflight(&session.caller, &invocation)
                .map_err(start_error)?;
        }
        if !matches!(
            profile.as_str(),
            "read_only_v1" | "approval_v1" | "permission_v1" | "interactive_v1"
        ) {
            return Err(error(-32012));
        }
        #[cfg(windows)]
        let replay = if session.native {
            let incurred = super::marked_owner::incurred(&session.caller);
            if !incurred.is_empty() {
                let view = api
                    .replay_start(&session.caller, &invocation)
                    .map_err(start_error)?
                    .ok_or(error(-32010))?;
                Some(super::facade::StartReceipt {
                    view,
                    controller: None,
                })
            } else {
                None
            }
        } else {
            None
        };
        #[cfg(not(any(windows, target_os = "linux")))]
        let replay: Option<super::facade::StartReceipt> = {
            if session.native {
                return Err(error(-32015));
            }
            None
        };
        #[cfg(target_os = "linux")]
        let replay: Option<super::facade::StartReceipt> =
            if session.native && !super::marked_owner::incurred(&session.caller).is_empty() {
                Some(super::facade::StartReceipt {
                    view: api
                        .replay_start(&session.caller, &invocation)
                        .map_err(start_error)?
                        .ok_or(error(-32010))?,
                    controller: None,
                })
            } else {
                None
            };
        #[cfg(target_os = "linux")]
        let mut linux_controller = None;
        let mut receipt = if let Some(replay) = replay {
            replay
        } else {
            #[cfg(target_os = "linux")]
            {
                if let Some(linux) = &session.linux {
                    match linux
                        .start_acp(&session.caller, &session.conversation, &invocation)
                        .map_err(start_error)?
                    {
                        super::plain_local::LinuxPlainStart::Replay(view) => {
                            super::facade::StartReceipt {
                                view,
                                controller: None,
                            }
                        }
                        super::plain_local::LinuxPlainStart::Accepted { view, controller } => {
                            linux_controller = Some(Arc::new(controller));
                            super::facade::StartReceipt {
                                view,
                                controller: None,
                            }
                        }
                    }
                } else {
                    api.start_in_conversation(&session.caller, &session.conversation, &invocation)
                        .map_err(start_error)?
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                api.start_in_conversation(&session.caller, &session.conversation, &invocation)
                    .map_err(start_error)?
            }
        };
        let operation = receipt.view.operation_id.clone();
        let mut held = receipt.controller.take();
        #[cfg(target_os = "linux")]
        let accepted = held.is_some() || linux_controller.is_some();
        #[cfg(not(target_os = "linux"))]
        let accepted = held.is_some();
        if accepted {
            let control = if let Some(controller) = &held {
                controller.control()
            } else {
                #[cfg(target_os = "linux")]
                {
                    linux_controller
                        .as_ref()
                        .ok_or(error(-32015))?
                        .acp_control(&session.caller)
                        .map_err(start_error)?
                }
                #[cfg(not(target_os = "linux"))]
                {
                    return Err(error(-32015));
                }
            };
            #[cfg(target_os = "linux")]
            if let Some(controller) = &linux_controller {
                slot.linux_controllers.retain(|old| !old.released());
                slot.linux_controllers.push(controller.clone());
            }
            #[cfg(windows)]
            let retained = if session.native {
                let owner = super::marked_owner::Owner::register(
                    held.take().expect("accepted controller"),
                    session.caller.clone(),
                )
                .ok();
                slot.native_owners = super::marked_owner::incurred(&session.caller);
                Some(owner)
            } else {
                None
            };
            let (sender, receiver) = watch::channel(None);
            slot.active = true;
            slot.operation = Some(operation.clone());
            slot.control = Some(control.clone());
            slot.done = Some(receiver.clone());
            let driver_session = session.clone();
            let driver_adapter = adapter.clone();
            let op = operation.clone();
            let changed = session.changed.clone();
            let observer = Arc::new(move |_event: &crate::event::Event| {
                changed.notify_one();
                // Transport loss must not become an Engine business failure.
                Ok(())
            });
            let sid = request.session_id.clone();
            if session.native {
                #[cfg(target_os = "linux")]
                {
                    let controller = linux_controller.take().ok_or(error(-32015))?;
                    let (commands, receive) = mpsc::channel(4);
                    let cancel = Arc::new(Notify::new());
                    slot.commands = Some(commands);
                    slot.cancel = Some(cancel.clone());
                    let deferred = Arc::new(Mutex::new(None));
                    let final_deferred = deferred.clone();
                    let initial = sender.clone();
                    slot.driver = Some(tokio::spawn(async move {
                        let actor_adapter = driver_adapter.clone();
                        let actor_session = driver_session.clone();
                        let actor_sid = sid.clone();
                        let actor_op = op.clone();
                        let preparation_failed = controller
                            .start_acp_producer(&driver_session.caller, observer, move |live| {
                                live_actor(LiveActor {
                                    adapter: actor_adapter,
                                    session: actor_session,
                                    sid: actor_sid,
                                    operation: actor_op,
                                    live,
                                    commands: receive,
                                    cancel,
                                    initial,
                                    connection,
                                    deferred: Some(deferred),
                                })
                            })
                            .await
                            .is_err();
                        if preparation_failed {
                            controller.fence();
                            let _ = controller.close().await;
                        } else {
                            let _ = controller.acp_result().await;
                        }
                        driver_session.changed.notify_one();
                        let deferred = final_deferred
                            .lock()
                            .ok()
                            .and_then(|mut value| value.take());
                        let code = deferred
                            .as_ref()
                            .and_then(DeferredReply::code)
                            .or(preparation_failed.then_some(-32015));
                        let completion =
                            complete(&driver_adapter, &driver_session, &sid, &op, code).await;
                        match deferred {
                            Some(DeferredReply::Initial(reply, _)) => {
                                let _ = reply.send(Some(completion));
                            }
                            Some(DeferredReply::Continue(reply, _)) => {
                                let _ = reply.send(completion);
                            }
                            None if sender.borrow().is_none() => {
                                let _ = sender.send(Some(completion));
                            }
                            None => {}
                        }
                    }));
                }
                #[cfg(windows)]
                {
                    let owner = retained.flatten();
                    let (commands, receive) = mpsc::channel(4);
                    let cancel = Arc::new(Notify::new());
                    slot.commands = Some(commands);
                    slot.cancel = Some(cancel.clone());
                    let deferred = Arc::new(Mutex::new(None));
                    let final_deferred = deferred.clone();
                    let initial = sender.clone();
                    slot.driver = Some(tokio::spawn(async move {
                        if let Some(owner) = owner {
                            let actor_adapter = driver_adapter.clone();
                            let actor_session = driver_session.clone();
                            let actor_sid = sid.clone();
                            let actor_op = op.clone();
                            if owner
                                .start_producer(observer, None, move |live, _path| {
                                    live_actor(LiveActor {
                                        adapter: actor_adapter,
                                        session: actor_session,
                                        sid: actor_sid,
                                        operation: actor_op,
                                        live,
                                        commands: receive,
                                        cancel,
                                        initial,
                                        connection,
                                        deferred: Some(deferred),
                                    })
                                })
                                .await
                                .is_ok()
                            {
                                let _ = owner.wait().await;
                            }
                        }
                        // A reply wrapper never manufactures closure. Refresh the
                        // gated projection after the retained owner's actual join.
                        driver_session.changed.notify_one();
                        let deferred = final_deferred
                            .lock()
                            .ok()
                            .and_then(|mut value| value.take());
                        let code = deferred.as_ref().and_then(DeferredReply::code);
                        let completion =
                            complete(&driver_adapter, &driver_session, &sid, &op, code).await;
                        match deferred {
                            Some(DeferredReply::Initial(reply, _)) => {
                                let _ = reply.send(Some(completion));
                            }
                            Some(DeferredReply::Continue(reply, _)) => {
                                let _ = reply.send(completion);
                            }
                            None if sender.borrow().is_none() => {
                                let _ = sender.send(Some(completion));
                            }
                            None => {}
                        }
                    }));
                }
            } else {
                let mut controller = held.take().ok_or(error(-32015))?;
                if matches!(
                    profile.as_str(),
                    "approval_v1" | "permission_v1" | "interactive_v1"
                ) {
                    let live = controller
                        .into_live(&session.caller, observer, adapter.profile.worker())
                        .map_err(start_error)?;
                    let (commands, receive) = mpsc::channel(4);
                    let cancel = Arc::new(Notify::new());
                    slot.commands = Some(commands);
                    slot.cancel = Some(cancel.clone());
                    slot.driver = Some(tokio::spawn(async move {
                        let _ = live_actor(LiveActor {
                            adapter: driver_adapter,
                            session: driver_session,
                            sid,
                            operation: op,
                            live,
                            commands: receive,
                            cancel,
                            initial: sender,
                            connection,
                            #[cfg(any(windows, target_os = "linux"))]
                            deferred: None,
                        })
                        .await;
                    }));
                } else {
                    slot.commands = None;
                    slot.cancel = None;
                    slot.driver = Some(tokio::spawn(async move {
                        let outcome = controller
                            .drive(observer, driver_adapter.profile.worker())
                            .await;
                        if !outcome.as_ref().is_ok_and(|o| o.status.terminal()) {
                            let _ = control.quarantine();
                        }
                        let completion = complete(
                            &driver_adapter,
                            &driver_session,
                            &sid,
                            &op,
                            outcome.err().map(|_| -32015),
                        )
                        .await;
                        let _ = sender.send(Some(completion));
                    }));
                }
            }
            (operation, Some(receiver))
        } else {
            let receiver =
                if slot.commands.is_none() && slot.operation.as_deref() == Some(&operation) {
                    slot.done.clone()
                } else {
                    None
                };
            (operation, receiver)
        }
    };
    if let Some(receiver) = done.as_mut() {
        let completion = tokio::time::timeout(TURN_WAIT, async {
            loop {
                if let Some(value) = receiver.borrow().clone() {
                    return Ok::<Completion, Error>(value);
                }
                receiver.changed().await.map_err(unavailable)?;
            }
        })
        .await;
        if let Ok(result) = completion {
            return response(&session, &operation, result?);
        }
    }
    // Idempotent read or an alive-stdio wait deadline: no new execution/cancel.
    let (value, pending_native) = observed_snapshot(&session, &operation)?;
    let mut completion = Completion {
        snapshot: value,
        error: None,
        pending_native,
    };
    // Matching-key observations do not become messages or replace a live slot.
    let context = session
        .api
        .lock()
        .map_err(unavailable)?
        .operation_conversation(&session.caller, &operation)
        .map_err(start_error)?;
    if let Some(id) = context {
        session.authorize_publication(Some(&operation))?;
        let view = json!({"v":1,"kind":"inspection","readOnly":true,"conversationId":id,"snapshot":completion.snapshot});
        adapter
            .sink
            .view(&request.session_id, view)
            .map_err(unavailable)?
            .await
            .map_err(unavailable)?;
    } else {
        publish(
            &session,
            &operation,
            &adapter.sink,
            &request.session_id,
            &mut completion,
        )
        .await?;
    }
    response(&session, &operation, completion)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReadOperation {
    v: u8,
    session_id: SessionId,
    operation_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DecisionEnvelope {
    session_id: SessionId,
    request: Request,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReadEvents {
    v: u8,
    session_id: SessionId,
    operation_id: String,
    after: Option<String>,
    limit: usize,
}
async fn read_events(adapter: &Adapter, request: ExtRequest) -> Result<Value, Error> {
    let query: ReadEvents =
        serde_json::from_str(request.params.get()).map_err(|_| error(-32602))?;
    if query.v != 1
        || query.operation_id.len() != 35
        || !query.operation_id.starts_with("op_")
        || !query.operation_id[3..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(error(-32602));
    }
    // Do not hold std locks while waiting for the real transport flush.
    let result = {
        let open = adapter.open.lock().map_err(unavailable)?;
        if !*open {
            return Err(error(-32015));
        }
        let session = adapter.session(&query.session_id)?;
        let api = session.api.lock().map_err(unavailable)?;
        let context = api
            .operation_conversation(&session.caller, &query.operation_id)
            .and_then(|id| {
                id.map(|id| api.load_conversation(&session.caller, &id))
                    .transpose()
            })
            .map_err(start_error)?;
        let operations = if let Some(context) = &context {
            api.conversation_operations(&session.caller, context)
                .map_err(start_error)?
                .into_iter()
                .map(|op| op.operation_id)
                .collect::<Vec<_>>()
        } else {
            vec![query.operation_id.clone()]
        };
        session
            .read_native(&api, &operations, context.as_ref(), |released| {
                let closed = released.contains(&query.operation_id);
                let barrier = if closed {
                    None
                } else {
                    super::acp_native::barrier(&api, &session.caller, &query.operation_id)?
                };
                let floor = if let Some(context) = &context {
                    let load = api
                        .conversation_load_released(&session.caller, context, released)
                        .map_err(|cause| match cause {
                            ConversationError::Source(error) => error,
                            _ => crate::Error::Corrupt,
                        })?;
                    load.history
                        .excluded_through
                        .get(&query.operation_id)
                        .map_or(Ok(0), |value| {
                            value.parse::<i64>().map_err(|_| crate::Error::Corrupt)
                        })?
                } else {
                    0
                };
                Ok(api.events_released(
                    &session.caller,
                    &query.operation_id,
                    query.after.as_deref(),
                    query.limit,
                    (barrier, floor, closed),
                ))
            })
            .map_err(start_error)?
    };
    let session = adapter.session(&query.session_id)?;
    session.authorize_publication(Some(&query.operation_id))?;
    match result {
        Ok(page) => serde_json::to_value(page).map_err(unavailable),
        Err(super::replay::ReplayError::CursorExpired(expired)) => {
            let mut view = serde_json::to_value(expired).map_err(unavailable)?;
            view["kind"] = json!("cursor_expired");
            adapter
                .sink
                .view(&query.session_id, view)
                .map_err(unavailable)?
                .await
                .map_err(unavailable)?;
            session.authorize_publication(Some(&query.operation_id))?;
            Err(error(-32020))
        }
        Err(cause) => Err(match cause {
            super::replay::ReplayError::InvalidCursor => error(-32602),
            super::replay::ReplayError::CursorAhead => error(-32019),
            super::replay::ReplayError::HistoryUnavailable => error(-32018),
            super::replay::ReplayError::OutputTooLarge => error(-32013),
            super::replay::ReplayError::Source(cause) => start_error(cause),
            super::replay::ReplayError::CursorExpired(_) => {
                unreachable!("handled typed expiration")
            }
        }),
    }
}
fn extension_request(adapter: &Adapter, request: ExtRequest) -> Result<Value, Error> {
    let open = adapter.open.lock().map_err(unavailable)?;
    if !*open {
        return Err(error(-32015));
    }
    match request.method.as_ref() {
        "_acpflow/operation" => {
            let query: ReadOperation =
                serde_json::from_str(request.params.get()).map_err(|_| error(-32602))?;
            if query.v != 1
                || query.operation_id.len() != 35
                || !query.operation_id.starts_with("op_")
                || !query.operation_id[3..]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit())
            {
                return Err(error(-32602));
            }
            let session = adapter.session(&query.session_id)?;
            snapshot(&session, &query.operation_id)
        }
        "_acpflow/answer" => {
            if !adapter.question.load(Ordering::Acquire) {
                return Err(error(-32012));
            }
            let command: DecisionEnvelope =
                serde_json::from_str(request.params.get()).map_err(|_| error(-32602))?;
            if !matches!(command.request.command(), Command::AnswerQuestion { .. }) {
                return Err(error(-32012));
            }
            let session = adapter.session(&command.session_id)?;
            let slot = session.slot.lock().map_err(unavailable)?;
            let control = slot.control.as_ref().ok_or(error(-32014))?;
            let result = serde_json::to_value(
                control
                    .answer_question(&session.caller, &command.request)
                    .map_err(start_error)?,
            )
            .map_err(unavailable);
            session.changed.notify_one();
            result
        }
        "_acpflow/decision" => {
            let command: DecisionEnvelope =
                serde_json::from_str(request.params.get()).map_err(|_| error(-32602))?;
            let session = adapter.session(&command.session_id)?;
            if !matches!(command.request.command(), Command::Decide { .. }) {
                return Err(error(-32012));
            }
            let slot = session.slot.lock().map_err(unavailable)?;
            let control = slot.control.as_ref().ok_or(error(-32014))?;
            let result = serde_json::to_value(
                control
                    .decide(&session.caller, &command.request)
                    .map_err(start_error)?,
            )
            .map_err(unavailable);
            session.changed.notify_one();
            result
        }
        _ => Err(error(-32601)),
    }
}
async fn continue_turn(
    adapter: Arc<Adapter>,
    session: Arc<Session>,
    _sid: SessionId,
    request: Request,
) -> Result<PromptResponse, Error> {
    let Command::Continue {
        operation_id,
        controller_epoch,
        ..
    } = request.command()
    else {
        return Err(error(-32602));
    };
    let (operation, reply) = {
        let open = adapter.open.lock().map_err(unavailable)?;
        if !*open {
            return Err(error(-32015));
        }
        let slot = session.slot.lock().map_err(unavailable)?;
        if slot.operation.as_deref() != Some(operation_id) {
            return Err(error(-32014));
        }
        let view = session
            .api
            .lock()
            .map_err(unavailable)?
            .inspect(&session.caller, operation_id)
            .map_err(start_error)?;
        if view.controller_epoch != *controller_epoch {
            return Err(error(-32016));
        }
        if view.status.terminal() {
            (operation_id.clone(), None)
        } else {
            if view.status != crate::state::FlowStatus::Running {
                return Err(error(-32017));
            }
            let control = slot.control.as_ref().ok_or(error(-32014))?;
            if control.engine.lock().map_err(unavailable)?.phase
                != super::control::DrivePhase::Paused
            {
                return Err(error(-32010));
            }
            let commands = slot.commands.as_ref().ok_or(error(-32012))?;
            let (sender, receive) = oneshot::channel();
            let operation = operation_id.clone();
            commands
                .try_send(ContinueJob {
                    request,
                    reply: sender,
                })
                .map_err(|_| error(-32010))?;
            (operation, Some(receive))
        }
    };
    if let Some(reply) = reply {
        match tokio::time::timeout(TURN_WAIT, reply).await {
            Ok(Ok(completion)) => return response(&session, &operation, completion),
            Ok(Err(_)) => return Err(error(-32015)),
            Err(_) => {}
        }
    }
    let (value, pending_native) = observed_snapshot(&session, &operation)?;
    let completion = Completion {
        snapshot: value,
        error: None,
        pending_native,
    };
    deliver(&session, &adapter.sink, true).await?;
    response(&session, &operation, completion)
}
async fn complete(
    adapter: &Adapter,
    session: &Session,
    _sid: &SessionId,
    operation: &str,
    code: Option<i32>,
) -> Completion {
    let Ok((value, pending_native)) = observed_snapshot(session, operation) else {
        return Completion {
            snapshot: Value::Null,
            error: Some(-32015),
            pending_native: session.native,
        };
    };
    let mut completion = Completion {
        snapshot: value,
        error: code,
        pending_native,
    };
    if let Err(cause) = deliver(session, &adapter.sink, true).await {
        let code = i32::from(cause.code);
        completion.error = Some(code);
        if matches!(code, -32013 | -32018) {
            completion.snapshot["output"] = Value::Null;
            completion.snapshot["error"] =
                json!({"code":if code==-32013 {"output_too_large"}else{"history_unavailable"}});
            // A bounded error view is explicitly not a complete conversation.
            let view = json!({"v":1,"kind":"projection_error","readOnly":false,"snapshot":{"v":1,"operation":completion.snapshot["operation"],"usage":completion.snapshot["usage"],"output":null,"error":completion.snapshot["error"]}});
            match session
                .authorize_publication(Some(operation))
                .and_then(|_| adapter.sink.view(_sid, view).map_err(unavailable))
            {
                Ok(receipt) => {
                    if receipt.await.is_err() {
                        completion.error = Some(-32015);
                    }
                }
                Err(cause) => completion.error = Some(i32::from(cause.code)),
            }
        }
    }
    if completion.snapshot["operation"]["controllerPhase"] == "detached"
        && let Ok(mut slot) = session.slot.lock()
    {
        slot.active = false;
    }
    completion
}
#[cfg(any(windows, target_os = "linux"))]
enum DeferredReply {
    Initial(watch::Sender<Option<Completion>>, Option<i32>),
    Continue(oneshot::Sender<Completion>, Option<i32>),
}
#[cfg(any(windows, target_os = "linux"))]
impl DeferredReply {
    fn code(&self) -> Option<i32> {
        match self {
            Self::Initial(_, code) | Self::Continue(_, code) => *code,
        }
    }
}
struct LiveActor {
    adapter: Arc<Adapter>,
    session: Arc<Session>,
    sid: SessionId,
    operation: String,
    live: LiveController,
    commands: mpsc::Receiver<ContinueJob>,
    cancel: Arc<Notify>,
    initial: watch::Sender<Option<Completion>>,
    connection: ClientConnection,
    #[cfg(any(windows, target_os = "linux"))]
    deferred: Option<Arc<Mutex<Option<DeferredReply>>>>,
}
async fn live_actor(actor: LiveActor) -> crate::Result<Value> {
    let LiveActor {
        adapter,
        session,
        sid,
        operation,
        mut live,
        mut commands,
        cancel,
        initial,
        connection,
        #[cfg(any(windows, target_os = "linux"))]
        deferred,
    } = actor;
    let outcome = live.drive_initial().await;
    #[cfg(any(windows, target_os = "linux"))]
    if let Some(reply) = &deferred
        && !live.paused()
    {
        *reply.lock().map_err(|_| crate::Error::Storage)? = Some(DeferredReply::Initial(
            initial,
            outcome.err().map(|_| -32015),
        ));
        return Ok(Value::Null);
    }
    let completion = complete(
        &adapter,
        &session,
        &sid,
        &operation,
        outcome.err().map(|_| -32015),
    )
    .await;
    let _ = initial.send(Some(completion));
    let mut native = None;
    let mut offered = None;
    let mut question = None;
    let mut question_offered = None;
    while live.paused() {
        if native.is_none() {
            match offer_permission(&adapter, &session, &sid, &operation, &connection, &offered) {
                Ok(Some(pending)) => {
                    offered = Some(pending.view.request_id.clone());
                    native = Some(pending);
                }
                Ok(None) => {}
                Err(_) => {
                    fence_actor(&session, &live.control());
                    return Ok(Value::Null);
                }
            }
        }
        if question.is_none() {
            match offer_question(
                &adapter,
                &session,
                &sid,
                &operation,
                &connection,
                &question_offered,
            ) {
                Ok(Some(pending)) => {
                    question_offered = Some(pending.view.request_id.clone());
                    question = Some(pending);
                }
                Ok(None) => {}
                Err(_) => {
                    fence_actor(&session, &live.control());
                    return Ok(Value::Null);
                }
            }
        }
        tokio::select! {
            (pending,answer)=question_result(&mut question)=>{
                if let Some(answer)=answer {
                    let mut command=json!({"v":1,"action":"answer_question","operationId":pending.operation_id,"controllerEpoch":pending.controller_epoch,"requestId":pending.request_id,"generation":pending.generation,"outcome":answer["action"]});
                    if answer["action"]=="accept" {command["data"]=answer["content"].clone();}
                    if let Ok(bytes)=serde_json::to_vec(&command)
                        && let Ok(request)=Request::parse(&bytes) {let _=live.control().answer_question(&session.caller,&request);}
                }
                let _=complete(&adapter,&session,&sid,&operation,None).await;
            }
            (pending,decision)=native_result(&mut native)=>{
                if let Some(decision)=decision {
                    let command=serde_json::to_vec(&json!({"v":1,"action":"decide","operationId":pending.operation_id,"controllerEpoch":pending.controller_epoch,"requestId":pending.request_id,"generation":pending.generation,"decision":decision})).ok().and_then(|bytes|Request::parse(&bytes).ok());
                    if let Some(command)=command {let _=live.control().decide(&session.caller,&command);}
                }
                let _=complete(&adapter,&session,&sid,&operation,None).await;
            }
            _=cancel.notified()=>{
                let outcome=live.finish_cancelled().await;
                let _=complete(&adapter,&session,&sid,&operation,outcome.err().map(|_|-32015)).await;
                return Ok(Value::Null);
            }
            job=commands.recv()=>{
                let Some(job)=job else {return Ok(Value::Null);};
                native=None;
                question=None;
                let outcome=live.continue_operation(&session.caller,&job.request).await;
                let code=outcome.err().map(|e|start_error(e).code.into());
                #[cfg(any(windows, target_os = "linux"))]
                if let Some(reply)=&deferred && !live.paused() {
                    *reply.lock().map_err(|_|crate::Error::Storage)?=Some(DeferredReply::Continue(job.reply,code));
                    return Ok(Value::Null);
                }
                let completion=complete(&adapter,&session,&sid,&operation,code).await;
                let _=job.reply.send(completion);
            }
        }
    }
    Ok(Value::Null)
}

fn fence_actor(session: &Session, control: &Control) {
    #[cfg(target_os = "linux")]
    if let Some(linux) = &session.linux {
        linux.fence();
        return;
    }
    #[cfg(windows)]
    if session.native {
        for owner in super::marked_owner::incurred(&session.caller) {
            owner.request_stop();
        }
        return;
    }
    let _ = session;
    let _ = control.quarantine();
}

fn snapshot(session: &Session, operation: &str) -> Result<Value, Error> {
    observed_snapshot(session, operation).map(|(value, _)| value)
}
fn observed_snapshot(session: &Session, operation: &str) -> Result<(Value, bool), Error> {
    let api = session.api.lock().map_err(unavailable)?;
    session
        .read_native(&api, &[operation.to_owned()], None, |visible| {
            let mut value = snapshot_value(&api, &session.caller, operation)?;
            let pending = !visible.contains(operation);
            if pending {
                value["output"] = Value::Null;
            }
            Ok((value, pending))
        })
        .map_err(start_error)
}

fn snapshot_value(api: &Integration, caller: &Caller, operation: &str) -> crate::Result<Value> {
    let view = api.inspect(caller, operation)?;
    if matches!(
        api.catalog_profile(caller, &view.workflow, &view.revision)?
            .as_str(),
        "approval_v1" | "permission_v1" | "interactive_v1"
    ) {
        api.approval_snapshot(caller, operation)
    } else {
        serde_json::to_value(api.snapshot(caller, operation)?).map_err(|_| crate::Error::Corrupt)
    }
}

fn message(sid: &SessionId, value: &Value) -> Result<SessionNotification, Error> {
    Ok(SessionNotification::new(
        sid.clone(),
        SessionUpdate::AgentMessageChunk(ContentChunk::new(ContentBlock::Text(TextContent::new(
            serde_json::to_string(value).map_err(unavailable)?,
        )))),
    ))
}
async fn publish(
    session: &Session,
    operation: &str,
    sink: &EventSink,
    sid: &SessionId,
    completion: &mut Completion,
) -> Result<(), Error> {
    let mut notification = message(sid, &completion.snapshot)?;
    let length = serde_json::to_vec(
        &json!({"jsonrpc":"2.0","method":"session/update","params":notification}),
    )
    .map_err(unavailable)?
    .len()
        + 1;
    if length > MAX_BYTES {
        completion.snapshot["output"] = Value::Null;
        completion.snapshot["error"] = json!({"code":"output_too_large"});
        completion.error = Some(-32013);
        notification = message(sid, &completion.snapshot)?;
    }
    session.authorize_publication(Some(operation))?;
    sink.send(notification)
        .map_err(unavailable)?
        .await
        .map_err(unavailable)
}
fn response(
    session: &Session,
    operation: &str,
    completion: Completion,
) -> Result<PromptResponse, Error> {
    session.authorize_publication(Some(operation))?;
    if let Some(code) = completion.error {
        return Err(error(code));
    }
    let reason = if completion.snapshot["operation"]["status"] == "cancelled" {
        StopReason::Cancelled
    } else {
        StopReason::EndTurn
    };
    let mut response = PromptResponse::new(reason);
    response.meta = Some(serde_json::from_value(json!({META:{"v":1,"operation":completion.snapshot["operation"],"pending": completion.pending_native || completion.snapshot["operation"]["controllerPhase"] != "detached"}})).map_err(unavailable)?);
    Ok(response)
}

struct NativePermission {
    view: super::interaction::ApprovalView,
    allow: String,
    reject: String,
    reply: oneshot::Receiver<Result<RequestPermissionResponse, Error>>,
    deadline: tokio::time::Instant,
}
fn offer_permission(
    adapter: &Adapter,
    session: &Session,
    sid: &SessionId,
    operation: &str,
    connection: &ClientConnection,
    previous: &Option<String>,
) -> Result<Option<NativePermission>, Error> {
    if !adapter.permission.load(Ordering::Acquire) {
        return Ok(None);
    }
    let pending = session
        .api
        .lock()
        .map_err(unavailable)?
        .interactions(&session.caller, operation)
        .map_err(start_error)?;
    let Some(view) = pending.into_iter().find(|p| p.kind == "permission") else {
        return Ok(None);
    };
    if previous.as_deref() == Some(&view.request_id) {
        return Ok(None);
    }
    let permit = adapter
        .host_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| error(-32010))?;
    let allow = format!("once_{}", uuid::Uuid::new_v4().simple());
    let reject = format!("no_{}", uuid::Uuid::new_v4().simple());
    // Project scope and paths, never protected fingerprints, raw file content,
    // inner RPC IDs/responders or an inner option ID from an obsolete turn.
    let value = json!({"sessionId":sid,"toolCall":{"toolCallId":format!("{}:{}",view.node_id,view.attempt),"title":"Tool permission · untrusted business content","kind":view.details["kind"],"rawInput":{"operation":view.details["kind"],"paths":view.details["paths"],"authorizationScope":view.authorization_scope}},"options":[{"optionId":allow,"name":"Allow once","kind":"allow_once"},{"optionId":reject,"name":"Reject once","kind":"reject_once"}],"_meta":{META:{"v":1,"kind":"permission","operationId":view.operation_id,"controllerEpoch":view.controller_epoch,"nodeId":view.node_id,"attempt":view.attempt,"requestId":view.request_id,"generation":view.generation,"contentNotice":"untrusted_business_content"}}});
    let request: RequestPermissionRequest = serde_json::from_value(value).map_err(unavailable)?;
    let (send, reply) = oneshot::channel();
    session.authorize_publication(Some(operation))?;
    connection
        .send_request(request)
        .on_receiving_result(move |result| async move {
            let _permit = permit;
            let _ = send.send(result);
            Ok(())
        })?;
    Ok(Some(NativePermission {
        view,
        allow,
        reject,
        reply,
        deadline: tokio::time::Instant::now() + TURN_WAIT,
    }))
}
async fn native_result(
    pending: &mut Option<NativePermission>,
) -> (
    super::interaction::ApprovalView,
    Option<super::request::Decision>,
) {
    let result = if let Some(p) = pending.as_mut() {
        tokio::time::timeout_at(p.deadline, &mut p.reply).await
    } else {
        std::future::pending().await
    };
    let p = pending.take().expect("a native permission was selected");
    let decision = match result {
        Ok(Ok(Ok(reply))) => match reply.outcome {
            RequestPermissionOutcome::Selected(option)
                if option.option_id.to_string() == p.allow =>
            {
                Some(super::request::Decision::Approve)
            }
            RequestPermissionOutcome::Selected(option)
                if option.option_id.to_string() == p.reject =>
            {
                Some(super::request::Decision::Reject)
            }
            _ => None,
        },
        _ => None,
    };
    (p.view, decision)
}

struct NativeQuestion {
    view: super::QuestionView,
    reply: oneshot::Receiver<Result<Value, Error>>,
    deadline: tokio::time::Instant,
}
fn offer_question(
    adapter: &Adapter,
    session: &Session,
    sid: &SessionId,
    operation: &str,
    connection: &ClientConnection,
    previous: &Option<String>,
) -> Result<Option<NativeQuestion>, Error> {
    if !adapter.question.load(Ordering::Acquire) {
        return Ok(None);
    }
    let api = session.api.lock().map_err(unavailable)?;
    let op = api
        .inspect(&session.caller, operation)
        .map_err(start_error)?;
    if api
        .catalog_profile(&session.caller, &op.workflow, &op.revision)
        .map_err(start_error)?
        != "interactive_v1"
    {
        return Ok(None);
    }
    let pending = api
        .questions(&session.caller, operation)
        .map_err(start_error)?;
    // The views are owned. Publication rechecks access under this same mutex.
    drop(api);
    let Some(view) = pending.into_iter().find(|q| q.status == "pending") else {
        return Ok(None);
    };
    if previous.as_deref() == Some(&view.request_id) {
        return Ok(None);
    }
    let permit = adapter
        .host_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| error(-32010))?;
    // Preserve the exact validated primitive JSON (including integer precision)
    // instead of normalizing through the SDK's i64/f64 content enum.
    let request = UntypedMessage::new(
        "elicitation/create",
        json!({"mode":"form","sessionId":sid,
        "message":view.message,"requestedSchema":view.schema,
        "_meta":{META:{"v":1,"kind":"question","operationId":view.operation_id,
            "controllerEpoch":view.controller_epoch,"nodeId":view.node_id,"attempt":view.attempt,
            "requestId":view.request_id,"generation":view.generation,
            "contentNotice":view.content_notice,"authorizationScope":view.authorization_scope}}}),
    )?;
    let (send, reply) = oneshot::channel();
    session.authorize_publication(Some(operation))?;
    connection
        .send_request(request)
        .on_receiving_result(move |result| async move {
            let _permit = permit;
            let _ = send.send(result);
            Ok(())
        })?;
    Ok(Some(NativeQuestion {
        view,
        reply,
        deadline: tokio::time::Instant::now() + TURN_WAIT,
    }))
}
async fn question_result(
    pending: &mut Option<NativeQuestion>,
) -> (super::QuestionView, Option<Value>) {
    let result = if let Some(p) = pending.as_mut() {
        tokio::time::timeout_at(p.deadline, &mut p.reply).await
    } else {
        std::future::pending().await
    };
    let p = pending.take().expect("a native question was selected");
    let answer = match result {
        Ok(Ok(Ok(value))) => Some(value),
        _ => None,
    };
    (p.view, answer)
}
