use crate::{
    Error, Result,
    envelope::{StopReason, Usage},
};
use agent_client_protocol::{
    Agent,
    v1::{ConnectionTo, schema::*},
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

pub type EventSink = Arc<dyn Fn(&str, Value) -> Result<()> + Send + Sync>;
pub type SessionReady = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;
type SessionLocks = Mutex<std::collections::HashMap<String, Vec<Weak<AsyncMutex<()>>>>>;
// New sessions have connection-local identity even when wire IDs collide.
// Resume reattaches a known identity within the frozen runtime/workspace.
// An ambiguous local ID is rejected rather than locking the wrong session.
fn session_lock(namespace: &str, id: &str, resume: bool) -> Result<Arc<AsyncMutex<()>>> {
    static LOCKS: OnceLock<SessionLocks> = OnceLock::new();
    let mut locks = LOCKS.get_or_init(Mutex::default).lock().unwrap();
    locks.retain(|_, values| {
        values.retain(|value| value.strong_count() > 0);
        !values.is_empty()
    });
    let candidates = locks.entry(format!("{namespace}:{id}")).or_default();
    if resume {
        if candidates.len() > 1 {
            return Err(Error::Conflict);
        }
        if let Some(lock) = candidates.first().and_then(Weak::upgrade) {
            return Ok(lock);
        }
    }
    let lock = Arc::new(AsyncMutex::new(()));
    candidates.push(Arc::downgrade(&lock));
    Ok(lock)
}

pub struct Turn {
    pub text: String,
    pub stop_reason: StopReason,
    pub usage: Usage,
}

pub(crate) struct Capture {
    pub sink: EventSink,
    pub text: String,
    pub accumulate: bool,
    pub session_id: Option<String>,
    pub failure: Option<Error>,
    pub permission_handler: Option<crate::permission::PermissionHandler>,
    pub suspend: CancellationToken,
    pub write_grants: std::collections::BTreeMap<std::path::PathBuf, Option<String>>,
    #[cfg(feature = "integration")]
    pub integration_write_fence: Option<crate::integration::guard::WriteFence>,
    #[cfg(feature = "integration")]
    pub question_handler: Option<crate::integration::inner_question::Handler>,
    #[cfg(feature = "integration")]
    pub question_replay: bool,
}

pub struct Session {
    #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
    pub(crate) plain_custody: Option<Arc<super::plain_custody::Context>>,
    pub(crate) connection_id: uuid::Uuid,
    pub(crate) callbacks: Option<Arc<super::callback_scope::Scope>>,
    pub(crate) native_nonce: Option<String>,
    #[cfg(target_os = "macos")]
    pub(crate) privacy: Option<Arc<super::macos_send::PrivacyGuard>>,
    #[cfg(feature = "test-hooks")]
    pub(crate) suspend_completed_response: AtomicBool,
    // 0: usable, 1: suspended-idle, 2: atomically claimed by cache eviction.
    pub(crate) suspension_state: AtomicU8,
    pub(crate) slots: Arc<tokio::sync::Semaphore>,
    pub(crate) cx: ConnectionTo<Agent>,
    pub(crate) serial: AsyncMutex<()>,
    pub(crate) id: Mutex<Option<String>>,
    pub(crate) coordination: Mutex<Option<Arc<AsyncMutex<()>>>>,
    pub(crate) namespace: String,
    pub(crate) capture: Arc<Mutex<Capture>>,
    pub(crate) dead: Arc<AtomicBool>,
    pub(crate) stop: CancellationToken,
    pub(crate) exited: CancellationToken,
    pub(crate) last_used: Mutex<Instant>,
    pub(crate) ttl: Duration,
    pub(crate) workspace: std::path::PathBuf,
    pub(crate) pid: u32,
}

impl Session {
    /// Inject the response/suspension race after the SDK request has completed.
    #[cfg(feature = "test-hooks")]
    pub fn suspend_completed_response_once(&self) {
        self.suspend_completed_response
            .store(true, Ordering::Release);
    }
    fn wake(&self) -> Result<()> {
        match self
            .suspension_state
            .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
        {
            Err(2) => Err(Error::Agent),
            _ => Ok(()),
        }
    }
    pub(crate) fn claim_suspended_eviction(&self) -> bool {
        self.suspension_state
            .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
    pub fn set_permission_handler(&self, handler: crate::permission::PermissionHandler) {
        self.capture.lock().unwrap().permission_handler = Some(handler);
    }
    #[cfg(feature = "integration")]
    pub(crate) fn set_question_handler(
        &self,
        handler: Option<crate::integration::inner_question::Handler>,
    ) {
        self.capture.lock().unwrap().question_handler = handler;
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn healthy(&self) -> bool {
        !self.dead.load(Ordering::Acquire) && !self.stop.is_cancelled()
    }
    pub(crate) fn idle_expired(&self) -> bool {
        self.last_used.lock().unwrap().elapsed() >= self.ttl
    }
    /// The callback must durably save the returned session ID before this returns.
    pub async fn open(
        &self,
        resume: Option<&str>,
        sink: EventSink,
        ready: SessionReady,
    ) -> Result<String> {
        let diagnostic_sink = sink.clone();
        let _foreground = self
            .callbacks
            .as_ref()
            .map(|scope| scope.enter())
            .transpose()?;
        let sink = self
            .callbacks
            .as_ref()
            .map_or_else(|| sink.clone(), |scope| scope.sink(sink.clone()));
        self.wake()?;
        let _slot = tokio::time::timeout(Duration::from_secs(30), self.slots.acquire())
            .await
            .map_err(|_| Error::AgentTimeout)?
            .map_err(|_| Error::Agent)?;
        let _guard = self.serial.lock().await;
        if !self.healthy() {
            return Err(Error::Agent);
        }
        {
            let mut capture = self.capture.lock().unwrap();
            capture.sink = sink.clone();
            capture.accumulate = false;
        }
        if let Some(id) = self.id.lock().unwrap().clone() {
            if resume.is_some_and(|requested| requested != id) {
                return Err(Error::Conflict);
            }
            if let Err(error) = ready(&id) {
                self.dead.store(true, Ordering::Release);
                self.stop.cancel();
                return Err(error);
            }
            return Ok(id);
        }
        let mut unfinished = UnfinishedOperation {
            session: self,
            id: resume.map(str::to_string),
            armed: true,
        };
        let mut diagnostic = None;
        let operation = async {
            if let Some(id) = resume {
                let coordination = session_lock(&self.namespace, id, true)?;
                let _lease = coordination.lock().await;
                self.capture.lock().unwrap().session_id = Some(id.into());
                match self
                    .cx
                    .send_request(ResumeSessionRequest::new(id.to_string(), &self.workspace))
                    .block_task()
                    .await
                {
                    Ok(_) => {
                        sink("session_resume", json!({"resumed":true}))?;
                        Ok((id.to_string(), coordination.clone()))
                    }
                    Err(e) => {
                        diagnostic = Some(super::diagnostic::Diagnostic::rpc(
                            &self.connection_id,
                            super::diagnostic::Phase::ResumeSession,
                            &e,
                        ));
                        let code = e.code.value();
                        if code == -32002 || code == -32601 {
                            Err(Error::SessionUnavailable)
                        } else {
                            Err(Error::Agent)
                        }
                    }
                }
            } else {
                self.cx
                    .send_request(NewSessionRequest::new(&self.workspace))
                    .block_task()
                    .await
                    .map_err(|error| {
                        diagnostic = Some(super::diagnostic::Diagnostic::rpc(
                            &self.connection_id,
                            super::diagnostic::Phase::NewSession,
                            &error,
                        ));
                        Error::Agent
                    })
                    .and_then(|r| {
                        let id = r.session_id.to_string();
                        let coordination = session_lock(&self.namespace, &id, false)?;
                        Ok((id, coordination))
                    })
            }
        };
        let result = match tokio::time::timeout(Duration::from_secs(30), operation).await {
            Ok(result) => result,
            Err(_) => {
                self.dead.store(true, Ordering::Release);
                self.stop.cancel();
                return Err(Error::AgentTimeout);
            }
        };
        if let Err(error) = super::diagnostic::resolve(
            &self.capture,
            self.callbacks.as_ref(),
            &diagnostic_sink,
            diagnostic.as_ref(),
        ) {
            self.stop.cancel();
            return Err(error);
        }
        if let Ok((id, coordination)) = &result {
            let _lease = coordination.lock().await;
            if let Err(error) = ready(id) {
                self.stop.cancel();
                return Err(error);
            }
            *self.id.lock().unwrap() = Some(id.clone());
            *self.coordination.lock().unwrap() = Some(coordination.clone());
            self.capture.lock().unwrap().session_id = Some(id.clone());
        }
        *self.last_used.lock().unwrap() = Instant::now();
        if result.is_ok() || matches!(&result, Err(Error::SessionUnavailable)) {
            unfinished.armed = false;
        }
        result.map(|(id, _)| id)
    }

    pub async fn prompt(
        &self,
        input: &str,
        sink: EventSink,
        cancel: CancellationToken,
        timeout: Duration,
    ) -> Result<Turn> {
        let diagnostic_sink = sink.clone();
        let _foreground = self
            .callbacks
            .as_ref()
            .map(|scope| scope.enter())
            .transpose()?;
        let sink = self
            .callbacks
            .as_ref()
            .map_or_else(|| sink.clone(), |scope| scope.sink(sink.clone()));
        self.wake()?;
        let deadline = tokio::time::Instant::now() + timeout;
        let slot = tokio::select! {
            slot=self.slots.acquire()=>slot.map_err(|_|Error::Agent)?,
            _=cancel.cancelled()=>return Err(Error::AgentCancelled),
            _=tokio::time::sleep_until(deadline)=>return Err(Error::AgentTimeout),
        };
        let _guard = tokio::select! {
            guard=self.serial.lock()=>guard,
            _=cancel.cancelled()=>return Err(Error::AgentCancelled),
            _=tokio::time::sleep_until(deadline)=>return Err(Error::AgentTimeout),
        };
        if cancel.is_cancelled() {
            return Err(Error::AgentCancelled);
        }
        if !self.healthy() {
            return Err(Error::Agent);
        }
        let id = self.id.lock().unwrap().clone().ok_or(Error::Agent)?;
        let shared_lock = self
            .coordination
            .lock()
            .unwrap()
            .clone()
            .ok_or(Error::Agent)?;
        let _shared_guard = tokio::select! {
            guard=shared_lock.lock()=>guard,
            _=cancel.cancelled()=>return Err(Error::AgentCancelled),
            _=tokio::time::sleep_until(deadline)=>return Err(Error::AgentTimeout),
        };
        let mut unfinished = UnfinishedOperation {
            session: self,
            id: Some(id.clone()),
            armed: true,
        };
        {
            let mut capture = self.capture.lock().unwrap();
            capture.text.clear();
            capture.sink = sink.clone();
            capture.accumulate = true;
            capture.suspend = CancellationToken::new();
            capture.write_grants.clear();
        }
        let suspension = self.capture.lock().unwrap().suspend.clone();
        let _permissions = ClearWriteGrants {
            capture: self.capture.clone(),
        };
        sink("prompt_dispatch", json!({"pid":self.pid}))?;
        let request = self
            .cx
            .send_request(PromptRequest::new(
                id.clone(),
                vec![ContentBlock::Text(TextContent::new(input))],
            ))
            .block_task();
        tokio::pin!(request);
        let mut diagnostic = None;
        let (outcome, request_finished) = tokio::select! {
            biased;
            _=suspension.cancelled()=>(Err(Error::AwaitingHuman),false),
            response=&mut request=>(response.map_err(|error| {
                diagnostic = Some(super::diagnostic::Diagnostic::rpc(
                    &self.connection_id, super::diagnostic::Phase::Prompt, &error));
                Error::Agent
            }),true),
            _=cancel.cancelled()=>(Err(Error::AgentCancelled),false),
            _=tokio::time::sleep_until(deadline)=>(Err(Error::AgentTimeout),false),
        };
        #[cfg(feature = "test-hooks")]
        if request_finished
            && self
                .suspend_completed_response
                .swap(false, Ordering::AcqRel)
        {
            suspension.cancel();
        }
        let mut cancelled_usage = None;
        let outcome = if suspension.is_cancelled() {
            diagnostic = None;
            if let Ok(response) = outcome {
                cancelled_usage = serde_json::to_value(response).ok();
            }
            Err(Error::AwaitingHuman)
        } else {
            outcome
        };
        // Capacity is released before waiting for protocol cancellation acknowledgement.
        drop(slot);
        if matches!(
            outcome,
            Err(Error::AgentCancelled | Error::AgentTimeout | Error::AwaitingHuman)
        ) {
            let sent = self.cx.send_notification(CancelNotification::new(id));
            if sent.is_ok() {
                sink("cancel_sent", json!({"pid":self.pid}))?;
            }
            // Keep polling the request so the Agent can acknowledge cancellation.
            if !request_finished
                && let Ok(Ok(response)) =
                    tokio::time::timeout(Duration::from_secs(3), &mut request).await
            {
                cancelled_usage = serde_json::to_value(response).ok();
            }
            if matches!(outcome, Err(Error::AwaitingHuman)) && cancelled_usage.is_some() {
                unfinished.armed = false;
                self.suspension_state.store(1, Ordering::Release);
            } else {
                self.dead.store(true, Ordering::Release);
                self.stop.cancel();
            }
        }
        self.capture.lock().unwrap().accumulate = false;
        *self.last_used.lock().unwrap() = Instant::now();
        super::diagnostic::resolve(
            &self.capture,
            self.callbacks.as_ref(),
            &diagnostic_sink,
            diagnostic.as_ref(),
        )?;
        let response = match outcome {
            Ok(r) => r,
            Err(e) => {
                if matches!(e, Error::Agent) {
                    self.dead.store(true, Ordering::Release);
                    self.stop.cancel();
                }
                sink(
                    "usage_update",
                    super::usage::event(
                        cancelled_usage.as_ref().unwrap_or(&Value::Null),
                        "interrupted_prompt",
                    ),
                )?;
                return Err(e);
            }
        };
        let wire = serde_json::to_value(response).map_err(|_| Error::Agent)?;
        let usage = super::usage::normalize(&wire);
        sink(
            "usage_update",
            super::usage::event(&wire, "prompt_response"),
        )?;
        let text = std::mem::take(&mut self.capture.lock().unwrap().text);
        unfinished.armed = false;
        Ok(Turn {
            text,
            stop_reason: StopReason::from_acp(wire["stopReason"].as_str().unwrap_or("error")),
            usage,
        })
    }
    pub async fn close(&self) {
        self.request_stop();
        #[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
        if let Some(context) = &self.plain_custody {
            if let Err(error) = context.stop_and_join().await {
                self.capture.lock().unwrap().failure = Some(error);
            }
            self.coordination.lock().unwrap().take();
            return; // Stop/join is not a native Closed acknowledgement.
        }
        self.exited.cancelled().await;
        self.coordination.lock().unwrap().take();
    }
    pub(crate) fn request_stop(&self) {
        self.stop.cancel();
    }
}
struct ClearWriteGrants {
    capture: Arc<Mutex<Capture>>,
}
impl Drop for ClearWriteGrants {
    fn drop(&mut self) {
        self.capture.lock().unwrap().write_grants.clear();
    }
}
struct UnfinishedOperation<'a> {
    session: &'a Session,
    id: Option<String>,
    armed: bool,
}
impl Drop for UnfinishedOperation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.session.dead.store(true, Ordering::Release);
            self.session.capture.lock().unwrap().accumulate = false;
            if let Some(id) = &self.id {
                let _ = self
                    .session
                    .cx
                    .send_notification(CancelNotification::new(id.clone()));
            }
            let stop = self.session.stop.clone();
            // Allow the queued cancel notification to flush, then tear down.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                stop.cancel();
            });
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
