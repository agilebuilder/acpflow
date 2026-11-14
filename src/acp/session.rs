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
        atomic::{AtomicBool, Ordering},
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
}

pub struct Session {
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
                        let code = serde_json::to_value(&e)
                            .ok()
                            .and_then(|v| v["code"].as_i64());
                        if code == Some(-32002) || code == Some(-32601) {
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
                    .map_err(|_| Error::Agent)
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
        let failure = self.capture.lock().unwrap().failure.take();
        if let Some(error) = failure {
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
        let deadline = tokio::time::Instant::now() + timeout;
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
        }
        sink("prompt_dispatch", json!({"pid":self.pid}))?;
        let request = self
            .cx
            .send_request(PromptRequest::new(
                id.clone(),
                vec![ContentBlock::Text(TextContent::new(input))],
            ))
            .block_task();
        tokio::pin!(request);
        let outcome = tokio::select! {
            response=&mut request=>response.map_err(|_|Error::Agent),
            _=cancel.cancelled()=>Err(Error::AgentCancelled),
            _=tokio::time::sleep_until(deadline)=>Err(Error::AgentTimeout),
        };
        let mut cancelled_usage = None;
        if matches!(outcome, Err(Error::AgentCancelled | Error::AgentTimeout)) {
            let sent = self.cx.send_notification(CancelNotification::new(id));
            if sent.is_ok() {
                sink("cancel_sent", json!({"pid":self.pid}))?;
            }
            // Keep polling the request so the Agent can acknowledge cancellation.
            if let Ok(Ok(response)) =
                tokio::time::timeout(Duration::from_secs(3), &mut request).await
            {
                cancelled_usage = serde_json::to_value(response).ok();
            }
            self.dead.store(true, Ordering::Release);
            self.stop.cancel();
        }
        self.capture.lock().unwrap().accumulate = false;
        *self.last_used.lock().unwrap() = Instant::now();
        let failure = self.capture.lock().unwrap().failure.take();
        if let Some(error) = failure {
            return Err(error);
        }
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
        self.stop.cancel();
        self.exited.cancelled().await;
        self.coordination.lock().unwrap().take();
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
