use crate::{
    Error, Result,
    acp::{EventSink, Pool, SessionReady},
    definition::{AgentNode, LoadedDefinition, Node},
    envelope::{Envelope, EnvelopeMeta, StopReason, Usage},
    event::{self, Event, NewEvent},
    state::{ErrorClass, FlowStatus, NodeStatus},
    store::{NodeInstance, Store},
    template,
    workspace::Workspace,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

/// Receives committed, redacted events in sequence order. Do not reenter Store.
pub type Observer = Arc<dyn Fn(&Event) -> Result<()> + Send + Sync>;
struct State {
    store: Mutex<Store>,
    observer: Observer,
}
impl State {
    fn write<T>(&self, operation: impl FnOnce(&mut Store) -> Result<T>) -> Result<T> {
        let mut store = self.store.lock().unwrap();
        let before = store.latest_sequence()?;
        let result = operation(&mut store)?;
        for event in store.events_after(before)? {
            (self.observer)(&event)?;
        }
        Ok(result)
    }
}
pub struct Engine {
    state: Arc<State>,
    pool: Pool,
    active: Arc<Mutex<BTreeMap<String, CancellationToken>>>,
}
pub struct Outcome {
    pub id: String,
    pub status: FlowStatus,
    pub output: Option<Envelope>,
}
impl Engine {
    pub fn new(store: Store, observer: Observer) -> Self {
        Self {
            state: Arc::new(State {
                store: Mutex::new(store),
                observer,
            }),
            pool: Pool::default(),
            active: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
    pub fn create(
        &self,
        id: &str,
        definition: &LoadedDefinition,
        input: &Value,
        workspace: &Path,
    ) -> Result<()> {
        definition.validate_input(input)?;
        std::fs::create_dir_all(workspace).map_err(|_| Error::Workspace)?;
        let workspace = dunce::canonicalize(workspace).map_err(|_| Error::Workspace)?;
        self.state
            .write(|store| store.create_flow(id, definition, input, &workspace))?;
        Ok(())
    }
    pub fn cancel(&self, id: &str) -> Result<()> {
        self.state
            .write(|store| store.terminate(id, FlowStatus::Cancelled, "external_cancel"))?;
        if let Some(token) = self.active.lock().unwrap().get(id) {
            token.cancel();
        }
        Ok(())
    }
    pub async fn shutdown(&self) {
        self.pool.shutdown().await;
    }
    pub async fn drive(&self, id: &str) -> Result<Outcome> {
        let _lock = self.state.store.lock().unwrap().lock_flow(id)?;
        {
            let store = self.state.store.lock().unwrap();
            crate::recovery::scan(&store)?;
        }
        let token = CancellationToken::new();
        self.active.lock().unwrap().insert(id.into(), token.clone());
        let _registration = Registration {
            active: self.active.clone(),
            id: id.into(),
        };
        loop {
            let flow = self.state.store.lock().unwrap().flow(id)?;
            if flow.status.terminal() {
                return self.outcome(id);
            }
            if matches!(
                flow.status,
                FlowStatus::WaitingHuman | FlowStatus::WaitingSignal
            ) {
                return Ok(Outcome {
                    id: id.into(),
                    status: flow.status,
                    output: None,
                });
            }
            let node_id = flow.current_node_ids.first().ok_or(Error::Corrupt)?;
            let mut instance = self.state.store.lock().unwrap().node(node_id)?;
            let definition = LoadedDefinition::from_frozen(flow.definition.clone())?;
            let node = definition
                .definition
                .nodes
                .iter()
                .find(|n| n.id() == instance.node_id)
                .ok_or(Error::Corrupt)?;
            let action =
                crate::recovery::node_action(&self.state.store.lock().unwrap(), &instance)?;
            if matches!(action, crate::recovery::RecoveryAction::Advance { .. }) {
                self.advance(&definition, node, &instance)?;
                continue;
            }
            if instance.status == NodeStatus::Failed {
                let limit = match node {
                    Node::Agent(a) => a.limits.retry.max_attempts,
                    _ => 1,
                };
                if instance.error_class == Some(ErrorClass::Transient) && instance.attempt < limit {
                    self.state
                        .write(|store| store.retry_node(&instance.id, limit))?;
                    continue;
                }
                self.state.write(|store| {
                    store.terminate(id, FlowStatus::Failed, "node_failure_exhausted")
                })?;
                continue;
            }
            let recovering = instance.status == NodeStatus::Running;
            if instance.status == NodeStatus::Pending {
                self.retry_wait(&instance, &token).await?;
                if self.state.store.lock().unwrap().flow(id)?.status != FlowStatus::Running {
                    continue;
                }
                let input = match self.input(&definition, node, &instance, &flow.input) {
                    Ok(input) => input,
                    Err(error @ (Error::Corrupt | Error::Storage)) => return Err(error),
                    Err(_) => {
                        self.state.write(|store| {
                            store.terminate(id, FlowStatus::Failed, "input_resolution")
                        })?;
                        continue;
                    }
                };
                let started = self
                    .state
                    .write(|store| store.start_node(&instance.id, &input))?;
                if !started.drive {
                    continue;
                }
                instance = self.state.store.lock().unwrap().node(&instance.id)?;
            }
            if instance.status != NodeStatus::Running {
                return Err(Error::Transition);
            }
            let result = match node {
                Node::Agent(agent) => {
                    let execution = self.agent(
                        &definition,
                        agent,
                        &instance,
                        &flow.workspace,
                        recovering,
                        token.clone(),
                    );
                    tokio::pin!(execution);
                    loop {
                        tokio::select! {
                            result=&mut execution=>break result,
                            _=tokio::time::sleep(Duration::from_millis(100))=>{
                                if self.state.store.lock().unwrap().flow(id)?.status.terminal(){token.cancel();}
                            }
                        }
                    }
                }
                Node::Gate(gate) => {
                    let outputs = self.state.store.lock().unwrap().completed_outputs(id)?;
                    definition.route(gate, &outputs).and_then(|decision| {
                        let mut envelope = Envelope::normalize(
                            meta(&instance),
                            String::new(),
                            StopReason::EndTurn,
                            zero_usage(),
                            None,
                        )?;
                        envelope.structured =
                            serde_json::to_value(decision).map_err(|_| Error::Storage)?;
                        Ok(envelope)
                    })
                }
            };
            if self.state.store.lock().unwrap().flow(id)?.status.terminal() {
                continue;
            }
            match result {
                Ok(envelope) => {
                    self.state
                        .write(|store| store.complete_node(&instance.id, &envelope))?;
                    if matches!(node, Node::Gate(_)) {
                        fault_hook("gate-complete", &instance.node_id);
                    }
                }
                Err(error) => {
                    let class = match error {
                        Error::Agent | Error::AgentTimeout => ErrorClass::Transient,
                        Error::Storage | Error::Corrupt | Error::Conflict => return Err(error),
                        _ => ErrorClass::Permanent,
                    };
                    let code = match error {
                        Error::MissingFallback => "missing_fallback",
                        Error::AgentTimeout => "timeout",
                        Error::AgentCancelled => "cancelled",
                        Error::Agent => "agent_connection",
                        _ => "contract",
                    };
                    self.state
                        .write(|store| store.fail_node(&instance.id, class, code))?;
                }
            }
        }
    }
    fn input(
        &self,
        definition: &LoadedDefinition,
        node: &Node,
        instance: &NodeInstance,
        input: &Value,
    ) -> Result<String> {
        if let Some(input) = &instance.input_snapshot {
            return Ok(input.clone());
        }
        let outputs = self
            .state
            .store
            .lock()
            .unwrap()
            .completed_outputs(&instance.flow_instance_id)?;
        match node {
            Node::Agent(agent) => {
                let values = outputs
                    .iter()
                    .map(|(id, e)| Ok((id.clone(), e.as_value()?)))
                    .collect::<Result<_>>()?;
                definition.prepare_input(
                    agent,
                    &template::Context {
                        flow_input: input,
                        completed: &values,
                    },
                )
            }
            Node::Gate(gate) => {
                let reference = template::output_ref(&gate.input.source)?;
                let upstream = outputs
                    .get(&reference.node_id)
                    .ok_or(Error::MissingOutput)?
                    .as_value()?;
                event::encode(
                    &template::lookup(&upstream, &reference.fields)
                        .cloned()
                        .unwrap_or(Value::Null),
                )
            }
        }
    }
    async fn retry_wait(&self, node: &NodeInstance, cancel: &CancellationToken) -> Result<()> {
        if node.attempt == 1 {
            return Ok(());
        }
        let scheduled = self
            .state
            .store
            .lock()
            .unwrap()
            .events(Some(&node.flow_instance_id))?
            .into_iter()
            .rev()
            .find(|e| {
                e.kind == "RetryScheduled"
                    && e.node_instance_id.as_deref() == Some(&node.id)
                    && e.payload["next_attempt"] == node.attempt
            })
            .ok_or(Error::Corrupt)?;
        let delay = remaining(
            &format!("{}s", 1u64 << (node.attempt - 1).min(5)),
            &scheduled.ts,
        )?;
        let wait = tokio::time::sleep(delay);
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _=&mut wait=>break,
                _=cancel.cancelled()=>break,
                _=tokio::time::sleep(Duration::from_millis(100))=>{if self.state.store.lock().unwrap().flow(&node.flow_instance_id)?.status.terminal(){break;}}
            }
        }
        Ok(())
    }
    fn advance(
        &self,
        definition: &LoadedDefinition,
        node: &Node,
        instance: &NodeInstance,
    ) -> Result<()> {
        let envelope = instance.output_envelope.as_ref().ok_or(Error::Corrupt)?;
        let (edge, decision) = match node {
            Node::Agent(_) => (
                definition
                    .definition
                    .edges
                    .iter()
                    .find(|e| e.from == instance.node_id)
                    .ok_or(Error::Corrupt)?,
                json!({"sequential":true}),
            ),
            Node::Gate(_) => {
                let id = envelope.structured["edge"].as_str().ok_or(Error::Corrupt)?;
                (
                    definition
                        .definition
                        .edges
                        .iter()
                        .find(|e| e.id == id && e.from == instance.node_id)
                        .ok_or(Error::Corrupt)?,
                    envelope.structured.clone(),
                )
            }
        };
        self.state
            .write(|store| store.advance(&instance.id, &edge.to, decision))?;
        Ok(())
    }
    fn outcome(&self, id: &str) -> Result<Outcome> {
        let store = self.state.store.lock().unwrap();
        let flow = store.flow(id)?;
        let agents: Vec<_> = flow
            .definition
            .definition
            .nodes
            .iter()
            .filter_map(|n| match n {
                Node::Agent(a) => Some(a.id.as_str()),
                _ => None,
            })
            .collect();
        let mut output = None;
        for event in store
            .events(Some(id))?
            .iter()
            .rev()
            .filter(|e| e.kind == "NodeComplete" && e.payload["_engine_audit_only"] != true)
        {
            if let Some(id) = &event.node_instance_id {
                let node = store.node(id)?;
                if agents.contains(&node.node_id.as_str()) {
                    output = node.output_envelope;
                    break;
                }
            }
        }
        if flow.status == FlowStatus::Succeeded && output.is_none() {
            return Err(Error::Corrupt);
        }
        Ok(Outcome {
            id: id.into(),
            status: flow.status,
            output,
        })
    }
    async fn agent(
        &self,
        definition: &LoadedDefinition,
        agent: &AgentNode,
        node: &NodeInstance,
        workspace: &Path,
        recovering: bool,
        cancel: CancellationToken,
    ) -> Result<Envelope> {
        let runtime = definition
            .runtimes
            .get(&agent.runtime)
            .ok_or(Error::Configuration)?;
        let sink = self.sink(node, workspace, &agent.workdir_policy.deny)?;
        sink(
            "usage_update",
            json!({"usage":Usage::default(),"source":"pending_turn"}),
        )?;
        let state = self.state.clone();
        let instance = node.id.clone();
        let flow_id = node.flow_instance_id.clone();
        let ready: SessionReady = Arc::new(move |id| {
            state.write(|store| {
                if store.flow(&flow_id)?.status != FlowStatus::Running {
                    return Err(Error::AgentCancelled);
                }
                let generation = store.latest_sequence()? as u64 + 1;
                let outcome = store.set_session(&instance, id, generation)?;
                if store.flow(&flow_id)?.status != FlowStatus::Running {
                    return Err(Error::AgentCancelled);
                }
                Ok(outcome)
            })?;
            Ok(())
        });
        let timeout = remaining(
            &agent.limits.timeout,
            node.started_at.as_deref().ok_or(Error::Corrupt)?,
        )?;
        if timeout.is_zero() {
            return Err(Error::AgentTimeout);
        }
        let started = tokio::time::Instant::now();
        let operation = async {
            let session = loop {
                match self
                    .pool
                    .get_or_spawn(
                        (&agent.runtime, &node.id),
                        runtime,
                        workspace,
                        &agent.workdir_policy.deny,
                        &agent.permission,
                        sink.clone(),
                    )
                    .await
                {
                    Ok(session) => break session,
                    Err(Error::Busy) => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(error) => return Err(error),
                }
            };
            let mut input = node.input_snapshot.clone().ok_or(Error::Corrupt)?;
            let result = session
                .open(
                    if recovering {
                        node.resume_token.as_deref()
                    } else {
                        None
                    },
                    sink.clone(),
                    ready.clone(),
                )
                .await;
            match result {
                Ok(_) => {}
                Err(Error::SessionUnavailable) => {
                    sink(
                        "recovery",
                        json!({"strategy":"rebuild","attempt":node.attempt}),
                    )?;
                    session.open(None, sink.clone(), ready).await?;
                    if let Some(progress) = &node.progress_snapshot {
                        input.push_str(&progress.injection()?);
                        sink(
                            "recovery_summary",
                            json!({"summary":progress,"input_hash":event::digest(node.input_snapshot.as_deref().unwrap_or_default().as_bytes())}),
                        )?;
                    }
                }
                Err(e) => return Err(e),
            }
            if recovering {
                sink(
                    "recovery",
                    json!({"attempt":node.attempt,"same_attempt":true}),
                )?;
            }
            Ok((session, input))
        };
        let (session, input) = tokio::select! {
            result=operation=>result?,
            _=tokio::time::sleep(timeout)=>return Err(Error::AgentTimeout),
            _=cancel.cancelled()=>return Err(Error::AgentCancelled),
        };
        let turn = session
            .prompt(
                &input,
                sink,
                cancel,
                timeout.saturating_sub(started.elapsed()),
            )
            .await?;
        Envelope::normalize(
            meta(node),
            turn.text,
            turn.stop_reason,
            turn.usage,
            definition.schemas.get(&agent.id),
        )
    }
    fn sink(&self, node: &NodeInstance, workspace: &Path, deny: &[String]) -> Result<EventSink> {
        let state = self.state.clone();
        let node = node.clone();
        let run = uuid::Uuid::new_v4().to_string();
        let counter = AtomicU64::new(0);
        let policy = Workspace::new(workspace, deny)?;
        let dispatched = std::sync::atomic::AtomicBool::new(false);
        Ok(Arc::new(move |kind, mut payload| {
            payload["attempt"] = json!(node.attempt);
            let pause = kind == "session_update"
                && dispatched.load(Ordering::Acquire)
                && matches!(
                    payload
                        .pointer("/update/sessionUpdate")
                        .and_then(Value::as_str),
                    Some("agent_message_chunk" | "tool_call" | "tool_call_update")
                );
            let event = NewEvent {
                event_id: format!(
                    "{}:{}:{run}:{}",
                    node.id,
                    node.attempt,
                    counter.fetch_add(1, Ordering::Relaxed)
                ),
                flow_instance_id: node.flow_instance_id.clone(),
                node_instance_id: Some(node.id.clone()),
                kind: kind.into(),
                payload,
            };
            state.write(|store| {
                let current = store.node(&node.id)?;
                if (kind == "node_progress"
                    || (kind == "session_update" && dispatched.load(Ordering::Acquire)))
                    && current.status == NodeStatus::Running
                    && current.attempt == node.attempt
                {
                    let mut progress = current.progress_snapshot.unwrap_or_default();
                    if kind == "session_update" {
                        progress.update(&event.payload["update"], &policy);
                    }
                    store.record_progress(event, &progress)
                } else {
                    store.record(event)
                }
            })?;
            if kind == "prompt_dispatch" {
                dispatched.store(true, Ordering::Release);
            }
            if pause {
                fault_hook("agent-update", &node.node_id);
            }
            Ok(())
        }))
    }
}
struct Registration {
    active: Arc<Mutex<BTreeMap<String, CancellationToken>>>,
    id: String,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.active.lock().unwrap().remove(&self.id);
    }
}
fn meta(node: &NodeInstance) -> EnvelopeMeta {
    EnvelopeMeta {
        node_id: node.node_id.clone(),
        attempt: node.attempt,
        events_ref: format!(
            "eventlog://{}/{}/{}",
            node.flow_instance_id, node.node_id, node.attempt
        ),
        started_at: node.started_at.clone().unwrap_or_default(),
        finished_at: event::timestamp(),
    }
}
fn zero_usage() -> Usage {
    Usage {
        input_tokens: Some(0),
        output_tokens: Some(0),
        cache_read_tokens: Some(0),
        cache_write_tokens: Some(0),
    }
}
fn remaining(limit: &str, started: &str) -> Result<Duration> {
    let duration = humantime::parse_duration(limit).map_err(|_| Error::Configuration)?;
    let start = started
        .trim_end_matches('Z')
        .parse::<f64>()
        .map_err(|_| Error::Corrupt)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::Corrupt)?
        .as_secs_f64();
    Ok(duration.saturating_sub(Duration::from_secs_f64((now - start).max(0.0))))
}
fn fault_hook(boundary: &str, node: &str) {
    #[cfg(feature = "test-hooks")]
    if std::env::var("ACPFLOW_TEST_PAUSE").ok().as_deref() == Some(&format!("{boundary}:{node}")) {
        if let Some(path) = std::env::var_os("ACPFLOW_TEST_MARKER") {
            let _ = std::fs::write(path, b"paused");
        }
        loop {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let _ = (boundary, node);
}
