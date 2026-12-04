//! Bounded JSON-lines carrier for the pinned ACP SDK Channel.
//!
//! This is transport policy, not caller authority or controller recovery. The
//! owner must quarantine its controllers on every return from `run`. Only SDK
//! responses may use the default channel. Explicit constructors additionally
//! admit bounded native permissions/forms, never general host IO.
//! Projected notifications use `EventSink` to preserve event backpressure.
use agent_client_protocol::{
    Channel, RawJsonRpcMessage, TransportFrame,
    v1::schema::{
        CancelNotification, PermissionOptionKind, RequestPermissionRequest, SessionNotification,
    },
};
use futures_util::StreamExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
};
use tokio_util::sync::CancellationToken;

pub const MAX_BYTES: usize = 1024 * 1024;
pub const MAX_EVENTS: usize = 256;
pub const MAX_REQUESTS: usize = 32;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

enum OfferedKind {
    Permission(BTreeSet<String>),
    Question(Box<super::question::QuestionSchema>),
}
struct Offered {
    kind: OfferedKind,
    bytes: usize,
}
#[derive(Default)]
struct Pending {
    incoming: BTreeSet<String>,
    outgoing: BTreeMap<String, Offered>,
    bytes: usize,
}
impl Pending {
    fn full(&self) -> bool {
        self.incoming.len() + self.outgoing.len() >= MAX_REQUESTS
    }
}

/// Fixed machine classification only. No peer/native error body is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disconnect {
    Eof,
    InvalidFrame,
    InputTooLarge,
    InflightLimit,
    DuplicateId,
    SlowConsumer,
    OutputTooLarge,
    Io,
    SdkClosed,
    InvalidSdkOutput,
    CancelRejected,
}

struct Queued {
    bytes: Vec<u8>,
    _bytes: OwnedSemaphorePermit,
    _frame: OwnedSemaphorePermit,
    delivered: oneshot::Sender<()>,
}
#[derive(Clone)]
pub struct EventSink {
    queue: mpsc::Sender<Queued>,
    bytes: Arc<Semaphore>,
    frames: Arc<Semaphore>,
    closed: CancellationToken,
}
impl EventSink {
    pub(crate) async fn closed(&self) {
        self.closed.cancelled().await;
    }
    pub(crate) fn disconnect(&self) {
        self.closed.cancel();
    }
    /// Enqueue one already-safe projection. Never block an Engine observer.
    /// The receipt completes only after its full line is written and flushed.
    /// Exhaustion revokes this connection; it never silently drops progress.
    pub fn send(&self, event: SessionNotification) -> Result<oneshot::Receiver<()>, Disconnect> {
        self.enqueue(serde_json::json!({"jsonrpc":"2.0","method":"session/update","params":event}))
    }
    /// Preserve the versioned canonical frame bytes used for retention.
    pub(crate) fn canonical(
        &self,
        item: &super::conversation::ConversationItem,
    ) -> Result<oneshot::Receiver<()>, Disconnect> {
        let bytes = item.encoded_bytes().map_err(|_| Disconnect::InvalidFrame)?;
        self.queue_bytes(bytes)
    }
    /// Trusted replacement view, separate from the canonical conversation.
    /// Receipts retain the same bounded queue and flush-before-response promise.
    pub(crate) fn view(
        &self,
        session: &agent_client_protocol::v1::schema::SessionId,
        view: serde_json::Value,
    ) -> Result<oneshot::Receiver<()>, Disconnect> {
        self.enqueue(serde_json::json!({"jsonrpc":"2.0","method":"_acpflow/view","params":{"sessionId":session,"_meta":{"acpflow/integration":view}}}))
    }
    fn enqueue(&self, value: serde_json::Value) -> Result<oneshot::Receiver<()>, Disconnect> {
        let fail = |reason| {
            self.closed.cancel();
            reason
        };
        if self.closed.is_cancelled() {
            return Err(Disconnect::SlowConsumer);
        }
        let mut bytes = serde_json::to_vec(&value).map_err(|_| fail(Disconnect::InvalidFrame))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_BYTES {
            return Err(fail(Disconnect::OutputTooLarge));
        }
        self.queue_bytes(bytes)
    }
    fn queue_bytes(&self, bytes: Vec<u8>) -> Result<oneshot::Receiver<()>, Disconnect> {
        let fail = |reason| {
            self.closed.cancel();
            reason
        };
        if self.closed.is_cancelled() {
            return Err(Disconnect::SlowConsumer);
        }
        if bytes.len() > MAX_BYTES {
            return Err(fail(Disconnect::OutputTooLarge));
        }
        let byte_permit = self
            .bytes
            .clone()
            .try_acquire_many_owned(bytes.len() as u32)
            .map_err(|_| fail(Disconnect::SlowConsumer))?;
        let frame_permit = self
            .frames
            .clone()
            .try_acquire_owned()
            .map_err(|_| fail(Disconnect::SlowConsumer))?;
        let (delivered, receipt) = oneshot::channel();
        self.queue
            .try_send(Queued {
                bytes,
                _bytes: byte_permit,
                _frame: frame_permit,
                delivered,
            })
            .map_err(|_| fail(Disconnect::SlowConsumer))?;
        Ok(receipt)
    }
}

pub struct Wire {
    peer: Channel,
    events: mpsc::Receiver<Queued>,
    sink: EventSink,
    permissions: bool,
    questions: bool,
}
struct CloseOnDrop(CancellationToken);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
impl Wire {
    /// Return the SDK endpoint, bounded projection sink and one-shot IO owner.
    pub fn new() -> (Channel, EventSink, Self) {
        Self::configured(false, false)
    }
    /// Transport capability only. Owners must authenticate and bind each RPC
    /// to a current durable permission, and bound SDK publication before send.
    pub fn with_permissions() -> (Channel, EventSink, Self) {
        Self::configured(true, false)
    }
    /// Native forms are transport-only: the controller must separately bind the
    /// current caller, operation, epoch, generation and frozen declaration.
    /// No serving entry point selects this constructor until its own gate passes.
    pub fn with_questions() -> (Channel, EventSink, Self) {
        Self::configured(true, true)
    }
    fn configured(permissions: bool, questions: bool) -> (Channel, EventSink, Self) {
        let (sdk, peer) = Channel::duplex();
        let (queue, events) = mpsc::channel(MAX_EVENTS);
        let sink = EventSink {
            queue,
            bytes: Arc::new(Semaphore::new(MAX_BYTES)),
            frames: Arc::new(Semaphore::new(MAX_EVENTS)),
            closed: CancellationToken::new(),
        };
        (
            sdk,
            sink.clone(),
            Self {
                peer,
                events,
                sink,
                permissions,
                questions,
            },
        )
    }
    /// Cancellation notifications take a synchronous, sealed control path.
    /// Other notifications and unsolicited peer responses cannot fill SDK
    /// queues. The caller must keep its SDK handle alive throughout this call.
    pub async fn run<R, W, F>(self, mut input: R, mut output: W, cancel: F) -> Disconnect
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
        F: Fn(CancelNotification) -> Result<(), Disconnect>,
    {
        let Self {
            peer,
            mut events,
            sink,
            permissions,
            questions,
        } = self;
        let _close_on_drop = CloseOnDrop(sink.closed.clone());
        let (mut sdk_out, sdk_in) = peer.into_parts();
        let pending = Arc::new(Mutex::new(Pending::default()));
        let reads = async {
            let mut line = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = match input.read(&mut chunk).await {
                    Ok(n) => n,
                    Err(_) => return Disconnect::Io,
                };
                if n == 0 {
                    return if line.is_empty() {
                        Disconnect::Eof
                    } else {
                        Disconnect::InvalidFrame
                    };
                }
                for byte in &chunk[..n] {
                    if *byte != b'\n' {
                        if line.len() == MAX_BYTES {
                            return Disconnect::InputTooLarge;
                        }
                        line.push(*byte);
                        continue;
                    }
                    let frame = match serde_json::from_slice::<RawJsonRpcMessage>(&line) {
                        Ok(v) => v,
                        Err(_) => return Disconnect::InvalidFrame,
                    };
                    if questions
                        && matches!(&frame,RawJsonRpcMessage::Request(request) if request.method.as_ref()=="_acpflow/answer")
                        && super::question::raw_value(&line, MAX_BYTES).is_err()
                    {
                        return Disconnect::InvalidFrame;
                    }
                    // Keep raw form replies until duplicate-key validation, before
                    // the pinned SDK can normalize content or unknown annotations.
                    let raw_question = if let RawJsonRpcMessage::Response(ref reply) = frame {
                        let key = serde_json::to_string(reply.id()).unwrap_or_default();
                        let ids = pending.lock().unwrap_or_else(|p| p.into_inner());
                        if ids
                            .outgoing
                            .get(&key)
                            .is_some_and(|o| matches!(o.kind, OfferedKind::Question(_)))
                        {
                            Some(super::question::raw_value(&line, MAX_BYTES).ok())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    line.clear();
                    match frame {
                        RawJsonRpcMessage::Request(ref request) => {
                            let key = match serde_json::to_string(&request.id) {
                                Ok(v) => v,
                                Err(_) => return Disconnect::InvalidFrame,
                            };
                            {
                                let mut ids = pending.lock().unwrap_or_else(|p| p.into_inner());
                                if ids.incoming.contains(&key) {
                                    return Disconnect::DuplicateId;
                                }
                                if ids.full() {
                                    return Disconnect::InflightLimit;
                                }
                                ids.incoming.insert(key);
                            }
                            if sdk_in
                                .unbounded_send(TransportFrame::Single(frame))
                                .is_err()
                            {
                                return Disconnect::SdkClosed;
                            }
                        }
                        RawJsonRpcMessage::Notification(note)
                            if note.method.as_ref() == "session/cancel" =>
                        {
                            let Some(params) = note.params else {
                                return Disconnect::InvalidFrame;
                            };
                            let value = params.into_value();
                            let request = match serde_json::from_value(value) {
                                Ok(v) => v,
                                Err(_) => return Disconnect::InvalidFrame,
                            };
                            if let Err(reason) = cancel(request) {
                                return reason;
                            }
                        }
                        RawJsonRpcMessage::Response(response) if permissions => {
                            let key = match serde_json::to_string(response.id()) {
                                Ok(v) => v,
                                Err(_) => return Disconnect::InvalidFrame,
                            };
                            let offered = {
                                let mut ids = pending.lock().unwrap_or_else(|p| p.into_inner());
                                let Some(offered) = ids.outgoing.remove(&key) else {
                                    continue;
                                };
                                ids.bytes -= offered.bytes;
                                offered
                            };
                            let value =
                                match serde_json::to_value(RawJsonRpcMessage::Response(response)) {
                                    Ok(v) => v,
                                    Err(_) => return Disconnect::InvalidFrame,
                                };
                            let clean = match offered.kind {
                                OfferedKind::Permission(options) => {
                                    permission_response(value, &options)
                                }
                                OfferedKind::Question(schema) => {
                                    question_response(raw_question.flatten(), &schema, &value["id"])
                                }
                            };
                            if sdk_in
                                .unbounded_send(TransportFrame::Single(clean))
                                .is_err()
                            {
                                return Disconnect::SdkClosed;
                            }
                        }
                        _ => {} // Unknown/duplicate replies and other notifications carry no grant.
                    }
                }
            }
        };
        let writes = async {
            loop {
                tokio::select! {
                    event = events.recv() => {
                        let Some(event) = event else { return Disconnect::SdkClosed; };
                        if write_line(&mut output, &event.bytes).await.is_err() { return Disconnect::Io; }
                        // A flush receipt also makes capacity reusable. Release
                        // permits before waking a concurrent streaming sender.
                        drop(event._bytes);
                        drop(event._frame);
                        let _ = event.delivered.send(());
                        // Permits remain charged through the completed flush.
                    }
                    frame = sdk_out.next() => {
                        let Some(TransportFrame::Single(frame)) = frame else { return Disconnect::InvalidSdkOutput; };
                        if let RawJsonRpcMessage::Request(request) = frame {
                            let method = request.method.to_string();
                            let value = match serde_json::to_value(RawJsonRpcMessage::Request(request)) { Ok(v)=>v, Err(_)=>return Disconnect::InvalidSdkOutput };
                            let kind = if permissions && method == "session/request_permission" {
                                let typed: RequestPermissionRequest = match serde_json::from_value(value["params"].clone()) {Ok(v)=>v,Err(_)=>return Disconnect::InvalidSdkOutput};
                                if typed.options.is_empty() || typed.options.len()>2 || typed.options.iter().any(|o|!matches!(o.kind,PermissionOptionKind::AllowOnce|PermissionOptionKind::RejectOnce)) {return Disconnect::InvalidSdkOutput;}
                                let options: BTreeSet<_> = typed.options.iter().map(|o|o.option_id.to_string()).collect();
                                if options.len()!=typed.options.len() || options.iter().any(|id|id.is_empty()) {return Disconnect::InvalidSdkOutput;}
                                OfferedKind::Permission(options)
                            } else if questions && method == "elicitation/create" {
                                match question_offer(&value["params"]) { Some(schema)=>OfferedKind::Question(Box::new(schema)), None=>return Disconnect::InvalidSdkOutput }
                            } else { return Disconnect::InvalidSdkOutput; };
                            let key = match serde_json::to_string(&value["id"]) {Ok(v)=>v,Err(_)=>return Disconnect::InvalidSdkOutput};
                            let mut bytes = match serde_json::to_vec(&value) { Ok(v)=>v,Err(_)=>return Disconnect::InvalidSdkOutput };bytes.push(b'\n');
                            if bytes.len()>MAX_BYTES {return Disconnect::OutputTooLarge;}
                            {
                                let mut ids=pending.lock().unwrap_or_else(|p|p.into_inner());
                                if ids.outgoing.contains_key(&key) {return Disconnect::InvalidSdkOutput;}
                                if ids.full() {return Disconnect::InflightLimit;}
                                if ids.bytes+bytes.len()>MAX_BYTES {return Disconnect::OutputTooLarge;}
                                ids.bytes+=bytes.len();ids.outgoing.insert(key,Offered{kind,bytes:bytes.len()});
                            }
                            if write_line(&mut output,&bytes).await.is_err() {return Disconnect::Io;}
                            continue;
                        }
                        let RawJsonRpcMessage::Response(response)=frame else {return Disconnect::InvalidSdkOutput;};
                        let key = match serde_json::to_string(response.id()) { Ok(v)=>v, Err(_)=>return Disconnect::InvalidSdkOutput };
                        if !pending.lock().unwrap_or_else(|p|p.into_inner()).incoming.contains(&key) { return Disconnect::InvalidSdkOutput; }
                        let mut value = match serde_json::to_value(RawJsonRpcMessage::Response(response)) { Ok(v)=>v, Err(_)=>return Disconnect::InvalidSdkOutput };
                        if let Some(error) = value.get_mut("error") {
                            let code = error.get("code").and_then(|v|v.as_i64()).unwrap_or(-32603);
                            let label = match code { -32700=>"parse_error", -32600=>"invalid_request", -32601=>"method_not_found", -32602=>"invalid_params", -32010=>"operation_busy", -32011=>"not_initialized", -32012=>"unsupported_capability", -32013=>"output_too_large", -32014=>"permission_denied", -32015=>"operation_unavailable", -32016=>"idempotency_conflict", -32017=>"operation_pending", -32018=>"history_unavailable", -32019=>"cursor_ahead", -32020=>"cursor_expired", _=>"request_failed" };
                            *error = serde_json::json!({"code":code,"message":label,"data":{"v":1,"code":label,"correlationId":uuid::Uuid::new_v4().simple().to_string(),"retryable":false}});
                        }
                        let mut bytes = match serde_json::to_vec(&value) { Ok(v)=>v, Err(_)=>return Disconnect::InvalidSdkOutput };
                        bytes.push(b'\n');
                        if bytes.len() > MAX_BYTES { return Disconnect::OutputTooLarge; }
                        if write_line(&mut output, &bytes).await.is_err() { return Disconnect::Io; }
                        pending.lock().unwrap_or_else(|p|p.into_inner()).incoming.remove(&key);
                    }
                }
            }
        };
        let result = tokio::select! {
            reason = reads => reason,
            reason = writes => reason,
            _ = sink.closed.cancelled() => Disconnect::SlowConsumer,
        };
        sink.closed.cancel();
        result
    }
}

fn question_offer(value: &serde_json::Value) -> Option<super::question::QuestionSchema> {
    let object = value.as_object()?;
    if object.keys().any(|k| {
        !matches!(
            k.as_str(),
            "mode" | "sessionId" | "toolCallId" | "message" | "requestedSchema" | "_meta"
        )
    }) || value["mode"] != "form"
        || value["sessionId"].as_str().is_none_or(|s| s.is_empty())
        || value
            .get("toolCallId")
            .is_some_and(|v| !v.is_null() && !v.is_string())
    {
        return None;
    }
    let message = value["message"].as_str()?;
    if message.len() > MAX_BYTES
        || super::question::sensitive(&serde_json::Value::String(message.into()), &[])
    {
        return None;
    }
    super::question::QuestionSchema::new(&value["requestedSchema"], &[]).ok()
}
fn question_response(
    value: Option<serde_json::Value>,
    schema: &super::question::QuestionSchema,
    id: &serde_json::Value,
) -> RawJsonRpcMessage {
    let clean = value.and_then(|v| {
        if v.get("error").is_some() {
            return None;
        }
        let result = v.get("result")?.as_object()?;
        if result
            .keys()
            .any(|k| !matches!(k.as_str(), "action" | "content" | "_meta"))
        {
            return None;
        }
        match result.get("action")?.as_str()? {
            "accept" => {
                let data = result.get("content")?;
                schema.validate_answer(data, &[]).ok()?;
                Some(serde_json::json!({"action":"accept","content":data}))
            }
            action @ ("decline" | "cancel") if !result.contains_key("content") => {
                Some(serde_json::json!({"action":action}))
            }
            _ => None,
        }
    });
    let frame = if let Some(result) = clean {
        serde_json::json!({"jsonrpc":"2.0","id":id,"result":result})
    } else {
        serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"request_failed"}})
    };
    serde_json::from_value(frame).expect("fixed typed form response")
}

fn permission_response(value: serde_json::Value, offered: &BTreeSet<String>) -> RawJsonRpcMessage {
    let outcome = &value["result"]["outcome"];
    let clean = match outcome["outcome"].as_str() {
        Some("selected") => outcome["optionId"]
            .as_str()
            .filter(|id| offered.contains(*id))
            .map(|id| serde_json::json!({"outcome":"selected","optionId":id})),
        Some("cancelled") => Some(serde_json::json!({"outcome":"cancelled"})),
        _ => None,
    };
    let frame = if let Some(clean) = clean.filter(|_| value.get("error").is_none()) {
        serde_json::json!({"jsonrpc":"2.0","id":value["id"],"result":{"outcome":clean}})
    } else {
        // Peer errors/metadata/free text cannot enter SDK error logs or receipts.
        serde_json::json!({"jsonrpc":"2.0","id":value["id"],"error":{"code":-32602,"message":"request_failed"}})
    };
    serde_json::from_value(frame).expect("fixed typed permission response")
}

async fn write_line<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), ()> {
    tokio::time::timeout(WRITE_TIMEOUT, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}
