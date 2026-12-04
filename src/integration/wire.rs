//! Bounded JSON-lines carrier for the pinned ACP SDK Channel.
//!
//! This is transport policy, not caller authority or controller recovery. The
//! owner must quarantine its controllers on every return from `run`. Only SDK
//! responses may use its channel; projected notifications use `EventSink` so
//! SDK unbounded queues cannot bypass event backpressure. Host requests and
//! permission callbacks are deliberately unavailable in this initial carrier.
use agent_client_protocol::{
    Channel, RawJsonRpcMessage, TransportFrame,
    v1::schema::{CancelNotification, SessionNotification},
};
use futures_util::StreamExt;
use std::{
    collections::BTreeSet,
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
    pub(crate) fn disconnect(&self) {
        self.closed.cancel();
    }
    /// Enqueue one already-safe projection. Never block an Engine observer.
    /// The receipt completes only after its full line is written and flushed.
    /// Exhaustion revokes this connection; it never silently drops progress.
    pub fn send(&self, event: SessionNotification) -> Result<oneshot::Receiver<()>, Disconnect> {
        let fail = |reason| {
            self.closed.cancel();
            reason
        };
        if self.closed.is_cancelled() {
            return Err(Disconnect::SlowConsumer);
        }
        let value = serde_json::json!({"jsonrpc":"2.0","method":"session/update","params":event});
        let mut bytes = serde_json::to_vec(&value).map_err(|_| fail(Disconnect::InvalidFrame))?;
        bytes.push(b'\n');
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
        let (sdk, peer) = Channel::duplex();
        let (queue, events) = mpsc::channel(MAX_EVENTS);
        let sink = EventSink {
            queue,
            bytes: Arc::new(Semaphore::new(MAX_BYTES)),
            frames: Arc::new(Semaphore::new(MAX_EVENTS)),
            closed: CancellationToken::new(),
        };
        (sdk, sink.clone(), Self { peer, events, sink })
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
        } = self;
        let _close_on_drop = CloseOnDrop(sink.closed.clone());
        let (mut sdk_out, sdk_in) = peer.into_parts();
        let pending = Arc::new(Mutex::new(BTreeSet::<String>::new()));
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
                    line.clear();
                    match frame {
                        RawJsonRpcMessage::Request(ref request) => {
                            let key = match serde_json::to_string(&request.id) {
                                Ok(v) => v,
                                Err(_) => return Disconnect::InvalidFrame,
                            };
                            {
                                let mut ids = pending.lock().unwrap_or_else(|p| p.into_inner());
                                if ids.contains(&key) {
                                    return Disconnect::DuplicateId;
                                }
                                if ids.len() == MAX_REQUESTS {
                                    return Disconnect::InflightLimit;
                                }
                                ids.insert(key);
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
                        _ => {} // No client responses or other notification capability yet.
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
                        let _ = event.delivered.send(());
                        // Permits remain charged through the completed flush.
                    }
                    frame = sdk_out.next() => {
                        let Some(TransportFrame::Single(RawJsonRpcMessage::Response(response))) = frame else { return Disconnect::InvalidSdkOutput; };
                        let key = match serde_json::to_string(response.id()) { Ok(v)=>v, Err(_)=>return Disconnect::InvalidSdkOutput };
                        if !pending.lock().unwrap_or_else(|p|p.into_inner()).contains(&key) { return Disconnect::InvalidSdkOutput; }
                        let mut value = match serde_json::to_value(RawJsonRpcMessage::Response(response)) { Ok(v)=>v, Err(_)=>return Disconnect::InvalidSdkOutput };
                        if let Some(error) = value.get_mut("error") {
                            let code = error.get("code").and_then(|v|v.as_i64()).unwrap_or(-32603);
                            let label = match code { -32700=>"parse_error", -32600=>"invalid_request", -32601=>"method_not_found", -32602=>"invalid_params", -32010=>"operation_busy", -32011=>"not_initialized", -32012=>"unsupported_capability", -32013=>"output_too_large", -32014=>"permission_denied", -32015=>"operation_unavailable", -32016=>"idempotency_conflict", -32017=>"operation_pending", _=>"request_failed" };
                            *error = serde_json::json!({"code":code,"message":label,"data":{"v":1,"code":label,"correlationId":uuid::Uuid::new_v4().to_string(),"retryable":false}});
                        }
                        let mut bytes = match serde_json::to_vec(&value) { Ok(v)=>v, Err(_)=>return Disconnect::InvalidSdkOutput };
                        bytes.push(b'\n');
                        if bytes.len() > MAX_BYTES { return Disconnect::OutputTooLarge; }
                        if write_line(&mut output, &bytes).await.is_err() { return Disconnect::Io; }
                        pending.lock().unwrap_or_else(|p|p.into_inner()).remove(&key);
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

async fn write_line<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), ()> {
    tokio::time::timeout(WRITE_TIMEOUT, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}
