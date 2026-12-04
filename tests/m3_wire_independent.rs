#![cfg(feature = "integration")]
//! Independent contract tests; controlled flushing and virtual time, no sleeps.
use acpflow::integration::wire::{Disconnect, MAX_BYTES, MAX_EVENTS, MAX_REQUESTS, Wire};
use agent_client_protocol::{RawJsonRpcMessage, TransportFrame, v1::schema::SessionNotification};
use futures_util::{StreamExt, task::AtomicWaker};
use serde_json::{Value, json};
use std::{
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
};

struct OutputState {
    bytes: Mutex<Vec<u8>>,
    open: AtomicBool,
    observed: AtomicBool,
    entered: Semaphore,
    completed: Semaphore,
    wake: AtomicWaker,
}
#[derive(Clone)]
struct Output(Arc<OutputState>);
impl Output {
    fn new(open: bool) -> Self {
        Self(Arc::new(OutputState {
            bytes: Mutex::new(Vec::new()),
            open: AtomicBool::new(open),
            observed: AtomicBool::new(false),
            entered: Semaphore::new(0),
            completed: Semaphore::new(0),
            wake: AtomicWaker::new(),
        }))
    }
    async fn blocked(&self) {
        self.0.entered.acquire().await.unwrap().forget();
    }
    async fn flushed(&self) {
        self.0.completed.acquire().await.unwrap().forget();
    }
    fn release(&self) {
        self.0.open.store(true, Ordering::SeqCst);
        self.0.wake.wake();
    }
    fn lines(&self) -> Vec<Value> {
        self.0
            .bytes
            .lock()
            .unwrap()
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice(l).unwrap())
            .collect()
    }
}
impl AsyncWrite for Output {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.0.bytes.lock().unwrap().extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.0.wake.register(cx.waker());
        if !self.0.observed.swap(true, Ordering::SeqCst) {
            self.0.entered.add_permits(1);
        }
        if self.0.open.load(Ordering::SeqCst) {
            self.0.completed.add_permits(1);
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
fn event(text: &str) -> SessionNotification {
    serde_json::from_value(json!({"sessionId":"independent","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":text}}})).unwrap()
}
fn request(id: Value) -> Vec<u8> {
    let mut bytes =
        serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":"initialize","params":{}}))
            .unwrap();
    bytes.push(b'\n');
    bytes
}
fn response(id: Value) -> RawJsonRpcMessage {
    serde_json::from_value(json!({"jsonrpc":"2.0","id":id,"result":{}})).unwrap()
}

#[tokio::test]
async fn pending_reservation_survives_blocked_response_flush() {
    let (mut sdk, _events, wire) = Wire::new();
    let (mut client, input) = tokio::io::duplex(16384);
    let output = Output::new(false);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    client.write_all(&request(json!(0))).await.unwrap();
    assert!(matches!(
        sdk.rx.next().await,
        Some(TransportFrame::Single(RawJsonRpcMessage::Request(_)))
    ));
    sdk.tx
        .unbounded_send(TransportFrame::Single(response(json!(0))))
        .unwrap();
    output.blocked().await;
    for n in 1..=MAX_REQUESTS {
        client.write_all(&request(json!(n))).await.unwrap();
    }
    assert_eq!(task.await.unwrap(), Disconnect::InflightLimit);
    // The incomplete output must not free request zero's reservation.
    assert_eq!(output.lines().len(), 1);
}

#[tokio::test]
async fn typed_ids_are_distinct_but_identical_pending_ids_disconnect() {
    let (mut sdk, _events, wire) = Wire::new();
    let (mut client, input) = tokio::io::duplex(16384);
    let output = Output::new(true);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    for id in [json!(1), json!("1")] {
        client.write_all(&request(id)).await.unwrap();
    }
    for _ in 0..2 {
        assert!(sdk.rx.next().await.is_some());
    }
    sdk.tx
        .unbounded_send(TransportFrame::Single(response(json!(1))))
        .unwrap();
    output.flushed().await;
    client.write_all(&request(json!(1))).await.unwrap();
    assert!(sdk.rx.next().await.is_some());
    client.write_all(&request(json!("1"))).await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::DuplicateId);
}

#[tokio::test]
async fn event_frame_budget_includes_the_frame_currently_flushing() {
    let (_sdk, events, wire) = Wire::new();
    let (_client, input) = tokio::io::duplex(1);
    let output = Output::new(false);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    let mut receipts = vec![events.send(event("first")).unwrap()];
    output.blocked().await;
    assert!(matches!(
        receipts[0].try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    for _ in 1..MAX_EVENTS {
        receipts.push(events.send(event("queued")).unwrap());
    }
    assert_eq!(
        events.send(event("overflow")).unwrap_err(),
        Disconnect::SlowConsumer
    );
    assert_eq!(task.await.unwrap(), Disconnect::SlowConsumer);
    assert!(receipts.remove(0).await.is_err());
    assert_eq!(
        events.send(event("after-close")).unwrap_err(),
        Disconnect::SlowConsumer
    );
}

#[tokio::test]
async fn aggregate_byte_budget_includes_encoding_newline_and_inflight_frame() {
    let (_sdk, events, wire) = Wire::new();
    let (_client, input) = tokio::io::duplex(1);
    let output = Output::new(false);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    let empty =
        serde_json::to_vec(&json!({"jsonrpc":"2.0","method":"session/update","params":event("")}))
            .unwrap()
            .len()
            + 1;
    let each = MAX_BYTES / 2;
    let payload = "a".repeat(each - empty);
    let mut first = events.send(event(&payload)).unwrap();
    output.blocked().await;
    let _second = events.send(event(&payload)).unwrap();
    assert!(matches!(
        first.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(
        events.send(event("")).unwrap_err(),
        Disconnect::SlowConsumer
    );
    assert_eq!(task.await.unwrap(), Disconnect::SlowConsumer);
}

#[tokio::test]
async fn successful_flush_completes_receipt_then_frees_capacity() {
    let (_sdk, events, wire) = Wire::new();
    let (mut client, input) = tokio::io::duplex(1);
    let output = Output::new(false);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    let mut receipt = events.send(event("delivery")).unwrap();
    output.blocked().await;
    assert!(matches!(
        receipt.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    output.release();
    receipt.await.unwrap();
    assert_eq!(
        output.lines()[0]["params"]["update"]["content"]["text"],
        "delivery"
    );
    events.send(event("next")).unwrap().await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
}

#[tokio::test(start_paused = true)]
async fn blocked_flush_expires_at_thirty_seconds_without_wall_clock_sleep() {
    let (_sdk, events, wire) = Wire::new();
    let (_client, input) = tokio::io::duplex(1);
    let output = Output::new(false);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    let receipt = events.send(event("wait")).unwrap();
    output.blocked().await;
    tokio::time::advance(std::time::Duration::from_secs(29)).await;
    assert!(!task.is_finished());
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    assert_eq!(task.await.unwrap(), Disconnect::Io);
    assert!(receipt.await.is_err());
    assert_eq!(
        events.send(event("late")).unwrap_err(),
        Disconnect::SlowConsumer
    );
}

#[tokio::test]
async fn error_fields_are_replaced_and_sdk_notification_cannot_bypass_event_sink() {
    let (mut sdk, _events, wire) = Wire::new();
    let (mut client, input) = tokio::io::duplex(4096);
    let output = Output::new(true);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    client.write_all(&request(json!("opaque"))).await.unwrap();
    sdk.rx.next().await.unwrap();
    let error=serde_json::from_value(json!({"jsonrpc":"2.0","id":"opaque","error":{"code":-32602,"message":"PRIVATE-WITNESS","data":{"raw":"PRIVATE-WITNESS"},"other":"PRIVATE-WITNESS"}})).unwrap();
    sdk.tx
        .unbounded_send(TransportFrame::Single(error))
        .unwrap();
    output.flushed().await;
    let lines = output.lines();
    assert_eq!(lines[0]["error"]["message"], "invalid_params");
    assert_eq!(lines[0]["error"]["data"]["retryable"], false);
    assert!(
        uuid::Uuid::parse_str(lines[0]["error"]["data"]["correlationId"].as_str().unwrap()).is_ok()
    );
    assert!(!lines[0].to_string().contains("PRIVATE-WITNESS"));
    let bypass =
        serde_json::from_value(json!({"jsonrpc":"2.0","method":"session/update","params":{}}))
            .unwrap();
    sdk.tx
        .unbounded_send(TransportFrame::Single(bypass))
        .unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::InvalidSdkOutput);
    assert_eq!(output.lines().len(), 1);
}

#[tokio::test]
async fn exact_input_boundary_cancel_eof_and_future_abort_are_separate() {
    let (mut sdk, _events, wire) = Wire::new();
    let mut input = request(json!(1));
    input.pop();
    input.extend(std::iter::repeat_n(b' ', MAX_BYTES - input.len()));
    input.push(b'\n');
    assert_eq!(
        wire.run(input.as_slice(), tokio::io::sink(), |_| panic!(
            "EOF must not call cancel"
        ))
        .await,
        Disconnect::Eof
    );
    assert!(matches!(
        sdk.rx.next().await,
        Some(TransportFrame::Single(RawJsonRpcMessage::Request(_)))
    ));
    let (_sdk, _events, wire) = Wire::new();
    input.insert(input.len() - 1, b' ');
    assert_eq!(
        wire.run(input.as_slice(), tokio::io::sink(), |_| Ok(()))
            .await,
        Disconnect::InputTooLarge
    );
    for raw in [
        b"[{}]\n".as_slice(),
        b"{\"jsonrpc\":\"2.0\",\"method\":\"x\",\"params\":{\"bad\":\"\xff\"}}\n",
        b"{\"jsonrpc\":\"2.0\"",
    ] {
        let (_sdk, _events, wire) = Wire::new();
        assert_eq!(
            wire.run(raw, tokio::io::sink(), |_| Ok(())).await,
            Disconnect::InvalidFrame
        );
    }
    let (mut sdk, _events, wire) = Wire::new();
    let cancel=b"{\"jsonrpc\":\"2.0\",\"method\":\"session/cancel\",\"params\":{\"sessionId\":\"owned\"}}\n";
    let called = std::sync::atomic::AtomicUsize::new(0);
    assert_eq!(
        wire.run(cancel.as_slice(), tokio::io::sink(), |n| {
            assert_eq!(n.session_id.to_string(), "owned");
            called.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await,
        Disconnect::Eof
    );
    assert_eq!(called.load(Ordering::SeqCst), 1);
    assert!(sdk.rx.next().await.is_none());
    let (_sdk, events, wire) = Wire::new();
    let (_client, input) = tokio::io::duplex(1);
    let output = Output::new(false);
    let task = tokio::spawn(wire.run(input, output.clone(), |_| Ok(())));
    let receipt = events.send(event("abort")).unwrap();
    output.blocked().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(receipt.await.is_err());
    assert_eq!(
        events.send(event("after-abort")).unwrap_err(),
        Disconnect::SlowConsumer
    );
}
