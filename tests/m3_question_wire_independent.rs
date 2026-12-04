#![cfg(feature = "integration")]
//! Independent Q3c1 carrier oracles. No Store, host or admission is started.
use acpflow::integration::wire::{Disconnect, EventSink, MAX_BYTES, Wire};
use agent_client_protocol::{
    Agent, Channel, TransportFrame,
    schema::ProtocolVersion,
    v1::schema::{CreateElicitationRequest, InitializeRequest, InitializeResponse},
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

fn schema() -> Value {
    json!({"type":"object","properties":{"note":{"type":"string"},"quantity":{"type":"integer","minimum":1}},"required":["note"]})
}
fn form(id: usize, schema: Value, message: String) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"elicitation/create","params":{"mode":"form","sessionId":"verifier-session","message":message,"requestedSchema":schema}})
}
fn permission(id: usize, payload: usize) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"session/request_permission","params":{"sessionId":"verifier-session","toolCall":{"toolCallId":"verifier-tool","kind":"read","title":"Read","rawInput":{"text":"p".repeat(payload)}},"options":[{"optionId":"once","kind":"allow_once","name":"Once"},{"optionId":"deny","kind":"reject_once","name":"Deny"}]}})
}
fn frame(v: Value) -> TransportFrame {
    TransportFrame::Single(serde_json::from_value(v).unwrap())
}
async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(10), f)
        .await
        .expect("bounded independent protocol progress")
}
struct Lab {
    sdk: Channel,
    input: BufReader<ReadHalf<DuplexStream>>,
    output: WriteHalf<DuplexStream>,
    task: tokio::task::JoinHandle<Disconnect>,
    cancel: Arc<AtomicUsize>,
    _sink: EventSink,
}
impl Lab {
    fn new(kind: u8) -> Self {
        let (sdk, sink, wire) = match kind {
            0 => Wire::new(),
            1 => Wire::with_permissions(),
            _ => Wire::with_questions(),
        };
        let (client, server) = tokio::io::duplex(4096);
        let (read, write) = tokio::io::split(server);
        let cancel = Arc::new(AtomicUsize::new(0));
        let noticed = cancel.clone();
        let task = tokio::spawn(wire.run(read, write, move |n| {
            assert_eq!(n.session_id.to_string(), "verifier-session");
            noticed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }));
        let (read, output) = tokio::io::split(client);
        Self {
            sdk,
            input: BufReader::new(read),
            output,
            task,
            cancel,
            _sink: sink,
        }
    }
    async fn publish(&self, value: Value) {
        self.sdk.tx.unbounded_send(frame(value)).unwrap();
    }
    async fn read(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(bounded(self.input.read_line(&mut line)).await.unwrap(), 0);
        serde_json::from_str(&line).unwrap()
    }
    async fn raw(&mut self, line: &str) {
        bounded(self.output.write_all(line.as_bytes()))
            .await
            .unwrap();
        self.output.write_all(b"\n").await.unwrap();
    }
    async fn send(&mut self, value: Value) {
        self.raw(&value.to_string()).await;
    }
    async fn routed(&mut self) -> Value {
        let Some(TransportFrame::Single(v)) = bounded(self.sdk.rx.next()).await else {
            panic!("SDK route closed")
        };
        serde_json::to_value(v).unwrap()
    }
    async fn offer(&mut self, id: usize) {
        self.publish(form(id, schema(), "Choose settings".into()))
            .await;
        assert_eq!(self.read().await["id"], id);
    }
    async fn finish(mut self, reason: Disconnect) {
        let _ = self.output.shutdown().await;
        assert_eq!(bounded(self.task).await.unwrap(), reason);
    }
}

#[tokio::test]
async fn independent_pinned_sdk_callback_accept_decline_cancel_are_native_not_permissions() {
    let (endpoint, _sink, wire) = Wire::with_questions();
    let (observed, mut results) = tokio::sync::mpsc::unbounded_channel();
    let sdk = tokio::spawn(async move {
        Agent
            .v1()
            .on_receive_request(
                async move |_: InitializeRequest, responder, context| {
                    let observed = observed.clone();
                    let remote = context.clone();
                    context.spawn(async move {
                        for n in 0..3 {
                            let request: CreateElicitationRequest = serde_json::from_value(
                                form(n, schema(), "Configure output".into())["params"].clone(),
                            )
                            .unwrap();
                            let answer = remote.send_request(request).block_task().await?;
                            observed
                                .send(serde_json::to_value(answer).unwrap())
                                .unwrap();
                        }
                        responder.respond(InitializeResponse::new(ProtocolVersion::V1))
                    })?;
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .connect_to(endpoint)
            .await
    });
    let (client, server) = tokio::io::duplex(8192);
    let (read, write) = tokio::io::split(server);
    let (cancelled, receipt) = tokio::sync::oneshot::channel();
    let cancelled = std::sync::Mutex::new(Some(cancelled));
    let task = tokio::spawn(wire.run(read, write, move |_| {
        cancelled.lock().unwrap().take().unwrap().send(()).unwrap();
        Ok(())
    }));
    let (read, mut write) = tokio::io::split(client);
    let mut read = BufReader::new(read);
    write.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"init\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":1,\"clientCapabilities\":{}}}\n").await.unwrap();
    for action in ["accept", "decline", "cancel"] {
        let mut line = String::new();
        bounded(read.read_line(&mut line)).await.unwrap();
        let query: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(query["method"], "elicitation/create");
        let result = if action == "accept" {
            json!({"action":action,"content":{"note":"short","quantity":2},"_meta":{"private":"not-forwarded"}})
        } else {
            json!({"action":action,"_meta":{"private":"not-forwarded"}})
        };
        write
            .write_all(
                format!(
                    "{}\n",
                    json!({"jsonrpc":"2.0","id":query["id"],"result":result})
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let observed = bounded(results.recv()).await.unwrap();
        assert_eq!(observed["action"], action);
        assert!(observed.get("outcome").is_none());
        assert!(observed.get("_meta").is_none());
        if action == "accept" {
            assert_eq!(observed["content"], json!({"note":"short","quantity":2}));
        } else {
            assert!(observed.get("content").is_none());
        }
    }
    let mut line = String::new();
    bounded(read.read_line(&mut line)).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&line).unwrap()["id"], "init");
    write.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"session/cancel\",\"params\":{\"sessionId\":\"verifier-session\"}}\n").await.unwrap();
    bounded(receipt).await.unwrap();
    write.shutdown().await.unwrap();
    assert_eq!(bounded(task).await.unwrap(), Disconnect::Eof);
    let _ = bounded(sdk).await.unwrap();
}

#[tokio::test]
async fn independent_raw_ambiguous_wrong_schema_and_sensitive_answers_are_fixed_errors() {
    let mut lab = Lab::new(2);
    let cases = [
        r#"{"action":"accept","action":"cancel","content":{"note":"ok"}}"#,
        r#"{"action":"accept","content":{"note":"ok","note":"second"}}"#,
        r#"{"action":"accept","content":{"note":{}}}"#,
        r#"{"action":"accept","content":{"note":"ok","extra":true}}"#,
        r#"{"action":"accept","content":{"note":"ok","quantity":0}}"#,
        r#"{"action":"accept","content":{"note":"password=fixture-not-a-secret"}}"#,
        r#"{"action":"decline","content":{}}"#,
        r#"{"action":"cancel","content":null}"#,
        r#"{"action":"selected","content":{"note":"ok"}}"#,
        r#"{"action":"accept","content":{"note":"ok"},"unknown":"PRIVATE_BODY"}"#,
    ];
    for (id, result) in cases.into_iter().enumerate() {
        lab.offer(id).await;
        lab.raw(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#
        ))
        .await;
        let got = lab.routed().await;
        assert_eq!(
            got["error"],
            json!({"code":-32602,"message":"request_failed"}),
            "case {id}"
        );
    }
    lab.offer(99).await;
    lab.send(json!({"jsonrpc":"2.0","id":99,"error":{"code":-1,"message":"PRIVATE_BODY","data":{"note":"PRIVATE_BODY"}}})).await;
    assert_eq!(
        lab.routed().await["error"],
        json!({"code":-32602,"message":"request_failed"})
    );
    lab.finish(Disconnect::Eof).await;
}

#[tokio::test]
async fn independent_exact_utf8_string_and_aggregate_answer_boundaries() {
    let mut lab = Lab::new(2);
    let values = [
        ("x".repeat(1024), true),
        ("x".repeat(1025), false),
        ("界".repeat(341) + "x", true),
        ("界".repeat(342), false),
    ];
    for (id, (note, ok)) in values.into_iter().enumerate() {
        lab.offer(id).await;
        lab.send(
            json!({"jsonrpc":"2.0","id":id,"result":{"action":"accept","content":{"note":note}}}),
        )
        .await;
        let got = lab.routed().await;
        assert_eq!(got.get("result").is_some(), ok, "string {id}");
    }
    let props: serde_json::Map<String, Value> = (0..16)
        .map(|i| (format!("f{i}"), json!({"type":"string"})))
        .collect();
    let s = json!({"type":"object","properties":props});
    let mut data =
        json!({"f0":"a".repeat(1024),"f1":"b".repeat(1024),"f2":"c".repeat(1024),"f3":""});
    let empty = serde_json::to_vec(&data).unwrap().len();
    data["f3"] = json!("d".repeat(4096 - empty));
    assert_eq!(serde_json::to_vec(&data).unwrap().len(), 4096);
    for (id, ok) in [(10, true), (11, false)] {
        if !ok {
            data["f3"] = json!(format!("{}e", data["f3"].as_str().unwrap()));
        }
        lab.publish(form(id, s.clone(), "Sixteen fields allowed".into()))
            .await;
        lab.read().await;
        lab.send(json!({"jsonrpc":"2.0","id":id,"result":{"action":"accept","content":data}}))
            .await;
        assert_eq!(
            lab.routed().await.get("result").is_some(),
            ok,
            "aggregate {id}"
        );
    }
    lab.finish(Disconnect::Eof).await;
}

#[tokio::test]
async fn independent_unknown_duplicate_replies_and_other_notifications_have_no_route() {
    let mut lab = Lab::new(2);
    lab.offer(1).await;
    lab.send(json!({"jsonrpc":"2.0","id":"unknown","result":{"action":"accept","content":{"note":"foreign"}}})).await;
    lab.send(json!({"jsonrpc":"2.0","method":"anything","params":{"data":"unused"}}))
        .await;
    lab.send(
        json!({"jsonrpc":"2.0","id":1,"result":{"action":"accept","content":{"note":"first"}}}),
    )
    .await;
    assert_eq!(lab.routed().await["result"]["content"]["note"], "first");
    lab.send(json!({"jsonrpc":"2.0","id":1,"result":{"action":"cancel"}}))
        .await;
    lab.send(json!({"jsonrpc":"2.0","id":"barrier","method":"initialize","params":{}}))
        .await;
    assert_eq!(lab.routed().await["method"], "initialize");
    lab.finish(Disconnect::Eof).await;
}

#[tokio::test]
async fn independent_legacy_constructors_url_methods_and_invalid_schemas_stay_closed() {
    for kind in [0, 1] {
        let lab = Lab::new(kind);
        lab.publish(form(1, schema(), "No opt-in".into())).await;
        assert_eq!(
            bounded(lab.task).await.unwrap(),
            Disconnect::InvalidSdkOutput
        );
    }
    let seventeen: serde_json::Map<String, Value> = (0..17)
        .map(|i| (format!("f{i}"), json!({"type":"string"})))
        .collect();
    let bad = [
        json!({"type":"object","properties":seventeen}),
        json!({"type":"object","properties":{"password":{"type":"string"}}}),
        json!({"type":"object","properties":{"child":{"type":"object","properties":{}}}}),
        json!({"type":"object","properties":{"link":{"$ref":"https://example.invalid/schema"}}}),
        json!({"type":"object","properties":{"note":{"type":"string","format":"password"}}}),
        json!({"type":"object","properties":{"choice":{"type":"string","enum":(0..17).map(|n|n.to_string()).collect::<Vec<_>>()}}}),
    ];
    for s in bad {
        let lab = Lab::new(2);
        lab.publish(form(1, s, "Unsupported schema".into())).await;
        assert_eq!(
            bounded(lab.task).await.unwrap(),
            Disconnect::InvalidSdkOutput
        );
    }
    for mode in ["url", "other-method", "sensitive-message"] {
        let lab = Lab::new(2);
        let mut request = form(1, schema(), "Choose".into());
        match mode {
            "url" => {
                request["params"]["mode"] = json!("url");
                request["params"]["url"] = json!("https://example.invalid");
            }
            "other-method" => request["method"] = json!("fs/read_text_file"),
            _ => request["params"]["message"] = json!("password=fixture-not-a-secret"),
        };
        lab.publish(request).await;
        assert_eq!(
            bounded(lab.task).await.unwrap(),
            Disconnect::InvalidSdkOutput
        );
    }
}

#[tokio::test]
async fn independent_incoming_permission_form_share_thirty_two_with_cancel_bypass() {
    let mut lab = Lab::new(2);
    lab.send(json!({"jsonrpc":"2.0","id":"incoming","method":"initialize","params":{}}))
        .await;
    assert_eq!(lab.routed().await["id"], "incoming");
    for id in 0..31 {
        let value = if id % 2 == 0 {
            form(id, schema(), "Question".into())
        } else {
            permission(id, 0)
        };
        lab.publish(value).await;
        assert_eq!(lab.read().await["id"], id);
    }
    lab.send(json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"verifier-session"}})).await;
    // The following request is a deterministic read-side barrier after cancellation.
    lab.send(json!({"jsonrpc":"2.0","id":"overflow","method":"initialize","params":{}}))
        .await;
    assert_eq!(bounded(lab.task).await.unwrap(), Disconnect::InflightLimit);
    assert_eq!(lab.cancel.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn independent_pending_bytes_include_both_kinds_and_release_on_reply() {
    let mut lab = Lab::new(2);
    let p = permission(1, 500_000);
    let q = form(2, schema(), "q".repeat(500_000));
    let count =
        serde_json::to_vec(&p).unwrap().len() + 1 + serde_json::to_vec(&q).unwrap().len() + 1;
    assert!(count < MAX_BYTES);
    assert!(count + 70_000 > MAX_BYTES);
    lab.publish(p).await;
    lab.read().await;
    lab.publish(q).await;
    lab.read().await;
    lab.send(json!({"jsonrpc":"2.0","id":1,"result":{"outcome":{"outcome":"cancelled"}}}))
        .await;
    assert_eq!(
        lab.routed().await["result"]["outcome"]["outcome"],
        "cancelled"
    );
    lab.publish(form(3, schema(), "r".repeat(70_000))).await;
    assert_eq!(lab.read().await["id"], 3);
    lab.publish(permission(4, 500_000)).await;
    assert_eq!(bounded(lab.task).await.unwrap(), Disconnect::OutputTooLarge);
}

#[tokio::test]
async fn independent_transport_loss_never_synthesizes_an_explicit_answer() {
    let mut lab = Lab::new(2);
    lab.offer(1).await;
    lab.output.shutdown().await.unwrap();
    assert_eq!(bounded(lab.task).await.unwrap(), Disconnect::Eof);
    assert!(bounded(lab.sdk.rx.next()).await.is_none());
    assert_eq!(lab.cancel.load(Ordering::SeqCst), 0);
    let mut lab = Lab::new(2);
    lab.offer(1).await;
    lab.task.abort();
    let _ = lab.task.await;
    assert!(bounded(lab.sdk.rx.next()).await.is_none());
    assert_eq!(lab.cancel.load(Ordering::SeqCst), 0);
}
