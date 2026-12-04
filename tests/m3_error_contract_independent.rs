#![cfg(feature = "integration")]
use acpflow::integration::wire::{Disconnect, EventSink, Wire};
use agent_client_protocol::{Channel, RawJsonRpcMessage, TransportFrame};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{
    AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf,
};

struct FlushObserved<W> {
    inner: W,
    receipt: tokio::sync::mpsc::UnboundedSender<()>,
}
impl<W: AsyncWrite + Unpin> AsyncWrite for FlushObserved<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                let _ = self.receipt.send(());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
struct Harness {
    sdk: Channel,
    _sink: EventSink,
    writer: WriteHalf<DuplexStream>,
    reader: BufReader<ReadHalf<DuplexStream>>,
    flush: tokio::sync::mpsc::UnboundedReceiver<()>,
    driver: tokio::task::JoinHandle<Disconnect>,
}
impl Harness {
    fn new(mode: u8) -> Self {
        let (sdk, sink, wire) = match mode {
            0 => Wire::new(),
            1 => Wire::with_permissions(),
            2 => Wire::with_questions(),
            _ => unreachable!(),
        };
        let (client, server) = tokio::io::duplex(8192);
        let (reader, writer) = tokio::io::split(client);
        let (server_read, server_write) = tokio::io::split(server);
        let (receipt, flush) = tokio::sync::mpsc::unbounded_channel();
        let driver = tokio::spawn(async move {
            wire.run(
                server_read,
                FlushObserved {
                    inner: server_write,
                    receipt,
                },
                |_| Ok(()),
            )
            .await
        });
        Self {
            sdk,
            _sink: sink,
            writer,
            reader: BufReader::new(reader),
            flush,
            driver,
        }
    }
    async fn exchange(&mut self, id: Value, response: Value) -> Value {
        tokio::time::timeout(Duration::from_secs(10), async {
            let request =
                json!({"jsonrpc":"2.0","id":id,"method":"_contract/error_probe","params":{"v":1}});
            self.writer
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            self.writer.flush().await.unwrap();
            let Some(TransportFrame::Single(RawJsonRpcMessage::Request(incoming))) =
                self.sdk.rx.next().await
            else {
                panic!("actual Wire did not forward the request")
            };
            assert_eq!(serde_json::to_value(incoming.id).unwrap(), id);
            self.sdk
                .tx
                .unbounded_send(TransportFrame::Single(
                    serde_json::from_value(response).unwrap(),
                ))
                .unwrap();
            let mut line = String::new();
            assert_ne!(self.reader.read_line(&mut line).await.unwrap(), 0);
            // Observe a real successful output flush before reusing the ID.
            self.flush
                .recv()
                .await
                .expect("missing successful response flush");
            let output: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(output["id"], id);
            output
        })
        .await
        .expect("bounded Wire response did not finish")
    }
    async fn finish(mut self) {
        self.writer.shutdown().await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(10), self.driver)
                .await
                .unwrap()
                .unwrap(),
            Disconnect::Eof
        );
    }
}
fn error_schema() -> jsonschema::Validator {
    let published: Value =
        serde_json::from_str(include_str!("../docs/integration-request.schema.json")).unwrap();
    let selected = json!({"$schema":"http://json-schema.org/draft-07/schema#","definitions":published["definitions"],"$ref":"#/definitions/error"});
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .build(&selected)
        .unwrap()
}
fn raw_error(id: &Value, code: i64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":"untrusted-native-message-canary","data":{"v":99,"code":"untrusted_data_code","retryable":true,"correlationId":"f".repeat(32),"operationId":format!("op_{}","e".repeat(32)),"native_detail":"untrusted-data-canary","nested":[{"stderr":"untrusted-stderr-canary"}]},"extra":"untrusted-extra-canary"},"_meta":{"raw":"untrusted-top-canary"}})
}
fn assert_error(
    value: &Value,
    code: i64,
    label: &str,
    schema: &jsonschema::Validator,
    seen: &mut BTreeSet<String>,
) {
    assert_eq!(value.as_object().unwrap().len(), 3);
    assert_eq!(value["jsonrpc"], "2.0");
    assert!(value.get("result").is_none());
    let error = &value["error"];
    assert_eq!(error.as_object().unwrap().len(), 3);
    assert_eq!(error["code"], code);
    assert_eq!(error["message"], label);
    let data = &error["data"];
    assert!(
        schema.is_valid(data),
        "actual wire error does not satisfy the complete published definition"
    );
    assert_eq!(data.as_object().unwrap().len(), 4);
    assert_eq!(data["v"], 1);
    assert_eq!(data["code"], label);
    assert_eq!(data["retryable"], false);
    let correlation = data["correlationId"].as_str().unwrap();
    assert_ne!(correlation, "f".repeat(32));
    assert_ne!(json!(correlation), value["id"]);
    assert!(
        seen.insert(correlation.to_owned()),
        "correlation ID reused across distinct responses"
    );
    let text = value.to_string();
    for marker in [
        "untrusted-",
        "untrusted_data_code",
        "operationId",
        "native_detail",
        "stderr",
        "extra",
        "_meta",
    ] {
        assert!(
            !text.contains(marker),
            "raw producer error content escaped sanitization"
        );
    }
}

#[tokio::test]
async fn independent_all_wire_constructors_obey_full_published_error_contract() {
    let schema = error_schema();
    let mut seen = BTreeSet::new();
    let cases = [
        (-32700, "parse_error"),
        (-32602, "invalid_params"),
        (-32010, "operation_busy"),
        (-32014, "permission_denied"),
        (-32016, "idempotency_conflict"),
        (-32018, "history_unavailable"),
        (-32019, "cursor_ahead"),
        (7721, "request_failed"),
    ];
    for mode in 0..3 {
        let mut h = Harness::new(mode);
        for (index, (code, label)) in cases.iter().enumerate() {
            let id = if index % 2 == 0 {
                json!(format!("caller-{index}"))
            } else {
                json!(-(index as i64) - 1)
            };
            let out = h.exchange(id.clone(), raw_error(&id, *code)).await;
            assert_error(&out, *code, label, &schema, &mut seen);
        }
        h.finish().await;
    }
    assert_eq!(seen.len(), 24);
}

#[tokio::test]
async fn independent_success_is_unchanged_and_request_ids_reuse_after_actual_flush() {
    let schema = error_schema();
    let mut seen = BTreeSet::new();
    for mode in 0..3 {
        let mut h = Harness::new(mode);
        let id = json!("a".repeat(32));
        for round in 0..3 {
            let error = h.exchange(id.clone(), raw_error(&id, -32012)).await;
            assert_error(&error, -32012, "unsupported_capability", &schema, &mut seen);
            let success = json!({"jsonrpc":"2.0","id":id,"result":{"text":"business result","round":round,"structured":{"n":7,"flags":[true,false],"value":null},"usage":{"inputTokens":3,"outputTokens":4}}});
            let actual = h.exchange(id.clone(), success.clone()).await;
            assert_eq!(actual, success);
            assert!(actual.get("error").is_none());
        }
        h.finish().await;
    }
    assert_eq!(seen.len(), 9);
}

#[tokio::test]
async fn independent_repeated_unknown_sensitive_errors_do_not_reuse_public_correlations() {
    let schema = error_schema();
    let mut seen = BTreeSet::new();
    for mode in 0..3 {
        let mut h = Harness::new(mode);
        for _ in 0..5 {
            let id = json!(41);
            let out = h.exchange(id.clone(), raw_error(&id, -32603)).await;
            assert_error(&out, -32603, "request_failed", &schema, &mut seen);
        }
        h.finish().await;
    }
    assert_eq!(seen.len(), 15); // Sample uniqueness, not a statistical RNG proof.
}
