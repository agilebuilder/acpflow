#![cfg(feature = "integration")]
use acpflow::integration::wire::{Disconnect, MAX_BYTES, MAX_EVENTS, Wire};
use agent_client_protocol::{RawJsonRpcMessage, TransportFrame, v1::schema::SessionNotification};
use futures_util::StreamExt;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[tokio::test]
async fn actual_pinned_sdk_initializes_through_bounded_channel() {
    use agent_client_protocol::{
        Agent,
        schema::ProtocolVersion,
        v1::schema::{InitializeRequest, InitializeResponse},
    };
    let (sdk, _sink, wire) = Wire::new();
    let connection = tokio::spawn(async move {
        Agent
            .v1()
            .on_receive_request(
                async |_: InitializeRequest, responder, _cx| {
                    responder.respond(InitializeResponse::new(ProtocolVersion::V1))
                },
                agent_client_protocol::on_receive_request!(),
            )
            .connect_to(sdk)
            .await
    });
    let (client, server) = tokio::io::duplex(8192);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
    let (r, mut w) = tokio::io::split(client);
    w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"init\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":999,\"clientCapabilities\":{}}}\n").await.unwrap();
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await.unwrap();
    let response: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(response["id"], "init");
    assert_eq!(response["result"]["protocolVersion"], 1);
    assert_eq!(
        response["result"]["agentCapabilities"]["loadSession"],
        false
    );
    w.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
    let _sdk_result = connection.await.unwrap();
}

fn notification(text: &str) -> SessionNotification {
    serde_json::from_value(json!({"sessionId":"s","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":text}}})).unwrap()
}

#[tokio::test]
async fn request_response_error_body_is_replaced_and_id_can_be_reused_after_flush() {
    let (sdk, _sink, wire) = Wire::new();
    let (client, server) = tokio::io::duplex(4096);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
    let (r, mut w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    let (mut requests, responses) = sdk.into_parts();
    for _ in 0..2 {
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"session/new\",\"params\":{}}\n")
            .await
            .unwrap();
        assert!(matches!(
            requests.next().await,
            Some(TransportFrame::Single(RawJsonRpcMessage::Request(_)))
        ));
        let error:RawJsonRpcMessage = serde_json::from_value(json!({"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"PRIVATE_MARKER","data":{"secret":"PRIVATE_MARKER"},"extra":"PRIVATE_MARKER"}})).unwrap();
        responses
            .unbounded_send(TransportFrame::Single(error))
            .unwrap();
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        assert!(!line.contains("PRIVATE_MARKER"));
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["error"]["message"], "invalid_params");
        let mut schema: serde_json::Value =
            serde_json::from_str(include_str!("../docs/integration-request.schema.json")).unwrap();
        schema.as_object_mut().unwrap().remove("oneOf");
        schema["$ref"] = json!("#/definitions/error");
        let validator = jsonschema::validator_for(&schema).unwrap();
        assert!(validator.is_valid(&value["error"]["data"]));
    }
    w.shutdown().await.unwrap();
    drop(w);
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
}

#[tokio::test]
async fn request_capacity_and_duplicate_are_deterministic() {
    for (count, duplicate, reason) in [
        (33, false, Disconnect::InflightLimit),
        (2, true, Disconnect::DuplicateId),
    ] {
        let (_sdk, _sink, wire) = Wire::new();
        let mut input = Vec::new();
        for n in 0..count {
            input.extend_from_slice(
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"initialize\",\"params\":{{}}}}\n",
                    if duplicate { 0 } else { n }
                )
                .as_bytes(),
            );
        }
        assert_eq!(
            wire.run(input.as_slice(), tokio::io::sink(), |_| Ok(()))
                .await,
            reason
        );
    }
}

#[tokio::test]
async fn input_size_batches_truncation_and_unknown_notifications() {
    let (_sdk, _sink, wire) = Wire::new();
    let input = vec![b'x'; MAX_BYTES + 1];
    assert_eq!(
        wire.run(input.as_slice(), tokio::io::sink(), |_| Ok(()))
            .await,
        Disconnect::InputTooLarge
    );
    for input in [b"[]\n".as_slice(), b"{", b"\xff\n"] {
        let (_sdk, _sink, wire) = Wire::new();
        assert_eq!(
            wire.run(input, tokio::io::sink(), |_| Ok(())).await,
            Disconnect::InvalidFrame
        );
    }
    let (_sdk, _sink, wire) = Wire::new();
    assert_eq!(
        wire.run(
            b"{\"jsonrpc\":\"2.0\",\"method\":\"ignored\"}\n".as_slice(),
            tokio::io::sink(),
            |_| Ok(())
        )
        .await,
        Disconnect::Eof
    );
}

#[tokio::test]
async fn explicit_cancel_uses_typed_path_without_sdk_queueing() {
    let (mut sdk, _sink, wire) = Wire::new();
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let input =
        b"{\"jsonrpc\":\"2.0\",\"method\":\"session/cancel\",\"params\":{\"sessionId\":\"s\"}}\n";
    assert_eq!(
        wire.run(input.as_slice(), tokio::io::sink(), |request| {
            assert_eq!(request.session_id.to_string(), "s");
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        })
        .await,
        Disconnect::Eof
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(sdk.rx.next().await.is_none());
}

#[tokio::test]
async fn both_event_limits_apply_before_running_the_writer() {
    let (_sdk, sink, _wire) = Wire::new();
    let mut receipts = Vec::new();
    for _ in 0..MAX_EVENTS {
        receipts.push(sink.send(notification("x")).unwrap());
    }
    assert_eq!(
        sink.send(notification("x")).unwrap_err(),
        Disconnect::SlowConsumer
    );
    let (_sdk, sink, _wire) = Wire::new();
    let large = notification(&"x".repeat(MAX_BYTES / 2));
    let _first = sink.send(large.clone()).unwrap();
    assert_eq!(sink.send(large).unwrap_err(), Disconnect::SlowConsumer);
}

#[tokio::test]
async fn delivery_receipt_waits_for_flush_and_drop_revokes_sink() {
    let (_sdk, sink, wire) = Wire::new();
    let (client, server) = tokio::io::duplex(64);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
    let mut receipt = sink.send(notification(&"x".repeat(8192))).unwrap();
    assert_eq!(
        receipt.try_recv().unwrap_err(),
        tokio::sync::oneshot::error::TryRecvError::Empty
    );
    let (mut r, _w) = tokio::io::split(client);
    let mut line = Vec::new();
    loop {
        let byte = r.read_u8().await.unwrap();
        line.push(byte);
        if byte == b'\n' {
            break;
        }
    }
    receipt.await.unwrap();
    let event: serde_json::Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(event["method"], "session/update");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        sink.send(notification("late")).unwrap_err(),
        Disconnect::SlowConsumer
    );
}
