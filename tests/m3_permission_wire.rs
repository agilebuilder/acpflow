#![cfg(feature = "integration")]
use acpflow::integration::wire::{Disconnect, MAX_BYTES, Wire};
use agent_client_protocol::{
    Agent, RawJsonRpcMessage, TransportFrame, schema::ProtocolVersion, v1::schema::*,
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn permission(padding: usize) -> Value {
    json!({"sessionId":"outer","toolCall":{"toolCallId":"current","title":"Untrusted tool","kind":"edit","rawInput":{"content":"x".repeat(padding)}},"options":[{"optionId":"allow-current","name":"Allow once","kind":"allow_once"},{"optionId":"reject-current","name":"Reject once","kind":"reject_once"}]})
}
fn frame(value: Value) -> TransportFrame {
    TransportFrame::Single(serde_json::from_value(value).unwrap())
}
async fn line<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> Value {
    let mut text = String::new();
    assert!(r.read_line(&mut text).await.unwrap() > 0);
    serde_json::from_str(&text).unwrap()
}
async fn send<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, value: Value) {
    let mut bytes = serde_json::to_vec(&value).unwrap();
    bytes.push(b'\n');
    w.write_all(&bytes).await.unwrap();
}

#[tokio::test]
async fn actual_sdk_native_permission_round_trip_strips_untrusted_reply_metadata() {
    let (sdk, _sink, wire) = Wire::with_permissions();
    let (seen, wait) = tokio::sync::oneshot::channel();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Some(seen)));
    let connection = tokio::spawn(async move {
        Agent
            .v1()
            .on_receive_request(
                async move |_: InitializeRequest, responder, cx| {
                    let seen = seen.clone();
                    let sender = cx.clone();
                    cx.spawn(async move {
                        let request: RequestPermissionRequest =
                            serde_json::from_value(permission(0)).unwrap();
                        let response = sender.send_request(request).block_task().await?;
                        seen.lock()
                            .unwrap()
                            .take()
                            .unwrap()
                            .send(serde_json::to_value(response).unwrap())
                            .unwrap();
                        responder.respond(InitializeResponse::new(ProtocolVersion::V1))
                    })?;
                    Ok(())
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
    let mut r = BufReader::new(r);
    send(&mut w,json!({"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}})).await;
    let request = line(&mut r).await;
    assert_eq!(request["method"], "session/request_permission");
    send(&mut w,json!({"jsonrpc":"2.0","id":"unsolicited","result":{"outcome":{"outcome":"selected","optionId":"allow-current"}}})).await;
    send(&mut w,json!({"jsonrpc":"2.0","id":request["id"],"result":{"outcome":{"outcome":"selected","optionId":"allow-current","_meta":{"raw":"PRIVATE_REPLY"}},"_meta":{"raw":"PRIVATE_REPLY"}}})).await;
    let result = wait.await.unwrap();
    assert_eq!(
        result,
        json!({"outcome":{"outcome":"selected","optionId":"allow-current"}})
    );
    assert_eq!(line(&mut r).await["id"], "init");
    w.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
    let _ = connection.await;
}

#[tokio::test]
async fn unknown_options_and_peer_error_text_never_reach_sdk_as_permission() {
    let (sdk, _sink, wire) = Wire::with_permissions();
    let (mut incoming, outgoing) = sdk.into_parts();
    let (client, server) = tokio::io::duplex(8192);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
    let (r, mut w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    for (id, result) in [
        (
            1,
            json!({"result":{"outcome":{"outcome":"selected","optionId":"wrong","_meta":{"raw":"PRIVATE_REPLY"}}}}),
        ),
        (
            2,
            json!({"error":{"code":123,"message":"PRIVATE_REPLY","data":{"raw":"PRIVATE_REPLY"}}}),
        ),
        (
            3,
            json!({"result":{"outcome":{"outcome":"cancelled","_meta":{"raw":"PRIVATE_REPLY"}}}}),
        ),
    ] {
        outgoing.unbounded_send(frame(json!({"jsonrpc":"2.0","id":id,"method":"session/request_permission","params":permission(0)}))).unwrap();
        assert_eq!(line(&mut r).await["id"], id);
        let mut reply = result;
        reply["id"] = json!(id);
        reply["jsonrpc"] = json!("2.0");
        send(&mut w, reply.clone()).await;
        let received = incoming.next().await.unwrap();
        let TransportFrame::Single(message) = received else {
            panic!()
        };
        let value = serde_json::to_value(message).unwrap();
        assert!(!value.to_string().contains("PRIVATE_REPLY"));
        if id < 3 {
            assert_eq!(value["error"]["code"], -32602);
        } else {
            assert_eq!(value["result"]["outcome"]["outcome"], "cancelled");
        }
        // Repeated old reply is ignored; a following real request is the barrier.
        send(&mut w, reply).await;
        send(&mut w,json!({"jsonrpc":"2.0","id":format!("barrier-{id}"),"method":"session/new","params":{}})).await;
        assert!(matches!(
            incoming.next().await,
            Some(TransportFrame::Single(RawJsonRpcMessage::Request(_)))
        ));
    }
    w.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
}

#[tokio::test]
async fn both_directions_share_thirty_two_slots_and_cancel_bypasses_full_ledger() {
    let (sdk, _sink, wire) = Wire::with_permissions();
    let (mut incoming, outgoing) = sdk.into_parts();
    let (client, server) = tokio::io::duplex(65536);
    let (r, w) = tokio::io::split(server);
    let (called, wait) = tokio::sync::oneshot::channel();
    let called = std::sync::Mutex::new(Some(called));
    let task = tokio::spawn(wire.run(r, w, move |_| {
        called.lock().unwrap().take().unwrap().send(()).unwrap();
        Ok(())
    }));
    let (r, mut w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    for id in 0..31 {
        send(
            &mut w,
            json!({"jsonrpc":"2.0","id":id,"method":"session/new","params":{}}),
        )
        .await;
        assert!(incoming.next().await.is_some());
    }
    outgoing.unbounded_send(frame(json!({"jsonrpc":"2.0","id":"host","method":"session/request_permission","params":permission(0)}))).unwrap();
    assert_eq!(line(&mut r).await["id"], "host");
    send(
        &mut w,
        json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"outer"}}),
    )
    .await;
    wait.await.unwrap();
    send(
        &mut w,
        json!({"jsonrpc":"2.0","id":"excess","method":"session/new","params":{}}),
    )
    .await;
    assert_eq!(task.await.unwrap(), Disconnect::InflightLimit);
}

#[tokio::test]
async fn outstanding_permission_bytes_remain_charged_until_response() {
    let (sdk, _sink, wire) = Wire::with_permissions();
    let (_incoming, outgoing) = sdk.into_parts();
    let (client, server) = tokio::io::duplex(MAX_BYTES * 2);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
    let (r, _w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    for id in 1..=2 {
        outgoing.unbounded_send(frame(json!({"jsonrpc":"2.0","id":id,"method":"session/request_permission","params":permission(600_000)}))).unwrap();
        if id == 1 {
            assert_eq!(line(&mut r).await["id"], 1);
        }
    }
    assert_eq!(task.await.unwrap(), Disconnect::OutputTooLarge);
}

#[tokio::test]
async fn default_carrier_and_allow_always_are_refused_before_writing() {
    for mode in 0..3 {
        let (sdk, _sink, wire) = if mode == 0 {
            Wire::new()
        } else {
            Wire::with_permissions()
        };
        let (_incoming, outgoing) = sdk.into_parts();
        let (client, server) = tokio::io::duplex(4096);
        let (r, w) = tokio::io::split(server);
        let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
        let mut params = permission(0);
        if mode == 1 {
            params["options"][0]["kind"] = json!("allow_always");
        }
        let method = if mode == 2 {
            "fs/read_text_file"
        } else {
            "session/request_permission"
        };
        outgoing
            .unbounded_send(frame(
                json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}),
            ))
            .unwrap();
        assert_eq!(task.await.unwrap(), Disconnect::InvalidSdkOutput);
        drop(client);
    }
}
