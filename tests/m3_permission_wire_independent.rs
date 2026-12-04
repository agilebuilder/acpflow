#![cfg(feature = "integration")]
//! Independent B2a protocol and accounting oracles, authored from the contract.
use acpflow::integration::wire::{Disconnect, MAX_BYTES, Wire};
use agent_client_protocol::{
    Agent, RawJsonRpcMessage, TransportFrame,
    schema::ProtocolVersion,
    v1::schema::{InitializeRequest, InitializeResponse, RequestPermissionRequest},
};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn operation_request(id: Value, content: usize) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"session/request_permission","params":{
        "sessionId":"independent-session","toolCall":{"toolCallId":"independent-node:7","title":"Untrusted display","kind":"edit","rawInput":{"payload":"z".repeat(content)}},
        "options":[{"optionId":"independent-once","name":"Once","kind":"allow_once"},{"optionId":"independent-no","name":"No","kind":"reject_once"}]}})
}
fn packet(value: Value) -> TransportFrame {
    TransportFrame::Single(serde_json::from_value(value).expect("independent JSON-RPC fixture"))
}
async fn put<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, value: Value) {
    writer
        .write_all(format!("{value}\n").as_bytes())
        .await
        .unwrap();
}
async fn take<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Value {
    let mut s = String::new();
    assert_ne!(reader.read_line(&mut s).await.unwrap(), 0);
    serde_json::from_str(&s).unwrap()
}

#[tokio::test]
async fn independent_real_sdk_permission_and_cancel_notification_can_progress_together() {
    let (endpoint, _sink, wire) = Wire::with_permissions();
    let (observed, result) = tokio::sync::oneshot::channel();
    let observed = std::sync::Arc::new(std::sync::Mutex::new(Some(observed)));
    let sdk = tokio::spawn(async move {
        Agent
            .v1()
            .on_receive_request(
                async move |_: InitializeRequest, responder, context| {
                    let observer = observed.clone();
                    let remote = context.clone();
                    context.spawn(async move {
                        let native: RequestPermissionRequest = serde_json::from_value(
                            operation_request(json!(0), 0)["params"].clone(),
                        )
                        .unwrap();
                        let reply = remote.send_request(native).block_task().await?;
                        observer
                            .lock()
                            .unwrap()
                            .take()
                            .unwrap()
                            .send(serde_json::to_value(reply).unwrap())
                            .unwrap();
                        responder.respond(InitializeResponse::new(ProtocolVersion::V1))
                    })?;
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .connect_to(endpoint)
            .await
    });
    let (client, server) = tokio::io::duplex(16384);
    let (input, output) = tokio::io::split(server);
    let (cancelled, cancel_result) = tokio::sync::oneshot::channel();
    let cancelled = std::sync::Mutex::new(Some(cancelled));
    let task = tokio::spawn(wire.run(input, output, move |notice| {
        assert_eq!(notice.session_id.to_string(), "independent-session");
        cancelled.lock().unwrap().take().unwrap().send(()).unwrap();
        Ok(())
    }));
    let (input, mut output) = tokio::io::split(client);
    let mut input = BufReader::new(input);
    put(&mut output, json!({"jsonrpc":"2.0","id":"bootstrap","method":"initialize","params":{"protocolVersion":1,"clientCapabilities":{}}})).await;
    let query = take(&mut input).await;
    assert_eq!(query["method"], "session/request_permission");
    put(&mut output, json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"independent-session"}})).await;
    cancel_result.await.unwrap();
    put(&mut output, json!({"jsonrpc":"2.0","id":query["id"],"result":{"outcome":{"outcome":"selected","optionId":"independent-no","_meta":{"bad":"PRIVATE_REPLY_TEXT"}},"_meta":{"bad":"PRIVATE_REPLY_TEXT"}}})).await;
    assert_eq!(
        result.await.unwrap(),
        json!({"outcome":{"outcome":"selected","optionId":"independent-no"}})
    );
    assert_eq!(take(&mut input).await["id"], "bootstrap");
    output.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
    let _ = sdk.await.unwrap();
}

#[tokio::test]
async fn independent_known_replies_are_sanitized_once_and_unknown_ids_do_not_enter_sdk() {
    let (endpoint, _sink, wire) = Wire::with_permissions();
    let (mut requests, replies) = endpoint.into_parts();
    let (client, server) = tokio::io::duplex(32768);
    let (input, output) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(input, output, |_| Ok(())));
    let (input, mut output) = tokio::io::split(client);
    let mut input = BufReader::new(input);
    let responses = [
        json!({"result":{"outcome":{"outcome":"selected","optionId":"not-offered"}}}),
        json!({"error":{"code":-999,"message":"PRIVATE_REPLY_TEXT","data":{"secret":"PRIVATE_REPLY_TEXT"}}}),
        json!({"result":{"outcome":{"outcome":"cancelled","_meta":{"bad":"PRIVATE_REPLY_TEXT"}}}}),
        json!({"result":{"outcome":{"outcome":"selected","optionId":"independent-once","unexpected":"PRIVATE_REPLY_TEXT"}}}),
    ];
    for (n, mut response) in responses.into_iter().enumerate() {
        replies
            .unbounded_send(packet(operation_request(json!(n), 0)))
            .unwrap();
        assert_eq!(take(&mut input).await["id"], n);
        put(&mut output, json!({"jsonrpc":"2.0","id":"foreign","result":{"outcome":{"outcome":"selected","optionId":"independent-once"}}})).await;
        response["jsonrpc"] = json!("2.0");
        response["id"] = json!(n);
        put(&mut output, response.clone()).await;
        let Some(TransportFrame::Single(routed)) = requests.next().await else {
            panic!("missing routed reply")
        };
        let routed = serde_json::to_value(routed).unwrap();
        assert!(!routed.to_string().contains("PRIVATE_REPLY_TEXT"));
        if n < 2 {
            assert_eq!(routed["error"]["code"], -32602);
        } else {
            assert!(routed.get("result").is_some());
        }
        put(&mut output, response).await;
        put(
            &mut output,
            json!({"jsonrpc":"2.0","id":format!("sync-{n}"),"method":"session/new","params":{}}),
        )
        .await;
        assert!(matches!(
            requests.next().await,
            Some(TransportFrame::Single(RawJsonRpcMessage::Request(_)))
        ));
    }
    output.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
}

#[tokio::test]
async fn independent_combined_request_cap_counts_host_and_client_in_one_ledger() {
    let (endpoint, _sink, wire) = Wire::with_permissions();
    let (mut requests, replies) = endpoint.into_parts();
    let (client, server) = tokio::io::duplex(32768);
    let (input, output) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(input, output, |_| Ok(())));
    let (input, mut output) = tokio::io::split(client);
    let mut input = BufReader::new(input);
    for id in ["client-a", "client-b"] {
        put(
            &mut output,
            json!({"jsonrpc":"2.0","id":id,"method":"session/new","params":{}}),
        )
        .await;
        assert!(requests.next().await.is_some());
    }
    for id in 0..30 {
        replies
            .unbounded_send(packet(operation_request(json!(id), 0)))
            .unwrap();
        assert_eq!(take(&mut input).await["id"], id);
    }
    // No controller action or extra SDK allocation is needed for the 33rd request.
    replies
        .unbounded_send(packet(operation_request(json!(30), 0)))
        .unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::InflightLimit);
}

#[tokio::test]
async fn independent_host_byte_charge_is_released_only_by_a_matching_reply() {
    let (endpoint, _sink, wire) = Wire::with_permissions();
    let (mut requests, replies) = endpoint.into_parts();
    let (client, server) = tokio::io::duplex(MAX_BYTES * 2);
    let (input, output) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(input, output, |_| Ok(())));
    let (input, mut output) = tokio::io::split(client);
    let mut input = BufReader::new(input);
    for id in ["first", "second"] {
        replies
            .unbounded_send(packet(operation_request(json!(id), 600_000)))
            .unwrap();
        assert_eq!(take(&mut input).await["id"], id);
        put(
            &mut output,
            json!({"jsonrpc":"2.0","id":id,"result":{"outcome":{"outcome":"cancelled"}}}),
        )
        .await;
        assert!(matches!(
            requests.next().await,
            Some(TransportFrame::Single(RawJsonRpcMessage::Response(_)))
        ));
    }
    output.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
}

#[tokio::test]
async fn independent_aggregate_host_bytes_refuse_two_large_unanswered_requests() {
    let (endpoint, _sink, wire) = Wire::with_permissions();
    let (_requests, replies) = endpoint.into_parts();
    let (client, server) = tokio::io::duplex(MAX_BYTES * 2);
    let (input, output) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(input, output, |_| Ok(())));
    let (input, _output) = tokio::io::split(client);
    let mut input = BufReader::new(input);
    replies
        .unbounded_send(packet(operation_request(json!("first"), 600_000)))
        .unwrap();
    assert_eq!(take(&mut input).await["id"], "first");
    replies
        .unbounded_send(packet(operation_request(json!("second"), 600_000)))
        .unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::OutputTooLarge);
}

#[tokio::test]
async fn independent_prohibited_native_requests_fail_closed_without_output() {
    for variant in 0..6 {
        let (endpoint, _sink, wire) = if variant == 0 {
            Wire::new()
        } else {
            Wire::with_permissions()
        };
        let (_requests, replies) = endpoint.into_parts();
        let (mut client, server) = tokio::io::duplex(4096);
        let (input, output) = tokio::io::split(server);
        let task = tokio::spawn(wire.run(input, output, |_| Ok(())));
        let mut request = operation_request(json!("native"), 0);
        match variant {
            1 => request["params"]["options"][0]["kind"] = json!("allow_always"),
            2 => request["params"]["options"][0]["kind"] = json!("reject_always"),
            3 => request["method"] = json!("fs/write_text_file"),
            4 => request["params"]["options"] = json!([]),
            5 => request["params"]["options"][1]["optionId"] = json!("independent-once"),
            _ => (),
        }
        replies.unbounded_send(packet(request)).unwrap();
        assert_eq!(task.await.unwrap(), Disconnect::InvalidSdkOutput);
        let mut bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut client, &mut bytes)
            .await
            .unwrap();
        assert!(bytes.is_empty());
    }
}
