#![cfg(feature = "integration")]
use acpflow::integration::wire::{Disconnect, Wire};
use agent_client_protocol::{RawJsonRpcMessage, TransportFrame};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn form() -> Value {
    json!({"mode":"form","sessionId":"outer","message":"Choose format","requestedSchema":{"type":"object","properties":{"format":{"type":"string","enum":["brief","full"]}},"required":["format"]}})
}
fn frame(value: Value) -> TransportFrame {
    TransportFrame::Single(serde_json::from_value(value).unwrap())
}
async fn line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R) -> Value {
    let mut s = String::new();
    assert!(reader.read_line(&mut s).await.unwrap() > 0);
    serde_json::from_str(&s).unwrap()
}
async fn send<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, value: Value) {
    writer
        .write_all(format!("{value}\n").as_bytes())
        .await
        .unwrap();
}

#[tokio::test]
async fn form_outcomes_are_validated_before_typed_sdk_and_metadata_is_discarded() {
    let (sdk, _sink, wire) = Wire::with_questions();
    let (mut incoming, outgoing) = sdk.into_parts();
    let (client, server) = tokio::io::duplex(65536);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
    let (r, mut w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    let cases = [
        (
            json!({"action":"accept","content":{"format":"brief"},"_meta":{"ignored":"PRIVATE_PEER"}}),
            true,
        ),
        (json!({"action":"decline"}), true),
        (json!({"action":"cancel"}), true),
        (
            json!({"action":"accept","content":{"format":"wrong"}}),
            false,
        ),
        (
            json!({"action":"accept","content":{"format":"brief","undeclared":"PRIVATE_PEER"}}),
            false,
        ),
        (json!({"action":"cancel","content":{}}), false),
        (json!({"action":"accept"}), false),
        (
            json!({"action":"accept","content":{"format":"brief"},"unknown":true}),
            false,
        ),
    ];
    for (id, (result, valid)) in cases.into_iter().enumerate() {
        outgoing
            .unbounded_send(frame(
                json!({"jsonrpc":"2.0","id":id,"method":"elicitation/create","params":form()}),
            ))
            .unwrap();
        assert_eq!(line(&mut r).await["id"], id);
        send(&mut w, json!({"jsonrpc":"2.0","id":id,"result":result})).await;
        let TransportFrame::Single(received) = incoming.next().await.unwrap() else {
            panic!()
        };
        let value = serde_json::to_value(received).unwrap();
        assert!(!value.to_string().contains("PRIVATE_PEER"));
        assert_eq!(value.get("result").is_some(), valid);
        if valid {
            assert!(value["result"].get("_meta").is_none());
        } else {
            assert_eq!(value["error"]["code"], -32602);
        }
        // Duplicate response is discarded; a following incoming request is a causal barrier.
        send(
            &mut w,
            json!({"jsonrpc":"2.0","id":id,"result":{"action":"cancel"}}),
        )
        .await;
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
async fn duplicate_raw_answer_and_peer_errors_never_normalize_into_actions() {
    let (sdk, _sink, wire) = Wire::with_questions();
    let (mut incoming, outgoing) = sdk.into_parts();
    let (client, server) = tokio::io::duplex(8192);
    let (r, w) = tokio::io::split(server);
    let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
    let (r, mut w) = tokio::io::split(client);
    let mut r = BufReader::new(r);
    for (id, raw) in [
        (
            1,
            r#"{"jsonrpc":"2.0","id":1,"result":{"action":"decline","action":"accept","content":{"format":"brief"}}}"#,
        ),
        (
            2,
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":1,"message":"PRIVATE_PEER","data":{"raw":"PRIVATE_PEER"}}}"#,
        ),
    ] {
        outgoing
            .unbounded_send(frame(
                json!({"jsonrpc":"2.0","id":id,"method":"elicitation/create","params":form()}),
            ))
            .unwrap();
        line(&mut r).await;
        w.write_all(format!("{raw}\n").as_bytes()).await.unwrap();
        let TransportFrame::Single(received) = incoming.next().await.unwrap() else {
            panic!()
        };
        let value = serde_json::to_value(received).unwrap();
        assert_eq!(value["error"]["code"], -32602);
        assert!(!value.to_string().contains("PRIVATE_PEER"));
    }
    w.shutdown().await.unwrap();
    assert_eq!(task.await.unwrap(), Disconnect::Eof);
}

#[tokio::test]
async fn old_carriers_and_unsupported_forms_never_emit_a_form() {
    for mode in 0..6 {
        let (sdk, _sink, wire) = match mode {
            0 => Wire::new(),
            1 => Wire::with_permissions(),
            _ => Wire::with_questions(),
        };
        let (_incoming, outgoing) = sdk.into_parts();
        let (client, server) = tokio::io::duplex(8192);
        let (r, w) = tokio::io::split(server);
        let task = tokio::spawn(wire.run(r, w, |_| Ok(())));
        let mut params = form();
        match mode {
            2 => params["requestedSchema"]["properties"]["format"]["format"] = json!("password"),
            3 => params["mode"] = json!("url"),
            4 => {
                params.as_object_mut().unwrap().remove("sessionId");
            }
            5 => params["requestedSchema"]["properties"]["format"]["type"] = json!("array"),
            _ => {}
        }
        outgoing
            .unbounded_send(frame(
                json!({"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":params}),
            ))
            .unwrap();
        assert_eq!(task.await.unwrap(), Disconnect::InvalidSdkOutput);
        drop(client);
    }
}
