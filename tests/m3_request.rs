#![cfg(feature = "integration")]
use acpflow::integration::request::{Command, MAX_BODY_BYTES, Request, RequestError};
use serde_json::json;

fn start() -> serde_json::Value {
    json!({"action":"start","v":1,"workflow":"readonly-demo","revision":"a".repeat(64),"input":{"value":1},"idempotencyKey":"run-1"})
}
fn parse(value: &serde_json::Value) -> Result<Request, RequestError> {
    Request::parse(&serde_json::to_vec(value).unwrap())
}
#[test]
fn start_roundtrip_and_fixed_errors() {
    let value = start();
    let request = parse(&value).unwrap();
    assert_eq!(serde_json::to_value(&request).unwrap(), value);
    assert!(matches!(request.command(), Command::Start { .. }));
    let marker = "sensitive-business-input";
    let mut invalid = value;
    invalid["principal"] = json!(marker);
    let error = parse(&invalid).unwrap_err();
    assert!(!error.to_string().contains(marker));
    assert!(!format!("{request:?}").contains("value"));
    assert!(matches!(
        Request::parse(&vec![b' '; MAX_BODY_BYTES + 1]),
        Err(RequestError::BodyTooLarge)
    ));
}
#[test]
fn boundaries_and_authority_are_strict() {
    for (key, bad) in [
        ("v", json!(2)),
        ("idempotencyKey", json!(" ")),
        ("revision", json!("A".repeat(64))),
        ("workflow", json!("../flow")),
    ] {
        let mut value = start();
        value[key] = bad;
        assert!(parse(&value).is_err());
    }
    let duplicate = br#"{"action":"cancel","v":1,"v":1,"operationId":"op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","controllerEpoch":1}"#;
    assert!(Request::parse(duplicate).is_err());
    let mut value = json!({"action":"cancel","v":1,"operationId":"op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","controllerEpoch":9007199254740991_u64});
    assert!(parse(&value).is_ok());
    value["controllerEpoch"] = json!(9007199254740992_u64);
    assert!(parse(&value).is_err());
}
#[test]
fn questions_cannot_become_grants_and_null_is_not_missing() {
    let mut value = json!({"action":"answer_question","v":1,"operationId":"op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","controllerEpoch":1,"requestId":"question-1","generation":1,"outcome":"accept","data":{"answer":"yes"}});
    assert!(parse(&value).is_ok());
    value["outcome"] = json!("approve");
    assert!(parse(&value).is_err());
    value["outcome"] = json!("decline");
    assert!(parse(&value).is_err());
    value.as_object_mut().unwrap().remove("data");
    assert!(parse(&value).is_ok());
    value["data"] = json!(null);
    assert!(parse(&value).is_err());
    value["outcome"] = json!("accept");
    value["data"] = json!({"answer":"\u{4e2d}".repeat(342)});
    assert!(parse(&value).is_err());
    let mut decision = json!({"action":"decide","v":1,"operationId":"op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","controllerEpoch":1,"requestId":"approval-1","generation":1,"decision":"approve","comment":"x".repeat(4096)});
    assert!(parse(&decision).is_ok());
    decision["comment"] = json!(null);
    assert!(parse(&decision).is_err());
}
