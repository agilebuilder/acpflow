#![cfg(feature = "integration")]
//! Independently authored contract checks; no runtime, caller or DB authority.
use acpflow::integration::request::{Request, RequestError};
use serde_json::{Value, json};

const OP: &str = "op_0123456789abcdef0123456789abcdef";
const REV: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn start() -> Value {
    json!({"v":1,"action":"start","workflow":"demo_1-A","revision":REV,
        "input":{"message":"independent"},"idempotencyKey":"own-key:1"})
}
fn control(action: &str) -> Value {
    json!({"v":1,"action":action,"operationId":OP,"controllerEpoch":1})
}
fn decide() -> Value {
    json!({"v":1,"action":"decide","operationId":OP,"controllerEpoch":1,
        "requestId":"request-own-1","generation":1,"decision":"approve"})
}
fn question(outcome: &str) -> Value {
    json!({"v":1,"action":"answer_question","operationId":OP,"controllerEpoch":1,
        "requestId":"question-own-1","generation":1,"outcome":outcome})
}
fn accepts(value: &Value) -> bool {
    Request::parse(&serde_json::to_vec(value).unwrap()).is_ok()
}
fn rejected(value: &Value) {
    assert!(
        !accepts(value),
        "invalid contract case unexpectedly accepted"
    );
}

#[test]
fn independent_all_command_shapes_round_trip() {
    let mut cases = vec![start(), decide()];
    for action in ["attach", "continue", "cancel", "detach"] {
        cases.push(control(action));
    }
    for outcome in ["decline", "cancel", "accept"] {
        let mut item = question(outcome);
        if outcome == "accept" {
            item["data"] = json!({"choice":"yes","count":3,"agree":true,"ratio":1.25});
        }
        cases.push(item);
    }
    for case in cases {
        let parsed = Request::parse(&serde_json::to_vec(&case).unwrap()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), case);
    }
}

#[test]
fn independent_no_caller_authority_or_ambient_configuration_fields() {
    for base in [start(), control("cancel"), decide(), question("decline")] {
        for name in [
            "principal",
            "auth",
            "caller",
            "runtime",
            "workspace",
            "cwd",
            "db",
            "token",
            "environment",
            "capabilities",
            "unexpected",
        ] {
            let mut item = base.clone();
            item[name] = json!("untrusted-field");
            rejected(&item);
        }
    }
}

#[test]
fn independent_duplicate_and_missing_fields_are_rejected() {
    let originals = [start(), control("continue"), decide(), question("decline")];
    for original in originals {
        let fields: Vec<_> = original.as_object().unwrap().keys().cloned().collect();
        for field in fields {
            let mut missing = original.clone();
            missing.as_object_mut().unwrap().remove(&field);
            rejected(&missing);
            let encoded = serde_json::to_string(&original).unwrap();
            let extra = serde_json::to_string(&original[&field]).unwrap();
            let duplicate = format!(
                "{},{}:{}}}",
                &encoded[..encoded.len() - 1],
                serde_json::to_string(&field).unwrap(),
                extra
            );
            assert!(
                Request::parse(duplicate.as_bytes()).is_err(),
                "duplicate field accepted"
            );
        }
    }
    for bytes in [b"[]".as_slice(), b"null", b"true", b"{}", b"1", b"\"text\""] {
        assert!(Request::parse(bytes).is_err());
    }
}

#[test]
fn independent_version_and_action_have_no_implicit_coercion() {
    for value in [
        json!(0),
        json!(2),
        json!(256),
        json!(-1),
        json!(1.5),
        json!("1"),
        json!(true),
        Value::Null,
    ] {
        let mut item = start();
        item["v"] = value;
        rejected(&item);
    }
    for action in ["Start", "START", "run", "continue_operation", "decide ", ""] {
        let mut item = start();
        item["action"] = json!(action);
        rejected(&item);
    }
}

#[test]
fn independent_workflow_and_revision_bounds() {
    for value in ["A".to_string(), "z".repeat(128), "0_abc-DEF".to_string()] {
        let mut item = start();
        item["workflow"] = json!(value);
        assert!(accepts(&item));
    }
    for value in [
        "".to_string(),
        "a".repeat(129),
        "_a".to_string(),
        "-a".to_string(),
        "../workflow".to_string(),
        "workflow/name".to_string(),
        "demo x".to_string(),
        "\u{4e2d}".to_string(),
        "a\n".to_string(),
    ] {
        let mut item = start();
        item["workflow"] = json!(value);
        rejected(&item);
    }
    for value in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        "\u{00e9}".repeat(32),
    ] {
        let mut item = start();
        item["revision"] = json!(value);
        rejected(&item);
    }
}

#[test]
fn independent_key_is_exact_printable_ascii() {
    for code in 33_u8..=126 {
        let mut item = start();
        item["idempotencyKey"] = json!((code as char).to_string());
        assert!(accepts(&item), "printable ASCII key rejected");
    }
    for code in (0_u8..=32).chain(std::iter::once(127)) {
        let mut item = start();
        item["idempotencyKey"] = json!((code as char).to_string());
        rejected(&item);
    }
    for value in [
        "".to_string(),
        "k".repeat(129),
        "\u{00e9}".to_string(),
        "key\n".to_string(),
    ] {
        let mut item = start();
        item["idempotencyKey"] = json!(value);
        rejected(&item);
    }
    let mut item = start();
    item["idempotencyKey"] = json!("k".repeat(128));
    assert!(accepts(&item));
}

#[test]
fn independent_control_identifiers_and_epoch_numeric_limits() {
    for action in ["attach", "continue", "cancel", "detach"] {
        let mut item = control(action);
        item["controllerEpoch"] = json!(9_007_199_254_740_991_u64);
        assert!(accepts(&item));
        for value in [
            json!(0),
            json!(-1),
            json!(1.1),
            json!(9_007_199_254_740_992_u64),
            json!(u64::MAX),
            json!("1"),
            json!(true),
            Value::Null,
        ] {
            item["controllerEpoch"] = value;
            rejected(&item);
        }
    }
    for value in [
        "0123456789abcdef0123456789abcdef".to_string(),
        "OP_".to_string() + &"a".repeat(32),
        "op_".to_string() + &"A".repeat(32),
        "op_".to_string() + &"a".repeat(31),
        "op_".to_string() + &"a".repeat(33),
        "op_".to_string() + &"g".repeat(32),
    ] {
        let mut item = control("cancel");
        item["operationId"] = json!(value);
        rejected(&item);
    }
}

#[test]
fn independent_generation_and_request_identifier_bounds() {
    for mut item in [decide(), question("decline")] {
        item["generation"] = json!(u32::MAX);
        assert!(accepts(&item));
        for value in [
            json!(0),
            json!(-1),
            json!(1.25),
            json!(u64::from(u32::MAX) + 1),
            json!("1"),
            json!(false),
            Value::Null,
        ] {
            item["generation"] = value;
            rejected(&item);
        }
        item["generation"] = json!(1);
        for value in ["".to_string(), "r".repeat(161)] {
            item["requestId"] = json!(value);
            rejected(&item);
        }
        item["requestId"] = json!("\u{4e2d}".repeat(160));
        assert!(accepts(&item));
    }
}

#[test]
fn independent_question_and_decision_are_distinct_and_null_is_not_absence() {
    for field in ["data", "outcome"] {
        let mut item = decide();
        item[field] = json!("accept");
        rejected(&item);
    }
    for field in ["decision", "comment"] {
        let mut item = question("decline");
        item[field] = json!("approve");
        rejected(&item);
    }
    for decision in ["accept", "allow_once", "Approve", "", "cancel"] {
        let mut item = decide();
        item["decision"] = json!(decision);
        rejected(&item);
    }
    let mut item = decide();
    item["comment"] = Value::Null;
    rejected(&item);
    for outcome in ["decline", "cancel"] {
        for data in [Value::Null, json!({})] {
            let mut item = question(outcome);
            item["data"] = data;
            rejected(&item);
        }
    }
    rejected(&question("accept"));
    let mut item = question("accept");
    item["data"] = Value::Null;
    rejected(&item);
}

#[test]
fn independent_comment_limit_counts_utf8_bytes() {
    for text in [
        "a".repeat(4096),
        "\u{00e9}".repeat(2048),
        "\u{1f642}".repeat(1024),
    ] {
        let mut item = decide();
        item["comment"] = json!(text);
        assert!(accepts(&item));
        item["comment"] = json!(item["comment"].as_str().unwrap().to_string() + "a");
        rejected(&item);
    }
}

#[test]
fn independent_question_flatness_field_count_and_string_bytes() {
    let mut item = question("accept");
    item["data"] = json!({"s":"\u{1f642}".repeat(256),"b":true,"i":4,"n":1.5});
    assert!(accepts(&item));
    item["data"]["s"] = json!("\u{1f642}".repeat(257));
    rejected(&item);
    for bad in [
        json!({"nested":{}}),
        json!({"array":[]}),
        json!({"null":null}),
        json!([]),
        json!("text"),
        json!(true),
        json!(1),
    ] {
        item["data"] = bad;
        rejected(&item);
    }
    let mut fields = serde_json::Map::new();
    for i in 0..16 {
        fields.insert(format!("field{i}"), json!(i));
    }
    item["data"] = Value::Object(fields.clone());
    assert!(accepts(&item));
    fields.insert("field16".into(), json!(16));
    item["data"] = Value::Object(fields);
    rejected(&item);
}

#[test]
fn independent_question_total_and_whole_body_exact_byte_limits() {
    let mut item = question("accept");
    // JSON object has 29 bytes of punctuation/key overhead; four strings carry4067.
    item["data"] = json!({"a":"x".repeat(1024),"b":"x".repeat(1024),
        "c":"x".repeat(1024),"d":"x".repeat(995)});
    assert_eq!(serde_json::to_vec(&item["data"]).unwrap().len(), 4096);
    assert!(accepts(&item));
    item["data"]["d"] = json!("x".repeat(996));
    rejected(&item);

    let mut body = serde_json::to_vec(&start()).unwrap();
    body.resize(1024 * 1024, b' ');
    assert!(Request::parse(&body).is_ok());
    body.push(b' ');
    assert_eq!(
        Request::parse(&body).unwrap_err(),
        RequestError::BodyTooLarge
    );
    let mut large = start();
    large["input"] = json!("x".repeat(1024 * 1024));
    assert!(serde_json::from_value::<Request>(large).is_err());
}

#[test]
fn independent_fixed_errors_and_debug_do_not_echo_body() {
    let sentinel = "untrusted-private-test-value-9382";
    let mut item = decide();
    item["decision"] = json!(sentinel);
    let raw = serde_json::to_vec(&item).unwrap();
    let error = Request::parse(&raw).unwrap_err();
    assert!(!format!("{error:?}:{error}").contains(sentinel));
    let direct_error = serde_json::from_slice::<Request>(&raw).unwrap_err();
    assert!(!direct_error.to_string().contains(sentinel));
    let mut item = start();
    item["input"] = json!(sentinel);
    let parsed = Request::parse(&serde_json::to_vec(&item).unwrap()).unwrap();
    assert!(!format!("{parsed:?}").contains(sentinel));
    assert!(!format!("{:?}", parsed.command()).contains(sentinel));
    for raw in [
        format!("{{\"{sentinel}\":"),
        format!("\"{sentinel}\""),
        format!("{{\"action\":\"{sentinel}\"}}"),
    ] {
        let error = Request::parse(raw.as_bytes()).unwrap_err();
        assert!(!format!("{error:?}:{error}").contains(sentinel));
    }
}

#[test]
fn independent_shared_schema_and_dto_agree_on_shape_and_numeric_cases() {
    let schema: Value =
        serde_json::from_str(include_str!("../docs/integration-request.schema.json")).unwrap();
    let validator = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .build(&schema)
        .unwrap();
    let mut cases = vec![
        start(),
        control("attach"),
        control("continue"),
        control("detach"),
        control("cancel"),
        decide(),
        question("decline"),
        question("cancel"),
    ];
    let mut accept = question("accept");
    accept["data"] = json!({"x":true});
    cases.push(accept);
    for key in ["!", "~", "a/b:c", "z"] {
        let mut item = start();
        item["idempotencyKey"] = json!(key);
        cases.push(item);
    }
    for value in [json!(0), json!(9_007_199_254_740_992_u64), json!(false)] {
        let mut item = control("cancel");
        item["controllerEpoch"] = value;
        cases.push(item);
    }
    let mut wrong = decide();
    wrong["comment"] = Value::Null;
    cases.push(wrong);
    let mut wrong = question("decline");
    wrong["data"] = Value::Null;
    cases.push(wrong);
    let mut wrong = start();
    wrong["principal"] = json!("caller");
    cases.push(wrong);
    let mut wrong = start();
    wrong["revision"] = json!("A".repeat(64));
    cases.push(wrong);
    for (index, item) in cases.iter().enumerate() {
        assert_eq!(
            validator.is_valid(item),
            accepts(item),
            "schema/DTO disagreement at case{index}"
        );
    }
}
