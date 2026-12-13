//! Pure format/integrity regression, not Controller, occurrence or native authority.
#![cfg(feature = "integration")]

use acpflow::integration::{
    question::QuestionPolicy,
    question_record::{AnswerOutcome, QuestionAnswer, QuestionSource, RecordBinding},
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

fn schema() -> Value {
    json!({"type":"object","properties":{"style":{"type":"string","enum":["brief","long"]}},"required":["style"]})
}
fn policy() -> QuestionPolicy {
    QuestionPolicy::parse(
        &serde_json::to_vec(
            &json!({"v":1,"nodes":{"worker":{"choose":{"non_secret":true,"schema":schema()}}}}),
        )
        .unwrap(),
    )
    .unwrap()
}
fn binding(address: &str) -> RecordBinding {
    RecordBinding {
        installation: "a".repeat(32),
        operation: format!("op_{}", "b".repeat(32)),
        flow: "fixture_flow".into(),
        node_instance: address.into(),
        node: "worker".into(),
        attempt: 3,
        question: "choose".into(),
        logical: "choice_form".into(),
        generation: 7,
        catalog_revision: "c".repeat(64),
        runtime_binding: "d".repeat(64),
        workspace_binding: "e".repeat(64),
    }
}
fn seal(
    b: RecordBinding,
) -> Result<QuestionSource, acpflow::integration::question_record::RecordError> {
    QuestionSource::seal(&policy(), b, "Choose a style.", &schema(), &[])
}
fn independent_mac(key: &[u8], kind: &[u8], text: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for part in [
        b"acpflow/question-record/hmac-sha256/v1".as_slice(),
        kind,
        text.as_bytes(),
    ] {
        mac.update(&u64::try_from(part.len()).unwrap().to_be_bytes());
        mac.update(part);
    }
    mac.finalize()
        .into_bytes()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn restore(source: &QuestionSource, expected: &RecordBinding) -> bool {
    QuestionSource::restore(
        &policy(),
        expected,
        source.key_for_protected_storage(),
        source.json_for_protected_storage(),
        source.commitment(),
        &[],
    )
    .is_ok()
}

// serde_json preserves insertion order; independently sort every object for the
// canonical-record Oracle rather than relying on production canonical_encode.
fn ordered_json(value: &Value) -> String {
    match value {
        Value::Object(object) => {
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort();
            let members: Vec<_> = keys
                .into_iter()
                .map(|key| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(key).unwrap(),
                        ordered_json(&object[key])
                    )
                })
                .collect();
            format!("{{{}}}", members.join(","))
        }
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(ordered_json).collect::<Vec<_>>().join(",")
        ),
        _ => serde_json::to_string(value).unwrap(),
    }
}

#[test]
fn independent_loop_record_ordinary_and_canonical_occurrences_roundtrip() {
    for address in [
        "fixture_flow:worker",
        "fixture_flow:@loop/repeat/1/worker",
        "fixture_flow:@loop/repeat/2/worker",
        "fixture_flow:@loop/repeat/4294967295/worker",
    ] {
        let expected = binding(address);
        let source = seal(expected.clone()).unwrap();
        assert!(source.binding() == &expected);
        assert!(restore(&source, &expected));
    }
    // The maximum u32 round is format data only, not a definition max_iterations grant.
}

#[test]
fn independent_loop_record_foreign_noncanonical_and_malformed_keys_refuse() {
    for address in [
        "other_flow:worker",
        "fixture_flow:other_role",
        "other_flow:@loop/repeat/1/worker",
        "fixture_flow:@loop/repeat/1/other_role",
        "fixture_flow:@loop/repeat/0/worker",
        "fixture_flow:@loop/repeat/01/worker",
        "fixture_flow:@loop/repeat/+1/worker",
        "fixture_flow:@loop/repeat/-1/worker",
        "fixture_flow:@loop/repeat/4294967296/worker",
        "fixture_flow:@loop/repeat/1.0/worker",
        "fixture_flow:@loop/repeat/1/worker/extra",
        "fixture_flow:@loop//1/worker",
        "fixture_flow:@loop/bad region/1/worker",
        "fixture_flow:@loop/repeat//worker",
        "fixture_flow:@loop/repeat/1/",
        "fixture_flow:@loop/repeat/1",
        "fixture_flow:@loop/repeat/1/worker ",
        "fixture_flow:@loop/repeat/1/worker:extra",
        "fixture_flow:@loop/repeat/1/worker\n",
        "fixture_flow:fixture_flow:@loop/repeat/1/worker",
    ] {
        assert!(seal(binding(address)).is_err(), "invalid address accepted");
    }
}

#[test]
fn independent_loop_record_full_expected_binding_remains_exact() {
    let base = binding("fixture_flow:@loop/repeat/1/worker");
    let source = seal(base.clone()).unwrap();
    let mut alternatives = Vec::new();
    macro_rules! changed {
        ($field:ident, $value:expr) => {{
            let mut b = base.clone();
            b.$field = $value;
            alternatives.push(b);
        }};
    }
    changed!(installation, "f".repeat(32));
    changed!(operation, format!("op_{}", "f".repeat(32)));
    let mut flow = base.clone();
    flow.flow = "other_flow".into();
    flow.node_instance = "other_flow:@loop/repeat/1/worker".into();
    alternatives.push(flow);
    changed!(node_instance, "fixture_flow:@loop/repeat/2/worker".into());
    changed!(node_instance, "fixture_flow:@loop/another/1/worker".into());
    let mut role = base.clone();
    role.node = "other_role".into();
    role.node_instance = "fixture_flow:@loop/repeat/1/other_role".into();
    alternatives.push(role);
    changed!(attempt, 4);
    changed!(question, "different_question".into());
    changed!(logical, "different_form".into());
    changed!(generation, 8);
    changed!(catalog_revision, "f".repeat(64));
    changed!(runtime_binding, "f".repeat(64));
    changed!(workspace_binding, "f".repeat(64));
    assert_eq!(alternatives.len(), 13);
    for expected in alternatives {
        assert!(
            !restore(&source, &expected),
            "different expected binding restored"
        );
    }
    assert!(restore(&source, &base));
}

#[test]
fn independent_loop_record_original_schema_mac_domain_and_answer_binding_hold() {
    for address in ["fixture_flow:worker", "fixture_flow:@loop/repeat/1/worker"] {
        let b = binding(address);
        let source = seal(b.clone()).unwrap();
        // The old version/field representation remains exact; no loop-specific field is inserted.
        let expected = ordered_json(
            &json!({"version":1,"kind":"source","binding":b,"message":"Choose a style.","schema":schema()}),
        );
        assert!(source.json_for_protected_storage() == expected);
        assert!(
            source.commitment()
                == independent_mac(source.key_for_protected_storage(), b"source", &expected)
        );
        let altered = expected.replace("Choose a style.", "Choose another style.");
        assert!(
            QuestionSource::restore(
                &policy(),
                source.binding(),
                source.key_for_protected_storage(),
                &altered,
                source.commitment(),
                &[]
            )
            .is_err()
        );
        let answer = QuestionAnswer::seal(
            &source,
            AnswerOutcome::Accept,
            Some(json!({"style":"brief"})),
            &[],
        )
        .unwrap();
        assert!(
            QuestionAnswer::restore(
                &source,
                answer.key_for_protected_storage(),
                answer.json_for_protected_storage(),
                answer.commitment(),
                &[]
            )
            .is_ok()
        );
        assert!(
            answer.commitment()
                == independent_mac(
                    answer.key_for_protected_storage(),
                    b"answer",
                    answer.json_for_protected_storage()
                )
        );
        let mut moved = source.binding().clone();
        moved.node_instance = "fixture_flow:@loop/repeat/2/worker".into();
        let other = seal(moved).unwrap();
        assert!(
            QuestionAnswer::restore(
                &other,
                answer.key_for_protected_storage(),
                answer.json_for_protected_storage(),
                answer.commitment(),
                &[]
            )
            .is_err()
        );
    }
}
