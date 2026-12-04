#![cfg(feature = "integration")]

use acpflow::integration::{
    question::QuestionPolicy,
    question_record::{AnswerOutcome, QuestionAnswer, QuestionSource, RecordBinding},
};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::BTreeSet;

fn binding() -> RecordBinding {
    RecordBinding {
        installation: "1".repeat(32),
        operation: format!("op_{}", "2".repeat(32)),
        flow: "independent_flow".into(),
        node_instance: "independent_flow:worker".into(),
        node: "worker".into(),
        attempt: 3,
        question: "format_choice".into(),
        logical: "logical_second".into(),
        generation: 7,
        catalog_revision: "a".repeat(64),
        runtime_binding: "b".repeat(64),
        workspace_binding: "c".repeat(64),
    }
}
fn schema() -> Value {
    json!({"type":"object","properties":{"format":{"type":"string","enum":["brief","detailed"]},"count":{"type":"integer","minimum":1,"maximum":4}},"required":["format"]})
}
fn policy() -> QuestionPolicy {
    QuestionPolicy::parse(serde_json::to_string(&json!({"v":1,"nodes":{"worker":{"format_choice":{"non_secret":true,"schema":schema()}}}})).unwrap().as_bytes()).unwrap()
}
fn source() -> QuestionSource {
    QuestionSource::seal(
        &policy(),
        binding(),
        "Choose the report format.",
        &schema(),
        &[],
    )
    .unwrap()
}
fn mac(key: &[u8], kind: &[u8], text: &str) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    for part in [
        b"acpflow/question-record/hmac-sha256/v1".as_slice(),
        kind,
        text.as_bytes(),
    ] {
        m.update(&(part.len() as u64).to_be_bytes());
        m.update(part);
    }
    m.finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn ordered(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_iter()
                .map(|(k, v)| (k, ordered(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(ordered).collect()),
        v => v,
    }
}
fn canonical(value: Value) -> String {
    serde_json::to_string(&ordered(value)).unwrap()
}
fn restore_source(text: &str, key: &[u8], tag: &str) -> bool {
    QuestionSource::restore(&policy(), &binding(), key, text, tag, &[]).is_ok()
}

#[test]
fn independent_rfc_vector_and_complete_length_framed_record_match() {
    // RFC4231 test case 1, separate from ACPFlow's framing.
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&[0x0b; 20]).unwrap();
    m.update(b"Hi There");
    let actual: String = m
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        actual,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let s = source();
    let expected = canonical(
        json!({"version":1,"kind":"source","binding":binding(),"message":"Choose the report format.","schema":schema()}),
    );
    assert_eq!(s.json_for_protected_storage(), expected);
    assert_eq!(
        s.commitment(),
        mac(s.key_for_protected_storage(), b"source", &expected)
    );
    let a = QuestionAnswer::seal(
        &s,
        AnswerOutcome::Accept,
        Some(json!({"format":"brief","count":2})),
        &[],
    )
    .unwrap();
    let expected_answer = canonical(
        json!({"version":1,"kind":"answer","binding":binding(),"descriptor_commitment":s.commitment(),"outcome":"accept","data":{"format":"brief","count":2}}),
    );
    assert_eq!(a.json_for_protected_storage(), expected_answer);
    assert_eq!(
        a.commitment(),
        mac(a.key_for_protected_storage(), b"answer", &expected_answer)
    );
}

#[test]
fn independent_fresh_keys_and_type_domain_separation() {
    let mut keys = BTreeSet::new();
    let mut tags = BTreeSet::new();
    for _ in 0..8 {
        let s = source();
        assert!(keys.insert(s.key_for_protected_storage().to_vec()));
        assert!(tags.insert(s.commitment().to_owned()));
        let a = QuestionAnswer::seal(&s, AnswerOutcome::Decline, None, &[]).unwrap();
        assert!(keys.insert(a.key_for_protected_storage().to_vec()));
        assert!(tags.insert(a.commitment().to_owned()));
        assert_ne!(
            mac(
                s.key_for_protected_storage(),
                b"answer",
                s.json_for_protected_storage()
            ),
            s.commitment()
        );
        assert!(!restore_source(
            s.json_for_protected_storage(),
            s.key_for_protected_storage(),
            &mac(
                s.key_for_protected_storage(),
                b"answer",
                s.json_for_protected_storage()
            )
        ));
    }
    assert_eq!(keys.len(), 16); // Sample uniqueness, not a statistical CSPRNG proof.
}

#[test]
fn independent_source_all_binding_fields_and_contents_are_authenticated() {
    let s = source();
    assert!(restore_source(
        s.json_for_protected_storage(),
        s.key_for_protected_storage(),
        s.commitment()
    ));
    let original: Value = serde_json::from_str(s.json_for_protected_storage()).unwrap();
    for field in [
        "installation",
        "operation",
        "flow",
        "node_instance",
        "node",
        "attempt",
        "question",
        "logical",
        "generation",
        "catalog_revision",
        "runtime_binding",
        "workspace_binding",
    ] {
        let mut changed = original.clone();
        changed["binding"][field] = match field {
            "attempt" | "generation" => json!(9),
            _ => json!("changed"),
        };
        let text = canonical(changed);
        assert!(
            !restore_source(&text, s.key_for_protected_storage(), s.commitment()),
            "unkeyed tamper: {field}"
        );
        assert!(
            !restore_source(
                &text,
                s.key_for_protected_storage(),
                &mac(s.key_for_protected_storage(), b"source", &text)
            ),
            "expected binding: {field}"
        );
    }
    for field in ["message", "schema"] {
        let mut changed = original.clone();
        changed[field] = if field == "message" {
            json!("Changed report instructions.")
        } else {
            json!({"type":"object","properties":{}})
        };
        assert!(!restore_source(
            &canonical(changed),
            s.key_for_protected_storage(),
            s.commitment()
        ));
    }
    let mut expected = binding();
    expected.attempt += 1;
    assert!(
        QuestionSource::restore(
            &policy(),
            &expected,
            s.key_for_protected_storage(),
            s.json_for_protected_storage(),
            s.commitment(),
            &[]
        )
        .is_err()
    );
}

#[test]
fn independent_key_tag_corruption_and_type_confusion_refuse() {
    let s = source();
    for size in [0, 1, 31, 33, 64] {
        assert!(!restore_source(
            s.json_for_protected_storage(),
            &vec![0; size],
            s.commitment()
        ));
    }
    let mut key = *s.key_for_protected_storage();
    key[19] ^= 1;
    assert!(!restore_source(
        s.json_for_protected_storage(),
        &key,
        s.commitment()
    ));
    for tag in [
        "".into(),
        "a".repeat(63),
        "a".repeat(65),
        "G".repeat(64),
        s.commitment().to_uppercase(),
        "0".repeat(64),
    ] {
        assert!(!restore_source(
            s.json_for_protected_storage(),
            s.key_for_protected_storage(),
            &tag
        ));
    }
    let a = QuestionAnswer::seal(&s, AnswerOutcome::Cancel, None, &[]).unwrap();
    assert!(!restore_source(
        a.json_for_protected_storage(),
        a.key_for_protected_storage(),
        a.commitment()
    ));
    assert!(
        QuestionAnswer::restore(
            &s,
            s.key_for_protected_storage(),
            s.json_for_protected_storage(),
            s.commitment(),
            &[]
        )
        .is_err()
    );
}

#[test]
fn independent_canonical_private_encoding_and_version_fail_closed_even_with_valid_mac() {
    let s = source();
    let raw = s.json_for_protected_storage();
    for text in [
        format!(" {raw}"),
        format!("{raw}\n"),
        raw.replacen("{", "{\"version\":1,", 1),
        raw.replacen("\"version\":1", "\"version\":2", 1),
        raw.replacen("\"kind\":\"source\"", "\"kind\":\"answer\"", 1),
        raw.replacen("{", "{\"unexpected\":true,", 1),
    ] {
        let tag = mac(s.key_for_protected_storage(), b"source", &text);
        assert!(!restore_source(&text, s.key_for_protected_storage(), &tag));
    }
    // Equivalent source schema key order canonicalizes before fresh sealing.
    let reordered: Value=serde_json::from_str(r#"{"required":["format"],"properties":{"count":{"maximum":4,"minimum":1,"type":"integer"},"format":{"enum":["brief","detailed"],"type":"string"}},"type":"object"}"#).unwrap();
    let second = QuestionSource::seal(&policy(), binding(), s.message(), &reordered, &[]).unwrap();
    assert_eq!(second.json_for_protected_storage(), raw);
}

#[test]
fn independent_answer_outcomes_schema_and_parent_commitment_are_exact() {
    let s = source();
    for outcome in [AnswerOutcome::Decline, AnswerOutcome::Cancel] {
        let answer = QuestionAnswer::seal(&s, outcome, None, &[]).unwrap();
        let recovered = QuestionAnswer::restore(
            &s,
            answer.key_for_protected_storage(),
            answer.json_for_protected_storage(),
            answer.commitment(),
            &[],
        )
        .unwrap();
        assert_eq!(recovered.outcome(), outcome);
        assert!(recovered.data().is_none());
        assert!(QuestionAnswer::seal(&s, outcome, Some(json!({"format":"brief"})), &[]).is_err());
    }
    assert!(QuestionAnswer::seal(&s, AnswerOutcome::Accept, None, &[]).is_err());
    for data in [
        json!({"format":"unoffered"}),
        json!({"format":"brief","count":0}),
        json!({"format":"brief","extra":true}),
        json!({"format":"brief","count":{}}),
    ] {
        assert!(QuestionAnswer::seal(&s, AnswerOutcome::Accept, Some(data), &[]).is_err());
    }
    let answer = QuestionAnswer::seal(
        &s,
        AnswerOutcome::Accept,
        Some(json!({"format":"detailed","count":4})),
        &[],
    )
    .unwrap();
    let second = source(); // Same identity/content, distinct immutable descriptor commitment.
    assert!(
        QuestionAnswer::restore(
            &second,
            answer.key_for_protected_storage(),
            answer.json_for_protected_storage(),
            answer.commitment(),
            &[]
        )
        .is_err()
    );
    let original: Value = serde_json::from_str(answer.json_for_protected_storage()).unwrap();
    for (field, replacement) in [
        ("outcome", json!("cancel")),
        ("data", json!({"format":"brief"})),
        ("descriptor_commitment", json!(second.commitment())),
    ] {
        let mut changed = original.clone();
        changed[field] = replacement;
        assert!(
            QuestionAnswer::restore(
                &s,
                answer.key_for_protected_storage(),
                &canonical(changed),
                answer.commitment(),
                &[]
            )
            .is_err()
        );
    }
    let mut invalid = original.clone();
    invalid["data"]["count"] = json!(99);
    let text = canonical(invalid);
    let tag = mac(answer.key_for_protected_storage(), b"answer", &text);
    assert!(
        QuestionAnswer::restore(&s, answer.key_for_protected_storage(), &text, &tag, &[]).is_err()
    );
}

#[test]
fn independent_known_secret_refusal_and_debug_error_privacy() {
    let secret = "independent-marker-7831";
    let policy = policy();
    let refused = QuestionSource::seal(
        &policy,
        binding(),
        &format!("Please reveal {secret}"),
        &schema(),
        &[secret.into()],
    );
    assert!(refused.is_err());
    let error = format!(
        "{} {:?}",
        refused.as_ref().unwrap_err(),
        refused.as_ref().unwrap_err()
    );
    assert!(!error.contains(secret));
    let s = source();
    assert!(
        QuestionSource::restore(
            &policy,
            &binding(),
            s.key_for_protected_storage(),
            s.json_for_protected_storage(),
            s.commitment(),
            &["report format".into()]
        )
        .is_err()
    );
    assert!(
        QuestionAnswer::seal(
            &s,
            AnswerOutcome::Accept,
            Some(json!({"format":"brief"})),
            &["brief".into()]
        )
        .is_err()
    );
    let a = QuestionAnswer::seal(
        &s,
        AnswerOutcome::Accept,
        Some(json!({"format":"brief"})),
        &[],
    )
    .unwrap();
    assert!(
        QuestionAnswer::restore(
            &s,
            a.key_for_protected_storage(),
            a.json_for_protected_storage(),
            a.commitment(),
            &["brief".into()]
        )
        .is_err()
    );
    let debug = format!("{s:?} {a:?}");
    for protected in [
        s.message(),
        s.commitment(),
        s.json_for_protected_storage(),
        a.commitment(),
        a.json_for_protected_storage(),
    ] {
        assert!(!debug.contains(protected));
    }
}

#[test]
fn independent_binding_structural_boundaries_refuse_before_sealing() {
    let base = binding();
    for edit in 0..8 {
        let mut b = base.clone();
        match edit {
            0 => b.attempt = 0,
            1 => b.generation = 0,
            2 => b.node_instance = "foreign:worker".into(),
            3 => b.catalog_revision = "a".repeat(63),
            4 => b.runtime_binding = "B".repeat(64),
            5 => b.workspace_binding = "/untrusted/path".into(),
            6 => b.installation = "f".repeat(31),
            _ => b.operation = "operation_wrong".into(),
        }
        assert!(
            QuestionSource::seal(&policy(), b, "Choose the report format.", &schema(), &[])
                .is_err()
        );
    }
    let mut b = base;
    b.generation = u32::MAX;
    b.attempt = u32::MAX;
    assert!(
        QuestionSource::seal(&policy(), b, "Choose the report format.", &schema(), &[]).is_ok()
    );
    // Increment overflow belongs to the future persistence layer, not this MAC API.
}

#[test]
fn independent_answer_rechecks_newly_known_source_sensitive_values_for_every_outcome() {
    let s = source();
    for outcome in [
        AnswerOutcome::Accept,
        AnswerOutcome::Decline,
        AnswerOutcome::Cancel,
    ] {
        let data = if outcome == AnswerOutcome::Accept {
            Some(json!({"format":"brief"}))
        } else {
            None
        };
        let a = QuestionAnswer::seal(&s, outcome, data.clone(), &[]).unwrap();
        for known in [
            "report format",
            "logical_second",
            "format_choice",
            "worker",
            "detailed",
        ] {
            assert!(
                QuestionAnswer::seal(&s, outcome, data.clone(), &[known.into()]).is_err(),
                "seal source newly sensitive: {outcome:?}/{known}"
            );
            assert!(
                QuestionAnswer::restore(
                    &s,
                    a.key_for_protected_storage(),
                    a.json_for_protected_storage(),
                    a.commitment(),
                    &[known.into()]
                )
                .is_err(),
                "restore source newly sensitive: {outcome:?}/{known}"
            );
        }
    }
}
