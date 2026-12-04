#![cfg(feature = "integration")]
use acpflow::integration::{
    question::{QuestionError, QuestionPolicy},
    question_record::{AnswerOutcome, QuestionAnswer, QuestionSource, RecordBinding, RecordError},
};
use serde_json::json;

fn binding() -> RecordBinding {
    RecordBinding {
        installation: "a".repeat(32),
        operation: format!("op_{}", "b".repeat(32)),
        flow: "f_test".into(),
        node_instance: "f_test:work".into(),
        node: "work".into(),
        attempt: 1,
        question: "review".into(),
        logical: "review_1".into(),
        generation: 1,
        catalog_revision: "c".repeat(64),
        runtime_binding: "d".repeat(64),
        workspace_binding: "e".repeat(64),
    }
}
fn policy() -> QuestionPolicy {
    QuestionPolicy::parse(
        serde_json::to_vec(
            &json!({"v":1,"nodes":{"work":{"review":{"non_secret":true,"schema":schema()}}}}),
        )
        .unwrap()
        .as_slice(),
    )
    .unwrap()
}
fn schema() -> serde_json::Value {
    json!({"type":"object","properties":{"mode":{"type":"string","enum":["yes","no"]}},"required":["mode"]})
}
fn source(policy: &QuestionPolicy) -> QuestionSource {
    QuestionSource::seal(policy, binding(), "Choose a mode", &schema(), &[]).unwrap()
}

#[test]
fn private_records_roundtrip_with_distinct_keys_and_exact_parent_binding() {
    let policy = policy();
    let source = source(&policy);
    let second = QuestionSource::seal(&policy, binding(), "Choose a mode", &schema(), &[]).unwrap();
    assert_ne!(
        source.key_for_protected_storage(),
        second.key_for_protected_storage()
    );
    assert_ne!(source.commitment(), second.commitment());
    let restored = QuestionSource::restore(
        &policy,
        &binding(),
        source.key_for_protected_storage(),
        source.json_for_protected_storage(),
        source.commitment(),
        &[],
    )
    .unwrap();
    assert_eq!(restored.message(), "Choose a mode");
    assert_eq!(restored.schema(), &schema());
    let answer = QuestionAnswer::seal(
        &restored,
        AnswerOutcome::Accept,
        Some(json!({"mode":"yes"})),
        &[],
    )
    .unwrap();
    assert_ne!(
        source.key_for_protected_storage(),
        answer.key_for_protected_storage()
    );
    let restored_answer = QuestionAnswer::restore(
        &restored,
        answer.key_for_protected_storage(),
        answer.json_for_protected_storage(),
        answer.commitment(),
        &[],
    )
    .unwrap();
    assert_eq!(restored_answer.outcome(), AnswerOutcome::Accept);
    assert_eq!(restored_answer.data(), Some(&json!({"mode":"yes"})));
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
    for outcome in [AnswerOutcome::Decline, AnswerOutcome::Cancel] {
        let record = QuestionAnswer::seal(&source, outcome, None, &[]).unwrap();
        assert_eq!(
            QuestionAnswer::restore(
                &source,
                record.key_for_protected_storage(),
                record.json_for_protected_storage(),
                record.commitment(),
                &[]
            )
            .unwrap()
            .outcome(),
            outcome
        );
    }
    assert_eq!(format!("{source:?}"), "QuestionSource([private])");
    assert_eq!(format!("{answer:?}"), "QuestionAnswer([private])");
}

#[test]
fn tampered_records_keys_events_and_authoritative_bindings_refuse() {
    let policy = policy();
    let source = source(&policy);
    let text = source.json_for_protected_storage();
    let key = source.key_for_protected_storage();
    let tag = source.commitment();
    let changed = text.replace("Choose a mode", "Choose a file");
    assert!(QuestionSource::restore(&policy, &binding(), key, &changed, tag, &[]).is_err());
    let mut changed_key = *key;
    changed_key[0] ^= 1;
    assert!(QuestionSource::restore(&policy, &binding(), &changed_key, text, tag, &[]).is_err());
    for bad_tag in ["0".repeat(64), tag.to_uppercase(), "0".repeat(63)] {
        assert!(QuestionSource::restore(&policy, &binding(), key, text, &bad_tag, &[]).is_err());
    }
    for i in 0..12 {
        let mut changed = binding();
        match i {
            0 => changed.installation = "1".repeat(32),
            1 => changed.operation = format!("op_{}", "1".repeat(32)),
            2 => {
                changed.flow = "f_other".into();
                changed.node_instance = "f_other:work".into()
            }
            3 => changed.node_instance = "wrong".into(),
            4 => changed.node = "other".into(),
            5 => changed.attempt = 2,
            6 => changed.question = "other".into(),
            7 => changed.logical = "other".into(),
            8 => changed.generation = 2,
            9 => changed.catalog_revision = "1".repeat(64),
            10 => changed.runtime_binding = "1".repeat(64),
            _ => changed.workspace_binding = "1".repeat(64),
        }
        assert!(
            QuestionSource::restore(&policy, &changed, key, text, tag, &[]).is_err(),
            "field {i}"
        );
    }
    let answer = QuestionAnswer::seal(
        &source,
        AnswerOutcome::Accept,
        Some(json!({"mode":"yes"})),
        &[],
    )
    .unwrap();
    let changed = answer
        .json_for_protected_storage()
        .replace("\"yes\"", "\"no\"");
    assert!(
        QuestionAnswer::restore(
            &source,
            answer.key_for_protected_storage(),
            &changed,
            answer.commitment(),
            &[]
        )
        .is_err()
    );
    assert!(
        QuestionSource::restore(
            &policy,
            &binding(),
            answer.key_for_protected_storage(),
            answer.json_for_protected_storage(),
            answer.commitment(),
            &[]
        )
        .is_err()
    );
}

#[test]
fn restore_rechecks_policy_and_known_secret_rules_without_rewriting_values() {
    let policy = policy();
    let source = source(&policy);
    assert!(matches!(
        QuestionSource::restore(
            &policy,
            &binding(),
            source.key_for_protected_storage(),
            source.json_for_protected_storage(),
            source.commitment(),
            &["mode".into()]
        ),
        Err(RecordError::Validation(QuestionError::Sensitive))
    ));
    let answer = QuestionAnswer::seal(
        &source,
        AnswerOutcome::Accept,
        Some(json!({"mode":"yes"})),
        &[],
    )
    .unwrap();
    assert!(matches!(
        QuestionAnswer::restore(
            &source,
            answer.key_for_protected_storage(),
            answer.json_for_protected_storage(),
            answer.commitment(),
            &["yes".into()]
        ),
        Err(RecordError::Validation(QuestionError::Sensitive))
    ));
    assert!(QuestionAnswer::seal(&source, AnswerOutcome::Accept, None, &[]).is_err());
    assert!(
        QuestionAnswer::seal(
            &source,
            AnswerOutcome::Accept,
            Some(json!({"mode":"other"})),
            &[]
        )
        .is_err()
    );
    assert!(QuestionAnswer::seal(&source, AnswerOutcome::Decline, Some(json!({})), &[]).is_err());
    assert!(QuestionAnswer::seal(&source, AnswerOutcome::Cancel, Some(json!({})), &[]).is_err());
    assert_eq!(answer.data(), Some(&json!({"mode":"yes"})));
}
