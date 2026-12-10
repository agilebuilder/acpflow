//! Independent deterministic MCP question conversion; no runtime or SQL proof.
use super::*;
use crate::integration::{
    question::{QuestionError, QuestionSchema},
    question_storage::QuestionView,
    request::QuestionOutcome,
};
use serde_json::{Value, json};

fn declaration(properties: Value, required: Value) -> QuestionSchema {
    QuestionSchema::new(
        &json!({"type":"object","properties":properties,"required":required}),
        &[],
    )
    .unwrap()
}

fn has_value(tree: &Value, wanted: &Value) -> bool {
    tree == wanted
        || match tree {
            Value::Object(fields) => fields.values().any(|value| has_value(value, wanted)),
            Value::Array(items) => items.iter().any(|value| has_value(value, wanted)),
            _ => false,
        }
}

fn question(raw: Value) -> QuestionView {
    QuestionView {
        v: 1,
        operation_id: "op_00000000000040008000000000000001".into(),
        controller_epoch: 3,
        request_id: format!("question:{}", "a".repeat(64)),
        node_id: "review".into(),
        attempt: 1,
        generation: 4,
        status: "pending".into(),
        kind: "question",
        content_notice: "untrusted_business_content",
        authorization_scope: json!({"kind":"non_secret_question","grants":false}),
        message: "Select a business category; <em>this is plain text</em>.".into(),
        schema: raw,
    }
}

#[test]
fn independent_mcp_question_flat_schema_annotations_and_source_are_preserved() {
    let raw = json!({
        "type":"object", "title":"Independent root heading",
        "description":"Independent root explanatory text",
        "properties":{
            "note":{"type":"string","title":"Note","description":"Plain text","minLength":1,"maxLength":12,"default":"ready"},
            "count":{"type":"integer","minimum":-8,"maximum":12,"default":0},
            "ratio":{"type":"number","minimum":-1.5,"maximum":2.5,"default":0.25},
            "enabled":{"type":"boolean","title":"Enabled","default":true}
        }, "required":["note","count"]
    });
    let source = QuestionSchema::new(&raw, &[]).unwrap();
    let converted = schema(&source).unwrap();
    assert_eq!(
        converted,
        json!({"type":"object","properties":raw["properties"],"required":["note","count"]})
    );
    assert_eq!(
        source.raw(),
        &raw,
        "conversion must not edit a frozen source"
    );
    let view = question(raw.clone());
    let form = params(&view).unwrap();
    assert_eq!(form["mode"], "form");
    assert_eq!(form["requestedSchema"], converted);
    assert_eq!(form.as_object().unwrap().len(), 3);
    let message: Value = serde_json::from_str(form["message"].as_str().unwrap()).unwrap();
    assert!(has_value(&message, &raw["title"]));
    assert!(has_value(&message, &raw["description"]));
    assert!(has_value(&message, &json!(view.message)));
    assert!(
        form["message"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("untrusted")
    );
    assert_eq!(view.schema, raw);
    for private in [
        "source_key",
        "source_commitment",
        "answer_key",
        "answer_commitment",
    ] {
        assert!(!serde_json::to_string(&form).unwrap().contains(private));
    }
}

#[test]
fn independent_mcp_question_enum_forms_preserve_choices_labels_and_defaults() {
    let source = declaration(
        json!({
            "simple":{"type":"string","title":"Category","enum":["red","blue"],"default":"red"},
            "unlabeled":{"type":"string","oneOf":[{"const":"left"},{"const":"right"}],"default":"right"},
            "labeled":{"type":"string","description":"Select one","oneOf":[{"const":"one","title":"First"},{"const":"two"}],"default":"two"}
        }),
        json!(["simple"]),
    );
    let raw = source.raw().clone();
    let converted = schema(&source).unwrap();
    assert_eq!(
        converted["properties"]["simple"],
        raw["properties"]["simple"]
    );
    assert_eq!(
        converted["properties"]["unlabeled"],
        json!({"type":"string","enum":["left","right"],"default":"right"})
    );
    assert_eq!(
        converted["properties"]["labeled"],
        json!({"type":"string","description":"Select one","oneOf":[{"const":"one","title":"First"},{"const":"two","title":"two"}],"default":"two"})
    );
    assert_eq!(source.raw(), &raw);
    for value in ["left", "right"] {
        source
            .validate_answer(&json!({"simple":"red","unlabeled":value}), &[])
            .unwrap();
    }
}

#[test]
fn independent_mcp_question_unrepresentable_constraints_refuse_without_dropping() {
    for property in [
        json!({"type":"string","pattern":"^[a-z]+$"}),
        json!({"type":"string","enum":["ab","cd"],"minLength":1}),
        json!({"type":"string","enum":["ab","cd"],"maxLength":8}),
        json!({"type":"string","enum":["https://example.test"],"format":"uri"}),
        json!({"type":"string","oneOf":[{"const":"one","title":"First","description":"Original option note"}]}),
    ] {
        let source = declaration(json!({"choice":property}), json!([]));
        let raw = source.raw().clone();
        assert!(matches!(schema(&source), Err(QuestionError::Unsupported)));
        assert_eq!(source.raw(), &raw);
        assert!(matches!(
            params(&question(raw)),
            Err(QuestionError::Unsupported)
        ));
    }
    let formatted = declaration(json!({"day":{"type":"string","format":"date"}}), json!([]));
    assert_eq!(
        schema(&formatted).unwrap()["properties"]["day"],
        json!({"type":"string","format":"date"})
    );
}

#[test]
fn independent_mcp_question_numeric_boundaries_are_exact_and_never_coerced() {
    const SAFE: i64 = 9_007_199_254_740_991;
    let source = declaration(
        json!({
            "count":{"type":"integer","minimum":-SAFE,"maximum":SAFE,"default":SAFE},
            "fraction":{"type":"number","minimum":-0.5,"maximum":0.75,"default":0.25}
        }),
        json!([]),
    );
    assert_eq!(
        schema(&source).unwrap()["properties"],
        source.raw()["properties"]
    );
    for property in [
        json!({"type":"integer","minimum":-SAFE-1}),
        json!({"type":"integer","maximum":SAFE+1}),
        json!({"type":"integer","default":SAFE+1}),
        json!({"type":"number","default":1e100}),
    ] {
        let source = declaration(json!({"count":property}), json!([]));
        let raw = source.raw().clone();
        assert!(matches!(schema(&source), Err(QuestionError::Unsupported)));
        assert_eq!(source.raw(), &raw);
    }
    let source = declaration(json!({"count":{"type":"integer"}}), json!(["count"]));
    assert!(
        reply(
            &json!({"action":"accept","content":{"count":"3"}}),
            &source,
            &[]
        )
        .is_err()
    );
    let answered = reply(
        &json!({"action":"accept","content":{"count":3}}),
        &source,
        &[],
    )
    .unwrap();
    assert_eq!(answered.data, Some(json!({"count":3})));
}

#[test]
fn independent_mcp_question_reply_actions_are_strict_and_non_granting() {
    let source = declaration(json!({"note":{"type":"string"}}), json!(["note"]));
    let accepted = reply(
        &json!({"action":"accept","content":{"note":"business note"},"_meta":{}}),
        &source,
        &[],
    )
    .unwrap();
    assert!(matches!(accepted.outcome, QuestionOutcome::Accept));
    assert_eq!(accepted.data, Some(json!({"note":"business note"})));
    for (action, expected) in [
        ("decline", QuestionOutcome::Decline),
        ("cancel", QuestionOutcome::Cancel),
    ] {
        let result = reply(&json!({"action":action}), &source, &[]).unwrap();
        assert_eq!(result.outcome, expected);
        assert_eq!(result.data, None);
        assert!(reply(&json!({"action":action,"content":{}}), &source, &[]).is_err());
        assert!(
            reply(
                &json!({"action":action,"content":{"note":"not an answer"}}),
                &source,
                &[]
            )
            .is_err()
        );
    }
    for value in [
        Value::Null,
        json!([]),
        json!({}),
        json!({"error":{"code":-1}}),
        json!({"action":"accept"}),
        json!({"action":"accept","content":null}),
        json!({"action":"accept","content":[]}),
        json!({"action":"accept","content":{}}),
        json!({"action":"approve"}),
        json!({"action":"cancel","unexpected":true}),
        json!({"action":"accept","content":{"note":"business note"},"_meta":[]}),
        json!({"action":"accept","content":{"note":"business note","extra":true}}),
    ] {
        assert!(
            reply(&value, &source, &[]).is_err(),
            "malformed responses are not durable user outcomes"
        );
    }
    let known = vec!["fake-independent-value-8491".into()];
    assert!(matches!(
        reply(
            &json!({"action":"accept","content":{"note":"fake-independent-value-8491"}}),
            &source,
            &known
        ),
        Err(QuestionError::Sensitive)
    ));
}

#[test]
fn independent_mcp_question_answer_limits_remain_utf8_bytes_and_complete_data() {
    let source = declaration(json!({"note":{"type":"string"}}), json!(["note"]));
    let good = "界".repeat(341) + "a";
    assert_eq!(good.len(), 1024);
    let accepted = reply(
        &json!({"action":"accept","content":{"note":good}}),
        &source,
        &[],
    )
    .unwrap();
    assert_eq!(accepted.data.unwrap()["note"].as_str().unwrap().len(), 1024);
    assert!(matches!(
        reply(
            &json!({"action":"accept","content":{"note":"界".repeat(342)}}),
            &source,
            &[]
        ),
        Err(QuestionError::TooLarge)
    ));
    let mut fields = serde_json::Map::new();
    let mut values = serde_json::Map::new();
    for name in ["alpha", "bravo", "charlie", "delta", "echo"] {
        fields.insert(name.into(), json!({"type":"string"}));
        values.insert(name.into(), json!("a".repeat(900)));
    }
    let source = declaration(Value::Object(fields), json!([]));
    assert!(matches!(
        reply(&json!({"action":"accept","content":values}), &source, &[]),
        Err(QuestionError::TooLarge)
    ));
    let source = declaration(json!({}), json!([]));
    let empty = reply(&json!({"action":"accept","content":{}}), &source, &[]).unwrap();
    assert!(matches!(empty.outcome, QuestionOutcome::Accept));
    assert_eq!(empty.data, Some(json!({})));
}
