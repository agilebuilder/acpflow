#![cfg(feature = "integration")]
use acpflow::integration::question::{QuestionError, QuestionPolicy, QuestionSchema, raw_value};
use serde_json::{Value, json};
fn schema() -> Value {
    json!({"type":"object","properties":{"label":{"type":"string","minLength":1,"maxLength":20},"count":{"type":"integer","minimum":0,"maximum":10},"ratio":{"type":"number","minimum":0},"enabled":{"type":"boolean"},"mode":{"type":"string","enum":["draft","final"]}},"required":["label","count","enabled"]})
}
fn policy(s: Value) -> QuestionPolicy {
    QuestionPolicy::parse(
        json!({"v":1,"nodes":{"work":{"configure":{"non_secret":true,"schema":s}}}})
            .to_string()
            .as_bytes(),
    )
    .unwrap()
}

#[test]
fn declared_primitives_validate_without_modifying_source_or_answers() {
    let raw = schema();
    let p = policy(raw.clone());
    let compiled = p
        .validate_source(
            "work",
            "configure",
            "item-01",
            "Choose business values",
            &raw,
            &[],
        )
        .unwrap();
    let answer = json!({"label":"ready","count":2,"ratio":0.5,"enabled":false,"mode":"draft"});
    let before = answer.clone();
    compiled.validate_answer(&answer, &[]).unwrap();
    assert_eq!(answer, before);
    assert_eq!(compiled.raw(), &raw);
    for invalid in [
        json!({"label":"","count":2,"enabled":true}),
        json!({"label":"x","count":11,"enabled":true}),
        json!({"label":"x","count":1.5,"enabled":true}),
        json!({"label":"x","count":2,"enabled":true,"extra":"x"}),
        json!({"label":"x","count":2,"enabled":true,"mode":"other"}),
    ] {
        assert!(compiled.validate_answer(&invalid, &[]).is_err());
    }
    assert!(
        p.validate_source("other", "configure", "item-01", "message", &raw, &[])
            .is_err()
    );
    let mut changed = raw.clone();
    changed["properties"]["count"]["maximum"] = json!(11);
    assert_eq!(
        p.validate_source("work", "configure", "item-01", "message", &changed, &[])
            .err(),
        Some(QuestionError::SourceMismatch)
    );
}

#[test]
fn duplicates_unknown_keywords_and_sensitive_formats_refuse_before_sdk_conversion() {
    for bytes in [br#"{"v":1,"v":1,"nodes":{}}"#.as_slice(),br#"{"type":"object","properties":{"x":{"type":"string","format":"password","format":"email"}}}"#.as_slice()] {assert_eq!(raw_value(bytes,65536).err(),Some(QuestionError::Invalid));}
    for invalid in [
        json!({"type":"object","properties":{"x":{"type":"string","format":"password"}}}),
        json!({"type":"object","properties":{"x":{"type":"string","sensitive":true}}}),
        json!({"type":"object","properties":{"x":{"$ref":"https://example.invalid/schema"}}}),
        json!({"type":"object","properties":{"x":{"type":"array","items":{"type":"string"}}}}),
        json!({"type":"object","properties":{"x":{"type":"object","properties":{}}}}),
        json!({"type":"object","properties":{"x":{"type":"string","title":null}}}),
        json!({"type":"object","properties":{},"$ref":"file:///private-schema"}),
    ] {
        assert!(QuestionSchema::new(&invalid, &[]).is_err());
    }
}

#[test]
fn known_sensitive_values_refuse_rather_than_becoming_redacted_answers() {
    let raw =
        json!({"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"]});
    let p = policy(raw.clone());
    let known = vec!["private-business-marker".into()];
    assert_eq!(
        p.validate_source(
            "work",
            "configure",
            "q1",
            "private-business-marker",
            &raw,
            &known
        )
        .err(),
        Some(QuestionError::Sensitive)
    );
    assert_eq!(
        p.validate_source(
            "work",
            "configure",
            "private-business-marker",
            "Choose values",
            &raw,
            &known
        )
        .err(),
        Some(QuestionError::Sensitive)
    );
    let compiled = p.schema("work", "configure", &known).unwrap();
    let answer = json!({"answer":"prefix private-business-marker suffix"});
    let before = answer.clone();
    assert_eq!(
        compiled.validate_answer(&answer, &known),
        Err(QuestionError::Sensitive)
    );
    assert_eq!(answer, before);
    assert!(
        QuestionSchema::new(
            &json!({"type":"object","properties":{"password":{"type":"string"}}}),
            &[]
        )
        .is_err()
    );
    assert!(
        !QuestionError::Sensitive
            .to_string()
            .contains("private-business-marker")
    );
}

#[test]
fn utf8_and_total_answer_limits_are_separate_and_nested_values_fail() {
    let compiled = QuestionSchema::new(
        &json!({"type":"object","properties":{"text":{"type":"string"}}}),
        &[],
    )
    .unwrap();
    compiled
        .validate_answer(&json!({"text":"汉".repeat(341)}), &[])
        .unwrap();
    assert_eq!(
        compiled.validate_answer(&json!({"text":"汉".repeat(342)}), &[]),
        Err(QuestionError::TooLarge)
    );
    for value in [
        json!({"text":["x"]}),
        json!({"text":{"value":"x"}}),
        json!({"text":null}),
    ] {
        assert!(compiled.validate_answer(&value, &[]).is_err());
    }
    let many=QuestionSchema::new(&json!({"type":"object","properties":{"aaaa":{"type":"string"},"bbbb":{"type":"string"},"cccc":{"type":"string"},"dddd":{"type":"string"}}}),&[]).unwrap();
    let text = "x".repeat(1020);
    assert_eq!(
        many.validate_answer(
            &json!({"aaaa":text,"bbbb":text,"cccc":text,"dddd":text}),
            &[]
        ),
        Err(QuestionError::TooLarge)
    );
}

#[test]
fn source_policy_and_single_select_bounds_are_checked_without_io() {
    let choices = (0..17).map(|v| json!(v.to_string())).collect::<Vec<_>>();
    assert!(
        QuestionSchema::new(
            &json!({"type":"object","properties":{"x":{"type":"string","enum":choices}}}),
            &[]
        )
        .is_err()
    );
    let titled=QuestionSchema::new(&json!({"type":"object","properties":{"x":{"type":"string","oneOf":[{"const":"a","title":"Alpha"},{"const":"b","title":"Beta"}]}}}),&[]).unwrap();
    titled.validate_answer(&json!({"x":"a"}), &[]).unwrap();
    assert!(titled.validate_answer(&json!({"x":"c"}), &[]).is_err());
    assert!(QuestionSchema::new(&json!({"type":"object","properties":{"x":{"type":"string","enum":["a"],"default":"b"}}}),&[]).is_err());
    assert!(QuestionPolicy::parse(br#"{"v":1,"nodes":{"work":{"q":{"non_secret":false,"schema":{"type":"object","properties":{}}}}}}"#).is_err());
    assert!(raw_value(&vec![b' '; 65537], 65536).is_err());
}

#[test]
fn declarations_bind_only_to_existing_agent_nodes() {
    use acpflow::definition::LoadedDefinition;
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("flow.json");
    let mut document = json!({"acpflow_version":"1","flow":{"id":"questions","contract_version":"1"},"runtimes":{"r":{"command":"unused-runtime"}},"nodes":[{"id":"work","type":"agent","runtime":"r","input":{"template":"unused"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"work"},{"id":"e","from":"work","to":"end"}]});
    std::fs::write(&file, document.to_string()).unwrap();
    let declaration = policy(schema());
    declaration
        .validate_nodes(&LoadedDefinition::load(&file).unwrap())
        .unwrap();
    document["nodes"] =
        json!([{"id":"work","type":"code","input":{"source":"flow.input"},"code":"return input;"}]);
    std::fs::write(&file, document.to_string()).unwrap();
    assert_eq!(
        declaration.validate_nodes(&LoadedDefinition::load(&file).unwrap()),
        Err(QuestionError::Invalid)
    );
}
