#![cfg(feature = "integration")]
//! Independent contract vectors; no implementer fixture imports.
use acpflow::{
    definition::LoadedDefinition,
    integration::question::{QuestionError, QuestionPolicy, QuestionSchema, raw_value},
};
use serde_json::{Value, json};

fn declared(form: Value) -> QuestionPolicy {
    let bytes = serde_json::to_vec(
        &json!({"v":1,"nodes":{"worker":{"survey":{"non_secret":true,"schema":form}}}}),
    )
    .unwrap();
    QuestionPolicy::parse(&bytes).unwrap()
}
fn form(fields: Value) -> Value {
    json!({"type":"object","properties":fields})
}

#[test]
fn independent_supported_primitives_titled_choices_and_constraints() {
    let schema = form(
        json!({"name":{"type":"string","pattern":"^[A-Z]+$","minLength":2,"maxLength":5},"units":{"type":"integer","minimum":1,"maximum":8},"scale":{"type":"number","minimum":0,"maximum":2},"confirmed":{"type":"boolean"},"choice":{"type":"string","oneOf":[{"const":"one","title":"First"},{"const":"two","title":"Second"}]}}),
    );
    let policy = declared(schema.clone());
    let validator = policy
        .validate_source(
            "worker",
            "survey",
            "logical.27",
            "Select ordinary business values",
            &schema,
            &[],
        )
        .unwrap();
    let answer = json!({"name":"ABC","units":3,"scale":1.25,"confirmed":true,"choice":"two"});
    let saved = answer.clone();
    validator.validate_answer(&answer, &[]).unwrap();
    assert_eq!(answer, saved);
    assert_eq!(validator.raw(), &schema);
    for change in [
        json!({"name":"a"}),
        json!({"units":9}),
        json!({"units":1.5}),
        json!({"scale":3}),
        json!({"confirmed":"yes"}),
        json!({"choice":"three"}),
        json!({"new":true}),
    ] {
        assert!(validator.validate_answer(&change, &[]).is_err());
    }
}

#[test]
fn independent_raw_parser_refuses_ambiguous_or_non_json_sources() {
    for bytes in [
        br#"{"v":1,"nodes":{},"v":1}"#.as_slice(),
        br#"{"x":{"type":"string","format":"password","format":"email"}}"#.as_slice(),
        br#"[{"a":false,"a":true}]"#.as_slice(),
        b"{} {}".as_slice(),
        b"{\"x\":NaN}".as_slice(),
        b"\xff".as_slice(),
    ] {
        assert_eq!(raw_value(bytes, 65536).err(), Some(QuestionError::Invalid));
    }
    assert_eq!(
        raw_value(br#"{"list":[null,true,-2,3.5,"a\nb"]}"#, 65536).unwrap(),
        json!({"list":[null,true,-2,3.5,"a\nb"]})
    );
    assert_eq!(
        raw_value(&vec![b' '; 65537], 65536).err(),
        Some(QuestionError::TooLarge)
    );
}

#[test]
fn independent_raw_schema_refusal_precedes_lossy_sdk_conversion() {
    use agent_client_protocol::v1::schema::ElicitationSchema;
    let unsafe_raw = form(json!({"response":{"type":"string","sensitive":true}}));
    let sdk: ElicitationSchema = serde_json::from_value(unsafe_raw.clone()).unwrap();
    let normalized = serde_json::to_value(sdk).unwrap();
    assert!(
        normalized["properties"]["response"]
            .get("sensitive")
            .is_none()
    );
    assert_eq!(
        QuestionSchema::new(&unsafe_raw, &[]).err(),
        Some(QuestionError::Unsupported)
    );
    for schema in [
        form(json!({"response":{"type":"string","format":"password"}})),
        form(json!({"response":{"type":"string","format":"oauth"}})),
        form(json!({"response":{"type":"object","properties":{}}})),
        form(json!({"response":{"type":"array","items":{"type":"string"}}})),
        form(json!({"response":{"type":"string","title":null}})),
        json!({"type":"object","properties":{},"$ref":"https://127.0.0.1:1/unavailable"}),
        form(json!({"response":{"$ref":"file:///unavailable"}})),
    ] {
        assert!(QuestionSchema::new(&schema, &[]).is_err());
    }
}

#[test]
fn independent_sensitive_source_and_answers_are_rejected_without_substitution() {
    let schema = form(json!({"value":{"type":"string"}}));
    let policy = declared(schema.clone());
    let secrets = vec!["independent-confidential-value".into()];
    assert_eq!(
        policy
            .validate_source(
                "worker",
                "survey",
                "item-4",
                "Please repeat independent-confidential-value",
                &schema,
                &secrets
            )
            .err(),
        Some(QuestionError::Sensitive)
    );
    let validator = policy.schema("worker", "survey", &secrets).unwrap();
    let answer = json!({"value":"prefix independent-confidential-value suffix"});
    let original = answer.clone();
    assert_eq!(
        validator.validate_answer(&answer, &secrets),
        Err(QuestionError::Sensitive)
    );
    assert_eq!(answer, original);
    for key in [
        "password",
        "api-key",
        "access_token",
        "privateKey",
        "resumeToken",
    ] {
        let sensitive = form(json!({key:{"type":"string"}}));
        assert!(QuestionSchema::new(&sensitive, &[]).is_err());
    }
    assert_eq!(
        QuestionSchema::new(&form(json!({"token_count":{"type":"integer"}})), &[])
            .unwrap()
            .validate_answer(&json!({"token_count":5}), &[]),
        Ok(())
    );
    for error in [
        QuestionError::Sensitive,
        QuestionError::Invalid,
        QuestionError::Unsupported,
        QuestionError::SourceMismatch,
    ] {
        assert!(!error.to_string().contains(&secrets[0]));
    }
}

#[test]
fn independent_exact_utf8_and_aggregate_data_bounds() {
    let validator =
        QuestionSchema::new(&form(json!({"description":{"type":"string"}})), &[]).unwrap();
    validator
        .validate_answer(&json!({"description":"🦊".repeat(256)}), &[])
        .unwrap();
    assert_eq!(
        validator.validate_answer(&json!({"description":"🦊".repeat(257)}), &[]),
        Err(QuestionError::TooLarge)
    );
    for value in [
        json!({"description":null}),
        json!({"description":["x"]}),
        json!({"description":{"nested":1}}),
    ] {
        assert!(validator.validate_answer(&value, &[]).is_err());
    }
    let fields = (0..16)
        .map(|n| (format!("f{n}"), json!({"type":"boolean"})))
        .collect::<serde_json::Map<_, _>>();
    let sixteen = form(Value::Object(fields.clone()));
    QuestionSchema::new(&sixteen, &[]).unwrap();
    let mut too_many = fields;
    too_many.insert("f16".into(), json!({"type":"boolean"}));
    assert_eq!(
        QuestionSchema::new(&form(Value::Object(too_many)), &[]).err(),
        Some(QuestionError::TooLarge)
    );
    let four=QuestionSchema::new(&form(json!({"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"},"d":{"type":"string"}})),&[]).unwrap();
    let text = "z".repeat(1024);
    assert_eq!(
        four.validate_answer(&json!({"a":text,"b":text,"c":text,"d":text}), &[]),
        Err(QuestionError::TooLarge)
    );
}

#[test]
fn independent_policy_source_identity_and_enum_limits() {
    let schema = form(json!({"answer":{"type":"string","enum":["yes","no"]}}));
    let policy = declared(schema.clone());
    assert!(
        policy
            .validate_source("missing", "survey", "logical-1", "message", &schema, &[])
            .is_err()
    );
    assert!(
        policy
            .validate_source("worker", "missing", "logical-1", "message", &schema, &[])
            .is_err()
    );
    for logical in ["", "question with spaces", "国际"] {
        assert_eq!(
            policy
                .validate_source("worker", "survey", logical, "message", &schema, &[])
                .err(),
            Some(QuestionError::Invalid)
        );
    }
    let mut changed = schema.clone();
    changed["properties"]["answer"]["enum"] = json!(["yes", "no", "maybe"]);
    assert_eq!(
        policy
            .validate_source("worker", "survey", "logical-1", "message", &changed, &[])
            .err(),
        Some(QuestionError::SourceMismatch)
    );
    let sixteen = (0..16).map(|n| n.to_string()).collect::<Vec<_>>();
    QuestionSchema::new(
        &form(json!({"answer":{"type":"string","enum":sixteen}})),
        &[],
    )
    .unwrap();
    let seventeen = (0..17).map(|n| n.to_string()).collect::<Vec<_>>();
    assert!(
        QuestionSchema::new(
            &form(json!({"answer":{"type":"string","enum":seventeen}})),
            &[]
        )
        .is_err()
    );
    assert!(
        QuestionSchema::new(
            &form(json!({"answer":{"type":"integer","minimum":1,"default":0}})),
            &[]
        )
        .is_err()
    );
    assert!(
        QuestionSchema::new(
            &form(json!({"answer":{"type":"string","enum":["a"],"default":"b"}})),
            &[]
        )
        .is_err()
    );
    assert!(QuestionPolicy::parse(br#"{"v":1,"nodes":{"worker":{"survey":{"non_secret":false,"schema":{"type":"object","properties":{}}}}}}"#).is_err());
    assert!(QuestionPolicy::parse(br#"{"v":1,"nodes":{},"unexpected":true}"#).is_err());
}

#[test]
fn independent_declarations_require_existing_agent_sources() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("independent.json");
    let mut document = json!({"acpflow_version":"1","flow":{"id":"independent-form","contract_version":"1"},"runtimes":{"peer":{"command":"never-started"}},"nodes":[{"id":"worker","type":"agent","runtime":"peer","input":{"template":"not executed"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"worker"},{"id":"e","from":"worker","to":"end"}]});
    std::fs::write(&path, document.to_string()).unwrap();
    let policy = declared(form(json!({"answer":{"type":"boolean"}})));
    policy
        .validate_nodes(&LoadedDefinition::load(&path).unwrap())
        .unwrap();
    document["nodes"] =
        json!([{"id":"worker","type":"code","input":{"source":"flow.input"},"code":"return {};"}]);
    std::fs::write(&path, document.to_string()).unwrap();
    assert_eq!(
        policy.validate_nodes(&LoadedDefinition::load(&path).unwrap()),
        Err(QuestionError::Invalid)
    );
}

#[test]
fn independent_policy_count_identifier_and_escaped_key_limits() {
    let declaration = json!({"non_secret":true,"schema":{"type":"object","properties":{}}});
    let mut declarations = (0..16)
        .map(|n| (format!("question{n}"), declaration.clone()))
        .collect::<serde_json::Map<_, _>>();
    let bytes = serde_json::to_vec(&json!({"v":1,"nodes":{"worker":declarations}})).unwrap();
    QuestionPolicy::parse(&bytes).unwrap();
    declarations.insert("question16".into(), declaration.clone());
    let bytes = serde_json::to_vec(&json!({"v":1,"nodes":{"worker":declarations}})).unwrap();
    assert_eq!(
        QuestionPolicy::parse(&bytes).err(),
        Some(QuestionError::TooLarge)
    );
    for (length, valid) in [(128, true), (129, false)] {
        let id = "a".repeat(length);
        let bytes =
            serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{id:declaration}}})).unwrap();
        assert_eq!(QuestionPolicy::parse(&bytes).is_ok(), valid);
    }
    assert_eq!(
        raw_value(br#"{"\u0061":1,"a":2}"#, 65536).err(),
        Some(QuestionError::Invalid)
    );
    let raw = form(json!({"answer":{"type":"string","default":"not-public-declared-marker"}}));
    assert_eq!(
        QuestionSchema::new(&raw, &["not-public-declared-marker".into()]).err(),
        Some(QuestionError::Sensitive)
    );
}

#[test]
fn independent_source_identifiers_reject_known_secrets_before_control_identity_hashing() {
    let raw = form(json!({"answer":{"type":"boolean"}}));
    let policy = declared(raw.clone());
    for (logical, known) in [
        ("customer-7419", vec!["7419".into()]),
        ("ordinary-id", vec!["worker".into()]),
        ("ordinary-id", vec!["survey".into()]),
    ] {
        assert_eq!(
            policy
                .validate_source(
                    "worker",
                    "survey",
                    logical,
                    "Ordinary question",
                    &raw,
                    &known
                )
                .err(),
            Some(QuestionError::Sensitive)
        );
    }
    for length in [1, 128] {
        let logical = "q".repeat(length);
        policy
            .validate_source("worker", "survey", &logical, "Ordinary question", &raw, &[])
            .unwrap();
    }
    assert_eq!(
        policy
            .validate_source(
                "worker",
                "survey",
                &"q".repeat(129),
                "Ordinary question",
                &raw,
                &[]
            )
            .err(),
        Some(QuestionError::Invalid)
    );
    let credential_shape = format!("sk-{}", "B".repeat(36));
    assert_eq!(
        policy
            .validate_source(
                "worker",
                "survey",
                &credential_shape,
                "Ordinary question",
                &raw,
                &[]
            )
            .err(),
        Some(QuestionError::Sensitive)
    );
    let bytes = serde_json::to_vec(
        &json!({"v":1,"nodes":{"worker":{credential_shape:{"non_secret":true,"schema":raw}}}}),
    )
    .unwrap();
    assert_eq!(
        QuestionPolicy::parse(&bytes).err(),
        Some(QuestionError::Sensitive)
    );
}
