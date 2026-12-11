//! Independently authored deterministic validator-cache candidate tests.
//! Intended child of src/schema/validator_cache.rs; NOT mounted/run/qualified.
//! Local Cache instances own all LRU/pointer assertions. Public compiler tests
//! assert semantics only, so unrelated global eviction cannot make them flaky.
//! No sleep, worker/Code process, SQL, new observer, authorization/data cache,
//! model call or schema/key logging. Synthetic temporary schema files only.
use super::*;
use crate::schema::{CompiledSchema, SchemaSnapshot};
use serde_json::json;
use std::collections::BTreeMap;

fn validator(schema: serde_json::Value) -> Arc<Validator> {
    Arc::new(
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft7)
            .build(&schema)
            .unwrap(),
    )
}
fn snapshot(base: &str, root: serde_json::Value) -> SchemaSnapshot {
    SchemaSnapshot {
        base_uri: base.to_owned(),
        root,
        resources: BTreeMap::new(),
    }
}

#[test]
fn independent_cache_exact_full_snapshot_key_and_compiler_domains() {
    let original = snapshot(
        "file:///independent-one/root.json",
        json!({"type":"integer"}),
    );
    let original_key = key(&original).unwrap();
    assert!(original_key == key(&original.clone()).unwrap());
    let mut root = original.clone();
    root.root = json!({"type":"string"});
    let mut base = original.clone();
    base.base_uri = "file:///independent-two/root.json".to_owned();
    let mut resources = original.clone();
    resources.resources.insert(
        "file:///independent-one/unused.json".to_owned(),
        json!({"const":7}),
    );
    let keys = [
        original_key,
        key(&root).unwrap(),
        key(&base).unwrap(),
        key(&resources).unwrap(),
    ];
    for (index, left) in keys.iter().enumerate() {
        for right in keys.iter().skip(index + 1) {
            assert!(left != right);
        }
    }
    // Explicit same bytes in two compiler domains, independent of global cache.
    #[cfg(feature = "integration")]
    {
        let schema = json!({"type":"string","format":"email"});
        let exact = key(&schema).unwrap();
        let core = Arc::new(
            jsonschema::options()
                .with_draft(jsonschema::Draft::Draft7)
                .should_validate_formats(false)
                .build(&schema)
                .unwrap(),
        );
        let question = Arc::new(
            jsonschema::options()
                .with_draft(jsonschema::Draft::Draft7)
                .should_validate_formats(true)
                .build(&schema)
                .unwrap(),
        );
        let mut cache = Cache::default();
        cache.remember(Domain::FrozenDraft7, exact.clone(), core.clone());
        cache.remember(
            Domain::QuestionDraft7Formats,
            exact.clone(),
            question.clone(),
        );
        assert_eq!(cache.entries.len(), 2);
        let first = cache.get(Domain::FrozenDraft7, &exact).unwrap();
        let second = cache.get(Domain::QuestionDraft7Formats, &exact).unwrap();
        assert!(Arc::ptr_eq(&first, &core) && Arc::ptr_eq(&second, &question));
        assert!(first.is_valid(&json!("not-an-email")));
        assert!(!second.is_valid(&json!("not-an-email")));
    }
}

#[test]
fn independent_cache_inclusive_key_bound_exact_lru_and_duplicate_admission() {
    assert_eq!(MAX_ENTRIES, 16);
    assert_eq!(MAX_KEY_BYTES, 64 * 1024);
    let boundary = "x".repeat(MAX_KEY_BYTES - 2); // exact JSON quotes included
    assert_eq!(key(&boundary).unwrap().len(), MAX_KEY_BYTES);
    assert!(key(&(boundary + "x")).is_none());
    struct FailingSerialization;
    impl serde::Serialize for FailingSerialization {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom(
                "intentional fixture serialization refusal",
            ))
        }
    }
    assert!(key(&FailingSerialization).is_none());
    let kept = validator(json!({"type":"integer"}));
    let mut cache = Cache::default();
    for id in 0..MAX_ENTRIES {
        cache.remember(Domain::FrozenDraft7, vec![id as u8], kept.clone());
    }
    assert!(cache.get(Domain::FrozenDraft7, &[0]).is_some()); // refresh oldest
    cache.remember(Domain::FrozenDraft7, vec![16], kept.clone());
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(cache.get(Domain::FrozenDraft7, &[1]).is_none());
    assert!(cache.get(Domain::FrozenDraft7, &[0]).is_some());
    let competing = validator(json!({"type":"string"}));
    let reused = cache.remember(Domain::FrozenDraft7, vec![0], competing.clone());
    assert!(Arc::ptr_eq(&reused, &kept) && !Arc::ptr_eq(&reused, &competing));
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert_eq!(cache.entries.back().unwrap().key, vec![0]);
    let before = cache
        .entries
        .iter()
        .map(|entry| entry.key.clone())
        .collect::<Vec<_>>();
    let bypass = cache.remember(
        Domain::FrozenDraft7,
        vec![0; MAX_KEY_BYTES + 1],
        competing.clone(),
    );
    assert!(Arc::ptr_eq(&bypass, &competing));
    assert_eq!(
        cache
            .entries
            .iter()
            .map(|entry| entry.key.clone())
            .collect::<Vec<_>>(),
        before
    );
    cache.remember(Domain::FrozenDraft7, vec![7; MAX_KEY_BYTES], competing);
    assert_eq!(cache.entries.len(), MAX_ENTRIES);
    assert!(
        cache
            .get(Domain::FrozenDraft7, &vec![7; MAX_KEY_BYTES])
            .is_some()
    );
}

#[test]
fn independent_frozen_compiler_changes_resources_base_root_and_never_reads_fallback_files() {
    let temp = tempfile::tempdir().unwrap();
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    let base = url::Url::from_file_path(first.join("root.json"))
        .unwrap()
        .to_string();
    let child = url::Url::from_file_path(first.join("child.json"))
        .unwrap()
        .to_string();
    let mut old = snapshot(&base, json!({"$ref":"child.json"}));
    old.resources
        .insert(child, json!({"type":"integer","minimum":2}));
    for _ in 0..2 {
        let compiled = CompiledSchema::from_snapshot(old.clone()).unwrap();
        assert!(compiled.is_valid(&json!(2)) && !compiled.is_valid(&json!(1)));
    }
    let mut changed = old.clone();
    *changed.resources.values_mut().next().unwrap() = json!({"type":"integer","minimum":7});
    let compiled = CompiledSchema::from_snapshot(changed).unwrap();
    assert!(compiled.is_valid(&json!(7)) && !compiled.is_valid(&json!(2)));
    let mut changed = old.clone();
    changed.root = json!({"type":"string"});
    let compiled = CompiledSchema::from_snapshot(changed).unwrap();
    assert!(compiled.is_valid(&json!("public")) && !compiled.is_valid(&json!(2)));
    // The missing resource really exists at the new filesystem base. Frozen
    // restoration MUST still refuse instead of loading it or reusing old base.
    std::fs::write(second.join("child.json"), r#"{"type":"string"}"#).unwrap();
    let mut changed = old.clone();
    changed.base_uri = url::Url::from_file_path(second.join("root.json"))
        .unwrap()
        .to_string();
    assert!(CompiledSchema::from_snapshot(changed.clone()).is_err());
    changed.resources.insert(
        url::Url::from_file_path(second.join("child.json"))
            .unwrap()
            .to_string(),
        json!({"type":"string"}),
    );
    assert!(
        CompiledSchema::from_snapshot(changed)
            .unwrap()
            .is_valid(&json!("public"))
    );
    for invalid in [
        json!({"type":"not-a-schema-type"}),
        json!({"$schema":"https://json-schema.org/draft/2020-12/schema"}),
        json!({"$ref":"https://schemas.invalid/never-read"}),
    ] {
        let mut changed = old.clone();
        changed.root = invalid;
        let invalid_key = key(&changed).unwrap();
        assert!(CompiledSchema::from_snapshot(changed.clone()).is_err());
        assert!(
            get(Domain::FrozenDraft7, &invalid_key).is_none(),
            "failed schemas are never retained"
        );
        assert!(CompiledSchema::from_snapshot(changed).is_err());
    }
    // load/inline retain fresh filesystem discovery, despite prior frozen use.
    let root_file = first.join("root.json");
    let child_file = first.join("child.json");
    std::fs::write(&root_file, r#"{"$ref":"child.json"}"#).unwrap();
    std::fs::write(&child_file, r#"{"type":"integer","minimum":9}"#).unwrap();
    let loaded = CompiledSchema::load(&root_file).unwrap();
    assert!(loaded.is_valid(&json!(9)) && !loaded.is_valid(&json!(2)));
    std::fs::write(&child_file, r#"{"type":"integer","minimum":11}"#).unwrap();
    let inline = CompiledSchema::inline(json!({"$ref":"child.json"}), &first).unwrap();
    assert!(inline.is_valid(&json!(11)) && !inline.is_valid(&json!(9)));
    std::fs::remove_file(&child_file).unwrap();
    assert!(CompiledSchema::load(&root_file).is_err());
    assert!(CompiledSchema::inline(json!({"$ref":"child.json"}), &first).is_err());
    assert!(
        CompiledSchema::from_snapshot(old)
            .unwrap()
            .is_valid(&json!(2))
    );
    let mut oversized = snapshot(
        &base,
        json!({"type":"integer","description":"x".repeat(MAX_KEY_BYTES)}),
    );
    assert!(key(&oversized).is_none());
    let compiled = CompiledSchema::from_snapshot(oversized.clone()).unwrap();
    assert!(compiled.is_valid(&json!(2)) && !compiled.is_valid(&json!("two")));
    oversized.root["type"] = json!("not-a-schema-type");
    assert!(
        CompiledSchema::from_snapshot(oversized).is_err(),
        "oversize disables reuse, never ordinary schema compilation"
    );
}

#[cfg(feature = "integration")]
#[test]
fn independent_question_reuse_does_not_cache_raw_allowlists_or_sensitivity_decisions() {
    use crate::integration::question::{QuestionError, QuestionPolicy, QuestionSchema};
    let schema = json!({"type":"object","properties":{"choice":{"type":"string",
        "title":"public-marker","enum":["alpha","beta"]}},"required":["choice"]});
    for _ in 0..2 {
        QuestionSchema::new(&schema, &[])
            .unwrap()
            .validate_answer(&json!({"choice":"alpha"}), &[])
            .unwrap();
    }
    assert!(matches!(
        QuestionSchema::new(&schema, &["public-marker".to_owned()]),
        Err(QuestionError::Sensitive)
    ));
    let compiled = QuestionSchema::new(&schema, &[]).unwrap();
    assert!(matches!(
        compiled.validate_answer(&json!({"choice":"alpha"}), &["alpha".to_owned()]),
        Err(QuestionError::Sensitive)
    ));
    compiled
        .validate_answer(&json!({"choice":"alpha"}), &[])
        .unwrap();
    assert!(matches!(
        compiled.validate_answer(&json!({"choice":"other"}), &[]),
        Err(QuestionError::Invalid)
    ));
    assert!(matches!(
        compiled.validate_answer(&json!({"choice":"alpha","extra":true}), &[]),
        Err(QuestionError::Invalid)
    ));
    // Core accepts these ordinary JSON Schema keywords, but raw question policy
    // must reject them on EVERY construction rather than borrowing a validator.
    let mut forbidden = schema.clone();
    forbidden["additionalProperties"] = json!(false);
    assert!(matches!(
        QuestionSchema::new(&forbidden, &[]),
        Err(QuestionError::Unsupported)
    ));
    forbidden = schema.clone();
    forbidden["properties"]["choice"]["format"] = json!("password");
    assert!(QuestionSchema::new(&forbidden, &[]).is_err());
    forbidden = schema.clone();
    forbidden["properties"]["choice"]["$ref"] = json!("file:///never-read.json");
    assert!(matches!(
        QuestionSchema::new(&forbidden, &[]),
        Err(QuestionError::Unsupported)
    ));
    let policy = QuestionPolicy::parse(
        &serde_json::to_vec(&json!({"v":1,"nodes":{"worker":{
        "pick":{"non_secret":true,"schema":schema}}}}))
        .unwrap(),
    )
    .unwrap();
    policy
        .validate_source("worker", "pick", "logical", "public message", &schema, &[])
        .unwrap();
    assert!(matches!(
        policy.validate_source(
            "worker",
            "pick",
            "logical",
            "public message",
            &schema,
            &["public message".to_owned()]
        ),
        Err(QuestionError::Sensitive)
    ));
    let changed =
        json!({"type":"object","properties":{"choice":{"type":"string"}},"required":["choice"]});
    assert!(matches!(
        policy.validate_source("worker", "pick", "logical", "public message", &changed, &[]),
        Err(QuestionError::SourceMismatch)
    ));
    // Public core preserves the OLD compiler's actual default options. Never
    // assume the library's implicit format switch is false (or true).
    let form = json!({"type":"object","properties":{"address":{"type":"string","format":"email"}},"required":["address"]});
    let core = CompiledSchema::from_snapshot(snapshot(
        "file:///independent-format/root.json",
        form.clone(),
    ))
    .unwrap();
    let baseline = jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .build(&form)
        .unwrap();
    assert_eq!(
        core.is_valid(&json!({"address":"not-an-email"})),
        baseline.is_valid(&json!({"address":"not-an-email"}))
    );
    let question = QuestionSchema::new(&form, &[]).unwrap();
    assert!(matches!(
        question.validate_answer(&json!({"address":"not-an-email"}), &[]),
        Err(QuestionError::Invalid)
    ));
    question
        .validate_answer(&json!({"address":"reader@example.test"}), &[])
        .unwrap();
    let mut unknown = form.clone();
    unknown["properties"]["address"]["format"] = json!("uuid");
    assert!(matches!(
        QuestionSchema::new(&unknown, &[]),
        Err(QuestionError::Unsupported)
    ));
    let mut oversized = schema.clone();
    oversized["title"] = json!("x".repeat(64 * 1024));
    assert!(matches!(
        QuestionSchema::new(&oversized, &[]),
        Err(QuestionError::TooLarge)
    ));
}

/// Execute this exact case alone in a fresh reviewed test process. The other
/// groups need no global-cache pointer stability; transient poison merely makes
/// unrelated semantic tests recompile. RAII restores poison even if an assertion
/// unwinds, without clearing entries or introducing a production seam.
#[test]
#[ignore = "temporarily poisons global cache; run alone in one reviewed exact-test process"]
fn independent_real_poison_bypasses_cache_but_never_bypasses_compilation_or_validation() {
    assert!(
        !cache().is_poisoned(),
        "fresh isolated test process required"
    );
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            cache().clear_poison();
        }
    }
    let restore = Restore;
    let original = snapshot(
        "file:///independent-poison/root.json",
        json!({"type":"integer"}),
    );
    CompiledSchema::from_snapshot(original.clone()).unwrap();
    let exact = key(&original).unwrap();
    let poisoned = std::panic::catch_unwind(|| {
        let _guard = cache().lock().unwrap();
        panic!("independent fixed fixture poison");
    });
    assert!(poisoned.is_err() && cache().is_poisoned());
    assert!(get(Domain::FrozenDraft7, &exact).is_none());
    let candidate = validator(json!({"type":"integer"}));
    let bypass = remember(Domain::FrozenDraft7, exact, candidate.clone());
    assert!(Arc::ptr_eq(&bypass, &candidate));
    let ordinary = CompiledSchema::from_snapshot(original.clone()).unwrap();
    assert!(ordinary.is_valid(&json!(3)) && !ordinary.is_valid(&json!("three")));
    let mut invalid = original;
    invalid.root = json!({"type":"not-a-schema-type"});
    assert!(CompiledSchema::from_snapshot(invalid).is_err());
    #[cfg(feature = "integration")]
    {
        use crate::integration::question::{QuestionError, QuestionSchema};
        let schema = json!({"type":"object","properties":{"choice":{"type":"string"}},"required":["choice"]});
        let question = QuestionSchema::new(&schema, &[]).unwrap();
        question
            .validate_answer(&json!({"choice":"alpha"}), &[])
            .unwrap();
        assert!(matches!(
            question.validate_answer(&json!({"choice":"alpha"}), &["alpha".to_owned()]),
            Err(QuestionError::Sensitive)
        ));
        let mut forbidden = schema;
        forbidden["additionalProperties"] = json!(false);
        assert!(matches!(
            QuestionSchema::new(&forbidden, &[]),
            Err(QuestionError::Unsupported)
        ));
    }
    drop(restore);
    assert!(!cache().is_poisoned());
}
