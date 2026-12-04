//! Export frozen Draft 7 resources without exposing local retrieval paths.
use crate::{Error, Result, schema::SchemaSnapshot};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use url::Url;

const DIALECT: &str = "http://json-schema.org/draft-07/schema#";

fn escape(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}

// Only visit schema positions. Defaults, examples and enum values are data.
fn children(
    value: &mut Value,
    mut visit: impl FnMut(&mut Value, String) -> Result<()>,
) -> Result<()> {
    let Some(object) = value.as_object_mut() else {
        return Ok(());
    };
    for key in [
        "additionalItems",
        "additionalProperties",
        "contains",
        "else",
        "if",
        "not",
        "propertyNames",
        "then",
    ] {
        if let Some(child) = object.get_mut(key) {
            visit(child, format!("/{key}"))?;
        }
    }
    for key in [
        "properties",
        "patternProperties",
        "definitions",
        "dependencies",
    ] {
        if let Some(Value::Object(entries)) = object.get_mut(key) {
            for (name, child) in entries {
                if key != "dependencies" || !child.is_array() {
                    visit(child, format!("/{key}/{}", escape(name)))?;
                }
            }
        }
    }
    for key in ["allOf", "anyOf", "oneOf", "items"] {
        match object.get_mut(key) {
            Some(Value::Array(entries)) => {
                for (index, child) in entries.iter_mut().enumerate() {
                    visit(child, format!("/{key}/{index}"))?;
                }
            }
            Some(child) if key == "items" => visit(child, "/items".into())?,
            _ => {}
        }
    }
    Ok(())
}

fn base(value: &Value, parent: &Url) -> Result<Url> {
    // Draft 7 reference objects ignore sibling keywords, including $id.
    if value.get("$ref").is_some() {
        return Ok(parent.clone());
    }
    match value.get("$id") {
        Some(Value::String(id)) => parent.join(id).map_err(|_| Error::Schema),
        Some(_) => Err(Error::Schema),
        None => Ok(parent.clone()),
    }
}

fn index(
    value: &mut Value,
    parent: &Url,
    pointer: &str,
    registry: &mut BTreeMap<String, String>,
) -> Result<()> {
    let current = base(value, parent)?;
    if let Some(previous) = registry.insert(current.to_string(), pointer.into())
        && previous != pointer
    {
        return Err(Error::Schema);
    }
    children(value, |child, suffix| {
        // Only explicit IDs establish another resource identity.
        if child.get("$id").is_some() {
            index(child, &current, &format!("{pointer}{suffix}"), registry)
        } else {
            descendants(child, &current, &format!("{pointer}{suffix}"), registry)
        }
    })
}

fn descendants(
    value: &mut Value,
    current: &Url,
    pointer: &str,
    registry: &mut BTreeMap<String, String>,
) -> Result<()> {
    if value.get("$id").is_some() {
        return index(value, current, pointer, registry);
    }
    children(value, |child, suffix| {
        descendants(child, current, &format!("{pointer}{suffix}"), registry)
    })
}

fn rewrite(value: &mut Value, parent: &Url, registry: &BTreeMap<String, String>) -> Result<()> {
    let current = base(value, parent)?;
    if let Some(reference) = value.get("$ref") {
        let target = current
            .join(reference.as_str().ok_or(Error::Schema)?)
            .map_err(|_| Error::Schema)?;
        let pointer = if let Some(pointer) = registry.get(target.as_str()) {
            pointer.clone()
        } else {
            let fragment = target.fragment().unwrap_or("");
            if !fragment.is_empty() && !fragment.starts_with('/') {
                return Err(Error::Schema);
            }
            let mut resource = target.clone();
            resource.set_fragment(None);
            let prefix = registry.get(resource.as_str()).ok_or(Error::Schema)?;
            // Preserve URI-encoded JSON pointer bytes; no filesystem lookup occurs.
            format!("{prefix}{fragment}")
        };
        value
            .as_object_mut()
            .ok_or(Error::Schema)?
            .insert("$ref".into(), Value::String(format!("#{pointer}")));
    }
    children(value, |child, _| rewrite(child, &current, registry))?;
    if let Some(object) = value.as_object_mut() {
        object.remove("$id");
        object.remove("$schema");
    }
    Ok(())
}

fn embed(
    snapshot: Option<&SchemaSnapshot>,
    namespace: &str,
    definitions: &mut Map<String, Value>,
) -> Result<Value> {
    let Some(snapshot) = snapshot else {
        return Ok(json!({}));
    };
    let mut entries = vec![(
        Url::parse(&snapshot.base_uri).map_err(|_| Error::Schema)?,
        snapshot.root.clone(),
    )];
    for (uri, schema) in &snapshot.resources {
        if uri != &snapshot.base_uri {
            entries.push((Url::parse(uri).map_err(|_| Error::Schema)?, schema.clone()));
        }
    }
    let mut registry = BTreeMap::new();
    for (number, (uri, schema)) in entries.iter_mut().enumerate() {
        let pointer = format!("/definitions/{namespace}_{number}");
        registry.insert(uri.to_string(), pointer.clone());
        index(schema, uri, &pointer, &mut registry)?;
    }
    for (number, (uri, mut schema)) in entries.into_iter().enumerate() {
        rewrite(&mut schema, &uri, &registry)?;
        definitions.insert(format!("{namespace}_{number}"), schema);
    }
    Ok(json!({"$ref":format!("#/definitions/{namespace}_0")}))
}

pub(super) fn input(snapshot: Option<&SchemaSnapshot>) -> Result<Value> {
    let mut definitions = Map::new();
    let input = embed(snapshot, "input", &mut definitions)?;
    Ok(
        json!({"$schema":DIALECT,"type":"object","additionalProperties":false,
        "required":["input","idempotencyKey"],"properties":{"input":input,
        "idempotencyKey":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[!-~]+$","not":{"pattern":"[^!-~]"}}},"definitions":definitions}),
    )
}

pub(super) fn output(snapshot: Option<&SchemaSnapshot>) -> Result<Value> {
    let mut definitions = Map::new();
    let outputs = embed(snapshot, "output", &mut definitions)?;
    Ok(
        json!({"$schema":DIALECT,"type":"object","additionalProperties":false,
        "required":["version","operationId","flowId","status","outputs"],"properties":{
        "version":{"const":1},"operationId":{"type":"string"},"flowId":{"type":"string"},
        "status":{"const":"succeeded"},"outputs":outputs},"definitions":definitions}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::CompiledSchema;

    #[test]
    fn frozen_resources_preserve_validation_without_files() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("nested")).unwrap();
        let source = root.path().join("root.json");
        std::fs::write(
            &source,
            r##"{"$id":"nested/main.json","type":"object","properties":{"n":{"$ref":"child.json#/definitions/value"}},"required":["n"]}"##,
        )
        .unwrap();
        std::fs::write(
            root.path().join("nested/child.json"),
            r##"{"definitions":{"value":{"type":"integer","minimum":2}}}"##,
        )
        .unwrap();
        let uri = Url::from_file_path(dunce::canonicalize(&source).unwrap()).unwrap();
        let snapshot = SchemaSnapshot {
            base_uri: uri.to_string(),
            root: serde_json::from_slice(&std::fs::read(&source).unwrap()).unwrap(),
            resources: BTreeMap::from([(
                uri.join("nested/child.json").unwrap().to_string(),
                serde_json::from_slice(
                    &std::fs::read(root.path().join("nested/child.json")).unwrap(),
                )
                .unwrap(),
            )]),
        };
        let frozen = CompiledSchema::from_snapshot(snapshot).unwrap();
        let exported = input(Some(&frozen.snapshot)).unwrap();
        std::fs::remove_dir_all(root.path().join("nested")).unwrap();
        let validator = jsonschema::options()
            .with_draft(jsonschema::Draft::Draft7)
            .build(&exported)
            .unwrap();
        for value in [
            json!({"n":1}),
            json!({"n":2}),
            json!({"n":"2"}),
            json!(null),
        ] {
            assert_eq!(
                validator.is_valid(&json!({"input":value,"idempotencyKey":"x"})),
                frozen.is_valid(&value)
            );
        }
        assert!(!serde_json::to_string(&exported).unwrap().contains("file:"));
        assert!(!validator.is_valid(&json!({"input":{"n":2},"idempotencyKey":"with space"})));
    }

    #[test]
    fn application_objects_remain_literal_values() {
        let snapshot = SchemaSnapshot {
            base_uri: "file:///private/root.json".into(),
            resources: BTreeMap::new(),
            root: json!({"enum":[{"$ref":"application-data","$id":"also-data"}]}),
        };
        let exported = input(Some(&snapshot)).unwrap();
        let validator = jsonschema::options()
            .with_draft(jsonschema::Draft::Draft7)
            .build(&exported)
            .unwrap();
        assert!(validator.is_valid(
            &json!({"input":{"$ref":"application-data","$id":"also-data"},"idempotencyKey":"x"})
        ));
        assert!(!validator.is_valid(&json!({"input":{},"idempotencyKey":"x"})));
    }

    #[test]
    fn reference_sibling_id_is_ignored_and_named_ids_are_resolved() {
        let frozen = CompiledSchema::from_snapshot(SchemaSnapshot {
            base_uri: "file:///private/root.json".into(),
            root: json!({"$id":"ignored/other.json","$ref":"child.json#named"}),
            resources: BTreeMap::from([(
                "file:///private/child.json".into(),
                json!({"definitions":{"value":{"$id":"#named","type":"integer"}}}),
            )]),
        })
        .unwrap();
        let exported = input(Some(&frozen.snapshot)).unwrap();
        let validator = jsonschema::options()
            .with_draft(jsonschema::Draft::Draft7)
            .build(&exported)
            .unwrap();
        for value in [json!(3), json!("three"), json!(null)] {
            assert_eq!(
                validator.is_valid(&json!({"input":value,"idempotencyKey":"x"})),
                frozen.is_valid(&value)
            );
        }
    }
}
