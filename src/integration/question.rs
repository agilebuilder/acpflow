//! Declared non-secret question validation. No persistence or dispatch here.
//! Validate raw schemas before any permissive native SDK conversion.
use crate::{
    definition::{LoadedDefinition, Node},
    event,
};
use serde::{
    Deserialize, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fmt};

pub const MAX_POLICY_BYTES: usize = 64 * 1024;
pub const MAX_ANSWER_BYTES: usize = 4096;
pub const MAX_STRING_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuestionError {
    #[error("invalid question declaration")]
    Invalid,
    #[error("unsupported question schema")]
    Unsupported,
    #[error("question data exceeds its limit")]
    TooLarge,
    #[error("sensitive question input refused")]
    Sensitive,
    #[error("question source does not match its declaration")]
    SourceMismatch,
}
type Result<T> = std::result::Result<T, QuestionError>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    non_secret: bool,
    schema: Value,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    v: u8,
    nodes: BTreeMap<String, BTreeMap<String, Declaration>>,
}
/// Immutable validated operator metadata, not Runtime-supplied authority.
#[derive(Serialize)]
#[serde(transparent)]
pub struct QuestionPolicy(Policy);
impl QuestionPolicy {
    #[cfg(target_os = "linux")]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.nodes.is_empty()
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value = raw_value(bytes, MAX_POLICY_BYTES)?;
        let policy: Policy = serde_json::from_value(value).map_err(|_| QuestionError::Invalid)?;
        if policy.v != 1 {
            return Err(QuestionError::Invalid);
        }
        for declarations in policy.nodes.values() {
            if declarations.len() > 16 {
                return Err(QuestionError::TooLarge);
            }
            for (id, declaration) in declarations {
                if !identifier(id) || !declaration.non_secret {
                    return Err(QuestionError::Invalid);
                }
                if sensitive(&Value::String(id.clone()), &[]) {
                    return Err(QuestionError::Sensitive);
                }
                QuestionSchema::new(&declaration.schema, &[])?;
            }
        }
        Ok(Self(policy))
    }
    pub fn validate_nodes(&self, definition: &LoadedDefinition) -> Result<()> {
        for node in self.0.nodes.keys() {
            if !definition
                .definition
                .nodes
                .iter()
                .any(|n| matches!(n,Node::Agent(a) if &a.id==node))
            {
                return Err(QuestionError::Invalid);
            }
        }
        Ok(())
    }
    pub fn schema(&self, node: &str, id: &str, known: &[String]) -> Result<QuestionSchema> {
        let declaration = self
            .0
            .nodes
            .get(node)
            .and_then(|n| n.get(id))
            .ok_or(QuestionError::SourceMismatch)?;
        QuestionSchema::new(&declaration.schema, known)
    }
    pub fn validate_source(
        &self,
        node: &str,
        id: &str,
        logical: &str,
        message: &str,
        schema: &Value,
        known: &[String],
    ) -> Result<QuestionSchema> {
        if !identifier(logical) {
            return Err(QuestionError::Invalid);
        }
        let declared = self.schema(node, id, known)?;
        // This byte count is the approved shared transport bound, not a new
        // smaller per-message allowance. No altered/redacted source is accepted.
        if serde_json::to_vec(&(message, schema))
            .map_err(|_| QuestionError::Invalid)?
            .len()
            > super::request::MAX_BODY_BYTES
        {
            return Err(QuestionError::TooLarge);
        }
        if [node, id, logical, message]
            .iter()
            .any(|text| sensitive(&Value::String((*text).into()), known))
            || sensitive(schema, known)
        {
            return Err(QuestionError::Sensitive);
        }
        if event::canonical_encode(schema).map_err(|_| QuestionError::Invalid)?
            != event::canonical_encode(&declared.raw).map_err(|_| QuestionError::Invalid)?
        {
            return Err(QuestionError::SourceMismatch);
        }
        Ok(declared)
    }
}

pub struct QuestionSchema {
    raw: Value,
    validator: std::sync::Arc<jsonschema::Validator>,
}
impl QuestionSchema {
    pub fn new(schema: &Value, known: &[String]) -> Result<Self> {
        if serde_json::to_vec(schema)
            .map_err(|_| QuestionError::Invalid)?
            .len()
            > MAX_POLICY_BYTES
        {
            return Err(QuestionError::TooLarge);
        }
        if sensitive(schema, known) {
            return Err(QuestionError::Sensitive);
        }
        let object = schema.as_object().ok_or(QuestionError::Unsupported)?;
        only(
            object,
            &["type", "properties", "required", "title", "description"],
        )?;
        if schema["type"] != "object" {
            return Err(QuestionError::Unsupported);
        }
        descriptions(object)?;
        let properties = schema["properties"]
            .as_object()
            .ok_or(QuestionError::Unsupported)?;
        if properties.len() > 16 {
            return Err(QuestionError::TooLarge);
        }
        for property in properties.values() {
            validate_property(property)?;
        }
        if let Some(required) = object.get("required") {
            let required = required.as_array().ok_or(QuestionError::Unsupported)?;
            let mut seen = std::collections::BTreeSet::new();
            for name in required {
                let name = name.as_str().ok_or(QuestionError::Unsupported)?;
                if !properties.contains_key(name) || !seen.insert(name) {
                    return Err(QuestionError::Unsupported);
                }
            }
        }
        let mut compiled = schema.clone();
        compiled["additionalProperties"] = Value::Bool(false);
        let validator = compile(&compiled)?;
        Ok(Self {
            raw: schema.clone(),
            validator,
        })
    }
    pub fn raw(&self) -> &Value {
        &self.raw
    }
    pub fn validate_answer(&self, data: &Value, known: &[String]) -> Result<()> {
        if serde_json::to_vec(data)
            .map_err(|_| QuestionError::Invalid)?
            .len()
            > MAX_ANSWER_BYTES
        {
            return Err(QuestionError::TooLarge);
        }
        let fields = data.as_object().ok_or(QuestionError::Invalid)?;
        if fields.len() > 16 {
            return Err(QuestionError::TooLarge);
        }
        if sensitive(data, known) {
            return Err(QuestionError::Sensitive);
        }
        for value in fields.values() {
            match value {
                Value::String(text) if text.len() <= MAX_STRING_BYTES => {}
                Value::String(_) => return Err(QuestionError::TooLarge),
                Value::Number(_) | Value::Bool(_) => {}
                _ => return Err(QuestionError::Invalid),
            }
        }
        if !self.validator.is_valid(data) {
            return Err(QuestionError::Invalid);
        }
        Ok(())
    }
}
fn compile(schema: &Value) -> Result<std::sync::Arc<jsonschema::Validator>> {
    use crate::schema::validator_cache::{self, Domain};
    let key = validator_cache::key(schema);
    if let Some(key) = &key
        && let Some(validator) = validator_cache::get(Domain::QuestionDraft7Formats, key)
    {
        return Ok(validator);
    }
    // Every schema keyword is allowlisted first: no references or IO retrieval.
    let validator = std::sync::Arc::new(
        jsonschema::options()
            .with_draft(jsonschema::Draft::Draft7)
            .should_validate_formats(true)
            .build(schema)
            .map_err(|_| QuestionError::Unsupported)?,
    );
    Ok(if let Some(key) = key {
        validator_cache::remember(Domain::QuestionDraft7Formats, key, validator)
    } else {
        validator
    })
}
fn only(object: &Map<String, Value>, allowed: &[&str]) -> Result<()> {
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(QuestionError::Unsupported);
    }
    Ok(())
}
fn descriptions(object: &Map<String, Value>) -> Result<()> {
    for key in ["title", "description"] {
        if object.get(key).is_some_and(|v| !v.is_string()) {
            return Err(QuestionError::Unsupported);
        }
    }
    Ok(())
}
fn validate_property(property: &Value) -> Result<()> {
    let object = property.as_object().ok_or(QuestionError::Unsupported)?;
    descriptions(object)?;
    match property["type"].as_str() {
        Some("string") => {
            only(
                object,
                &[
                    "type",
                    "title",
                    "description",
                    "minLength",
                    "maxLength",
                    "pattern",
                    "format",
                    "default",
                    "enum",
                    "oneOf",
                ],
            )?;
            if object.get("format").is_some_and(|v| {
                !matches!(v.as_str(), Some("email" | "uri" | "date" | "date-time"))
            }) {
                return Err(QuestionError::Unsupported);
            }
            if let Some(pattern) = object.get("pattern") {
                regex::Regex::new(pattern.as_str().ok_or(QuestionError::Unsupported)?)
                    .map_err(|_| QuestionError::Unsupported)?;
            }
            if object.contains_key("enum") && object.contains_key("oneOf") {
                return Err(QuestionError::Unsupported);
            }
            for key in ["enum", "oneOf"] {
                if let Some(values) = object.get(key) {
                    let values = values.as_array().ok_or(QuestionError::Unsupported)?;
                    if values.is_empty() || values.len() > 16 {
                        return Err(QuestionError::Unsupported);
                    }
                    let mut seen = std::collections::BTreeSet::new();
                    for value in values {
                        let choice = if key == "oneOf" {
                            let choice = value.as_object().ok_or(QuestionError::Unsupported)?;
                            only(choice, &["const", "title", "description"])?;
                            descriptions(choice)?;
                            value.get("const").ok_or(QuestionError::Unsupported)?
                        } else {
                            value
                        };
                        let text = choice.as_str().ok_or(QuestionError::Unsupported)?;
                        if text.len() > MAX_STRING_BYTES || !seen.insert(text) {
                            return Err(QuestionError::Unsupported);
                        }
                    }
                }
            }
        }
        Some("number" | "integer") => only(
            object,
            &[
                "type",
                "title",
                "description",
                "minimum",
                "maximum",
                "default",
            ],
        )?,
        Some("boolean") => only(object, &["type", "title", "description", "default"])?,
        _ => return Err(QuestionError::Unsupported),
    }
    let validator = compile(property)?;
    if let Some(default) = object.get("default")
        && (!validator.is_valid(default)
            || default.as_str().is_some_and(|s| s.len() > MAX_STRING_BYTES))
    {
        return Err(QuestionError::Unsupported);
    }
    Ok(())
}
pub fn identifier(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}
pub(crate) fn sensitive(value: &Value, known: &[String]) -> bool {
    let keys = known
        .iter()
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .collect();
    if crate::code::contains_secret(value, &keys) {
        return true;
    }
    match value {
        Value::String(_) => event::redact(value, known) != *value,
        Value::Object(fields) => fields
            .iter()
            .any(|(key, value)| event::is_secret_key(key) || sensitive(value, known)),
        Value::Array(items) => items.iter().any(|v| sensitive(v, known)),
        Value::Number(_) | Value::Bool(_) => known
            .iter()
            .any(|s| !s.is_empty() && value.to_string().contains(s)),
        _ => false,
    }
}

/// Strict raw JSON including duplicate keys, before SDK default/drop behavior.
pub fn raw_value(bytes: &[u8], max: usize) -> Result<Value> {
    if bytes.len() > max {
        return Err(QuestionError::TooLarge);
    }
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let value = Unique::deserialize(&mut reader).map_err(|_| QuestionError::Invalid)?;
    reader.end().map_err(|_| QuestionError::Invalid)?;
    Ok(value.0)
}
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("unique question JSON")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut fields = Map::new();
                while let Some((key, value)) = map.next_entry::<String, Unique>()? {
                    if fields.insert(key, value.0).is_some() {
                        return Err(de::Error::custom("duplicate question field"));
                    }
                }
                Ok(Unique(Value::Object(fields)))
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element::<Unique>()? {
                    values.push(value.0);
                }
                Ok(Unique(Value::Array(values)))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Number(v.into())))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Number(v.into())))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Number(
                    serde_json::Number::from_f64(v)
                        .ok_or_else(|| de::Error::custom("invalid number"))?,
                )))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::String(v.into())))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
        }
        d.deserialize_any(UniqueVisitor)
    }
}
