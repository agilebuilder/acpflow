//! Pure failure-policy parsing and logical fallback construction. Durable
//! selection/dispatch belongs to the store, not to this module.
use crate::{
    Error, Result,
    envelope::{RawEnvelope, StopReason, Usage},
    schema::CompiledSchema,
    state::ErrorClass,
};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};
use serde_json::Value;
use std::collections::BTreeMap;
mod journal;
pub use journal::FailureResolution;
pub(crate) use journal::{
    logical_output, read as journal_read, record_fact, scoped_values, verify,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultOutput {
    pub structured: Value,
}

#[derive(Debug, Clone)]
pub enum FailureAction {
    Route(String),
    DefaultOutput(DefaultOutput),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionWire {
    route: Option<String>,
    default_output: Option<DefaultOutput>,
}

impl ActionWire {
    fn action(self) -> std::result::Result<FailureAction, &'static str> {
        match (self.route, self.default_output) {
            (Some(route), None) if crate::definition::identifier(&route) => {
                Ok(FailureAction::Route(route))
            }
            (None, Some(output)) => Ok(FailureAction::DefaultOutput(output)),
            _ => Err("failure action requires exactly one valid route or default_output"),
        }
    }
}

impl<'de> Deserialize<'de> for FailureAction {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        ActionWire::deserialize(deserializer)?
            .action()
            .map_err(serde::de::Error::custom)
    }
}

impl Serialize for FailureAction {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::Route(route) => map.serialize_entry("route", route)?,
            Self::DefaultOutput(output) => map.serialize_entry("default_output", output)?,
        }
        map.end()
    }
}

#[derive(Debug, Clone)]
pub struct FailurePolicy {
    pub default_action: Option<FailureAction>,
    pub by_error_class: BTreeMap<ErrorClass, FailureAction>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyWire {
    route: Option<String>,
    default_output: Option<DefaultOutput>,
    #[serde(default, deserialize_with = "unique_classes")]
    by_error_class: BTreeMap<ErrorClass, FailureAction>,
}

fn unique_classes<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<ErrorClass, FailureAction>, D::Error> {
    struct Classes;
    impl<'de> serde::de::Visitor<'de> for Classes {
        type Value = BTreeMap<ErrorClass, FailureAction>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("unique transient/permanent failure actions")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut classes = BTreeMap::new();
            while let Some((class, action)) = map.next_entry()? {
                if classes.insert(class, action).is_some() {
                    return Err(serde::de::Error::custom("duplicate failure class"));
                }
            }
            Ok(classes)
        }
    }
    deserializer.deserialize_map(Classes)
}

impl<'de> Deserialize<'de> for FailurePolicy {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = PolicyWire::deserialize(deserializer)?;
        let default_action = if wire.route.is_none() && wire.default_output.is_none() {
            None
        } else {
            Some(
                ActionWire {
                    route: wire.route,
                    default_output: wire.default_output,
                }
                .action()
                .map_err(serde::de::Error::custom)?,
            )
        };
        if default_action.is_none() && wire.by_error_class.is_empty() {
            return Err(serde::de::Error::custom("empty failure policy"));
        }
        Ok(Self {
            default_action,
            by_error_class: wire.by_error_class,
        })
    }
}

impl Serialize for FailurePolicy {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(action) = &self.default_action {
            match action {
                FailureAction::Route(route) => map.serialize_entry("route", route)?,
                FailureAction::DefaultOutput(output) => {
                    map.serialize_entry("default_output", output)?
                }
            }
        }
        if !self.by_error_class.is_empty() {
            map.serialize_entry("by_error_class", &self.by_error_class)?;
        }
        map.end()
    }
}

impl FailurePolicy {
    pub fn select(&self, class: ErrorClass) -> Option<&FailureAction> {
        self.by_error_class
            .get(&class)
            .or(self.default_action.as_ref())
    }

    pub fn actions(&self) -> impl Iterator<Item = &FailureAction> {
        self.default_action
            .iter()
            .chain(self.by_error_class.values())
    }

    /// Static values are never interpolated or evaluated. The caller provides
    /// the node's already frozen schema, without loading external resources.
    pub fn validate_defaults(
        &self,
        schema: Option<&CompiledSchema>,
        max_bytes: usize,
    ) -> Result<()> {
        for action in self.actions() {
            if let FailureAction::DefaultOutput(output) = action {
                let bytes = crate::event::encode(&output.structured)?;
                if bytes.len() > max_bytes
                    || serde_json::from_str::<Value>(&bytes).is_err()
                    || schema.is_some_and(|s| !s.is_valid(&output.structured))
                {
                    return Err(Error::Definition("invalid static failure output".into()));
                }
            }
        }
        Ok(())
    }
}

impl FailureAction {
    /// Does not authorize a handler, mutate the physical seal, or dispatch.
    /// The transactional caller must check cancellation and known secret values.
    pub fn degraded_envelope(
        &self,
        original: &RawEnvelope,
        original_class: ErrorClass,
        is_code: bool,
        events_ref: String,
    ) -> Result<RawEnvelope> {
        let Self::DefaultOutput(output) = self else {
            return Err(Error::Transition);
        };
        let mut effective = original.parsed().clone();
        effective.text.clear();
        effective.artifacts.clear();
        effective.structured = output.structured.clone();
        effective.structured_provenance = Some("degraded".into());
        effective.stop_reason = if is_code {
            StopReason::CodeError
        } else {
            StopReason::Error
        };
        effective.events_ref = events_ref;
        if is_code {
            effective.usage = Usage {
                input_tokens: Some(0),
                output_tokens: Some(0),
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(0),
            };
        }
        RawEnvelope::for_m2_14(
            effective,
            Some(if is_code {
                ErrorClass::Permanent
            } else {
                original_class
            }),
        )
    }
}
