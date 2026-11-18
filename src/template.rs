use crate::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;

/// Only completed envelopes belong in this map.
pub struct Context<'a> {
    pub flow_input: &'a Value,
    pub completed: &'a BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputRef {
    pub node_id: String,
    pub fields: Vec<String>,
}

fn path_parts(path: &str) -> Result<Vec<&str>> {
    let parts: Vec<_> = path.split('.').collect();
    if parts.iter().any(|p| {
        p.is_empty()
            || !p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    }) {
        return Err(Error::Template);
    }
    Ok(parts)
}

pub fn output_ref(path: &str) -> Result<OutputRef> {
    let parts = path_parts(path)?;
    if parts.len() < 3 || parts[0] != "nodes" || parts[2] != "output" {
        return Err(Error::Template);
    }
    Ok(OutputRef {
        node_id: parts[1].into(),
        fields: parts[3..].iter().map(|p| (*p).into()).collect(),
    })
}

pub fn lookup<'a>(value: &'a Value, fields: &[String]) -> Option<&'a Value> {
    fields
        .iter()
        .try_fold(value, |v, field| v.as_object()?.get(field))
}

pub fn resolve<'a>(path: &str, ctx: &'a Context<'_>) -> Result<&'a Value> {
    let parts = path_parts(path)?;
    if parts.len() >= 3 && parts[..2] == ["flow", "input"] {
        let fields: Vec<_> = parts[2..].iter().map(|p| (*p).into()).collect();
        lookup(ctx.flow_input, &fields).ok_or(Error::Template)
    } else {
        let reference = output_ref(path)?;
        // Templates require a field, while a gate source may refer to the whole envelope.
        if reference.fields.is_empty() {
            return Err(Error::Template);
        }
        lookup(
            ctx.completed
                .get(&reference.node_id)
                .ok_or(Error::Template)?,
            &reference.fields,
        )
        .ok_or(Error::Template)
    }
}

/// Parse interpolation boundaries once; malformed braces and unsupported scopes fail early.
fn parse_references(template: &str, fan_out: bool) -> Result<Vec<&str>> {
    let mut rest = template;
    let mut result = Vec::new();
    while let Some(start) = rest.find("{{") {
        if rest[..start].contains("}}") {
            return Err(Error::Template);
        }
        rest = &rest[start + 2..];
        let end = rest.find("}}").ok_or(Error::Template)?;
        let path = rest[..end].trim();
        let parts = path_parts(path)?;
        let valid_input = parts.len() >= 3 && parts[..2] == ["flow", "input"];
        if !(valid_input || fan_out && (parts[0] == "item" || path == "index"))
            && output_ref(path)?.fields.is_empty()
        {
            return Err(Error::Template);
        }
        result.push(path);
        rest = &rest[end + 2..];
    }
    if rest.contains("}}") {
        return Err(Error::Template);
    }
    Ok(result)
}

pub fn references(template: &str) -> Result<Vec<&str>> {
    parse_references(template, false)
}
pub fn fan_out_references(template: &str) -> Result<Vec<&str>> {
    parse_references(template, true)
}
pub fn collection_reference(path: &str) -> Result<()> {
    let parts = path_parts(path)?;
    if parts.len() >= 3 && parts[..2] == ["flow", "input"] {
        return Ok(());
    }
    output_ref(path).map(|_| ())
}
pub fn collection(path: &str, ctx: &Context<'_>) -> Result<Value> {
    collection_reference(path)?;
    if path.starts_with("flow.input.") {
        return resolve(path, ctx).cloned();
    }
    let reference = output_ref(path)?;
    lookup(
        ctx.completed
            .get(&reference.node_id)
            .ok_or(Error::Template)?,
        &reference.fields,
    )
    .cloned()
    .ok_or(Error::Template)
}
/// Resolve each original interpolation once; inserted business data is never reparsed.
pub fn render_item(
    template: &str,
    ctx: &Context<'_>,
    item: &Value,
    index: usize,
) -> Result<String> {
    fan_out_references(template)?;
    let mut output = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        output.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        let end = rest.find("}}").ok_or(Error::Template)?;
        let path = rest[..end].trim();
        let value = if path == "index" {
            Value::from(index)
        } else if path == "item" {
            item.clone()
        } else if let Some(fields) = path.strip_prefix("item.") {
            lookup(
                item,
                &fields.split('.').map(String::from).collect::<Vec<_>>(),
            )
            .cloned()
            .ok_or(Error::Template)?
        } else {
            resolve(path, ctx)?.clone()
        };
        match value {
            Value::String(s) => output.push_str(&s),
            v => output.push_str(&v.to_string()),
        }
        rest = &rest[end + 2..];
    }
    output.push_str(rest);
    Ok(output)
}

pub fn render(template: &str, ctx: &Context<'_>) -> Result<String> {
    references(template)?;
    let mut rendered = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        rendered.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        let end = rest.find("}}").ok_or(Error::Template)?;
        let value = resolve(rest[..end].trim(), ctx)?;
        match value {
            Value::String(s) => rendered.push_str(s),
            other => rendered.push_str(&other.to_string()),
        }
        rest = &rest[end + 2..];
    }
    rendered.push_str(rest);
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_unicode_and_json_without_reexpanding_inserted_braces() {
        let input = json!({"text":"中文{{flow.input.secret}}", "obj":{"a":1}});
        let nodes = BTreeMap::from([("check".into(), json!({"structured":{"ready":true}}))]);
        let ctx = Context {
            flow_input: &input,
            completed: &nodes,
        };
        assert_eq!(render("{{flow.input.text}} / {{ flow.input.obj }} / {{nodes.check.output.structured.ready}}", &ctx).unwrap(),
            "中文{{flow.input.secret}} / {\"a\":1} / true");
    }

    #[test]
    fn missing_and_unimplemented_scopes_are_errors_without_value_leaks() {
        let input = json!({"api_key":"SECRET"});
        let nodes = BTreeMap::new();
        let ctx = Context {
            flow_input: &input,
            completed: &nodes,
        };
        for bad in [
            "{{flow.input.missing}}",
            "{{nodes.later.output.text}}",
            "{{artifacts.a.text}}",
            "{{flow.input.api_key",
            "x}}",
            "{{flow..x}}",
        ] {
            let error = render(bad, &ctx).unwrap_err();
            assert!(!error.to_string().contains("SECRET"));
        }
    }
}
