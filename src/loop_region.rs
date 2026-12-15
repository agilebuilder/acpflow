//! Explicit loop definitions and durable occurrence identities.
mod journal;
mod session;
use crate::{
    Error, Result,
    definition::{Definition, Node},
    gate::Expression,
};
pub use journal::Round;
pub(crate) use journal::{
    AdvancePlan, LoopAdvance, next_key, plan_advance, register_pending, verify,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "integration")]
pub(crate) use session::plain_link::{NativeRoleBinding, NativeRoleLink, native_role_link};
pub(crate) use session::{Grant, mark_failed_role, register_session};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopRegion {
    pub id: String,
    pub max_iterations: u32,
    pub exit_gate: String,
    pub body: Vec<String>,
    pub on_exhausted: String,
}
impl LoopRegion {
    pub fn contains(&self, node: &str) -> bool {
        self.body
            .iter()
            .any(|reference| reference.strip_prefix("nodes.") == Some(node))
    }
    pub(crate) fn first(&self) -> Result<&str> {
        self.body
            .first()
            .and_then(|s| s.strip_prefix("nodes."))
            .ok_or(Error::Corrupt)
    }
    pub(crate) fn last(&self) -> Result<&str> {
        self.body
            .last()
            .and_then(|s| s.strip_prefix("nodes."))
            .ok_or(Error::Corrupt)
    }
}
fn invalid() -> Error {
    Error::Definition(
        "loop region requires a closed, single-entry/single-exit DAG and scoped references".into(),
    )
}
pub(crate) fn validate(definition: &Definition) -> Result<()> {
    let Some(region) = &definition.loop_region else {
        return Ok(());
    };
    if !crate::definition::identifier(&region.id)
        || region.max_iterations == 0
        || region.body.is_empty()
    {
        return Err(invalid());
    }
    let mut body = BTreeSet::new();
    for reference in &region.body {
        let id = reference.strip_prefix("nodes.").ok_or_else(invalid)?;
        if !body.insert(id) || !definition.nodes.iter().any(|n| n.id() == id) {
            return Err(invalid());
        }
    }
    let first = region.first()?;
    let last = region.last()?;
    if !definition
        .nodes
        .iter()
        .any(|n| n.id() == last && !matches!(n, Node::Gate(_)))
    {
        return Err(invalid());
    }
    let mut exhausted = false;
    for edge in &definition.edges {
        let from = body.contains(edge.from.as_str());
        let to = body.contains(edge.to.as_str());
        if !from && to && edge.to != first
            || from && !to && edge.from != last
            || from && to && (edge.to == first || edge.from == last)
        {
            return Err(invalid());
        }
        if edge.id == region.on_exhausted {
            exhausted = from && !to && edge.from == last;
        }
    }
    if !exhausted {
        return Err(invalid());
    }
    for reverse in [false, true] {
        let mut seen = BTreeSet::from([if reverse { last } else { first }]);
        loop {
            let before = seen.len();
            for edge in &definition.edges {
                let (source, target) = if reverse {
                    (&edge.to, &edge.from)
                } else {
                    (&edge.from, &edge.to)
                };
                if seen.contains(source.as_str()) && body.contains(target.as_str()) {
                    seen.insert(target);
                }
            }
            if seen.len() == before {
                break;
            }
        }
        if seen != body {
            return Err(invalid());
        }
    }
    for path in Expression::parse(&region.exit_gate)?.paths() {
        if path.len() >= 2 && path[0] == "flow" && path[1] == "input" {
            continue;
        }
        if path.len() >= 3
            && path[0] == "nodes"
            && path[2] == "output"
            && body.contains(path[1].as_str())
            && definition
                .nodes
                .iter()
                .any(|n| n.id() == path[1] && !matches!(n, Node::Gate(_)))
        {
            continue;
        }
        return Err(invalid());
    }
    Ok(())
}

/// Reserved physical keys cannot collide with any legal definition node ID.
pub(crate) fn physical(region: &str, iteration: u32, node: &str) -> String {
    format!("@loop/{region}/{iteration}/{node}")
}
pub(crate) fn occurrence(key: &str) -> Result<Option<(String, u32, String)>> {
    let Some(rest) = key.strip_prefix("@loop/") else {
        return Ok(None);
    };
    let parts = rest.split('/').collect::<Vec<_>>();
    if parts.len() != 3
        || !crate::definition::identifier(parts[0])
        || !crate::definition::identifier(parts[2])
    {
        return Err(Error::Corrupt);
    }
    let iteration = parts[1].parse::<u32>().map_err(|_| Error::Corrupt)?;
    if iteration == 0 || iteration.to_string() != parts[1] {
        return Err(Error::Corrupt);
    }
    Ok(Some((parts[0].into(), iteration, parts[2].into())))
}

pub(crate) fn initial_key(definition: &Definition, node: &str) -> String {
    if let Some(region) = definition.loop_region.as_ref().filter(|r| r.contains(node)) {
        physical(&region.id, 1, node)
    } else {
        node.to_owned()
    }
}

pub(crate) fn verify_sessions(
    store: &crate::store::Store,
    flow: &str,
    events: &[crate::event::Event],
) -> Result<()> {
    session::verify(store, flow, events)
}
