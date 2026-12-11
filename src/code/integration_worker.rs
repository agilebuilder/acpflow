//! Frozen deployment selection only. This metadata grants no execution rights.
use crate::{
    Error, Result,
    agent_process::plain_model::{Asset, Deployment},
    definition::{FrozenDefinition, Node},
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::collections::{BTreeMap, BTreeSet};

pub const MODE: &str = "windows_plain_code_v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationWorker {
    pub version: u8,
    pub mode: String,
    pub executor: String,
    pub asset: Asset,
}
impl IntegrationWorker {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1
            || self.mode != MODE
            || self.executor != super::EXECUTOR_VERSION
            || !self.asset.path.to_ascii_lowercase().ends_with(".exe")
        {
            return Err(Error::Corrupt);
        }
        Deployment::WindowsJob {
            launcher: self.asset.clone(),
        }
        .validate_shape()
    }

    /// Validate every possible graph edge, independently of its runtime condition.
    /// Removing A must make C unreachable from all original graph roots.
    pub(crate) fn validate_frozen(frozen: &FrozenDefinition) -> Result<()> {
        let Some(worker) = &frozen.integration_worker else {
            return Ok(());
        };
        worker.validate()?;
        if frozen.code_executor.as_deref() != Some(worker.executor.as_str())
            || frozen.secret_bindings.is_some()
            || frozen.definition.loop_region.is_some()
        {
            return Err(Error::Corrupt);
        }
        let descriptor = frozen.plain_agent_custody.as_ref().ok_or(Error::Corrupt)?;
        descriptor.validate()?;
        if descriptor.nodes.len() != 1
            || descriptor.deployments.len() != 1
            || descriptor
                .deployments
                .values()
                .any(|d| !matches!(d, Deployment::WindowsJob { .. }))
        {
            return Err(Error::Corrupt);
        }
        let mut agent = None;
        let mut code = None;
        for node in &frozen.definition.nodes {
            match node {
                Node::Agent(a)
                    if agent.is_none()
                        && a.secrets.is_empty()
                        && a.fan_out.is_none()
                        && descriptor.nodes.contains_key(&a.id)
                        && !matches!(a.permission, crate::definition::Permission::AutoApprove) =>
                {
                    agent = Some(a)
                }
                Node::Code(c) if code.is_none() && c.secrets.is_empty() => code = Some(c),
                Node::Gate(_) | Node::Approval(_) => {}
                _ => return Err(Error::Corrupt),
            }
        }
        let agent = agent.ok_or(Error::Corrupt)?;
        let code = code.ok_or(Error::Corrupt)?;
        if code.input.source != format!("nodes.{}.output", agent.id) {
            return Err(Error::Corrupt);
        }
        let mut incoming: BTreeMap<&str, usize> = frozen
            .definition
            .nodes
            .iter()
            .map(|n| (n.id(), 0))
            .collect();
        incoming.insert("start", 0);
        incoming.insert("end", 0);
        let mut next: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in &frozen.definition.edges {
            if !incoming.contains_key(edge.from.as_str()) {
                return Err(Error::Corrupt);
            }
            *incoming.get_mut(edge.to.as_str()).ok_or(Error::Corrupt)? += 1;
            next.entry(&edge.from).or_default().push(&edge.to);
        }
        let mut pending: Vec<&str> = incoming
            .iter()
            .filter_map(|(id, count)| (*count == 0).then_some(*id))
            .collect();
        let mut seen = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if id == agent.id || !seen.insert(id) {
                continue;
            }
            if id == code.id {
                return Err(Error::Corrupt);
            }
            pending.extend(next.get(id).into_iter().flatten().copied());
        }
        // Definition::validate supplies acyclicity and full node/edge validation.
        Ok(())
    }
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<IntegrationWorker>, D::Error> {
    let raw = Box::<serde_json::value::RawValue>::deserialize(d)?;
    let value: IntegrationWorker =
        crate::agent_process::macos_model::parse_metadata(raw.get().as_bytes())
            .map_err(|_| D::Error::custom("invalid integration worker metadata"))?;
    value
        .validate()
        .map_err(|_| D::Error::custom("invalid integration worker metadata"))?;
    Ok(Some(value))
}
