use crate::{
    Error, Result,
    envelope::{Envelope, ExtractionStatus},
    gate::Expression,
    schema::CompiledSchema,
    template,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub acpflow_version: String,
    pub flow: Flow,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtimes: Option<BTreeMap<String, Runtime>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtimes_file: Option<PathBuf>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_region: Option<crate::loop_region::LoopRegion>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub id: String,
    pub contract_version: String,
    #[serde(default)]
    pub input_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<Vec<crate::outputs::OutputField>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "ttl")]
    pub idle_ttl: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_env_allowlist: Vec<String>,
}
fn ttl() -> String {
    "5m".into()
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Node {
    Agent(AgentNode),
    Gate(GateNode),
    Approval(ApprovalNode),
    Code(CodeNode),
}
impl Node {
    pub fn failure_policy(&self) -> Option<&crate::failure::FailurePolicy> {
        match self {
            Self::Agent(n) => n.on_failure.as_ref(),
            Self::Gate(n) => n.on_failure.as_ref(),
            Self::Approval(n) => n.on_failure.as_ref(),
            Self::Code(n) => n.on_failure.as_ref(),
        }
    }
    pub fn id(&self) -> &str {
        match self {
            Self::Agent(n) => &n.id,
            Self::Gate(n) => &n.id,
            Self::Approval(n) => &n.id,
            Self::Code(n) => &n.id,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNode {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<crate::failure::FailurePolicy>,
    #[serde(default)]
    pub title: Option<String>,
    pub runtime: String,
    #[serde(default)]
    pub workdir_policy: WorkdirPolicy,
    pub input: AgentInput,
    pub output_contract: OutputContract,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub permission: Permission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fan_out: Option<FanOut>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FanOut {
    pub items: String,
    pub max_items: usize,
    pub concurrency: usize,
    #[serde(default)]
    pub failure_policy: FanOutFailurePolicy,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FanOutFailurePolicy {
    #[default]
    FailFast,
    Collect,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateNode {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<crate::failure::FailurePolicy>,
    #[serde(default)]
    pub title: Option<String>,
    pub input: GateInput,
    pub default_edge: String,
    #[serde(default)]
    pub fallback_edge: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalNode {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<crate::failure::FailurePolicy>,
    #[serde(default)]
    pub title: Option<String>,
    pub input: AgentInput,
    pub approve_edge: String,
    pub reject_edge: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInput {
    pub template: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeNode {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<crate::failure::FailurePolicy>,
    #[serde(default)]
    pub title: Option<String>,
    pub input: GateInput,
    pub code: String,
    #[serde(default)]
    pub limits: crate::code::CodeLimits,
    #[serde(default)]
    pub output_contract: CodeOutputContract,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub artifacts: BTreeMap<String, ArtifactDeclaration>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeOutputContract {
    #[serde(default)]
    pub schema_ref: Option<PathBuf>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactDeclaration {
    pub path: PathBuf,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateInput {
    pub source: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputContract {
    pub structured: Structured,
    #[serde(default)]
    pub schema_ref: Option<PathBuf>,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Structured {
    None,
    JsonFinal,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkdirPolicy {
    #[serde(default)]
    pub base: WorkdirBase,
    #[serde(default)]
    pub deny: Vec<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkdirBase {
    #[default]
    FlowWorkspace,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    #[default]
    Inherit,
    AutoApprove,
    RequireApproval,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "timeout")]
    pub timeout: String,
    #[serde(default)]
    pub retry: Retry,
}
fn timeout() -> String {
    "30m".into()
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: timeout(),
            retry: Retry::default(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retry {
    #[serde(default = "one")]
    pub max_attempts: u32,
    #[serde(default)]
    pub backoff: Backoff,
}
fn one() -> u32 {
    1
}
impl Default for Retry {
    fn default() -> Self {
        Self {
            max_attempts: 1,
            backoff: Backoff::Exponential,
        }
    }
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backoff {
    #[default]
    Exponential,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub id: String,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub when: Option<String>,
}

pub fn parse(yaml: &str) -> Result<Definition> {
    serde_yaml::from_str(yaml).map_err(|err| {
        // serde_yaml errors may quote scalar values; never surface that content.
        let location = err
            .location()
            .map(|p| format!(" at line {}, column {}", p.line(), p.column()))
            .unwrap_or_default();
        Error::Definition(format!(
            "YAML syntax, unknown field, or unsupported value{location}"
        ))
    })
}
fn invalid(message: &str) -> Error {
    Error::Definition(message.into())
}
pub(crate) fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn duration(s: &str) -> Result<()> {
    if humantime::parse_duration(s)
        .map_err(|_| invalid("invalid duration"))?
        .is_zero()
    {
        return Err(invalid("duration must be positive"));
    }
    Ok(())
}

impl Definition {
    pub(crate) fn failure_edge(&self, edge: &Edge) -> bool {
        self.nodes
            .iter()
            .find(|n| n.id() == edge.from)
            .and_then(Node::failure_policy)
            .is_some_and(|p| {
                p.actions().any(
                    |a| matches!(a, crate::failure::FailureAction::Route(id) if id == &edge.id),
                )
            })
    }
    /// Structural graph checks do not execute templates, Agent tools, or expressions.
    pub fn validate(&self, runtimes: &BTreeMap<String, Runtime>) -> Result<()> {
        if self.acpflow_version != "1"
            || self.flow.contract_version != "1"
            || !identifier(&self.flow.id)
        {
            return Err(invalid("unsupported version or flow id"));
        }
        if self.runtimes.is_some() == self.runtimes_file.is_some() {
            return Err(invalid("exactly one runtime registry is required"));
        }
        for (id, runtime) in runtimes {
            if !identifier(id)
                || runtime.command.trim().is_empty()
                || runtime.command.contains('\0')
                || runtime.args.iter().any(|a| a.contains('\0'))
            {
                return Err(invalid("invalid runtime registration"));
            }
            crate::vault::bindings::validate_allowlist(&runtime.secret_env_allowlist)?;
            duration(&runtime.idle_ttl)?;
        }
        if self.flow.output_schema.is_some() && self.flow.outputs.is_none() {
            return Err(invalid("output_schema requires outputs"));
        }
        if let Some(outputs) = &self.flow.outputs {
            let mut names = BTreeSet::new();
            for field in outputs {
                let reference = template::output_ref(&field.from)?;
                if field.name.is_empty()
                    || !names.insert(&field.name)
                    || !self.nodes.iter().any(|n| n.id() == reference.node_id)
                    || reference
                        .fields
                        .first()
                        .is_some_and(|f| !ENVELOPE_FIELDS.contains(&f.as_str()))
                {
                    return Err(invalid("invalid flow output mapping"));
                }
            }
        }
        let mut ids = BTreeSet::from(["start", "end"]);
        let mut nodes = BTreeMap::new();
        for node in &self.nodes {
            if !identifier(node.id()) || !ids.insert(node.id()) {
                return Err(invalid("duplicate or reserved node id"));
            }
            nodes.insert(node.id(), node);
            if let Node::Code(code) = node {
                code.limits
                    .validate()
                    .map_err(|_| invalid("invalid code limits"))?;
                if code.code.len() > crate::code::SOURCE_BYTES
                    || code.secrets.len() > 64
                    || code.secrets.iter().any(|s| {
                        s.is_empty()
                            || s.len() > 128
                            || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    })
                    || code.secrets.iter().collect::<BTreeSet<_>>().len() != code.secrets.len()
                    || code.artifacts.len() > 4
                    || code.artifacts.iter().any(|(name, a)| {
                        !identifier(name) || !crate::code::valid_artifact_path(&a.path)
                    })
                {
                    return Err(invalid("invalid code source or declarations"));
                }
                if code.input.source != "flow.input"
                    && !template::output_ref(&code.input.source)?.fields.is_empty()
                {
                    return Err(invalid(
                        "code source must be flow.input or a complete envelope",
                    ));
                }
            }
            if let Node::Agent(agent) = node {
                crate::vault::bindings::validate_agent(agent, runtimes)?;
                if let Some(fan) = &agent.fan_out {
                    if fan.max_items == 0 || !(1..=16).contains(&fan.concurrency) {
                        return Err(invalid(
                            "fan_out requires positive max_items and concurrency 1..16",
                        ));
                    }
                    template::collection_reference(&fan.items)?;
                    template::fan_out_references(&agent.input.template)?;
                } else {
                    template::references(&agent.input.template)?;
                }
                if !runtimes.contains_key(&agent.runtime) {
                    return Err(invalid("unknown runtime"));
                }
                if (agent.output_contract.structured == Structured::JsonFinal)
                    != agent.output_contract.schema_ref.is_some()
                {
                    return Err(invalid("schema_ref required exactly for json_final"));
                }
                duration(&agent.limits.timeout)?;
                if agent.limits.retry.max_attempts == 0 {
                    return Err(invalid("max_attempts must be positive"));
                }
                for deny in &agent.workdir_policy.deny {
                    regex::Regex::new(deny)
                        .map_err(|_| invalid("invalid workdir deny expression"))?;
                }
            }
        }
        let mut edge_ids = BTreeSet::new();
        let mut incoming: BTreeMap<&str, Vec<&str>> =
            ids.iter().map(|id| (*id, Vec::new())).collect();
        let mut outgoing: BTreeMap<&str, Vec<&Edge>> =
            ids.iter().map(|id| (*id, Vec::new())).collect();
        for edge in &self.edges {
            if !identifier(&edge.id) || !edge_ids.insert(edge.id.as_str()) {
                return Err(invalid("duplicate or invalid edge id"));
            }
            if !ids.contains(edge.from.as_str())
                || !ids.contains(edge.to.as_str())
                || edge.to == "start"
                || edge.from == "end"
            {
                return Err(invalid("invalid edge endpoint"));
            }
            outgoing.get_mut(edge.from.as_str()).unwrap().push(edge);
            incoming.get_mut(edge.to.as_str()).unwrap().push(&edge.from);
            if let Some(condition) = &edge.when {
                if !matches!(nodes.get(edge.from.as_str()), Some(Node::Gate(_))) {
                    return Err(invalid("only gate edges may have conditions"));
                }
                Expression::parse(condition)?;
            }
        }
        for node in &self.nodes {
            if let Some(policy) = node.failure_policy() {
                if policy.actions().next().is_none() {
                    return Err(invalid("empty failure policy"));
                }
                for action in policy.actions() {
                    if let crate::failure::FailureAction::Route(id) = action {
                        let edge = self
                            .edges
                            .iter()
                            .find(|e| &e.id == id)
                            .ok_or_else(|| invalid("unknown failure route"))?;
                        if edge.from != node.id()
                            || edge.when.is_some()
                            || matches!(node, Node::Gate(g) if &g.default_edge == id || g.fallback_edge.as_ref() == Some(id))
                            || matches!(node, Node::Approval(a) if &a.approve_edge == id || &a.reject_edge == id)
                            || self
                                .loop_region
                                .as_ref()
                                .is_some_and(|r| r.contains(node.id()) && !r.contains(&edge.to))
                        {
                            return Err(invalid("invalid failure route ownership or boundary"));
                        }
                    }
                }
            }
        }
        if outgoing["start"].len() != 1 || incoming["end"].is_empty() {
            return Err(invalid("one entry and at least one end edge required"));
        }
        for node in &self.nodes {
            let edges = outgoing[node.id()]
                .iter()
                .filter(|e| !self.failure_edge(e))
                .copied()
                .collect::<Vec<_>>();
            match node {
                Node::Agent(_) | Node::Code(_)
                    if self.loop_region.as_ref().is_some_and(|r| {
                        r.body
                            .last()
                            .is_some_and(|id| id == &format!("nodes.{}", node.id()))
                    }) =>
                {
                    if edges.is_empty() || edges.len() > 2 || edges.iter().any(|e| e.when.is_some())
                    {
                        return Err(invalid(
                            "loop exit data node needs one or two unconditional exit edges",
                        ));
                    }
                }
                Node::Agent(_) | Node::Code(_) if edges.len() != 1 => {
                    return Err(invalid("data node needs one sequential edge"));
                }
                Node::Gate(g) => {
                    let defaults: Vec<_> = edges.iter().filter(|e| e.when.is_none()).collect();
                    if defaults.len() != 1 || defaults[0].id != g.default_edge {
                        return Err(invalid("gate needs exactly one unconditional default_edge"));
                    }
                    if let Some(fallback) = &g.fallback_edge
                        && !edges.iter().any(|e| &e.id == fallback)
                    {
                        return Err(invalid("fallback_edge must belong to its gate"));
                    }
                }
                Node::Approval(a)
                    if a.approve_edge == a.reject_edge
                        || edges.len() != 2
                        || edges.iter().any(|e| e.when.is_some())
                        || !edges.iter().any(|e| e.id == a.approve_edge)
                        || !edges.iter().any(|e| e.id == a.reject_edge) =>
                {
                    return Err(invalid("approval needs distinct approve/reject edges"));
                }
                _ => {}
            }
        }
        // Kahn order rejects all cycles, including unreachable components.
        let mut degree: BTreeMap<_, _> = incoming
            .iter()
            .map(|(id, preds)| (*id, preds.len()))
            .collect();
        let mut queue: VecDeque<_> = degree
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(id, _)| *id)
            .collect();
        let mut order = Vec::new();
        while let Some(id) = queue.pop_front() {
            order.push(id);
            for edge in &outgoing[id] {
                let d = degree.get_mut(edge.to.as_str()).unwrap();
                *d -= 1;
                if *d == 0 {
                    queue.push_back(edge.to.as_str());
                }
            }
        }
        if order.len() != ids.len() {
            return Err(invalid("implicit cycles are unsupported"));
        }
        let mut reachable = BTreeSet::from(["start"]);
        let mut dominators: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut ancestors: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for id in order {
            if id != "start" {
                if !incoming[id].iter().all(|p| reachable.contains(p)) {
                    return Err(invalid("unreachable node"));
                }
                if incoming[id].is_empty() {
                    return Err(invalid("unreachable node"));
                }
            }
            reachable.insert(id);
            let mut upstream = BTreeSet::new();
            for predecessor in &incoming[id] {
                upstream.insert(*predecessor);
                upstream.extend(ancestors[predecessor].iter().copied());
            }
            ancestors.insert(id, upstream);
            let mut dom = if let Some(first) = incoming[id].first() {
                dominators[first].clone()
            } else {
                BTreeSet::new()
            };
            for pred in incoming[id].iter().skip(1) {
                dom = dom.intersection(&dominators[pred]).copied().collect();
            }
            dom.insert(id);
            dominators.insert(id, dom);
        }
        let mut can_end = BTreeSet::from(["end"]);
        let mut queue = VecDeque::from(["end"]);
        while let Some(id) = queue.pop_front() {
            for p in &incoming[id] {
                if can_end.insert(*p) {
                    queue.push_back(*p);
                }
            }
        }
        if can_end != ids {
            return Err(invalid("all nodes must reach end"));
        }
        // Every route to end must contain an Agent producing the terminal envelope.
        let mut without_agent = BTreeSet::from(["start"]);
        let mut queue = VecDeque::from(["start"]);
        while let Some(id) = queue.pop_front() {
            for edge in &outgoing[id] {
                if matches!(
                    nodes.get(edge.to.as_str()),
                    Some(Node::Agent(_) | Node::Approval(_) | Node::Code(_))
                ) {
                    continue;
                }
                if edge.to == "end" && self.flow.outputs.is_none() {
                    return Err(invalid(
                        "every execution path needs an agent, code or approval",
                    ));
                }
                if without_agent.insert(edge.to.as_str()) {
                    queue.push_back(edge.to.as_str());
                }
            }
        }
        for node in &self.nodes {
            let refs = match node {
                Node::Agent(a) => {
                    let mut paths = if a.fan_out.is_some() {
                        template::fan_out_references(&a.input.template)?
                    } else {
                        template::references(&a.input.template)?
                    };
                    if let Some(fan) = &a.fan_out {
                        paths.push(&fan.items);
                    }
                    paths
                        .into_iter()
                        .filter(|p| p.starts_with("nodes."))
                        .map(template::output_ref)
                        .collect::<Result<Vec<_>>>()?
                }
                Node::Gate(g)
                    if g.input.source == "flow.input"
                        && self.loop_region.as_ref().is_some_and(|r| r.contains(&g.id)) =>
                {
                    vec![]
                }
                Node::Gate(g) => vec![template::output_ref(&g.input.source)?],
                Node::Code(c) => {
                    if c.input.source == "flow.input" {
                        vec![]
                    } else {
                        vec![template::output_ref(&c.input.source)?]
                    }
                }
                Node::Approval(a) => template::references(&a.input.template)?
                    .into_iter()
                    .filter(|p| p.starts_with("nodes."))
                    .map(template::output_ref)
                    .collect::<Result<Vec<_>>>()?,
            };
            for reference in refs {
                if self
                    .loop_region
                    .as_ref()
                    .is_some_and(|r| r.contains(node.id()) && !r.contains(&reference.node_id))
                {
                    return Err(invalid(
                        "loop body output references must stay in the current region",
                    ));
                }
                if reference.node_id == node.id()
                    || !(if matches!(node, Node::Code(_)) {
                        &ancestors[node.id()]
                    } else {
                        &dominators[node.id()]
                    })
                    .contains(reference.node_id.as_str())
                    || !matches!(
                        nodes.get(reference.node_id.as_str()),
                        Some(Node::Agent(_) | Node::Approval(_) | Node::Code(_))
                    )
                {
                    return Err(invalid(
                        "output reference must name an agent completed on every incoming path",
                    ));
                }
                if reference
                    .fields
                    .first()
                    .is_some_and(|f| !ENVELOPE_FIELDS.contains(&f.as_str()))
                {
                    return Err(invalid("unknown envelope field"));
                }
            }
        }
        crate::loop_region::validate(self)?;
        Ok(())
    }
}
const ENVELOPE_FIELDS: &[&str] = &[
    "envelope_version",
    "node_id",
    "attempt",
    "reattempted",
    "text",
    "stop_reason",
    "error_class",
    "structured",
    "structured_provenance",
    "artifacts",
    "usage",
    "events_ref",
    "started_at",
    "finished_at",
];

pub struct LoadedDefinition {
    pub definition: Definition,
    pub runtimes: BTreeMap<String, Runtime>,
    pub schemas: BTreeMap<String, CompiledSchema>,
    pub input_schema: Option<CompiledSchema>,
    pub def_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenDefinition {
    pub definition: Definition,
    pub runtimes: BTreeMap<String, Runtime>,
    pub schemas: BTreeMap<String, crate::schema::SchemaSnapshot>,
    pub input_schema: Option<crate::schema::SchemaSnapshot>,
    pub def_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_policy: Option<crate::permission::ExecutionPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_executor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_semantics: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_bindings: Option<crate::vault::bindings::BindingSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_executor: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::agent_process::plain_bindings::deserialize"
    )]
    pub plain_agent_custody: Option<crate::agent_process::plain_model::Descriptor>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::code::integration_worker::deserialize"
    )]
    pub integration_worker: Option<crate::code::integration_worker::IntegrationWorker>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_privacy: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::agent_process::macos_bindings::deserialize"
    )]
    pub agent_vm_profiles:
        Option<BTreeMap<String, crate::agent_process::macos_model::FrozenBinding>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeFile {
    runtimes: BTreeMap<String, Runtime>,
}
impl LoadedDefinition {
    fn validate_failure_defaults(&self) -> Result<()> {
        for node in &self.definition.nodes {
            if let Some(policy) = node.failure_policy() {
                let cap = match node {
                    Node::Code(c) => c.limits.output_bytes,
                    _ => crate::code::FRAME_BYTES,
                };
                policy.validate_defaults(self.schemas.get(node.id()), cap)?;
            }
        }
        Ok(())
    }
    pub fn freeze(&self) -> FrozenDefinition {
        FrozenDefinition {
            definition: self.definition.clone(),
            runtimes: self.runtimes.clone(),
            schemas: self
                .schemas
                .iter()
                .map(|(id, s)| (id.clone(), s.snapshot.clone()))
                .collect(),
            input_schema: self.input_schema.as_ref().map(|s| s.snapshot.clone()),
            def_version: self.def_version.clone(),
            execution_policy: None,
            agent_vm_profiles: None,
            plain_agent_custody: None,
            integration_worker: None,
            secret_bindings: None,
            agent_executor: self
                .definition
                .nodes
                .iter()
                .any(|node| matches!(node, Node::Agent(agent) if !agent.secrets.is_empty()))
                .then(|| crate::agent_process::current_protocol().into()),
            event_privacy: self
                .definition
                .nodes
                .iter()
                .any(|node| matches!(node,Node::Agent(agent) if !agent.secrets.is_empty()))
                .then(|| crate::agent_process::privacy::FORMAT.into()),
            engine_semantics: Some(crate::outputs::SEMANTICS.into()),
            code_executor: self
                .definition
                .nodes
                .iter()
                .any(|n| matches!(n, Node::Code(_)))
                .then(|| crate::code::EXECUTOR_VERSION.into()),
        }
    }
    pub fn from_frozen(frozen: FrozenDefinition) -> Result<Self> {
        Self::from_frozen_mode(frozen, false)
    }
    pub(crate) fn from_frozen_audit(frozen: FrozenDefinition) -> Result<Self> {
        Self::from_frozen_mode(frozen, true)
    }
    fn from_frozen_mode(frozen: FrozenDefinition, audit: bool) -> Result<Self> {
        crate::agent_process::plain_bindings::validate_shape(&frozen)?;
        crate::code::integration_worker::IntegrationWorker::validate_frozen(&frozen)?;
        crate::agent_process::journal::validate_frozen(&frozen)?;
        crate::agent_process::macos_bindings::validate_shape(&frozen)?;
        crate::agent_process::privacy::validate_frozen(&frozen)?;
        crate::vault::bindings::validate_shape(&frozen)?;
        let executor = frozen.code_executor.clone();
        if frozen
            .engine_semantics
            .as_deref()
            .is_some_and(|s| s != crate::outputs::SEMANTICS)
            || (frozen.engine_semantics.is_none()
                && (frozen.definition.flow.outputs.is_some()
                    || frozen
                        .definition
                        .nodes
                        .iter()
                        .any(|n| n.failure_policy().is_some())))
        {
            return Err(crate::code::CodeError::IncompatibleExecutor.into());
        }
        frozen.definition.validate(&frozen.runtimes)?;
        let has_code = frozen
            .definition
            .nodes
            .iter()
            .any(|n| matches!(n, Node::Code(_)));
        if has_code != frozen.code_executor.is_some()
            || frozen.code_executor.as_deref().is_some_and(|v| {
                if audit {
                    !crate::code::known_executor(v)
                } else {
                    v != crate::code::EXECUTOR_VERSION
                }
            })
        {
            return Err(crate::code::CodeError::IncompatibleExecutor.into());
        }
        let schemas = frozen
            .schemas
            .into_iter()
            .map(|(id, s)| Ok((id, CompiledSchema::from_snapshot(s)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        for node in &frozen.definition.nodes {
            if let Node::Code(c) = node
                && c.output_contract.schema_ref.is_some() != schemas.contains_key(&c.id)
            {
                return Err(Error::Corrupt);
            }
            if let Node::Agent(a) = node
                && (a.output_contract.structured == Structured::JsonFinal)
                    != schemas.contains_key(&a.id)
            {
                return Err(Error::Corrupt);
            }
        }
        if frozen.definition.flow.output_schema.is_some() != schemas.contains_key("@flow_outputs") {
            return Err(Error::Corrupt);
        }
        let input_schema = frozen
            .input_schema
            .map(CompiledSchema::from_snapshot)
            .transpose()?;
        if frozen.definition.flow.input_schema.as_ref()
            != input_schema.as_ref().map(|s| &s.snapshot.root)
        {
            return Err(Error::Corrupt);
        }
        let result = Self {
            definition: frozen.definition,
            runtimes: frozen.runtimes,
            schemas,
            input_schema,
            def_version: frozen.def_version,
        };
        result.validate_failure_defaults()?;
        if result.content_version(executor.as_deref().unwrap_or(crate::code::EXECUTOR_VERSION))?
            != result.def_version
        {
            return Err(Error::Corrupt);
        }
        Ok(result)
    }
    fn content_version(&self, executor: &str) -> Result<String> {
        let snapshots: BTreeMap<_, _> = self
            .schemas
            .iter()
            .map(|(id, s)| Ok((id, s.snapshot.content()?)))
            .collect::<Result<_>>()?;
        let input = self
            .input_schema
            .as_ref()
            .map(|s| s.snapshot.content())
            .transpose()?;
        let bytes = if self
            .definition
            .nodes
            .iter()
            .any(|n| matches!(n, Node::Code(_)))
        {
            crate::event::canonical_encode(&(
                &self.definition,
                &self.runtimes,
                snapshots,
                input,
                executor,
            ))?
        } else {
            crate::event::canonical_encode(&(&self.definition, &self.runtimes, snapshots, input))?
        };
        Ok(format!("{:x}", Sha256::digest(bytes.as_bytes())))
    }
    pub fn load(path: &Path) -> Result<Self> {
        let path = path.canonicalize().map_err(|_| Error::Configuration)?;
        let base = path.parent().ok_or(Error::Configuration)?;
        let yaml = std::fs::read_to_string(&path).map_err(|_| Error::Configuration)?;
        let definition = parse(&yaml)?;
        let runtimes = match (&definition.runtimes, &definition.runtimes_file) {
            (Some(r), None) => r.clone(),
            (None, Some(file)) => {
                let bytes = std::fs::read(base.join(file)).map_err(|_| Error::Configuration)?;
                let config: RuntimeFile = serde_yaml::from_slice(&bytes)
                    .map_err(|_| invalid("invalid runtime registry"))?;
                config.runtimes
            }
            _ => return Err(invalid("exactly one runtime registry is required")),
        };
        definition.validate(&runtimes)?;
        let mut schemas = BTreeMap::new();
        for node in &definition.nodes {
            if let Node::Code(c) = node
                && let Some(file) = &c.output_contract.schema_ref
            {
                schemas.insert(c.id.clone(), CompiledSchema::load(&base.join(file))?);
            }
            if let Node::Agent(a) = node
                && let Some(file) = &a.output_contract.schema_ref
            {
                schemas.insert(a.id.clone(), CompiledSchema::load(&base.join(file))?);
            }
        }
        if let Some(schema) = &definition.flow.output_schema {
            schemas.insert(
                "@flow_outputs".into(),
                CompiledSchema::inline(schema.clone(), base)?,
            );
        }
        let input_schema = definition
            .flow
            .input_schema
            .clone()
            .map(|s| CompiledSchema::inline(s, base))
            .transpose()?;
        for node in &definition.nodes {
            if let Some(policy) = node.failure_policy() {
                let cap = match node {
                    Node::Code(c) => c.limits.output_bytes,
                    _ => crate::code::FRAME_BYTES,
                };
                policy.validate_defaults(schemas.get(node.id()), cap)?;
            }
        }
        let snapshots: BTreeMap<_, _> = schemas
            .iter()
            .map(|(id, s)| Ok((id, s.snapshot.content()?)))
            .collect::<Result<_>>()?;
        let input_snapshot = input_schema
            .as_ref()
            .map(|s| s.snapshot.content())
            .transpose()?;
        let frozen = if definition.nodes.iter().any(|n| matches!(n, Node::Code(_))) {
            crate::event::canonical_encode(&(
                &definition,
                &runtimes,
                snapshots,
                input_snapshot,
                crate::code::EXECUTOR_VERSION,
            ))?
        } else {
            crate::event::canonical_encode(&(&definition, &runtimes, snapshots, input_snapshot))?
        };
        let def_version = format!("{:x}", Sha256::digest(frozen.as_bytes()));
        Ok(Self {
            definition,
            runtimes,
            schemas,
            input_schema,
            def_version,
        })
    }
    pub(crate) fn fan_out_child(&self, agent: &AgentNode) -> Result<Self> {
        let mut child = agent.clone();
        child.fan_out = None;
        child.on_failure = None;
        child.limits.retry.max_attempts = 1;
        child.input.template = "{{flow.input.prompt}}".into();
        let mut definition = self.definition.clone();
        definition.flow.input_schema = None;
        definition.flow.outputs = None;
        definition.flow.output_schema = None;
        definition.loop_region = None;
        definition.nodes = vec![Node::Agent(child)];
        definition.edges = serde_json::from_value(serde_json::json!([
            {"id":"fan_entry","from":"start","to":agent.id},
            {"id":"fan_exit","from":agent.id,"to":"end"}
        ]))
        .map_err(|_| Error::Corrupt)?;
        let mut loaded = Self {
            definition,
            runtimes: self.runtimes.clone(),
            schemas: self
                .schemas
                .iter()
                .filter(|(id, _)| *id == &agent.id)
                .map(|(id, s)| (id.clone(), s.clone()))
                .collect(),
            input_schema: None,
            def_version: String::new(),
        };
        loaded.definition.validate(&loaded.runtimes)?;
        loaded.def_version = loaded.content_version(crate::code::EXECUTOR_VERSION)?;
        Ok(loaded)
    }
    pub fn validate_input(&self, input: &Value) -> Result<()> {
        if self
            .input_schema
            .as_ref()
            .is_some_and(|s| !s.is_valid(input))
        {
            return Err(Error::InputSchema);
        }
        Ok(())
    }

    /// Deterministic input snapshot for the subsequent execution stage.
    pub fn prepare_input(&self, agent: &AgentNode, ctx: &template::Context<'_>) -> Result<String> {
        let mut input = template::render(&agent.input.template, ctx)?;
        if agent.output_contract.structured == Structured::JsonFinal {
            let schema = self.schemas.get(&agent.id).ok_or(Error::Schema)?;
            input.push_str("\n<!-- acpflow-output-contract:v1:json_final -->\n[acpflow 输出约定 v1]\n任务完成后，在最后一轮回复中输出一个 JSON 代码块，严格符合以下 JSON Schema；不要输出 Schema 本身。信息不足时用 schema 允许的需要补充信息取值。\n");
            input.push_str("JSON Schema:\n");
            input.push_str(&schema.snapshot.root.to_string());
            if !schema.snapshot.resources.is_empty() {
                input.push_str(
                    "\n本地引用资源（标识相对主 schema；仅用于理解 $ref，不需要读取文件）：\n",
                );
                input.push_str(&schema.snapshot.content()?["resources"].to_string());
            }
        }
        Ok(input)
    }

    pub fn route(
        &self,
        gate: &GateNode,
        completed: &BTreeMap<String, Envelope>,
    ) -> Result<RouteDecision> {
        self.route_scoped(gate, completed, None)
    }
    pub(crate) fn route_scoped(
        &self,
        gate: &GateNode,
        completed: &BTreeMap<String, Envelope>,
        input: Option<&Value>,
    ) -> Result<RouteDecision> {
        let (source, extraction_failed) = if gate.input.source == "flow.input" {
            (input.cloned().ok_or(Error::MissingOutput)?, false)
        } else {
            let source_ref = template::output_ref(&gate.input.source)?;
            let upstream = completed
                .get(&source_ref.node_id)
                .ok_or(Error::MissingOutput)?;
            let requested=self.definition.nodes.iter().any(|n|matches!(n,Node::Agent(a) if a.id==source_ref.node_id && a.output_contract.structured==Structured::JsonFinal));
            let envelope = upstream.as_value()?;
            (
                template::lookup(&envelope, &source_ref.fields)
                    .cloned()
                    .unwrap_or(Value::Null),
                upstream.error_class.is_none()
                    && upstream.extraction_status(requested) == ExtractionStatus::Failed,
            )
        };
        if extraction_failed {
            let edge = gate.fallback_edge.clone().ok_or(Error::MissingFallback)?;
            return Ok(RouteDecision {
                edge,
                source_snapshot: source,
                evaluations: Vec::new(),
                fallback: true,
            });
        }
        let mut evaluations = Vec::new();
        for edge in self
            .definition
            .edges
            .iter()
            .filter(|e| e.from == gate.id && !self.definition.failure_edge(e))
        {
            if let Some(condition) = &edge.when {
                let matched = Expression::parse(condition)?.matches(&source);
                evaluations.push(ConditionResult {
                    expression: condition.clone(),
                    matched,
                });
                if matched {
                    return Ok(RouteDecision {
                        edge: edge.id.clone(),
                        source_snapshot: source,
                        evaluations,
                        fallback: false,
                    });
                }
            }
        }
        Ok(RouteDecision {
            edge: gate.default_edge.clone(),
            source_snapshot: source,
            evaluations,
            fallback: false,
        })
    }
}
#[derive(Debug, Serialize)]
pub struct RouteDecision {
    pub edge: String,
    pub source_snapshot: Value,
    pub evaluations: Vec<ConditionResult>,
    pub fallback: bool,
}
#[derive(Debug, Serialize)]
pub struct ConditionResult {
    pub expression: String,
    pub matched: bool,
}
