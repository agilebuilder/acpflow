//! Host-independent permission policy. M2 ships only the deterministic mock host.
use crate::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PermissionPolicy {
    Auto,
    #[default]
    Human,
    Host,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostDecision {
    Approve,
    Reject,
    #[default]
    Pending,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionPolicy {
    pub permission_policy: PermissionPolicy,
    #[serde(default)]
    pub simulated_host: HostDecision,
}
#[derive(Debug, Serialize)]
pub struct HostRequest {
    pub version: u32,
    pub request_id: String,
    pub flow_instance_id: String,
    pub node_instance_id: String,
    pub runtime_fingerprint: String,
    pub operation: String,
    pub paths: Vec<String>,
    pub option_kinds: Vec<String>,
}
#[derive(Debug, Serialize)]
pub struct HostReply {
    pub request_id: String,
    pub decision: HostDecision,
}
pub type HostFuture = Pin<Box<dyn Future<Output = Result<HostReply>> + Send>>;
pub trait PermissionHost: Send + Sync {
    fn request(&self, request: HostRequest) -> HostFuture;
}
pub struct MockHost(pub HostDecision);
impl PermissionHost for MockHost {
    fn request(&self, request: HostRequest) -> HostFuture {
        let decision = self.0;
        Box::pin(async move {
            Ok(HostReply {
                request_id: request.request_id,
                decision,
            })
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionAction {
    Allow,
    Deny,
    Suspend,
}
pub type PermissionHandler = Arc<dyn Fn(&Value) -> Result<PermissionAction> + Send + Sync>;
