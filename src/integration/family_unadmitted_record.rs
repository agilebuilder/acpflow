//! Closed historical data for original, never-admitted Linux family cleanup.
//! Parsing or matching these references grants no live cleanup/driver authority.
use crate::{
    Error, Result,
    code::integration_worker::{IntegrationWorker, LINUX_FAMILY_MODE},
    event::{self, Event},
};
use serde::{Deserialize, Serialize};

pub(crate) const KIND: &str = "IntegrationDriverUnadmittedFamily";
const DOMAIN: &str = "linux-family-unadmitted/v1";

pub(crate) const CONTROL_KEYS: &[&str] = &[
    "version",
    "domain",
    "origin_id",
    "installation_id",
    "operation_id",
    "flow_id",
    "workflow_id",
    "revision",
    "principal_id",
    "session_id",
    "controller_epoch",
    "admission_event_id",
    "admission_seq",
    "admission_hash",
    "q_event_id",
    "q_seq",
    "q_hash",
    "worker_binding_sha256",
];

/// Typed machine-field privacy exemption only. This grants no write scope.
pub(crate) fn validate_new_event(new: &event::NewEvent) -> Result<()> {
    let record = Record::parse(&event::encode(&new.payload)?)?;
    if new.kind != KIND
        || new.node_instance_id.is_some()
        || new.flow_instance_id != record.flow_id
        || new.event_id != format!("{}:unadmitted-family:1", record.flow_id)
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub version: u8,
    pub domain: String,
    pub origin_id: String,
    pub installation_id: String,
    pub operation_id: String,
    pub flow_id: String,
    pub workflow_id: String,
    pub revision: String,
    pub principal_id: String,
    pub session_id: String,
    pub controller_epoch: u64,
    pub admission_event_id: String,
    pub admission_seq: i64,
    pub admission_hash: String,
    pub q_event_id: String,
    pub q_seq: i64,
    pub q_hash: String,
    pub worker_binding_sha256: String,
}

/// Authenticated snapshot DATA supplied by the later relational reader, not a
/// capability. This cannot issue Q/D, prove native closure or authorize attach.
pub(super) struct Binding<'a> {
    pub installation: &'a str,
    pub operation: &'a str,
    pub flow: &'a str,
    pub workflow: &'a str,
    pub revision: &'a str,
    pub principal: &'a str,
    pub session: &'a str,
    pub worker: &'a IntegrationWorker,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bound {
    version: u8,
    operation_id: String,
    revision: String,
    principal_id: String,
    session_id: String,
}

// This new origin is admission-only/nonterminal. The existing joined-driver
// terminal/audit-only payload and its reader remain entirely unchanged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stopped {
    version: u8,
    operation_id: String,
    controller_epoch: u64,
    reason: String,
}

fn decode<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T> {
    // Decode original SQL bytes: Value would silently erase duplicate keys.
    serde_json::from_str(raw).map_err(|_| Error::Corrupt)
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Record {
    pub(super) fn parse(raw: &str) -> Result<Self> {
        let record: Self = decode(raw)?;
        record.check_shape()?;
        Ok(record)
    }

    fn check_shape(&self) -> Result<()> {
        if self.version != 1
            || self.domain != DOMAIN
            || self.controller_epoch != 1
            || self.admission_seq <= 0
            || self.q_seq <= self.admission_seq
            || !digest(&self.origin_id)
            || !digest(&self.admission_hash)
            || !digest(&self.q_hash)
            || !digest(&self.worker_binding_sha256)
            || [
                &self.installation_id,
                &self.operation_id,
                &self.flow_id,
                &self.workflow_id,
                &self.revision,
                &self.principal_id,
                &self.session_id,
                &self.admission_event_id,
                &self.q_event_id,
            ]
            .iter()
            .any(|value| value.is_empty())
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    /// Match exact original event references. The caller must ALSO authenticate
    /// the chain, root-only admission prefix, immutable projection, zero duties
    /// and secret pins in one snapshot before issuing any HISTORY-ONLY result.
    /// Success here alone is deliberately only a data comparison.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn match_references(
        &self,
        binding: &Binding<'_>,
        admission: &Event,
        admission_raw: &str,
        q: &Event,
        q_raw: &str,
        marker: &Event,
        detached: &Event,
        detached_raw: &str,
    ) -> Result<()> {
        self.check_shape()?;
        binding.worker.validate()?;
        if binding.worker.mode != LINUX_FAMILY_MODE
            || self.installation_id != binding.installation
            || self.operation_id != binding.operation
            || self.flow_id != binding.flow
            || self.workflow_id != binding.workflow
            || self.revision != binding.revision
            || self.principal_id != binding.principal
            || self.session_id != binding.session
            || self.worker_binding_sha256
                != event::digest(
                    event::canonical_encode(&("linux-family-worker-binding/v1", binding.worker))?
                        .as_bytes(),
                )
            || [admission, q, marker, detached].iter().any(|event| {
                event.flow_instance_id != binding.flow
                    || event.node_instance_id.is_some()
                    || !digest(&event.hash)
                    || !digest(&event.prev_hash)
            })
            || admission.kind != "IntegrationOperationBound"
            || admission.event_id != format!("{}:integration-bound", binding.flow)
            || self.admission_event_id != admission.event_id
            || self.admission_seq != admission.seq
            || self.admission_hash != admission.hash
            || q.kind != "IntegrationDriverQuiescing"
            || q.event_id != format!("{}:controller-quiescing:1", binding.flow)
            || self.q_event_id != q.event_id
            || self.q_seq != q.seq
            || self.q_hash != q.hash
            || marker.kind != KIND
            || marker.event_id != format!("{}:unadmitted-family:1", binding.flow)
            || marker.payload != serde_json::to_value(self).map_err(|_| Error::Corrupt)?
            || detached.kind != "IntegrationDriverDetached"
            || detached.event_id != format!("{}:controller-closed:1", binding.flow)
            || admission.seq >= q.seq
            || q.seq >= marker.seq
            || marker.seq.checked_add(1) != Some(detached.seq)
            // prev_hash links the GLOBAL event log. Other operations may write
            // after Q; the later relational reader must prove that Q remains
            // the previous ROOT event. Only globally adjacent Q/marker events
            // can compare their hashes directly here.
            || (q.seq.checked_add(1) == Some(marker.seq) && marker.prev_hash != q.hash)
            || detached.prev_hash != marker.hash
        {
            return Err(Error::Corrupt);
        }
        let bound: Bound = decode(admission_raw)?;
        if bound.version != 1
            || bound.operation_id != binding.operation
            || bound.revision != binding.revision
            || bound.principal_id != binding.principal
            || bound.session_id != binding.session
            || serde_json::from_str::<serde_json::Value>(admission_raw)
                .map_err(|_| Error::Corrupt)?
                != admission.payload
        {
            return Err(Error::Corrupt);
        }
        for (event, raw) in [(q, q_raw), (detached, detached_raw)] {
            let stopped: Stopped = decode(raw)?;
            if stopped.version != 1
                || stopped.operation_id != binding.operation
                || stopped.controller_epoch != 1
                || stopped.reason != "detach_driver"
                || serde_json::from_str::<serde_json::Value>(raw).map_err(|_| Error::Corrupt)?
                    != event.payload
            {
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/support/m3_linux_family_unadmitted_record_independent.rs"]
mod independent;
