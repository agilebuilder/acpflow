//! Authenticated workflow-approval views and the single durable decision path.
//! A decision records a fact; it never drives, attaches or unlocks anything.
use super::{
    control::Control,
    facade::{Bundle, Caller, Integration, OperationView, read_view},
    request::{Command, Decision, Request},
};
use crate::{
    Error, Result,
    approval::{DecisionBinding, HumanRequest},
    event,
    state::{FlowStatus, NodeStatus},
    store::Store,
};
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalView {
    pub v: u8,
    pub operation_id: String,
    pub controller_epoch: u64,
    pub request_id: String,
    pub node_id: String,
    pub attempt: u32,
    pub generation: u32,
    pub kind: &'static str,
    pub status: String,
    pub content_notice: &'static str,
    pub authorization_scope: Value,
    pub details: Value,
}
/// Immutable facts of the original accepted decision. Comments/hashes omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionReceipt {
    pub v: u8,
    pub operation_id: String,
    pub request_id: String,
    pub node_id: String,
    pub attempt: u32,
    pub generation: u32,
    pub kind: &'static str,
    pub decision: Decision,
    pub decided_at: String,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionResult {
    pub receipt: DecisionReceipt,
    pub operation: OperationView,
    pub continuation_required: bool,
}

impl Integration {
    /// A consistent public operation and pending-request projection. No replay
    /// or controller acquisition occurs while reading it.
    pub fn approval_snapshot(&self, caller: &Caller, operation: &str) -> Result<Value> {
        self.store.consistent_read(|_| {
            let mut value = serde_json::to_value(self.snapshot(caller, operation)?)
                .map_err(|_| Error::Corrupt)?;
            let pending = self.interactions(caller, operation)?;
            value["approvals"] = serde_json::to_value(
                pending
                    .iter()
                    .filter(|p| p.kind == "approval")
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| Error::Corrupt)?;
            let view = authorized(&self.store, caller, operation)?;
            let profile =
                Bundle::read(&self.store.connection, &view.workflow, &view.revision)?.profile;
            if matches!(profile.as_str(), "permission_v1" | "interactive_v1") {
                value["permissions"] = serde_json::to_value(
                    pending
                        .iter()
                        .filter(|p| p.kind == "permission")
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| Error::Corrupt)?;
                let flow = self.store.flow(&view.flow_id)?;
                let decided = flow
                    .current_node_ids
                    .first()
                    .map(|node| self.store.node_request(node))
                    .transpose()?
                    .flatten()
                    .is_some_and(|p| p.status == "decided");
                let mut answered = decided;
                if profile == "interactive_v1" {
                    let questions = self.questions(caller, operation)?;
                    answered |= questions.iter().any(|q| q.status == "answered");
                    value["questions"] =
                        serde_json::to_value(questions).map_err(|_| Error::Corrupt)?;
                }
                let continuation = view.status == FlowStatus::Running && answered;
                #[cfg(windows)]
                let continuation =
                    match super::family_question::read(&self.store.connection, &view.flow_id)? {
                        Some(wait) => wait.answered,
                        None => continuation,
                    };
                value["continuationRequired"] = Value::Bool(continuation);
            }
            Ok(value)
        })
    }
    /// Read only. Another authenticated session of the same principal can
    /// observe a pending request but acquires no controller or decision grant.
    pub fn approvals(&self, caller: &Caller, operation: &str) -> Result<Vec<ApprovalView>> {
        Ok(self
            .interactions(caller, operation)?
            .into_iter()
            .filter(|p| p.kind == "approval")
            .collect())
    }
    /// Authenticated business and tool interactions; no controller acquisition.
    pub fn interactions(&self, caller: &Caller, operation: &str) -> Result<Vec<ApprovalView>> {
        self.store.consistent_read(|store| {
            crate::recovery::scan(store)?;
            let view = authorized(store, caller, operation)?;
            let pending = store.pending_approvals(Some(&view.flow_id))?;
            pending
                .into_iter()
                .map(|summary| {
                    let request = store
                        .human_request(&summary.request_id)?
                        .ok_or(Error::Corrupt)?;
                    validate_request(store, &view, &request, request.generation)?;
                    let details = store.approval_details(&request.request_id)?;
                    Ok(ApprovalView {
                        v: 1,
                        operation_id: operation.into(),
                        controller_epoch: view.controller_epoch,
                        kind: interaction_kind(&request)?,
                        request_id: request.request_id,
                        node_id: request.node_instance_id,
                        attempt: request.attempt,
                        generation: request.generation,
                        status: request.status,
                        content_notice: "untrusted_business_content",
                        authorization_scope: details["authorization_scope"].clone(),
                        details: details["details"].clone(),
                    })
                })
                .collect()
        })
    }
}
pub(crate) fn authorized(store: &Store, caller: &Caller, operation: &str) -> Result<OperationView> {
    caller.check(&store.connection, None)?;
    let view = read_view(&store.connection, caller, operation)?;
    caller.check(&store.connection, Some((&view.workflow, &view.revision)))?;
    if !matches!(
        Bundle::read(&store.connection, &view.workflow, &view.revision)?
            .profile
            .as_str(),
        "approval_v1" | "permission_v1" | "interactive_v1"
    ) {
        return Err(Error::PermissionDenied);
    }
    Ok(view)
}
fn validate_request(
    store: &Store,
    view: &OperationView,
    request: &HumanRequest,
    generation: u32,
) -> Result<()> {
    let node = store.node(&request.node_instance_id)?;
    if node.flow_instance_id != view.flow_id
        || !matches!(request.kind.as_str(), "approval" | "permission")
        || (request.kind == "permission"
            && !matches!(
                Bundle::read(&store.connection, &view.workflow, &view.revision)?
                    .profile
                    .as_str(),
                "permission_v1" | "interactive_v1"
            ))
    {
        return Err(Error::PermissionDenied);
    }
    if generation != request.generation || node.attempt != request.attempt {
        return Err(Error::Conflict);
    }
    Ok(())
}
fn result(store: &Store, caller: &Caller, command: &Request) -> Result<Option<DecisionResult>> {
    let Command::Decide {
        operation_id: operation,
        controller_epoch: epoch,
        request_id: id,
        generation,
        decision,
        comment,
        ..
    } = command.command()
    else {
        return Err(Error::Transition);
    };
    let comment = comment.as_deref().unwrap_or("");
    store.consistent_read(|store| {
        crate::recovery::scan(store)?;
        let view = authorized(store, caller, operation)?;
        if view.controller_epoch != *epoch {
            return Err(Error::Conflict);
        }
        let request = store.human_request(id)?.ok_or(Error::PermissionDenied)?;
        validate_request(store, &view, &request, *generation)?;
        let Some(hash) = &request.decision_hash else {
            return Ok(None);
        };
        let approved = *decision == Decision::Approve;
        let expected = event::digest(event::canonical_encode(&(approved, comment))?.as_bytes());
        if hash != &expected || request.approved != Some(approved) {
            return Err(Error::Conflict);
        }
        let node = store.node(&request.node_instance_id)?;
        let continuation_required = view.status == FlowStatus::Running
            && node.status == NodeStatus::Running
            && request.status == "decided";
        let receipt = DecisionReceipt {
            v: 1,
            operation_id: operation.into(),
            request_id: id.into(),
            kind: interaction_kind(&request)?,
            node_id: request.node_instance_id,
            attempt: request.attempt,
            generation: *generation,
            decision: *decision,
            decided_at: request.decided_at.ok_or(Error::Corrupt)?,
        };
        Ok(Some(DecisionResult {
            receipt,
            operation: view,
            continuation_required,
        }))
    })
}
impl Control {
    /// Only this sealed controller's original caller session may decide. An
    /// identical already committed receipt is a read, not revived authority.
    pub fn decide(&self, caller: &Caller, request: &Request) -> Result<DecisionResult> {
        let Command::Decide {
            operation_id,
            controller_epoch,
            request_id,
            generation,
            decision,
            comment,
            ..
        } = request.command()
        else {
            return Err(Error::Transition);
        };
        let a = &self.authority;
        if operation_id != &a.operation
            || caller.installation != a.installation
            || caller.principal != a.principal
            || caller.session != a.session
        {
            return Err(Error::PermissionDenied);
        }
        if *controller_epoch != a.epoch {
            return Err(Error::Conflict);
        }
        let comment = comment.as_deref().unwrap_or("");
        let mut store = self.store()?;
        if let Some(receipt) = result(&store, caller, request)? {
            return Ok(receipt);
        }
        // Either driver must first yield its human wait. Otherwise a
        // decision could turn WaitingHuman back into Running before the M2
        // drive loop observes it, causing implicit continuation. Serialize the
        // new decision with Engine registration; historical receipts stay reads.
        let binding = self.engine.lock().map_err(|_| Error::Storage)?;
        if binding.phase != super::control::DrivePhase::Paused {
            return Err(Error::Busy);
        }
        let current = store
            .human_request(request_id)?
            .ok_or(Error::PermissionDenied)?;
        store.decide_bound(
            &current.node_instance_id,
            request_id,
            *decision == Decision::Approve,
            comment,
            DecisionBinding {
                flow: &a.flow,
                kind: interaction_kind(&current)?,
                generation: *generation,
            },
        )?;
        result(&store, caller, request)?.ok_or(Error::Corrupt)
    }
}

fn interaction_kind(request: &HumanRequest) -> Result<&'static str> {
    match request.kind.as_str() {
        "approval" => Ok("approval"),
        "permission" => Ok("permission"),
        _ => Err(Error::PermissionDenied),
    }
}
