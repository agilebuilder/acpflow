//! Independent no-Agent acquired-controller continuation acceptance.
//! Real Approval Engine transitions only; no native/helper/Code/model/network,
//! sleeping, fabricated control event or direct positive projection mutation.
use super::*;

fn continue_request(operation: &str, epoch: u64) -> Request {
    request(json!({"v":1,"action":"continue","operationId":operation,"controllerEpoch":epoch}))
}
fn pending_decision(api: &Integration, caller: &Caller, operation: &str, epoch: u64) -> Request {
    let pending = api.approvals(caller, operation).unwrap();
    assert_eq!(pending.len(), 1);
    let offered = &pending[0];
    assert_eq!(offered.status, "pending");
    request(
        json!({"v":1,"action":"decide","operationId":operation,"controllerEpoch":epoch,
        "requestId":offered.request_id,"generation":offered.generation,"decision":"approve"}),
    )
}
fn signature(api: &Integration, flow: &str) -> Vec<String> {
    api.store
        .events(Some(flow))
        .unwrap()
        .iter()
        .map(|event| event.hash.clone())
        .collect()
}
fn count(api: &Integration, flow: &str, kind: &str) -> usize {
    api.store
        .events(Some(flow))
        .unwrap()
        .iter()
        .filter(|e| e.kind == kind)
        .count()
}
fn successful_once(api: &Integration, flow: &str, epoch: u64) {
    assert_eq!(api.store.flow(flow).unwrap().status, FlowStatus::Succeeded);
    assert_eq!(
        api.store.flow_output(flow).unwrap().unwrap().structured["approved"],
        true
    );
    assert_eq!(count(api, flow, "HumanRequested"), 1);
    assert_eq!(count(api, flow, "HumanInput"), 1);
    assert_eq!(count(api, flow, "NodeComplete"), 1);
    assert_eq!(count(api, flow, "FlowOutputsEvaluated"), 1);
    assert_eq!(count(api, flow, "prompt_dispatch"), 0);
    let events = api.store.events(Some(flow)).unwrap();
    let closed = events
        .iter()
        .filter(|e| e.kind == "IntegrationDriverDetached" && e.payload["controller_epoch"] == epoch)
        .collect::<Vec<_>>();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].payload["reason"], "terminal_shutdown");
    assert_eq!(closed[0].payload["_engine_audit_only"], true);
    api.store
        .consistent_read(|store| {
            store.verify_chain()?;
            crate::recovery::scan(store)?;
            Ok(())
        })
        .unwrap();
}
fn acquire(lab: &mut Lab, caller: &Caller) -> Controller {
    let command = attach(lab, 1);
    lab.api
        .begin_detached_acquisition(caller, &command)
        .unwrap()
        .confirm(caller)
        .unwrap()
}

#[test]
fn independent_acquired_continue_current_decision_requires_explicit_resume_once() {
    runtime().block_on(async {
        let mut lab = fixture();
        let old_engine = detached(&mut lab).await;
        let operation = lab.controller.operation_id().to_owned();
        let flow = lab.controller.flow_id().to_owned();
        let fresh = lab.api.authenticate(&lab.owner, &lab.credential).unwrap();
        let acquired = acquire(&mut lab, &fresh);
        assert_eq!(acquired.epoch(), 2);
        let before = logical_database_digest(&lab.api.store);
        let mut live = acquired
            .into_live(&fresh, Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(before, logical_database_digest(&lab.api.store));
        assert!(
            live.drive_initial().await.is_err(),
            "an acquired controller cannot use epoch1's automatic initial-drive entry"
        );
        assert_eq!(before, logical_database_digest(&lab.api.store));

        let command = pending_decision(&lab.api, &fresh, &operation, 2);
        let old_command = pending_decision(&lab.api, &fresh, &operation, 1);
        assert!(
            lab.controller
                .control()
                .decide(&lab.creator, &old_command)
                .is_err()
        );
        assert!(live.control().decide(&lab.creator, &command).is_err());
        assert!(live.control().decide(&fresh, &old_command).is_err());
        assert_eq!(before, logical_database_digest(&lab.api.store));
        let receipt = live.control().decide(&fresh, &command).unwrap();
        assert!(receipt.continuation_required);
        assert_eq!(count(&lab.api, &flow, "HumanInput"), 1);
        assert_eq!(count(&lab.api, &flow, "NodeComplete"), 0);
        assert_eq!(count(&lab.api, &flow, "FlowOutputsEvaluated"), 0);
        assert!(lab.api.store.flow_output(&flow).unwrap().is_none());
        let decided = signature(&lab.api, &flow);
        assert!(
            live.continue_operation(&lab.creator, &continue_request(&operation, 2))
                .await
                .is_err()
        );
        assert!(
            live.continue_operation(&fresh, &continue_request(&operation, 1))
                .await
                .is_err()
        );
        assert_eq!(decided, signature(&lab.api, &flow));
        let output = live
            .continue_operation(&fresh, &continue_request(&operation, 2))
            .await
            .unwrap();
        assert_eq!(output.status, FlowStatus::Succeeded);
        assert!(output.output.is_some());
        successful_once(&lab.api, &flow, 2);
        let final_events = signature(&lab.api, &flow);
        assert_eq!(
            live.continue_operation(&fresh, &continue_request(&operation, 2))
                .await
                .unwrap()
                .status,
            FlowStatus::Succeeded
        );
        assert_eq!(final_events, signature(&lab.api, &flow));
        assert_eq!(count(&lab.api, &flow, "IntegrationDriverAttached"), 1);
        held(&lab, false);
        drop(old_engine);
    });
}

// Compare the entire synthetic human record without printing its body/hash on
// an assertion failure. This is state preservation, not decision authority.
fn human_record_digest(api: &Integration, flow: &str) -> String {
    use sha2::{Digest, Sha256};
    let id = crate::store::node_instance_id(flow, "human");
    let record = api.store.node_request(&id).unwrap().unwrap();
    let bytes=serde_json::to_vec(&json!({"request_id":record.request_id,"node":record.node_instance_id,
        "attempt":record.attempt,"kind":record.kind,"generation":record.generation,"details":record.details,
        "request_hash":record.request_hash,"status":record.status,"approved":record.approved,
        "comment":record.comment,"decision_hash":record.decision_hash,"requested_at":record.requested_at,
        "decided_at":record.decided_at})).unwrap();
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn independent_acquired_continue_prior_decision_survives_detach_without_second_consumption() {
    runtime().block_on(async {
        let Lab {
            mut api,
            owner,
            credential,
            creator,
            controller,
            ..
        } = fixture();
        let operation = controller.operation_id().to_owned();
        let flow = controller.flow_id().to_owned();
        let mut old_live = controller
            .into_live(&creator, Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(
            old_live.drive_initial().await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let original = pending_decision(&api, &creator, &operation, 1);
        let old_control = old_live.control();
        let accepted = old_control.decide(&creator, &original).unwrap();
        assert!(accepted.continuation_required);
        let stored = human_record_digest(&api, &flow);
        let node = crate::store::node_instance_id(&flow, "human");
        assert_eq!(
            api.store.node_request(&node).unwrap().unwrap().status,
            "decided"
        );
        assert_eq!(count(&api, &flow, "HumanInput"), 1);
        assert_eq!(count(&api, &flow, "NodeComplete"), 0);
        let old_engine = old_live.retained_engine();
        old_control
            .detach_owned_checkpoint(old_engine.clone())
            .await
            .unwrap();
        drop(old_live);
        let fresh = api.authenticate(&owner, &credential).unwrap();
        let command =
            request(json!({"v":1,"action":"attach","operationId":operation,"controllerEpoch":1}));
        let acquired = api
            .begin_detached_acquisition(&fresh, &command)
            .unwrap()
            .confirm(&fresh)
            .unwrap();
        let before = logical_database_digest(&api.store);
        let mut live = acquired
            .into_live(&fresh, Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(before, logical_database_digest(&api.store));
        assert!(live.drive_initial().await.is_err());
        assert_eq!(before, logical_database_digest(&api.store));
        assert_eq!(stored, human_record_digest(&api, &flow));
        assert_eq!(count(&api, &flow, "HumanRequested"), 1);
        assert_eq!(count(&api, &flow, "HumanInput"), 1);
        let output = live
            .continue_operation(&fresh, &continue_request(&operation, 2))
            .await
            .unwrap();
        assert_eq!(output.status, FlowStatus::Succeeded);
        successful_once(&api, &flow, 2);
        let after = signature(&api, &flow);
        assert_eq!(
            live.continue_operation(&fresh, &continue_request(&operation, 2))
                .await
                .unwrap()
                .status,
            FlowStatus::Succeeded
        );
        assert_eq!(after, signature(&api, &flow));
        drop(Store::maintenance_lock(api.store.database_path(), &operation).unwrap());
        drop(old_engine);
    });
}

#[test]
fn independent_acquired_continue_legacy_initial_and_fresh_pending_cancel_are_explicit() {
    runtime().block_on(async {
        // Legacy epoch1 still requires exactly its original initial-drive entry.
        let Lab {
            api,
            creator,
            controller,
            ..
        } = fixture();
        let operation = controller.operation_id().to_owned();
        let flow = controller.flow_id().to_owned();
        let before = logical_database_digest(&api.store);
        let mut live = controller
            .into_live(&creator, Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(before, logical_database_digest(&api.store));
        assert_eq!(
            live.drive_initial().await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        let waiting = signature(&api, &flow);
        assert!(live.drive_initial().await.is_err());
        assert_eq!(waiting, signature(&api, &flow));
        let decision = pending_decision(&api, &creator, &operation, 1);
        live.control().decide(&creator, &decision).unwrap();
        assert_eq!(count(&api, &flow, "NodeComplete"), 0);
        assert_eq!(
            live.continue_operation(&creator, &continue_request(&operation, 1))
                .await
                .unwrap()
                .status,
            FlowStatus::Succeeded
        );
        successful_once(&api, &flow, 1);
        drop(live);

        // Actual detach before any business drive has no human request. Attach
        // and into_live remain inert; only explicit continue reaches the gate.
        let mut lab = fixture();
        let operation = lab.controller.operation_id().to_owned();
        let flow = lab.controller.flow_id().to_owned();
        let old_engine = lab
            .controller
            .make_engine(Arc::new(|_| Ok(())), None)
            .unwrap();
        assert!(matches!(
            lab.api.store.flow(&flow).unwrap().status,
            FlowStatus::Pending | FlowStatus::Running
        ));
        assert!(human(&lab).is_empty());
        lab.controller
            .control()
            .detach_owned_checkpoint(old_engine.clone())
            .await
            .unwrap();
        let fresh = lab.api.authenticate(&lab.owner, &lab.credential).unwrap();
        let acquired = acquire(&mut lab, &fresh);
        let before = logical_database_digest(&lab.api.store);
        let mut live = acquired
            .into_live(&fresh, Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(before, logical_database_digest(&lab.api.store));
        assert!(human(&lab).is_empty());
        assert!(live.drive_initial().await.is_err());
        assert_eq!(before, logical_database_digest(&lab.api.store));
        assert_eq!(
            live.continue_operation(&fresh, &continue_request(&operation, 2))
                .await
                .unwrap()
                .status,
            FlowStatus::WaitingHuman
        );
        assert_eq!(count(&lab.api, &flow, "HumanRequested"), 1);
        assert_eq!(count(&lab.api, &flow, "HumanInput"), 0);
        let waiting = logical_database_digest(&lab.api.store);
        assert!(
            live.continue_operation(&fresh, &continue_request(&operation, 2))
                .await
                .is_err()
        );
        assert_eq!(waiting, logical_database_digest(&lab.api.store));
        let cancel =
            request(json!({"v":1,"action":"cancel","operationId":operation,"controllerEpoch":2}));
        assert_eq!(
            live.control().cancel(&fresh, &cancel).unwrap().status,
            FlowStatus::Cancelled
        );
        assert_eq!(
            count(&lab.api, &flow, "IntegrationDriverDetached"),
            1,
            "cancel acceptance alone is not terminal cleanup proof"
        );
        assert_eq!(
            live.continue_operation(&fresh, &continue_request(&operation, 2))
                .await
                .unwrap()
                .status,
            FlowStatus::Cancelled
        );
        assert_eq!(count(&lab.api, &flow, "HumanInput"), 0);
        assert_eq!(count(&lab.api, &flow, "NodeComplete"), 0);
        assert_eq!(count(&lab.api, &flow, "FlowOutputsEvaluated"), 0);
        assert!(lab.api.store.flow_output(&flow).unwrap().is_none());
        let final_events = lab.api.store.events(Some(&flow)).unwrap();
        assert_eq!(
            final_events
                .iter()
                .filter(
                    |e| e.kind == "IntegrationDriverDetached" && e.payload["controller_epoch"] == 2
                )
                .count(),
            1
        );
        let last = signature(&lab.api, &flow);
        assert_eq!(
            live.continue_operation(&fresh, &continue_request(&operation, 2))
                .await
                .unwrap()
                .status,
            FlowStatus::Cancelled
        );
        assert_eq!(last, signature(&lab.api, &flow));
        held(&lab, false);
        drop(old_engine);
    });
}
