//! Independent v0.14.1 active-birth/current-owner acceptance.
//! Synthetic replay cases below establish parser semantics only. Positive SQL
//! histories come from actual admission, typed detach and acquisition APIs.
//! No helper, Runtime, Code, model, process spawn, sleep or native proof is used.
use super::*;
use serde_json::{Value, json};

fn replay() -> Replay<'static> {
    Replay {
        root: "history_root",
        operation: "history_operation",
        principal: "history_principal",
        creation_session: "session_one",
        revision: "history_revision",
        current: None,
        detached: None,
        terminal: false,
        intervals: Vec::new(),
        last_seq: 0,
        unadmitted_pending: None,
        unadmitted_marker: None,
    }
}
fn control(seq: i64, kind: &str, id: &str, payload: Value) -> Event {
    Event {
        seq,
        event_id: id.into(),
        prev_hash: String::new(),
        hash: String::new(),
        content_hash: String::new(),
        ts: String::new(),
        flow_instance_id: "history_root".into(),
        node_instance_id: None,
        kind: kind.into(),
        payload,
    }
}
fn step(replay: &mut Replay<'_>, event: &Event) -> crate::Result<()> {
    replay.step(event, &serde_json::to_string(&event.payload).unwrap())
}
fn bound() -> Event {
    control(
        10,
        "IntegrationOperationBound",
        "history_root:integration-bound",
        json!({
        "version":1,"operation_id":"history_operation","revision":"history_revision",
        "principal_id":"history_principal","session_id":"session_one"}),
    )
}
fn stop(seq: i64, quiescing: bool, terminal: bool) -> Event {
    let mut payload = json!({"version":1,"operation_id":"history_operation","controller_epoch":1,
        "reason":if terminal && !quiescing {"terminal_shutdown"} else {"detach_driver"}});
    if terminal {
        payload["_engine_audit_only"] = json!(true);
    }
    control(
        seq,
        if quiescing {
            "IntegrationDriverQuiescing"
        } else {
            "IntegrationDriverDetached"
        },
        if quiescing {
            "history_root:controller-quiescing:1"
        } else {
            "history_root:controller-closed:1"
        },
        payload,
    )
}
fn attached() -> Event {
    control(
        30,
        "IntegrationDriverAttached",
        "history_root:controller-attached:2",
        json!({
        "version":1,"operation_id":"history_operation","previous_epoch":1,"controller_epoch":2,
        "principal_id":"history_principal","session_id":"session_two",
        "detached_event_id":"history_root:controller-closed:1"}),
    )
}

#[test]
fn independent_birth_replay_closed_intervals_strict_grammar_and_legacy_terminal() {
    let mut history = replay();
    step(&mut history, &bound()).unwrap();
    step(&mut history, &stop(20, true, false)).unwrap();
    step(&mut history, &stop(25, false, false)).unwrap();
    step(&mut history, &attached()).unwrap();
    assert_eq!(history.intervals.len(), 2);
    assert_eq!(
        (history.intervals[0].start, history.intervals[0].end),
        (10, Some(20))
    );
    assert_eq!(
        (history.intervals[1].start, history.intervals[1].end),
        (30, None)
    );
    assert_eq!(history.intervals[0].session, "session_one");
    assert_eq!(history.intervals[1].session, "session_two");
    for case in 0..6 {
        let mut history = replay();
        step(&mut history, &bound()).unwrap();
        if case != 0 {
            step(&mut history, &stop(20, true, false)).unwrap();
            step(&mut history, &stop(25, false, false)).unwrap();
        }
        let mut invalid = attached();
        match case {
            0 => {}
            1 => invalid.payload["controller_epoch"] = json!(3),
            2 => invalid.payload["previous_epoch"] = json!(0),
            3 => invalid.payload["detached_event_id"] = json!("foreign:controller-closed:1"),
            4 => invalid.payload["principal_id"] = json!("foreign_principal"),
            5 => invalid.payload["extra"] = json!(true),
            _ => unreachable!(),
        }
        assert!(step(&mut history, &invalid).is_err(), "grammar case {case}");
    }
    for direct in [false, true] {
        let mut history = replay();
        step(&mut history, &bound()).unwrap();
        step(
            &mut history,
            &control(17, "CancelRequested", "history_root:cancel", json!({})),
        )
        .unwrap();
        if !direct {
            step(&mut history, &stop(20, true, true)).unwrap();
        }
        step(&mut history, &stop(25, false, true)).unwrap();
        assert_eq!(
            history.intervals[0].end,
            Some(17),
            "later administrative closure must not extend business eligibility"
        );
        assert_eq!(
            history.current.as_ref().unwrap().phase,
            ControllerPhase::Detached
        );
        assert!(
            step(&mut history, &attached()).is_err(),
            "terminal prefix cannot acquire"
        );
    }
    for marker in [json!(false), Value::Null] {
        let mut history = replay();
        step(&mut history, &bound()).unwrap();
        step(
            &mut history,
            &control(17, "FlowFailed", "history_root:failed", json!({})),
        )
        .unwrap();
        let mut malformed = stop(25, false, true);
        malformed.payload["_engine_audit_only"] = marker;
        assert!(step(&mut history, &malformed).is_err());
    }
}

mod plain {
    use crate::integration::{
        facade::{Caller, Integration},
        plain_metadata::PlainRequestMetadata,
    };
    use crate::store::{self, Store};
    use crate::{
        agent_process::plain_model::{Asset, Deployment},
        definition::LoadedDefinition,
        integration::{
            admission, facade::Bundle, guard, native::PlainAgentSelection, request::Request,
            upgrade,
        },
    };
    use serde_json::{Value, json};
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex, atomic::AtomicBool},
    };

    const NONCE: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const WORKFLOW: &str = "independent_plain_db";

    struct Lab {
        api: Integration,
        caller: Caller,
        credential: crate::integration::facade::Credential,
        authority: Arc<guard::Authority>,
        operation: String,
        root: String,
        node: String,
        _temp: Option<tempfile::TempDir>,
    }
    fn fixture() -> Lab {
        fixture_config(true, None, None, None)
    }
    // Copy of the original independent C1 admission setup, without its assertions.
    fn fixture_config(
        marked: bool,
        launcher: Option<Asset>,
        runtime: Option<Value>,
        base: Option<std::path::PathBuf>,
    ) -> Lab {
        let temp = base.is_none().then(|| tempfile::tempdir().unwrap());
        let base =
            base.unwrap_or_else(|| dunce::canonicalize(temp.as_ref().unwrap().path()).unwrap());
        let workspace = base.join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let path = base.join("flow.json");
        std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":"plain_db_definition","contract_version":"1"},
        "runtimes":{"peer":runtime.unwrap_or_else(|| json!({"command":"synthetic-never-executed","args":["--metadata-only"],"idle_ttl":"17s"}))},
        "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval",
           "workdir_policy":{"deny":["^private/"]},"input":{"template":"public-metadata"},"output_contract":{"structured":"none"}}],
        "edges":[{"id":"entry","from":"start","to":"worker"},{"id":"done","from":"worker","to":"end"}]
    })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let db = base.join("ordinary.db");
        drop(Integration::setup(Store::open(&db).unwrap()).unwrap());
        let backup = base.join("protected-backup");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            upgrade::guard2(&db, &backup.join("original.db")).unwrap(),
            2
        );
        let mut api = Integration::open(&db).unwrap();
        if marked {
            let launcher = launcher.unwrap_or_else(|| Asset {
                path: if cfg!(windows) {
                    "C:/Synthetic/absent-plain-db.exe".into()
                } else {
                    "/synthetic/absent-plain-db".into()
                },
                sha256: "d".repeat(64),
                bytes: 37,
            });
            let deployment = if cfg!(windows) {
                Deployment::WindowsJob { launcher }
            } else {
                Deployment::LinuxCgroup {
                    launcher,
                    cgroup_root: "/sys/fs/cgroup/synthetic-plain-db".into(),
                }
            };
            api = api
                .with_plain_agent_selection(
                    PlainAgentSelection::new(BTreeMap::from([("worker".into(), deployment)]))
                        .unwrap(),
                )
                .unwrap();
        }
        let revision = api
            .register_workflow(WORKFLOW, &definition, &workspace)
            .unwrap();
        let bundle = Bundle::read(&api.store.connection, WORKFLOW, &revision).unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        let caller = api.authenticate(&principal, &credential).unwrap();
        let operation = format!("op_{}", uuid::Uuid::new_v4().simple());
        let root = format!("f_{}", uuid::Uuid::new_v4().simple());
        let node = store::node_instance_id(&root, "worker");
        let authority = Arc::new(guard::Authority {
            installation: caller.installation.clone(),
            principal: caller.principal.clone(),
            session: caller.session.clone(),
            operation: operation.clone(),
            flow: root.clone(),
            epoch: 1,
            live: AtomicBool::new(true),
            tool_permissions: false,
            questions: false,
            callback_gate: Mutex::new(()),
            lock: Mutex::new(Some(api.store.lock_flow(&operation).unwrap())),
        });
        let input = json!({"public":true});
        let fingerprint = admission::fingerprint(
            WORKFLOW,
            &bundle,
            &input,
            &caller.principal,
            "metadata-fixture",
        )
        .unwrap();
        let admission = admission::Admission {
            catalog: &bundle.definition,
            caller: &caller,
            workflow: WORKFLOW,
            revision: &revision,
            key: "metadata-fixture",
            fingerprint: &fingerprint,
            authority: &authority,
            conversation: None,
        };
        *api.store.integration_context.lock().unwrap() = Some(authority.clone());
        assert!(
            api.store
                .create_integration_flow(
                    &root,
                    &definition,
                    &input,
                    &bundle.workspace,
                    bundle.definition.execution_policy.clone().unwrap(),
                    &admission
                )
                .unwrap()
                .inserted
        );
        api.store.start_node(&node, "public-metadata").unwrap();
        Lab {
            api,
            caller,
            credential,
            authority,
            operation,
            root,
            node,
            _temp: temp,
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
    fn preview(lab: &Lab, nonce: &str) -> PlainRequestMetadata {
        lab.api
            .plain_request_metadata(&lab.caller, &lab.operation, &lab.node, nonce)
            .unwrap()
    }
    fn history(
        lab: &Lab,
        purpose: &crate::agent_process::plain_protocol::PlainOriginBinding,
        nonce: &str,
    ) -> crate::Result<crate::agent_process::plain_protocol::PlainAuthorization> {
        crate::integration::plain_history::request(&lab.api.store.connection, purpose, nonce)
    }
    #[test]
    fn independent_birth_actual_started_required_and_historical_read_survives_revocation() {
        use crate::agent_process::plain_custody::{PlainOwner, PlainPrepared};
        let mut lab = fixture();
        let metadata = preview(&lab, NONCE);
        let request = metadata.wire_metadata().clone();
        assert!(
            history(&lab, &request.origin, NONCE).is_err(),
            "preview cannot mint an actual recorded birth"
        );
        assert_eq!(
            crate::integration::plain_history::fresh_request(
                &lab.api.store.connection,
                &lab.caller,
                &request.origin,
                NONCE
            )
            .unwrap()
            .request_hash,
            request.request_hash
        );
        let mut prepared =
            PlainPrepared::prepare(lab.api.store.database_path(), &metadata).unwrap();
        let receipt = lab
            .api
            .commit_plain_prepared(&lab.caller, &mut prepared)
            .unwrap()
            .unwrap();
        let owner = PlainOwner::adopt(&lab.api, &lab.caller, prepared, receipt).unwrap();
        assert_eq!(
            history(&lab, &request.origin, NONCE).unwrap().request_hash,
            request.request_hash
        );
        assert!(
            history(
                &lab,
                &request.origin,
                "11234567-89ab-cdef-0123-456789abcdef"
            )
            .is_err()
        );
        let mut wrong = request.origin.clone();
        wrong.controller_epoch = 2;
        assert!(history(&lab, &wrong, NONCE).is_err());
        let mut wrong = request.origin.clone();
        wrong.physical_node_id.push_str("_foreign");
        assert!(history(&lab, &wrong, NONCE).is_err());
        let principal = lab.caller.principal.clone();
        lab.api.revoke_principal(&principal).unwrap();
        assert_eq!(
            history(&lab, &request.origin, NONCE).unwrap().request_hash,
            request.request_hash
        );
        assert!(
            crate::integration::plain_history::fresh_request(
                &lab.api.store.connection,
                &lab.caller,
                &request.origin,
                NONCE
            )
            .is_err()
        );
        runtime().block_on(owner.retire(&mut lab.api)).unwrap();
        lab.api.store.verify_chain().unwrap();
        let records = lab.api.store.agent_launches(&lab.root).unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].closed);
        assert!(records[0].ready.is_none());
        assert!(!records[0].authorized);
        assert_eq!(
            history(&lab, &request.origin, NONCE).unwrap().request_hash,
            request.request_hash
        );
    }
    #[test]
    fn independent_birth_epoch_two_real_acquisition_fresh_metadata_and_current_refusals() {
        use crate::{
            agent_process::plain_custody::{PlainOwner, PlainPrepared},
            engine::Engine,
            integration::{
                cleanup::acquisition,
                control::{Control, EngineState},
                controller_history,
                facade::ControllerPhase,
            },
        };
        use std::sync::atomic::Ordering;
        runtime().block_on(async {
            let mut lab = fixture();
            let old_metadata = preview(&lab, NONCE);
            let old = lab
                .api
                .authenticate(&lab.caller.principal, &lab.credential)
                .unwrap();
            let old_owner = lab.authority.clone();
            let path = lab.api.store.database_path().to_owned();
            let store = Store::open_existing_integration(&path).unwrap();
            *store.integration_context.lock().unwrap() = Some(old_owner.clone());
            let engine = Arc::new(Engine::new(store, Arc::new(|_| Ok(()))));
            let binding = Arc::new(Mutex::new(EngineState {
                engine: Some(Arc::downgrade(&engine)),
                ..EngineState::default()
            }));
            let control = Control {
                authority: old_owner.clone(),
                path: path.clone(),
                engine: binding,
            };
            control
                .detach_owned_checkpoint(engine.clone())
                .await
                .unwrap();
            assert!(!old_owner.live.load(Ordering::Acquire));
            assert!(old_owner.lock.lock().unwrap().is_none());
            let fresh = lab
                .api
                .authenticate(&lab.caller.principal, &lab.credential)
                .unwrap();
            assert_ne!(fresh.session, lab.caller.session);
            let command = Request::parse(
                &serde_json::to_vec(&json!({"v":1,"action":"attach",
            "operationId":lab.operation,"controllerEpoch":1}))
                .unwrap(),
            )
            .unwrap();
            // The public marked-Agent admission remains closed; use only the trusted
            // private acquisition primitive after its real typed Detached receipt.
            assert!(
                lab.api
                    .begin_detached_acquisition(&fresh, &command)
                    .is_err()
            );
            let pending = acquisition::begin(&lab.api.store, &fresh, &command).unwrap();
            let (authority, returned_path) = acquisition::confirm(&pending, &fresh).unwrap();
            assert_eq!(returned_path, path);
            assert_eq!(authority.epoch, 2);
            assert!(authority.live.load(Ordering::Acquire));
            assert!(!Arc::ptr_eq(&authority, &old_owner));
            *lab.api.store.integration_context.lock().unwrap() = Some(authority.clone());
            lab.authority = authority;
            lab.caller = fresh;
            let current =
                controller_history::read(&lab.api.store.connection, &lab.operation).unwrap();
            assert_eq!(current.epoch, 2);
            assert_eq!(current.session, lab.caller.session);
            assert_eq!(current.phase, ControllerPhase::Active);
            let metadata = preview(&lab, NONCE);
            let request = metadata.wire_metadata().clone();
            assert_eq!(request.origin.controller_epoch, 2);
            assert!(history(&lab, &request.origin, NONCE).is_err());
            assert_eq!(
                crate::integration::plain_history::fresh_request(
                    &lab.api.store.connection,
                    &lab.caller,
                    &request.origin,
                    NONCE
                )
                .unwrap()
                .request_hash,
                request.request_hash
            );
            assert!(
                crate::integration::plain_history::fresh_request(
                    &lab.api.store.connection,
                    &old,
                    &request.origin,
                    NONCE
                )
                .is_err()
            );
            assert!(
                crate::integration::plain_history::fresh_request(
                    &lab.api.store.connection,
                    &lab.caller,
                    &old_metadata.wire_metadata().origin,
                    NONCE
                )
                .is_err()
            );
            let mut prepared = PlainPrepared::prepare(&path, &metadata).unwrap();
            let receipt = lab
                .api
                .commit_plain_prepared(&lab.caller, &mut prepared)
                .unwrap()
                .unwrap();
            let owner = PlainOwner::adopt(&lab.api, &lab.caller, prepared, receipt).unwrap();
            let events = lab.api.store.events(Some(&lab.root)).unwrap();
            let opened = events
                .iter()
                .find(|e| e.kind == "IntegrationDriverAttached")
                .unwrap();
            let started = events
                .iter()
                .find(|e| e.kind == "AgentLaunchStarted")
                .unwrap();
            assert!(opened.seq < started.seq);
            assert_eq!(
                controller_history::birth_owner(
                    &lab.api.store.connection,
                    &lab.operation,
                    2,
                    started.seq
                )
                .unwrap()
                .session,
                lab.caller.session
            );
            assert!(
                controller_history::birth_owner(
                    &lab.api.store.connection,
                    &lab.operation,
                    1,
                    started.seq
                )
                .is_err()
            );
            assert!(
                controller_history::birth_owner(
                    &lab.api.store.connection,
                    &lab.operation,
                    2,
                    opened.seq
                )
                .is_err()
            );
            assert_eq!(
                history(&lab, &request.origin, NONCE).unwrap().request_hash,
                request.request_hash
            );
            owner.retire(&mut lab.api).await.unwrap();
            assert_eq!(
                history(&lab, &request.origin, NONCE).unwrap().request_hash,
                request.request_hash
            );
            assert!(
                !lab.api
                    .store
                    .events(Some(&lab.root))
                    .unwrap()
                    .iter()
                    .any(|e| matches!(
                        e.kind.as_str(),
                        "AgentLaunchOwned" | "AgentLaunchAuthorized" | "prompt_dispatch"
                    ))
            );
            let record = lab.api.store.agent_launches(&lab.root).unwrap().remove(0);
            assert!(record.closed && record.ready.is_none() && !record.authorized);
            lab.api.store.verify_chain().unwrap();
            // No outstanding process exists: retaining and dropping these Engine
            // handles never drives the frozen synthetic Runtime.
            drop(engine);
        });
    }
}

mod approval {
    use crate::{
        definition::LoadedDefinition,
        engine::Engine,
        integration::{
            facade::{Caller, Controller, ControllerPhase, Credential, Integration},
            request::Request,
        },
        state::FlowStatus,
        store::Store,
    };
    use serde_json::{Value, json};
    use std::sync::{Arc, atomic::Ordering};

    struct Lab {
        api: Integration,
        owner: String,
        credential: Credential,
        creator: Caller,
        controller: Controller,
    }
    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
    fn request(value: Value) -> Request {
        Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
    }
    fn fixture() -> Lab {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-acquisition-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _retained = temp.keep();
        eprintln!("ACQUISITION_TASK_ROOT={}", root.display());
        let database = root.join("controller.db");
        drop(Integration::setup(Store::open(&database).unwrap()).unwrap());
        let backup = root.join("private-backup");
        crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
        assert_eq!(
            crate::integration::upgrade::guard2(&database, &backup.join("original.db")).unwrap(),
            2
        );
        let path = root.join("review.json");
        std::fs::write(&path, serde_json::to_vec(&json!({
        "acpflow_version":"1", "flow":{"id":"acquisition-review","contract_version":"1"},
        "runtimes":{},
        "nodes":[{"id":"human","type":"approval","title":"Independent review",
            "input":{"template":"Review the request"},"approve_edge":"approved","reject_edge":"rejected"}],
        "edges":[{"id":"begin","from":"start","to":"human"},
            {"id":"approved","from":"human","to":"end"},{"id":"rejected","from":"human","to":"end"}]
    })).unwrap()).unwrap();
        let definition = LoadedDefinition::load(&path).unwrap();
        let mut api = Integration::open(&database).unwrap();
        api.store.register_consumer("acquisition-audit", 1).unwrap();
        let revision = api
            .register_approval_workflow("acquisition-review", &definition, &root)
            .unwrap();
        let (owner, credential) = api.create_principal().unwrap();
        api.allow_workflow(&owner, "acquisition-review", &revision)
            .unwrap();
        let creator = api.authenticate(&owner, &credential).unwrap();
        let controller = api
            .start(
                &creator,
                &request(json!({"v":1,"action":"start",
        "workflow":"acquisition-review","revision":revision,"input":{"business":"preserve"},
        "idempotencyKey":"independent-acquisition"})),
            )
            .unwrap()
            .controller
            .unwrap();
        Lab {
            api,
            owner,
            credential,
            creator,
            controller,
        }
    }
    fn attach(lab: &Lab, old_epoch: u64) -> Request {
        request(
            json!({"v":1,"action":"attach","operationId":lab.controller.operation_id(),"controllerEpoch":old_epoch}),
        )
    }
    async fn detached(lab: &mut Lab) -> Arc<Engine> {
        let engine = lab
            .controller
            .make_engine(Arc::new(|_| Ok(())), None)
            .unwrap();
        assert_eq!(
            engine.drive(lab.controller.flow_id()).await.unwrap().status,
            FlowStatus::WaitingHuman
        );
        lab.controller
            .control()
            .detach_owned_checkpoint(engine.clone())
            .await
            .unwrap();
        assert_eq!(
            lab.api
                .inspect(&lab.creator, lab.controller.operation_id())
                .unwrap()
                .controller_phase,
            ControllerPhase::Detached
        );
        assert!(!lab.controller.authority.live.load(Ordering::Acquire));
        assert!(lab.controller.authority.lock.lock().unwrap().is_none());
        engine
    }

    #[test]
    fn independent_birth_actual_approval_detach_fresh_acquisition_and_exact_sequence_boundaries() {
        use super::super::{birth_owner, read};
        runtime().block_on(async {
            let mut lab = fixture();
            let old_engine = detached(&mut lab).await;
            let operation = lab.controller.operation_id().to_owned();
            let flow = lab.controller.flow_id().to_owned();
            let fresh = lab.api.authenticate(&lab.owner, &lab.credential).unwrap();
            assert_ne!(fresh.session, lab.creator.session);
            let acquired = lab
                .api
                .begin_detached_acquisition(&fresh, &attach(&lab, 1))
                .unwrap()
                .confirm(&fresh)
                .unwrap();
            assert_eq!(acquired.epoch(), 2);
            let mut live = acquired
                .into_live(&fresh, Arc::new(|_| Ok(())), None)
                .unwrap();
            let offers = lab.api.approvals(&fresh, &operation).unwrap();
            assert_eq!(offers.len(), 1);
            live.control()
                .decide(
                    &fresh,
                    &request(json!({"v":1,"action":"decide",
            "operationId":operation,"controllerEpoch":2,"requestId":offers[0].request_id,
            "generation":offers[0].generation,"decision":"approve"})),
                )
                .unwrap();
            live.continue_operation(
                &fresh,
                &request(json!({"v":1,"action":"continue",
            "operationId":operation,"controllerEpoch":2})),
            )
            .await
            .unwrap();
            assert_eq!(
                lab.api.store.flow(&flow).unwrap().status,
                FlowStatus::Succeeded
            );
            lab.api.store.verify_chain().unwrap();
            let events = lab.api.store.events(Some(&flow)).unwrap();
            let event = |kind: &str, epoch: Option<u64>| {
                events
                    .iter()
                    .find(|e| {
                        e.kind == kind && epoch.is_none_or(|n| e.payload["controller_epoch"] == n)
                    })
                    .unwrap()
            };
            let bound = event("IntegrationOperationBound", None);
            let first = event("HumanRequested", None);
            let quiescing = event("IntegrationDriverQuiescing", Some(1));
            let detached = event("IntegrationDriverDetached", Some(1));
            let attached = event("IntegrationDriverAttached", Some(2));
            let decision = event("HumanInput", None);
            let terminal = event("FlowOutputsEvaluated", None);
            let closed = event("IntegrationDriverDetached", Some(2));
            let c = &lab.api.store.connection;
            let original = birth_owner(c, &operation, 1, first.seq).unwrap();
            assert_eq!(original.session, lab.creator.session);
            assert_eq!(original.epoch, 1);
            assert_eq!(
                birth_owner(c, &operation, 2, decision.seq).unwrap().session,
                fresh.session
            );
            for seq in [
                bound.seq,
                quiescing.seq,
                detached.seq,
                attached.seq,
                decision.seq,
                closed.seq,
            ] {
                assert!(
                    birth_owner(c, &operation, 1, seq).is_err(),
                    "epoch1 boundary seq {seq}"
                );
            }
            for seq in [bound.seq, first.seq, attached.seq, terminal.seq, closed.seq] {
                assert!(
                    birth_owner(c, &operation, 2, seq).is_err(),
                    "epoch2 boundary seq {seq}"
                );
            }
            assert!(birth_owner(c, &operation, 3, decision.seq).is_err());
            assert!(birth_owner(c, "foreign_operation", 2, decision.seq).is_err());
            let current = read(c, &operation).unwrap();
            assert_eq!(current.epoch, 2);
            assert_eq!(current.session, fresh.session);
            assert_eq!(current.phase, ControllerPhase::Detached);
            assert_eq!(
                events.iter().filter(|e| e.kind == "HumanRequested").count(),
                1
            );
            assert_eq!(events.iter().filter(|e| e.kind == "HumanInput").count(), 1);
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e.kind.as_str(), "AgentLaunchStarted" | "prompt_dispatch"))
            );
            drop(old_engine);
        });
    }
}
