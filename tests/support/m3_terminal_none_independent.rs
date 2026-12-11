//! Independent terminal Cancelled + genuine Ready=None component candidate.
//! Intended child of integration::marked_owner. NOT mounted/compiled/executed.
//! Real protected pair/Start/held Controller -> public setup(actual guarded Store)
//! -> NodeStart/metadata/Prepared/known Started/actual adoption. Never start/send.
//! Original live Control cancels BEFORE Engine binding; original retained Owner
//! then admits the genuine LiveController terminal drive and completes Q/D.
//! No Authority/Joined/receipt fabrication, SQL state injection, new product hook,
//! uncertain Storage branch, revoked-Controller bypass, Code or Runtime process.
//! Test-local oneshot only synchronizes the ACTUAL admitted producer.
#![cfg(windows)]
use super::*;
use crate::{
    agent_process::plain_custody::{PlainOwner, PlainPrepared},
    definition::LoadedDefinition,
    integration::{
        facade::Integration,
        plain_host_file::PlainHostFile,
        profile::{LaunchProfile, Registration},
        question::QuestionPolicy,
        request::Request,
    },
    state::{FlowStatus, NodeStatus},
};
use serde_json::json;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

fn request(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn stamp(database: &Path, flow: &str) -> String {
    let store = Store::open_read_only(database).unwrap();
    store
        .consistent_read(|store| {
            let bytes = serde_json::to_vec(&json!({"events":store.events(Some(flow))?,
            "flow":store.flow(flow)?,"nodes":store.nodes(flow)?,
            "launches":store.agent_launches(flow)?,"metering":store.metering_view(flow)?}))
            .map_err(|_| Error::Corrupt)?;
            Ok(crate::event::digest(&bytes))
        })
        .unwrap()
}
fn failure(value: &Value, operation: &str) {
    assert_eq!(value["isError"], true);
    let text: Value = serde_json::from_str(value["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text["code"], "operation_failed");
    assert_eq!(text["operationId"], operation);
}

#[ignore = "requires reviewed Windows launcher fixture"]
#[tokio::test(flavor = "current_thread")]
async fn independent_cancel_before_spawn_closes_actual_started_without_ready_and_observes_terminal_d()
 {
    tokio::time::timeout(Duration::from_secs(60), async {
        let temp = tempfile::Builder::new()
            .prefix("acpflow-terminal-none-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let _retained = temp.keep();
        eprintln!("TERMINAL_NONE_TASK_ROOT={}", root.display());
        let private = root.join("protected");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let selected = PathBuf::from(
            std::env::var_os("M3_WIN_NORMAL_LAUNCHER")
                .expect("reviewed launcher bytes only, never executed"),
        );
        assert!(selected.is_absolute() && selected.is_file());
        let launcher = root.join("launcher.exe");
        std::fs::copy(selected, &launcher).unwrap();
        let source = root.join("flow.json");
        std::fs::write(
            &source,
            serde_json::to_vec(&json!({"acpflow_version":"1",
            "flow":{"id":"terminal_none","contract_version":"1"},
            "runtimes":{"peer":{"command":root.join("must-never-run.exe"),"idle_ttl":"17s"}},
            "nodes":[{"id":"worker","type":"agent","runtime":"peer","permission":"require_approval",
                "input":{"template":"public-metadata"},"output_contract":{"structured":"none"}}],
            "edges":[{"id":"begin","from":"start","to":"worker"},
                {"id":"end","from":"worker","to":"end"}]}))
            .unwrap(),
        )
        .unwrap();
        let definition = LoadedDefinition::load(&source).unwrap();
        let database = root.join("engine.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        crate::integration::upgrade::guard2(&database, &private.join("original.db")).unwrap();
        let host_path = private.join("host.json");
        PlainHostFile::create(&host_path, &database, "worker", &launcher).unwrap();
        let questions = QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#).unwrap();
        let profile_path = private.join("profile.json");
        let catalog = LaunchProfile::provision_plain_interactive(
            &profile_path,
            &database,
            &[Registration {
                id: "terminal_none",
                definition: &definition,
                workspace: &root,
            }],
            &questions,
            &host_path,
        )
        .unwrap();
        assert_eq!(catalog.len(), 1);
        let (profile, host) =
            LaunchProfile::open_with_plain_host(&profile_path, &host_path).unwrap();
        let (mut api, caller) = profile.connect_with_plain_host(&host).unwrap();
        let caller = Arc::new(caller);
        let start = request(
            json!({"v":1,"action":"start","workflow":catalog[0].workflow,
            "revision":catalog[0].revision,"input":{},"idempotencyKey":"terminal-none-once"}),
        );
        let controller = api
            .start(&caller, &start)
            .unwrap()
            .controller
            .expect("actual admitted Controller");
        let operation = controller.operation_id().to_owned();
        let flow = controller.flow_id().to_owned();
        let epoch = controller.epoch();
        let node = crate::store::node_instance_id(&flow, "worker");
        let owner = Owner::register(controller, caller.clone()).unwrap();
        let control = owner.control();
        let guarded = {
            let body = owner.body.lock().await;
            assert!(body.engine.is_none() && body.task.is_none() && body.joined.is_none());
            body.held.as_ref().unwrap().open_store().unwrap()
        };
        let before_setup = stamp(&database, &flow);
        // At existing schema11 enable_integration is verify/preflight+return:
        // no migration/new authentication and the actual guarded context stays.
        assert_eq!(guarded.schema_version, 11);
        let mut staged = Integration::setup(guarded).unwrap();
        assert_eq!(staged.store.schema_version, 11);
        assert!(stamp(&database, &flow) == before_setup);
        {
            let actual = staged.store.integration_context.lock().unwrap();
            assert!(Arc::ptr_eq(actual.as_ref().unwrap(), &control.authority));
        }
        staged.store.start_node(&node, "public-metadata").unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        let metadata = staged
            .plain_request_metadata(&caller, &operation, &node, &nonce)
            .unwrap();
        let mut prepared = PlainPrepared::prepare(staged.store.database_path(), &metadata).unwrap();
        let committed = staged
            .commit_plain_prepared(&caller, &mut prepared)
            .unwrap()
            .expect("known-success Started, never lost-observation/Storage hook");
        let native = PlainOwner::adopt(&staged, &caller, prepared, committed).unwrap();
        {
            let retained = PlainOwner::retained(&staged).unwrap();
            assert_eq!(retained.len(), 1);
            assert!(Arc::ptr_eq(&native.scope(), &retained[0].scope()));
        }
        let births = staged.store.agent_launches(&flow).unwrap();
        assert_eq!(births.len(), 1);
        assert_eq!(births[0].nonce, nonce);
        assert!(
            births[0].ready.is_none()
                && !births[0].closed
                && !births[0].authorized
                && !births[0].revoked
        );
        assert!(control.engine.lock().unwrap().engine.is_none());
        let cancelled = control
            .cancel(
                &caller,
                &request(json!({"v":1,"action":"cancel",
            "operationId":operation,"controllerEpoch":epoch})),
            )
            .unwrap();
        assert_eq!(cancelled.status, FlowStatus::Cancelled);
        assert!(control.authority.live.load(Ordering::Acquire));
        assert!(
            control.engine.lock().unwrap().engine.is_none(),
            "no-bound-Engine legal cancel branch"
        );
        assert!(
            crate::integration::mcp::terminal_result(&api, &caller, &operation)
                .unwrap()
                .is_none()
        );
        let (admitted, actual) = oneshot::channel();
        let (release, gate) = oneshot::channel();
        let (prompts, mut receive) = mpsc::channel(1);
        let broker = crate::integration::mcp_form::Broker {
            caller: caller.clone(),
            prompts,
        };
        owner
            .start_producer(Arc::new(|_| Ok(())), None, move |live, path| async move {
                admitted
                    .send(Arc::downgrade(&live.retained_engine()))
                    .map_err(|_| Error::Busy)?;
                gate.await.map_err(|_| Error::Busy)?;
                // Actual initial LiveController drive sees Cancelled and follows
                // Engine terminal cleanup; this is not direct Engine::drive.
                crate::integration::mcp_form::drive(live, path, broker).await
            })
            .await
            .unwrap();
        let actual = actual.await.unwrap();
        assert!(actual.upgrade().is_some());
        assert!(std::sync::Weak::ptr_eq(
            &actual,
            control.engine.lock().unwrap().engine.as_ref().unwrap()
        ));
        assert!(!owner.released());
        release.send(()).unwrap();
        let business = owner.wait().await.unwrap();
        failure(&business, &operation);
        assert!(owner.released(), "task join alone is never cleanup proof");
        assert!(matches!(
            receive.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert!(PlainOwner::retained(&staged).unwrap().is_empty());
        drop(native);
        let store = Store::open_read_only(&database).unwrap();
        store.verify_chain().unwrap();
        assert_eq!(store.flow(&flow).unwrap().status, FlowStatus::Cancelled);
        let physical = store.node(&node).unwrap();
        assert_eq!(physical.status, NodeStatus::Cancelled);
        let launches = store.agent_launches(&flow).unwrap();
        assert_eq!(launches.len(), 1);
        let launch = &launches[0];
        assert!(launch.closed && launch.ready.is_none() && !launch.authorized && !launch.revoked);
        let purpose = launch.purpose.as_ref().unwrap();
        purpose.validate().unwrap();
        assert_eq!(purpose.operation_id, operation);
        assert_eq!(purpose.root_flow_id, flow);
        assert_eq!(purpose.birth_flow_id, flow);
        assert_eq!(purpose.physical_node_id, node);
        assert_eq!(purpose.attempt, physical.attempt);
        assert_eq!(purpose.controller_epoch, epoch);
        assert_eq!(launch.birth_node_id, node);
        assert_eq!(launch.birth_attempt, physical.attempt);
        let native_request =
            crate::integration::plain_history::request(&store.connection, purpose, &nonce).unwrap();
        assert_eq!(native_request.origin, *purpose);
        assert_eq!(native_request.request_hash, launch.request_hash);
        assert_eq!(
            native_request.protocol,
            crate::agent_process::plain_protocol::WINDOWS_PROTOCOL
        );
        let events = store.events(Some(&flow)).unwrap();
        for kind in [
            "NodeStart",
            "CancelRequested",
            "AgentLaunchStarted",
            "AgentLaunchClosed",
            "IntegrationDriverQuiescing",
            "IntegrationDriverDetached",
        ] {
            assert_eq!(events.iter().filter(|event| event.kind == kind).count(), 1);
        }
        let seq = |kind: &str| events.iter().find(|event| event.kind == kind).unwrap().seq;
        assert!(
            seq("AgentLaunchStarted") < seq("CancelRequested")
                && seq("CancelRequested") < seq("AgentLaunchClosed")
                && seq("AgentLaunchClosed") < seq("IntegrationDriverQuiescing")
                && seq("IntegrationDriverQuiescing") < seq("IntegrationDriverDetached")
        );
        let closed = events
            .iter()
            .find(|event| event.kind == "AgentLaunchClosed")
            .unwrap();
        assert!(closed.payload["agent_control"]["ready_hash"].is_null());
        assert_eq!(closed.payload["agent_control"]["nonce"], nonce);
        assert_eq!(closed.node_instance_id.as_deref(), Some(node.as_str()));
        assert!(matches!(
            closed.payload["agent_control"]["callbacks"].as_str(),
            Some("scope" | "parent_exited")
        ));
        assert!(events.iter().all(|event| !matches!(
            event.kind.as_str(),
            "AgentLaunchOwned"
                | "AgentLaunchAuthorized"
                | "AgentLaunchSending"
                | "AgentLaunchRevoked"
                | "SessionReady"
                | "prompt_dispatch"
                | "QuestionRequested"
                | "CodeEpisodeStarted"
        )));
        let history =
            crate::integration::controller_history::read(&store.connection, &operation).unwrap();
        assert_eq!(
            history.phase,
            crate::integration::facade::ControllerPhase::Detached
        );
        assert_eq!(history.epoch, epoch);
        assert_eq!(history.session, caller.session);
        assert!(
            !crate::integration::marked_owner::unreleased(store.database_path(), &operation)
                .unwrap()
        );
        let metering = store.metering_view(&flow).unwrap();
        assert!(metering.turns.is_empty());
        assert_eq!(metering.flow_totals.turns, 0);
        assert_eq!(metering.flow_totals.input_tokens.known_sum, 0);
        assert_eq!(metering.flow_totals.output_tokens.known_sum, 0);
        drop(Store::maintenance_lock(store.database_path(), &operation).unwrap());
        drop(Store::maintenance_lock(store.database_path(), &flow).unwrap());
        assert!(!root.join("must-never-run.exe").exists());
        drop(store);
        let before = stamp(&database, &flow);
        failure(
            &crate::integration::mcp::terminal_result(&api, &caller, &operation)
                .unwrap()
                .unwrap(),
            &operation,
        );
        assert_eq!(
            api.replay_start(&caller, &start)
                .unwrap()
                .unwrap()
                .operation_id,
            operation
        );
        let (fresh_api, fresh) = profile.connect().unwrap();
        assert_ne!(fresh.session, caller.session);
        assert_eq!(
            fresh_api
                .replay_start(&fresh, &start)
                .unwrap()
                .unwrap()
                .operation_id,
            operation
        );
        failure(
            &crate::integration::mcp::terminal_result(&fresh_api, &fresh, &operation)
                .unwrap()
                .unwrap(),
            &operation,
        );
        assert!(
            stamp(&database, &flow) == before,
            "same/fresh pure observation changes no event/node/launch/usage state"
        );
    })
    .await
    .unwrap();
}
