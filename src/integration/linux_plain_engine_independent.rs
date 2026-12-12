//! Independent finite Linux L3 candidate, round 2; never executed by its author.
//! R1 originals retained alongside this file. R2 corrects usage-report and
//! natural native-close ordering oracles; no product/contract change requested.
//! Mount as a child of integration::facade (or another integration unit module).
//! Requires cfg(test, target_os="linux", feature="integration"). No test-hooks.
//! Assets: M3_LINUX_LAUNCHER is the reviewed normal Linux Plain launcher;
//! M3_LINUX_L3_ACP_AGENT is the reviewed executable built from
//! tests/support/acp_agent.rs (Cargo binary acp-test-agent), without flags.
//! That asset is built separately with test-hooks; this unit candidate itself
//! needs only integration and does not invoke any failure-injection hook.
//! M3_LINUX_CGROUP_ROOT is the exact existing delegated cgroup-v2 root, empty
//! initially and usable by UID/GID 1000. M3_LINUX_PRIVATE_ROOT and
//! M3_LINUX_ROOT_INDEX are existing absolute, private UID-1000 directories.
//! No provisioning/admin action occurs here. All task files survive failure.
//! Qualification constructors remove availability only; positive admission uses
//! real schema11, guard2, protected declaration, immutable selection, credentials
//! and Integration::start. No SQL fixture, forged Authority, Joined or receipt.
#![cfg(all(test, target_os = "linux", feature = "integration"))]

use crate::{
    Error,
    definition::LoadedDefinition,
    integration::{
        facade::{Caller, ControllerPhase, Integration},
        marked_owner::Owner,
        mcp_form::Broker,
        plain_host_file::PlainHostFile,
        question::QuestionPolicy,
        request::Request,
        upgrade,
    },
    state::{FlowStatus, NodeStatus},
    store::Store,
    vault::private_file::PrivateFile,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::mpsc;

const WORKFLOW: &str = "linux_l3_independent";
const CONSUMER: &str = "linux_l3_independent_delivery";
const INPUT: &str = "INDEPENDENT_LINUX_L3_FINITE";

fn setting(name: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(name).expect("reviewed explicit asset required"));
    assert!(
        path.is_absolute(),
        "absolute reviewed asset required: {name}"
    );
    path.canonicalize().unwrap()
}
fn protected(path: &Path) {
    let metadata = path.symlink_metadata().unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), 1000);
    assert_eq!(metadata.mode() & 0o077, 0);
}
fn write_private(path: &Path, value: &Value) {
    let file = PrivateFile::new(path).unwrap();
    let lock = file
        .try_lock()
        .unwrap_or_else(|_| panic!("private fixture lock unavailable"));
    file.write(&serde_json::to_vec(value).unwrap(), false, &lock)
        .unwrap();
}
fn start_request(revision: &str) -> Request {
    Request::parse(
        &serde_json::to_vec(&json!({
            "v":1,"action":"start","workflow":WORKFLOW,"revision":revision,
            "input":{},"idempotencyKey":"independent-linux-l3-once"
        }))
        .unwrap(),
    )
    .unwrap()
}

struct Lab {
    root: PathBuf,
    workspace: PathBuf,
    database: PathBuf,
    host_path: PathBuf,
    declaration: PlainHostFile,
    api: Integration,
    caller: Arc<Caller>,
    other_session: Arc<Caller>,
    revision: String,
}
impl Lab {
    fn new() -> Self {
        assert_eq!(unsafe { libc::getuid() }, 1000);
        assert_eq!(unsafe { libc::geteuid() }, 1000);
        assert_eq!(unsafe { libc::getgid() }, 1000);
        assert_eq!(unsafe { libc::getegid() }, 1000);
        let parent = setting("M3_LINUX_PRIVATE_ROOT");
        let index = setting("M3_LINUX_ROOT_INDEX");
        protected(&parent);
        protected(&index);
        let root = parent.join(format!(
            "linux-l3-independent-{}",
            uuid::Uuid::new_v4().simple()
        ));
        PrivateFile::create_directory(&root).unwrap();
        // Index is written before even Store setup; no automatic cleanup hides reds.
        std::fs::write(
            index.join(format!(
                "{}.json",
                root.file_name().unwrap().to_str().unwrap()
            )),
            serde_json::to_vec(&json!({"root":root,"case":"finite-real-engine"})).unwrap(),
        )
        .unwrap();
        eprintln!("LINUX_L3_INDEPENDENT_ROOT={}", root.display());
        let workspace = root.join("workspace");
        let private = root.join("protected");
        PrivateFile::create_directory(&workspace).unwrap();
        PrivateFile::create_directory(&private).unwrap();
        let launcher = root.join("frozen-launcher");
        let peer = root.join("frozen-acp-agent");
        for (from, to) in [
            (setting("M3_LINUX_LAUNCHER"), &launcher),
            (setting("M3_LINUX_L3_ACP_AGENT"), &peer),
        ] {
            assert!(from.is_file());
            std::fs::copy(from, to).unwrap();
            assert_ne!(to.metadata().unwrap().permissions().mode() & 0o111, 0);
        }
        let cgroup_root = setting("M3_LINUX_CGROUP_ROOT");
        assert!(cgroup_root.is_dir());
        let definition_path = root.join("flow.json");
        std::fs::write(
            &definition_path,
            serde_json::to_vec(&json!({
                "acpflow_version":"1",
                "flow":{"id":WORKFLOW,"contract_version":"1","outputs":[
                    {"name":"answer","from":"nodes.worker.output.text"}]},
                "runtimes":{"actual":{"command":peer,"args":[],"idle_ttl":"17s"}},
                "nodes":[{"id":"worker","type":"agent","runtime":"actual",
                    "permission":"require_approval","input":{"template":INPUT},
                    "output_contract":{"structured":"none"},"limits":{"timeout":"20s"}}],
                "edges":[{"id":"begin","from":"start","to":"worker"},
                    {"id":"end","from":"worker","to":"end"}]
            }))
            .unwrap(),
        )
        .unwrap();
        let definition = LoadedDefinition::load(&definition_path).unwrap();
        let database = root.join("actual.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        setup.store.register_consumer(CONSUMER, 1).unwrap();
        drop(setup);
        assert_eq!(
            upgrade::guard2(&database, &private.join("before-guard2.db")).unwrap(),
            2
        );
        let host_path = private.join("host.json");
        // Ordinary Linux availability remains closed, even in this test build.
        assert!(matches!(
            PlainHostFile::create(&host_path, &database, "worker", &launcher),
            Err(Error::Configuration)
        ));
        assert!(!host_path.exists());
        PlainHostFile::create_linux_qualification(
            &host_path,
            &database,
            "worker",
            &launcher,
            &cgroup_root,
        )
        .unwrap();
        assert!(matches!(
            PlainHostFile::read(&host_path),
            Err(Error::Configuration)
        ));
        let declaration = PlainHostFile::read_linux_qualification(&host_path).unwrap();
        declaration
            .validate_registration(&definition, &workspace)
            .unwrap();
        let mut api = Integration::open(&database)
            .unwrap()
            .with_plain_agent_selection(declaration.selection().unwrap())
            .unwrap();
        let policy = QuestionPolicy::parse(
            &serde_json::to_vec(&json!({"v":1,
            "nodes":{"worker":{"unused_finite_question":{"non_secret":true,
                "schema":{"type":"object","properties":{"choice":{"type":"string"}},
                    "required":["choice"]}}}}}))
            .unwrap(),
        )
        .unwrap();
        let revision = api
            .register_interactive_workflow(WORKFLOW, &definition, &workspace, &policy)
            .unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, WORKFLOW, &revision).unwrap();
        let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
        let other_session = Arc::new(api.authenticate(&principal, &credential).unwrap());
        Self {
            root,
            workspace,
            database,
            host_path,
            declaration,
            api,
            caller,
            other_session,
            revision,
        }
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed delegated Linux native environment"]
async fn independent_linux_l3_authenticated_retained_engine_output_delivery_and_real_d() {
    let mut lab = Lab::new();
    let request = start_request(&lab.revision);
    let before = lab.api.store.events(None).unwrap().len();
    let changes = lab.api.store.connection.total_changes();
    assert!(matches!(
        lab.api.start(&lab.caller, &request),
        Err(Error::PermissionDenied)
    ));
    assert_eq!(lab.api.store.connection.total_changes(), changes);
    assert_eq!(lab.api.store.events(None).unwrap().len(), before);
    assert!(lab.api.store.flows().unwrap().is_empty());
    assert!(!lab.workspace.join("order").exists());

    // A parsed declaration cannot substitute another installation or namespace.
    let mut foreign =
        Integration::setup(Store::open(&lab.root.join("foreign.db")).unwrap()).unwrap();
    foreign.store.enable_integration_questions().unwrap();
    drop(foreign);
    let foreign_private = lab.root.join("foreign-protected");
    PrivateFile::create_directory(&foreign_private).unwrap();
    upgrade::guard2(
        &lab.root.join("foreign.db"),
        &foreign_private.join("before.db"),
    )
    .unwrap();
    let foreign_store = Store::open_existing_integration(&lab.root.join("foreign.db")).unwrap();
    assert!(matches!(
        lab.declaration
            .capability_linux_qualification(&foreign_store),
        Err(Error::PermissionDenied)
    ));
    let original: Value =
        serde_json::from_slice(&PrivateFile::new(&lab.host_path).unwrap().read().unwrap()).unwrap();
    let invalid_path = lab.host_path.with_file_name("unknown-field.json");
    let mut invalid = original.clone();
    invalid["unknown"] = json!(true);
    write_private(&invalid_path, &invalid);
    assert!(PlainHostFile::read_linux_qualification(&invalid_path).is_err());
    let wrong_install_path = lab.host_path.with_file_name("other-installation.json");
    let mut wrong_install = original;
    wrong_install["installation"] = json!("00000000000000000000000000000000");
    write_private(&wrong_install_path, &wrong_install);
    let wrong_install = PlainHostFile::read_linux_qualification(&wrong_install_path).unwrap();
    assert!(matches!(
        wrong_install.capability_linux_qualification(&lab.api.store),
        Err(Error::PermissionDenied)
    ));

    let host = lab
        .declaration
        .capability_linux_qualification(&lab.api.store)
        .unwrap();
    lab.api = Integration::open(&lab.database)
        .unwrap()
        .with_plain_agent_host(host)
        .unwrap();
    let receipt = lab.api.start(&lab.caller, &request).unwrap();
    let operation = receipt.view.operation_id.clone();
    let flow = receipt.view.flow_id.clone();
    assert_eq!(receipt.view.controller_epoch, 1);
    // Registration is immediate; no preparation or await can lose accepted custody.
    let owner = Owner::register(
        receipt.controller.expect("Start-created Controller"),
        lab.caller.clone(),
    )
    .unwrap();
    assert!(!owner.released());
    assert!(Store::maintenance_lock(&lab.database, &operation).is_err());
    let (wrong_send, _wrong_receive) = mpsc::channel(1);
    assert!(matches!(
        owner
            .start_broker(Broker {
                caller: lab.other_session.clone(),
                prompts: wrong_send
            })
            .await,
        Err(Error::PermissionDenied)
    ));
    assert!(!owner.released());
    assert!(lab.api.store.agent_launches(&flow).unwrap().is_empty());
    let (send, mut receive) = mpsc::channel(1);
    owner
        .start_broker(Broker {
            caller: lab.caller.clone(),
            prompts: send,
        })
        .await
        .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(45), owner.wait())
        .await
        .expect("bounded actual Engine, Runtime and Q/Closed/D completion")
        .unwrap();
    assert_eq!(result["structuredContent"]["status"], "succeeded");
    assert_eq!(
        result["structuredContent"]["outputs"],
        json!({"answer":"hello world"})
    );
    assert!(
        receive.try_recv().is_err(),
        "finite peer must not need a human response"
    );
    assert!(owner.released());
    assert!(crate::integration::marked_owner::incurred(&lab.caller).is_empty());
    assert!(!owner.control().authority.live.load(Ordering::Acquire));
    let maintenance = Store::maintenance_lock(&lab.database, &operation).unwrap();
    drop(maintenance);

    let snapshot = lab.api.snapshot(&lab.caller, &operation).unwrap();
    assert_eq!(snapshot.operation.status, FlowStatus::Succeeded);
    assert_eq!(
        snapshot.operation.controller_phase,
        ControllerPhase::Detached
    );
    assert_eq!(
        snapshot.output.as_ref().unwrap().structured,
        json!({"answer":"hello world"})
    );
    assert_eq!(snapshot.usage.turns, 1);
    for (total, expected) in [
        (&snapshot.usage.input_tokens, 3),
        (&snapshot.usage.output_tokens, 5),
        (&snapshot.usage.cache_read_tokens, 7),
        (&snapshot.usage.cache_write_tokens, 3),
    ] {
        assert_eq!(total.known_sum, expected);
        assert!(total.complete);
        assert_eq!(total.unknown_turns, 0);
    }
    assert_eq!(
        std::fs::read_to_string(lab.workspace.join("order")).unwrap(),
        format!("start:{INPUT}\nend:{INPUT}\n")
    );
    let node = lab
        .api
        .store
        .node(&crate::store::node_instance_id(&flow, "worker"))
        .unwrap();
    assert_eq!(node.status, NodeStatus::Succeeded);
    assert_eq!(node.attempt, 1);
    let launches = lab.api.store.agent_launches(&flow).unwrap();
    assert_eq!(launches.len(), 1);
    let launch = &launches[0];
    assert!(launch.authorized && launch.closed && !launch.revoked);
    let purpose = launch.purpose.as_ref().expect("actual marked birth");
    purpose.validate().unwrap();
    assert_eq!(purpose.operation_id, operation);
    assert_eq!(purpose.root_flow_id, flow);
    assert_eq!(purpose.birth_flow_id, flow);
    assert_eq!(purpose.physical_node_id, node.id);
    assert_eq!(purpose.attempt, 1);
    assert_eq!(purpose.controller_epoch, 1);
    assert_eq!(launch.birth_node_id, node.id);
    assert_eq!(launch.birth_attempt, 1);
    let ready = launch.ready.as_ref().unwrap().plain().unwrap();
    ready.validate().unwrap();
    assert_eq!(
        ready.protocol,
        crate::agent_process::plain_protocol::LINUX_PROTOCOL
    );
    assert_eq!(ready.nonce, launch.nonce);
    assert_eq!(ready.purpose, *purpose);
    let historical = crate::integration::plain_history::request(
        &lab.api.store.connection,
        purpose,
        &launch.nonce,
    )
    .unwrap();
    assert_eq!(
        historical.protocol,
        crate::agent_process::plain_protocol::LINUX_PROTOCOL
    );
    assert_eq!(historical.origin, *purpose);
    assert_eq!(historical.request_hash, launch.request_hash);

    lab.api.store.verify_chain().unwrap();
    let events = lab.api.store.events(Some(&flow)).unwrap();
    let unique = |kind: &str| {
        let found = events
            .iter()
            .filter(|event| event.kind == kind)
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1, "exact durable {kind}");
        found[0].seq
    };
    let started = unique("AgentLaunchStarted");
    let owned = unique("AgentLaunchOwned");
    let authorized = unique("AgentLaunchAuthorized");
    let dispatch = unique("prompt_dispatch");
    let reports = events
        .iter()
        .filter(|event| event.kind == "usage_update")
        .collect::<Vec<_>>();
    assert_eq!(
        reports.len(),
        2,
        "pending and actual report for the sole finite turn"
    );
    assert_eq!(
        reports
            .iter()
            .map(|event| event.payload["source"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["pending_turn", "prompt_response"]
    );
    let pending_usage = reports[0];
    let actual_usage = reports[1];
    let prompt = events
        .iter()
        .find(|event| event.kind == "prompt_dispatch")
        .unwrap();
    assert!(
        prompt.payload["turn_id"]
            .as_str()
            .is_some_and(|turn| !turn.is_empty())
    );
    for report in &reports {
        assert_eq!(report.flow_instance_id, flow);
        assert_eq!(report.node_instance_id.as_deref(), Some(node.id.as_str()));
        assert_eq!(report.payload["attempt"], 1);
        assert_eq!(report.payload["turn_id"], prompt.payload["turn_id"]);
    }
    assert_eq!(prompt.node_instance_id.as_deref(), Some(node.id.as_str()));
    assert_eq!(prompt.payload["attempt"], 1);
    assert_eq!(
        pending_usage.payload["usage"],
        json!({"input_tokens":null,
        "output_tokens":null,"cache_read_tokens":null,"cache_write_tokens":null})
    );
    assert_eq!(
        actual_usage.payload["usage"],
        json!({"input_tokens":3,
        "output_tokens":5,"cache_read_tokens":7,"cache_write_tokens":3})
    );
    let complete = unique("NodeComplete");
    let quiescing = unique("IntegrationDriverQuiescing");
    let closed = unique("AgentLaunchClosed");
    let detached = unique("IntegrationDriverDetached");
    assert!(started < owned && owned < authorized && authorized < dispatch);
    assert!(pending_usage.seq < dispatch);
    assert!(dispatch < actual_usage.seq && actual_usage.seq < complete);
    // Natural terminal Engine cleanup may close native custody before the
    // producer returns. Actual Q and authentic Closed must both precede D;
    // Q is not an order requirement imposed on earlier business retirement.
    assert!(complete < closed && closed < detached);
    assert!(complete < quiescing && quiescing < detached);
    assert!(
        events
            .iter()
            .all(|event| event.kind != "AgentLaunchRevoked")
    );

    // Derive delivery identity directly from the durable log, compare complete
    // encoded events, then exercise real ordered receipts and idempotent ACK.
    let expected = lab
        .api
        .store
        .events(None)
        .unwrap()
        .iter()
        .map(crate::event::encode)
        .collect::<crate::Result<Vec<_>>>()
        .unwrap();
    let mut delivered = Vec::new();
    let mut ids = BTreeSet::new();
    for _ in 0..8 {
        let batch = lab.api.store.outbox_claim(CONSUMER, 128).unwrap();
        if batch.is_empty() {
            break;
        }
        for delivery in batch {
            assert!(ids.insert(delivery.event.event_id.clone()));
            delivered.push(crate::event::encode(&delivery.event).unwrap());
            lab.api
                .store
                .outbox_ack(CONSUMER, &delivery.event.event_id, &delivery.receipt)
                .unwrap();
            lab.api
                .store
                .outbox_ack(CONSUMER, &delivery.event.event_id, &delivery.receipt)
                .unwrap();
        }
    }
    assert_eq!(delivered, expected);
    assert!(
        lab.api
            .store
            .outbox_claim(CONSUMER, 128)
            .unwrap()
            .is_empty()
    );
    let frozen_usage = serde_json::to_value(&snapshot.usage).unwrap();
    let page = lab.api.events(&lab.caller, &operation, None, 128).unwrap();
    assert!(page.caught_up);
    assert_eq!(
        page.items
            .iter()
            .map(|item| item.status)
            .collect::<Vec<_>>(),
        ["in_progress", "completed"]
    );
    assert_eq!(
        page.items
            .iter()
            .map(|item| item.event_id.clone())
            .collect::<Vec<_>>(),
        events
            .iter()
            .filter(|event| matches!(event.kind.as_str(), "NodeStart" | "NodeComplete"))
            .map(|event| event.event_id.clone())
            .collect::<Vec<_>>()
    );
    let tail = lab
        .api
        .events(&lab.caller, &operation, Some(&page.cursor), 128)
        .unwrap();
    assert!(tail.caught_up && tail.items.is_empty());
    assert_eq!(
        serde_json::to_value(&tail.snapshot.usage).unwrap(),
        frozen_usage
    );
    let fresh = Integration::open(&lab.database).unwrap();
    assert_eq!(
        serde_json::to_value(fresh.snapshot(&lab.caller, &operation).unwrap().usage).unwrap(),
        frozen_usage
    );
    assert_eq!(
        fresh
            .store
            .events(None)
            .unwrap()
            .iter()
            .map(crate::event::encode)
            .collect::<crate::Result<Vec<_>>>()
            .unwrap(),
        expected
    );
    fresh.store.verify_chain().unwrap();
}
