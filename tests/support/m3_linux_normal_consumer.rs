//! Independent ordinary-library consumer. SOURCE ONLY; not an executable grant.
//! Build as a separate Cargo binary, acpflow dependency features=["integration"],
//! without test-hooks. No module inclusion in acpflow and no cfg(test) library.
#[cfg(test)]
compile_error!("this representative must link the ordinary library, not libtest");
#[cfg(not(target_os = "linux"))]
compile_error!("this representative is Linux only");

use acpflow::{
    Error,
    event::{self, Event},
    integration::{
        NativeCleanupState,
        facade::{Caller, ControllerPhase, Credential, Integration},
        native::PlainAgentSelection,
        request::Request,
    },
    state::{FlowStatus, NodeStatus},
    store::{self, Store},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::{Instant, timeout_at};

const DONE: &str = "NORMAL_PUBLIC_RECOVERY_EXPLICIT_CONTINUE_DONE";
const INPUT: &str = "L6_INDEPENDENT_PUBLIC_ONCE";
const SPAN: Duration = Duration::from_secs(180);

fn parse(value: Value) -> Request {
    Request::parse(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn command(action: &str, operation: &str, epoch: u64) -> Request {
    parse(json!({"v":1,"action":action,"operationId":operation,"controllerEpoch":epoch}))
}
fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn entries(database: &Path, flow: &str) -> Vec<Event> {
    Store::with_read_only_snapshot(database, |store| {
        store.verify_chain()?;
        store.events(Some(flow))
    })
    .unwrap()
}
fn encoded(entries: &[Event]) -> Vec<String> {
    entries
        .iter()
        .map(event::encode)
        .collect::<acpflow::Result<_>>()
        .unwrap()
}
fn count(entries: &[Event], kind: &str) -> usize {
    entries.iter().filter(|entry| entry.kind == kind).count()
}
fn epoch(entries: &[Event], kind: &str, expected: u64) -> i64 {
    let found = entries
        .iter()
        .filter(|entry| entry.kind == kind && entry.payload["controller_epoch"] == expected)
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "exact one epoch event");
    found[0].seq
}
fn stable(api: &Integration, caller: &Caller, root: &Path, original: &Value) {
    let operation = original["operation"].as_str().unwrap();
    let flow = original["flow"].as_str().unwrap();
    assert_eq!(
        serde_json::to_value(api.snapshot(caller, operation).unwrap().usage).unwrap(),
        original["usage"]
    );
    let history = entries(&root.join("actual.db"), flow);
    for kind in [
        "AgentLaunchStarted",
        "AgentLaunchOwned",
        "AgentLaunchAuthorized",
        "prompt_dispatch",
    ] {
        assert_eq!(count(&history, kind), 1, "no Agent replay: {kind}");
    }
    assert_eq!(count(&history, "usage_update"), 2);
    Store::with_read_only_snapshot(&root.join("actual.db"), |store| {
        let worker = store.node(&store::node_instance_id(flow, "worker"))?;
        assert_eq!(worker.status, NodeStatus::Succeeded);
        assert_eq!(worker.attempt, 1);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("workspace/order")).unwrap(),
        format!("start:{INPUT}\nend:{INPUT}\n")
    );
}
fn authenticated(api: &mut Integration, seed: &Value, credential: &Credential) -> Caller {
    api.authenticate(seed["principal"].as_str().unwrap(), credential)
        .unwrap()
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    assert!(unsafe {
        libc::getuid() == 1000
            && libc::geteuid() == 1000
            && libc::getgid() == 1000
            && libc::getegid() == 1000
            && libc::getgroups(0, std::ptr::null_mut()) == 0
    });
    let deadline = Instant::now() + SPAN;
    let root = PathBuf::from(std::env::var_os("M3_LINUX_NORMAL_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    let database = root.join("actual.db");
    let declaration = root.join("protected/host.json");
    let seed = read_json(&root.join("seed.json"));
    let original = read_json(&root.join("creator-report.json"));
    let operation = original["operation"].as_str().unwrap();
    let flow = original["flow"].as_str().unwrap();
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    std::io::stdin().read_exact(&mut secret[..]).unwrap();
    let credential = Credential::from_bytes(*secret);

    // Public metadata is deliberately insufficient to construct a bound host.
    // Parsing this owned declaration here is ONLY a negative unbound-selection
    // control. The positive path below independently uses the protected reader.
    let roles: BTreeMap<String, acpflow::agent_process::plain_model::Deployment> =
        serde_json::from_value(read_json(&declaration)["nodes"].clone()).unwrap();
    let before = encoded(&entries(&database, flow));
    assert_eq!(
        before,
        serde_json::from_value::<Vec<String>>(original["events"].clone()).unwrap()
    );
    let generic = PlainAgentSelection::new(roles).unwrap();
    assert!(
        Integration::open(&database)
            .unwrap()
            .with_linux_plain_recovery_host(generic)
            .is_err()
    );
    // A distinct fresh, real schema11/guard2 installation is prepared by the
    // coordinator through production setup APIs, never copied from this DB.
    let other = root.join("negative-other.db");
    assert!(PlainAgentSelection::from_linux_recovery_file(&other, &declaration).is_err());
    let bound = PlainAgentSelection::from_linux_recovery_file(&database, &declaration).unwrap();
    assert!(
        Integration::open(&other)
            .unwrap()
            .with_linux_plain_recovery_host(bound)
            .is_err()
    );
    assert_eq!(encoded(&entries(&database, flow)), before);

    // This is the ordinary public binding/factory and a newly authenticated
    // actual Caller in this fresh process. No qualification constructor exists
    // in this source, and the dependency must be built with cfg(test)=false.
    let selected = PlainAgentSelection::from_linux_recovery_file(&database, &declaration).unwrap();
    let mut api = Integration::open(&database)
        .unwrap()
        .with_linux_plain_recovery_host(selected)
        .unwrap();
    let caller = authenticated(&mut api, &seed, &credential);
    let initial = api.snapshot(&caller, operation).unwrap();
    assert_eq!(initial.operation.controller_epoch, 1);
    assert_eq!(initial.operation.controller_phase, ControllerPhase::Active);
    assert_eq!(initial.operation.status, FlowStatus::WaitingHuman);
    assert_eq!(
        serde_json::to_value(initial.usage).unwrap(),
        original["usage"]
    );
    // Recovery-only selection cannot open ordinary marked Start.
    assert!(
        api.start(
            &caller,
            &parse(json!({"v":1,"action":"start",
        "workflow":initial.operation.workflow,"revision":seed["revision"],"input":{},
        "idempotencyKey":"normal-recovery-does-not-admit-start"}))
        )
        .is_err()
    );
    assert_eq!(encoded(&entries(&database, flow)), before);

    let recovery = api
        .begin_native_cleanup(&caller, &command("detach", operation, 1))
        .unwrap();
    loop {
        assert!(Instant::now() < deadline);
        match recovery.confirm_cleanup() {
            Ok(NativeCleanupState::Complete) => break,
            Ok(NativeCleanupState::Pending) | Err(Error::Busy) => tokio::task::yield_now().await,
            Err(_) => panic!("real normal-library cleanup failed"),
        }
    }
    let cleaned = entries(&database, flow);
    let q1 = epoch(&cleaned, "IntegrationDriverQuiescing", 1);
    let d1 = epoch(&cleaned, "IntegrationDriverDetached", 1);
    let closed = cleaned
        .iter()
        .filter(|entry| entry.kind == "AgentLaunchClosed")
        .collect::<Vec<_>>();
    assert_eq!(closed.len(), 1);
    assert!(q1 < closed[0].seq && closed[0].seq < d1);
    assert_eq!(
        closed[0].payload["agent_control"]["nonce"],
        original["nonce"]
    );
    assert_eq!(
        closed[0].payload["agent_control"]["callbacks"],
        "parent_exited"
    );
    stable(&api, &caller, &root, &original);

    let actor = timeout_at(
        deadline,
        recovery.attach(&caller, &command("attach", operation, 1)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(actor.epoch(), 2);
    assert!(!actor.released());
    let acquired = api.snapshot(&caller, operation).unwrap();
    assert_eq!(acquired.operation.controller_epoch, 2);
    assert_eq!(acquired.operation.controller_phase, ControllerPhase::Active);
    assert_eq!(acquired.operation.status, FlowStatus::WaitingHuman);
    let paused = encoded(&entries(&database, flow));
    let approvals = api.approvals(&caller, operation).unwrap();
    assert_eq!(approvals.len(), 1);
    let _snapshot = api.snapshot(&caller, operation).unwrap();
    let _replay = api.events(&caller, operation, None, 128).unwrap();
    assert_eq!(encoded(&entries(&database, flow)), paused);
    stable(&api, &caller, &root, &original);
    let other_session = authenticated(&mut api, &seed, &credential);
    assert!(
        timeout_at(
            deadline,
            actor.continue_operation(&other_session, &command("continue", operation, 2))
        )
        .await
        .unwrap()
        .is_err()
    );
    assert!(
        timeout_at(
            deadline,
            actor.continue_operation(&caller, &command("continue", operation, 1))
        )
        .await
        .unwrap()
        .is_err()
    );
    let approval = &approvals[0];
    let decision = parse(
        json!({"v":1,"action":"decide","operationId":operation,"controllerEpoch":2,
        "requestId":approval.request_id,"generation":approval.generation,"decision":"approve"}),
    );
    assert!(actor.decide(&other_session, &decision).is_err());
    assert_eq!(encoded(&entries(&database, flow)), paused);
    assert!(
        actor
            .decide(&caller, &decision)
            .unwrap()
            .continuation_required
    );
    assert!(!actor.released());
    stable(&api, &caller, &root, &original);
    assert_eq!(
        api.snapshot(&caller, operation).unwrap().operation.status,
        FlowStatus::Running
    );
    let decided = encoded(&entries(&database, flow));
    let _replay = api.events(&caller, operation, None, 128).unwrap();
    assert_eq!(encoded(&entries(&database, flow)), decided);

    // Explicit current-session epoch2 Continue is the sole drive request.
    let outcome = timeout_at(
        deadline,
        actor.continue_operation(&caller, &command("continue", operation, 2)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(outcome.status, FlowStatus::Succeeded);
    assert_eq!(
        outcome.output.unwrap().structured,
        json!({"answer":"hello world"})
    );
    assert!(
        actor.released(),
        "terminal return requires actual Owner teardown"
    );
    let final_snapshot = api.snapshot(&caller, operation).unwrap();
    assert_eq!(final_snapshot.operation.controller_epoch, 2);
    assert_eq!(
        final_snapshot.operation.controller_phase,
        ControllerPhase::Detached
    );
    assert_eq!(final_snapshot.operation.status, FlowStatus::Succeeded);
    assert_eq!(
        final_snapshot.output.unwrap().structured,
        json!({"answer":"hello world"})
    );
    stable(&api, &caller, &root, &original);
    let terminal = entries(&database, flow);
    assert_eq!(count(&terminal, "AgentLaunchClosed"), 1);
    let attached = epoch(&terminal, "IntegrationDriverAttached", 2);
    let q2 = epoch(&terminal, "IntegrationDriverQuiescing", 2);
    let d2 = epoch(&terminal, "IntegrationDriverDetached", 2);
    assert!(d1 < attached && attached < q2 && q2 < d2);
    let tail = encoded(&terminal);
    timeout_at(deadline, actor.close()).await.unwrap().unwrap();
    timeout_at(deadline, recovery.confirm_attachment_cleanup())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        recovery.confirm_cleanup().unwrap(),
        NativeCleanupState::Complete
    );
    assert_eq!(encoded(&entries(&database, flow)), tail);
    std::fs::write(
        root.join("normal-public-result.json"),
        serde_json::to_vec(&json!({
            "case":"ordinary-library-recovery-representative","epoch":2,"status":"succeeded",
            "agent_launches":1,"prompt_dispatches":1,"usage":original["usage"],
            "q1":q1,"closed":closed[0].seq,"d1":d1,"attached":attached,"q2":q2,"d2":d2
        }))
        .unwrap(),
    )
    .unwrap();
    std::io::stdout()
        .write_all(format!("{DONE}\n").as_bytes())
        .unwrap();
    std::io::stdout().flush().unwrap();
    // Own public lifetime already closed; a normal return joins the child.
}
