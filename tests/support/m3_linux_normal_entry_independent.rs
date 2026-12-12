//! One finite source-only external ordinary-build representative.
//! Mount ONLY as a child of immutable m3_linux_l6_independent.rs; it reuses
//! Seed/creator mechanics on a fresh fixture, never the old G1/G2 group body.
#![cfg(all(
    test,
    target_os = "linux",
    feature = "integration",
    feature = "test-hooks"
))]

use super::*;

const NORMAL_GROUP: &str = "independent_linux_normal_public_recovery_entry";
const NORMAL_ROLE: &str = "M3_LINUX_NORMAL_CREATOR_ROLE";
const NORMAL_ROOT: &str = "M3_LINUX_NORMAL_ROOT";
const NORMAL_DONE: &str = "NORMAL_PUBLIC_RECOVERY_EXPLICIT_CONTINUE_DONE";

struct NormalChild {
    child: Child,
    output: BufReader<tokio::process::ChildStdout>,
}
impl NormalChild {
    async fn spawn(seed: &Seed, creator_role: bool, deadline: Instant) -> Self {
        assert!(Instant::now() < deadline);
        let mut command = if creator_role {
            let binary = setting("M3_LINUX_NORMAL_TEST_BINARY");
            assert_eq!(
                binary,
                std::env::current_exe().unwrap().canonicalize().unwrap()
            );
            let selector = format!(
                "{}::{NORMAL_GROUP}",
                module_path!().strip_prefix("acpflow::").unwrap()
            );
            let mut command = tokio::process::Command::new(binary);
            command.args([
                selector.as_str(),
                "--ignored",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ]);
            command.env(NORMAL_ROLE, "creator");
            command
        } else {
            // This is a separately frozen ELF linked to a normal acpflow rlib,
            // not this libtest, an included module or a qualification factory.
            let mut command = tokio::process::Command::new(setting("M3_LINUX_NORMAL_CONSUMER"));
            command.env_remove(NORMAL_ROLE);
            command
        };
        let role = if creator_role {
            "normal-creator"
        } else {
            "normal-consumer"
        };
        let error = std::fs::File::create(seed.root.join(format!("{role}.stderr.log"))).unwrap();
        let mut child = command
            .env(NORMAL_ROOT, &seed.root)
            .env_remove(ROLE_ENV)
            .env_remove(ROOT_ENV)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(error))
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        timeout_at(
            deadline,
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(seed.credential.expose_for_protected_storage()),
        )
        .await
        .unwrap()
        .unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output }
    }
    async fn stage(&mut self, expected: &str, deadline: Instant) {
        let mut line = Vec::with_capacity(128);
        loop {
            let mut byte = [0u8; 1];
            timeout_at(deadline, self.output.read_exact(&mut byte))
                .await
                .unwrap()
                .unwrap();
            if byte[0] == b'\n' {
                if line == expected.as_bytes() {
                    break;
                }
                line.clear();
            } else {
                assert!(line.len() < 4096);
                line.push(byte[0]);
            }
        }
    }
    async fn creator_exit(mut self, deadline: Instant) {
        assert!(self.child.try_wait().unwrap().is_none());
        timeout_at(deadline, self.child.stdin.as_mut().unwrap().write_all(b"x"))
            .await
            .unwrap()
            .unwrap();
        drop(self.child.stdin.take());
        assert!(
            timeout_at(deadline, self.child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
    async fn join(mut self, deadline: Instant) {
        drop(self.child.stdin.take());
        assert!(
            timeout_at(deadline, self.child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "source/artifact/command review required: fresh creator plus ordinary external recovery ELF"]
async fn independent_linux_normal_public_recovery_entry() {
    let deadline = Instant::now() + SPAN;
    if let Some(role) = std::env::var_os(NORMAL_ROLE) {
        assert_eq!(role, "creator");
        ordinary();
        let root = setting(NORMAL_ROOT);
        protected(&root);
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        std::io::stdin().read_exact(&mut bytes[..]).unwrap();
        let credential = Credential::from_bytes(*bytes);
        // Actual original Start/Owner/live producer/Agent/Approval, ending in
        // _exit while its original resources remain held. No old group rerun.
        creator(&root, &credential, deadline).await
    }
    ordinary();
    let seed = Seed::new();
    // Distinct new empty real installation for public wrong-DB refusal. Setup
    // APIs only: no copied DB, projection writes, proof flags or SQL fixtures.
    let other = seed.root.join("negative-other.db");
    let mut other_api = Integration::setup(Store::open(&other).unwrap()).unwrap();
    other_api.store.enable_integration_questions().unwrap();
    drop(other_api);
    assert_eq!(
        upgrade::guard2(
            &other,
            &seed.root.join("protected/negative-before-guard2.db")
        )
        .unwrap(),
        2
    );
    let mut creator_child = NormalChild::spawn(&seed, true, deadline).await;
    creator_child.stage(CREATOR_READY, deadline).await;
    assert!(creator_child.child.try_wait().unwrap().is_none());
    let original = report(&seed.root);
    let operation = original["operation"].as_str().unwrap();
    let flow = original["flow"].as_str().unwrap();
    operation_busy(&seed.root, operation);
    stable_agent(&seed.root, flow, &original["usage"]);
    outbox_pending(&seed.root);
    creator_child.creator_exit(deadline).await; // exact original child joined
    // Only after actual creator exit start a fresh process with empty local
    // registries, normal-library public binding and new actual Caller.
    let mut consumer = NormalChild::spawn(&seed, false, deadline).await;
    consumer.stage(NORMAL_DONE, deadline).await;
    consumer.join(deadline).await;

    // The result file is diagnostic, never a fixture/proof input to product.
    // Verify real durable state independently after both children are joined.
    let mut api = Integration::open(&database(&seed.root)).unwrap();
    let caller = authenticated(&mut api, &seed.root, &seed.credential);
    let snapshot = api.snapshot(&caller, operation).unwrap();
    assert_eq!(snapshot.operation.controller_epoch, 2);
    assert_eq!(
        snapshot.operation.controller_phase,
        ControllerPhase::Detached
    );
    assert_eq!(snapshot.operation.status, FlowStatus::Succeeded);
    assert_eq!(
        snapshot.output.unwrap().structured,
        json!({"answer":"hello world"})
    );
    assert_eq!(
        api.store.flows().unwrap().len(),
        1,
        "no rejected Start operation"
    );
    let launches = api.store.agent_launches(flow).unwrap();
    assert_eq!(launches.len(), 1);
    let launch = &launches[0];
    assert!(launch.authorized && launch.closed && !launch.revoked);
    let purpose = launch.purpose.as_ref().unwrap();
    purpose.validate().unwrap();
    assert_eq!(purpose.operation_id, operation);
    assert_eq!(purpose.root_flow_id, flow);
    assert_eq!(purpose.birth_flow_id, flow);
    assert_eq!(
        purpose.physical_node_id,
        crate::store::node_instance_id(flow, "worker")
    );
    assert_eq!(purpose.attempt, 1);
    assert_eq!(purpose.controller_epoch, 1);
    let ready = launch.ready.as_ref().unwrap().plain().unwrap();
    assert_eq!(
        ready.protocol,
        crate::agent_process::plain_protocol::LINUX_PROTOCOL
    );
    assert_eq!(ready.purpose, *purpose);
    let terminal = events(&seed.root, flow);
    assert_eq!(count(&terminal, "AgentLaunchClosed"), 1);
    let closed = terminal
        .iter()
        .find(|entry| entry.kind == "AgentLaunchClosed")
        .unwrap();
    assert_eq!(
        closed.payload["agent_control"]["ready_hash"],
        ready.close_hash().unwrap()
    );
    assert_eq!(closed.payload["agent_control"]["nonce"], original["nonce"]);
    assert_eq!(
        closed.payload["agent_control"]["callbacks"],
        "parent_exited"
    );
    let q1 = epoch_event(&terminal, "IntegrationDriverQuiescing", 1);
    let d1 = epoch_event(&terminal, "IntegrationDriverDetached", 1);
    let attached = epoch_event(&terminal, "IntegrationDriverAttached", 2);
    let q2 = epoch_event(&terminal, "IntegrationDriverQuiescing", 2);
    let d2 = epoch_event(&terminal, "IntegrationDriverDetached", 2);
    assert!(q1 < closed.seq && closed.seq < d1 && d1 < attached && attached < q2 && q2 < d2);
    stable_agent(&seed.root, flow, &original["usage"]);
    locks_free(&seed.root, operation, flow);
    outbox_pending(&seed.root);
}
