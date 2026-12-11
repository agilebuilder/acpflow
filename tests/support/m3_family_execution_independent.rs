//! Independent actual family component qualification with explicit external fixtures.
//! Child of integration::family_setup; requires Windows and the integration feature.
//! Production API only, no hooks/admission bypass/native or SQL fabrication.
#![cfg(all(test, windows, feature = "integration"))]
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    code::integration_worker::FAMILY_MODE,
    definition::LoadedDefinition,
    integration::{facade::Integration, question::QuestionPolicy, request::Request},
    vault::{UnlockedVault, Vault},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const SECRET: &str = "ACPFLOW_FAMILY_EXECUTION_TEST";
const PASSWORD: &[u8] = b"public-synthetic-family-setup-only-password";
struct Fixture {
    root: PathBuf,
    database: PathBuf,
    launcher: Asset,
    worker_asset: Asset,
    vault: Arc<UnlockedVault>,
    credentials: std::sync::Mutex<Option<(String, crate::integration::facade::Credential)>>,
}
fn selected(name: &str) -> PathBuf {
    let value =
        PathBuf::from(std::env::var_os(name).expect("reviewed real fixture bytes required"));
    assert!(value.is_absolute() && value.is_file());
    dunce::canonicalize(value).unwrap()
}
fn asset(path: &Path) -> Asset {
    let bytes = std::fs::read(path).unwrap();
    Asset {
        path: path.to_str().unwrap().to_owned(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: bytes.len() as u64,
    }
}
impl Fixture {
    fn new() -> Self {
        let directory = tempfile::Builder::new()
            .prefix("acpflow-family-setup-independent-")
            .tempdir()
            .unwrap();
        let root = dunce::canonicalize(directory.path()).unwrap();
        let _retained = directory.keep();
        eprintln!("FAMILY_EXECUTION_TASK_ROOT={}", root.display());
        let private = root.join("private");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let database = root.join("state.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        crate::integration::upgrade::guard2(&database, &private.join("original.db")).unwrap();
        let key = Vault::new(&database, &private.join("key.json")).unwrap();
        key.initialize(PASSWORD).unwrap();
        key.register(SECRET, "public-synthetic-family-execution-value", PASSWORD)
            .unwrap();
        let vault = Arc::new(key.unlock(PASSWORD).unwrap());
        let launcher_path = root.join("launcher.exe");
        let worker_path = root.join("worker.exe");
        std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher_path).unwrap();
        std::fs::copy(selected("M3_PLAIN_CODE_WORKER"), &worker_path).unwrap();
        assert!(
            asset(&worker_path).sha256
                == "0c39a8087d4957ec049023495460773d6cdd0c651a4c270e20ac2dd0b77f67c3"
        );
        std::fs::copy(selected("M3_FAMILY_EXECUTION_PEER"), root.join("peer.py")).unwrap();
        std::fs::create_dir(root.join("traces")).unwrap();
        std::fs::write(root.join("response.schema.json"),serde_json::to_vec(&json!({"type":"object","properties":{"role":{"type":"string"},"secret_present":{"type":"boolean"},"public_item":{"type":"string"}},"required":["role","secret_present"],"additionalProperties":false})).unwrap()).unwrap();
        Self {
            root,
            database,
            launcher: asset(&launcher_path),
            worker_asset: asset(&worker_path),
            vault,
            credentials: std::sync::Mutex::new(None),
        }
    }
    fn api(&self) -> Integration {
        Integration::open(&self.database).unwrap()
    }
    fn plain(&self, role: &str) -> PlainAgentSelection {
        PlainAgentSelection::new(BTreeMap::from([(
            role.to_owned(),
            Deployment::WindowsJob {
                launcher: self.launcher.clone(),
            },
        )]))
        .unwrap()
    }
    fn secrets(&self) -> SecretAgentHost {
        SecretAgentHost::windows(self.vault.clone(), Path::new(&self.launcher.path)).unwrap()
    }
    fn worker(&self, mode: &str) -> IntegrationWorker {
        IntegrationWorker {
            version: 1,
            mode: mode.to_owned(),
            executor: crate::code::EXECUTOR_VERSION.to_owned(),
            asset: self.worker_asset.clone(),
        }
    }
    fn family(&self) -> Integration {
        self.api()
            .with_same_process_family_host(
                self.plain("plain"),
                self.secrets(),
                self.worker(FAMILY_MODE),
            )
            .unwrap()
    }

    fn loaded(&self, label: &str, document: Value) -> LoadedDefinition {
        let source = self.root.join(format!("{label}.json"));
        std::fs::write(&source, serde_json::to_vec(&document).unwrap()).unwrap();
        LoadedDefinition::load(&source).unwrap()
    }
    fn document(&self) -> Value {
        json!({"acpflow_version":"1","flow":{"id":"family_execution","contract_version":"1","outputs":[{"name":"ok","from":"nodes.compute.output.structured.ok"}]},
            "runtimes":{"plain_runtime":{"command":selected("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B","-u",self.root.join("peer.py"),"plain",self.root.join("traces")]},
                "secret_runtime":{"command":selected("M3_PLAIN_ACP_PYTHON"),"args":["-I","-B","-u",self.root.join("peer.py"),"secret",self.root.join("traces")],"secret_env_allowlist":[SECRET]}},
            "nodes":[{"id":"plain","type":"agent","runtime":"plain_runtime","permission":"require_approval",
                "input":{"template":"{{index}}:{{item}}"},"workdir_policy":{"deny":["^private/"]},
                "output_contract":{"structured":"json_final","schema_ref":"response.schema.json"},
                "fan_out":{"items":"flow.input.items","max_items":2,"concurrency":2,"failure_policy":"collect"}},
                {"id":"secret","type":"agent","runtime":"secret_runtime","permission":"require_approval",
                "secrets":[SECRET],"input":{"template":"synthetic public input"},"output_contract":{"structured":"json_final","schema_ref":"response.schema.json"}},
                {"id":"compute","type":"code","input":{"source":"nodes.secret.output"},"code":"if(input.node_id !== 'secret' || input.envelope_version !== '1' || input.stop_reason !== 'end_turn' || !input.usage || input.structured.role !== 'secret' || input.structured.secret_present !== true) throw new Error('full S envelope missing'); return {ok:true};",
                "limits":{"timeout_ms":3000,"memory_mb":64,"stack_kb":256,"output_bytes":4096}}],
            "edges":[{"id":"begin","from":"start","to":"plain"},
                {"id":"ps","from":"plain","to":"secret"},{"id":"sc","from":"secret","to":"compute"},
                {"id":"end","from":"compute","to":"end"}]})
    }
    fn questions(&self) -> QuestionPolicy {
        QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#).unwrap()
    }
    fn register(
        &self,
        api: &mut Integration,
        id: &str,
        definition: &LoadedDefinition,
    ) -> crate::Result<String> {
        api.register_interactive_workflow(id, definition, &self.root, &self.questions())
    }
}

use crate::{
    engine::Engine,
    integration::{
        facade::Caller,
        marked_owner::Owner,
        mcp_form::{Broker, Prompt},
    },
    state::{FlowStatus, NodeStatus},
};
use std::{
    collections::BTreeSet, fs::OpenOptions, os::windows::fs::OpenOptionsExt, sync::Weak,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
const VALUE: &str = "public-synthetic-family-execution-value";
async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(80), f)
        .await
        .expect("actual family deadline")
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::write(self.root.join("traces/release-plain"), b"unblock on exit");
    }
}
impl Fixture {
    fn release(&self) {
        std::fs::write(self.root.join("traces/release-plain"), b"release actual P").unwrap();
    }
    fn store(&self) -> Store {
        Store::open_read_only(&self.database).unwrap()
    }
    fn records(&self) -> Vec<Value> {
        std::fs::read_dir(self.root.join("traces"))
            .unwrap()
            .map(|x| x.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .flat_map(|p| serde_json::from_slice::<Vec<Value>>(&std::fs::read(p).unwrap()).unwrap())
            .collect()
    }
    async fn both_prompted(&self) {
        bounded(async {
            loop {
                let n = self
                    .records()
                    .iter()
                    .filter(|r| r["role"] == "plain" && r["kind"] == "prompt_entered")
                    .count();
                assert!(n <= 2);
                if n == 2 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            !self
                .records()
                .iter()
                .any(|r| r["kind"] == "prompt_completed")
        );
    }
    fn pin_held(&self) {
        assert_eq!(
            OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&self.worker_asset.path)
                .err()
                .unwrap()
                .raw_os_error(),
            Some(32)
        );
    }
    async fn start(
        &self,
        key: &str,
    ) -> (
        Arc<Owner>,
        Arc<Caller>,
        String,
        String,
        Weak<Engine>,
        mpsc::Receiver<Prompt>,
    ) {
        let mut api = self.family();
        let loaded = self.loaded("actual", self.document());
        let revision = self.register(&mut api, "actual-family", &loaded).unwrap();
        let (principal, credential) = api.create_principal().unwrap();
        api.allow_workflow(&principal, "actual-family", &revision)
            .unwrap();
        let caller = Arc::new(api.authenticate(&principal, &credential).unwrap());
        *self.credentials.lock().unwrap() = Some((principal, credential));
        let receipt=api.start(&caller,&Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"actual-family","revision":revision,"input":{"items":["red","blue"]},"idempotencyKey":key})).unwrap()).unwrap()).expect("Root must separately qualify and enable admission; no bypass");
        let owner = Owner::register(receipt.controller.unwrap(), caller.clone()).unwrap();
        let op = receipt.view.operation_id;
        let root = receipt.view.flow_id;
        let (prompts, receive) = mpsc::channel(8);
        let broker = Broker {
            caller: caller.clone(),
            prompts,
        };
        let (send, actual) = oneshot::channel();
        owner
            .start_producer(Arc::new(|_| Ok(())), None, move |live, path| async move {
                let e = live.retained_engine();
                let weak = Arc::downgrade(&e);
                drop(e);
                let _ = send.send(weak);
                crate::integration::mcp_form::drive(live, path, broker).await
            })
            .await
            .unwrap();
        let weak = bounded(actual).await.unwrap();
        let c = owner.control();
        let bound = c.engine.lock().unwrap().engine.clone().unwrap();
        assert!(Weak::ptr_eq(&weak, &bound));
        (owner, caller, op, root, weak, receive)
    }
    fn closed(&self, owner: &Arc<Owner>, _caller: &Caller, op: &str, root: &str, success: bool) {
        assert!(owner.released(), "wait result is not cleanup proof");
        let s = self.store();
        s.verify_chain().unwrap();
        crate::recovery::scan(&s).unwrap();
        let ids = crate::integration::family_snapshot::validate(&s, root).unwrap();
        assert_eq!(ids.len(), 3);
        assert_eq!(s.flows().unwrap().len(), 3);
        assert!(!crate::integration::marked_owner::unreleased(s.database_path(), op).unwrap());
        let events = s.events(Some(root)).unwrap();
        let q: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverQuiescing")
            .collect();
        let d: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "IntegrationDriverDetached")
            .collect();
        assert_eq!(q.len(), 1);
        assert_eq!(d.len(), 1);
        assert!(q[0].seq < d[0].seq);
        assert_eq!(
            s.flow(root).unwrap().status,
            if success {
                FlowStatus::Succeeded
            } else {
                FlowStatus::Cancelled
            }
        );
        assert_eq!(d[0].payload["reason"], "terminal_shutdown");
        let mut nonces = BTreeSet::new();
        for id in &ids {
            let launches = s.agent_launches(id).unwrap();
            assert_eq!(
                launches.len(),
                if id == root { usize::from(success) } else { 1 }
            );
            for launch in launches {
                assert!(launch.closed && launch.ready.is_some());
                if id == root {
                    assert!(launch.purpose.is_none());
                } else {
                    let purpose = launch.purpose.unwrap();
                    assert_eq!(purpose.root_flow_id, root);
                    assert_eq!(purpose.birth_flow_id, *id);
                    assert_eq!(purpose.operation_id, op);
                    assert!(nonces.insert(launch.nonce.clone()));
                }
                let closed = s
                    .events(Some(id))
                    .unwrap()
                    .into_iter()
                    .find(|e| e.event_id == format!("agent:{}:AgentLaunchClosed", launch.nonce))
                    .unwrap();
                assert!(closed.seq < d[0].seq);
            }
            // Do not invent terminal child business states or erase nonterminal refs.
            if s.flow(id).unwrap().status.terminal() {
                let n: i64 = s
                    .connection
                    .query_row(
                        "SELECT count(*) FROM secret_pins WHERE flow_instance_id=?1 AND released=0",
                        [id],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(n, 0);
            }
            drop(Store::maintenance_lock(s.database_path(), id).unwrap());
        }
        assert_eq!(nonces.len(), 2);
        drop(Store::maintenance_lock(s.database_path(), op).unwrap());
        let code = s
            .nodes(root)
            .unwrap()
            .into_iter()
            .find(|n| n.node_id == "compute");
        if success {
            let code = code.unwrap();
            assert_eq!(code.status, NodeStatus::Succeeded);
            let l = s.code_ledger(&code.id).unwrap().unwrap();
            l.validate().unwrap();
            assert_eq!(l.limit_ms, 3000);
            assert!(
                l.episode_count >= 1
                    && l.episode_count <= l.limit_ms
                    && l.spent_ms >= l.episode_count
                    && l.spent_ms <= l.limit_ms
            );
            assert!(l.sealed && l.owner.is_none() && l.episode.is_none() && l.reserved.is_empty());
        } else {
            // Cancellation during P need not instantiate downstream Code.
            if let Some(code) = code {
                assert!(s.code_ledger(&code.id).unwrap().is_none());
            }
            assert!(!events.iter().any(|e| e.kind.starts_with("Code")));
        }
        assert!(
            !crate::event::encode(&s.events(None).unwrap())
                .unwrap()
                .contains(VALUE),
            "secret value in events"
        );
        for id in &ids {
            for n in s.nodes(id).unwrap() {
                if let Some(output) = n.output_envelope {
                    assert!(
                        !crate::event::encode(&output).unwrap().contains(VALUE),
                        "secret value in envelope"
                    );
                }
            }
        }
        drop(
            OpenOptions::new()
                .write(true)
                .share_mode(0)
                .open(&self.worker_asset.path)
                .unwrap(),
        );
        let before = crate::event::encode(&s.events(None).unwrap()).unwrap();
        let mut fresh = self.api();
        let saved = self.credentials.lock().unwrap();
        let (principal, credential) = saved.as_ref().unwrap();
        let fresh_caller = fresh.authenticate(principal, credential).unwrap();
        let observed = crate::integration::mcp::terminal_result(&fresh, &fresh_caller, op)
            .unwrap()
            .expect("fresh Store pure family D observer");
        if success {
            assert_eq!(observed["structuredContent"]["outputs"], json!({"ok":true}));
        } else {
            assert_eq!(observed["isError"], true);
        }
        assert!(crate::event::encode(&self.store().events(None).unwrap()).unwrap() == before);
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed actual Windows launcher, Python, independent peer and worker0c39"]
async fn independent_family_real_three_turns_secret_code_and_fresh_complete_observation() {
    let f = Fixture::new();
    let (owner, caller, op, root, engine, mut prompts) = f.start("family-positive").await;
    f.both_prompted().await;
    f.pin_held();
    assert!(!owner.released());
    assert!(engine.upgrade().is_some());
    let foreign = f.store();
    assert!(foreign.integration_context.lock().unwrap().is_none());
    assert!(matches!(
        crate::integration::guard::check(&foreign.connection, &root),
        Err(Error::PermissionDenied)
    ));
    f.release();
    let output = bounded(owner.wait()).await.unwrap();
    assert_eq!(output["structuredContent"]["outputs"], json!({"ok":true}));
    assert!(prompts.try_recv().is_err());
    f.closed(&owner, &caller, &op, &root, true);
    let view = f.store().metering_view(&root).unwrap();
    assert_eq!(view.flow_totals.turns, 3);
    assert_eq!(view.turns.len(), 3);
    assert_eq!(view.flow_totals.input_tokens.known_sum, 11);
    assert!(view.flow_totals.input_tokens.complete);
    assert_eq!(view.flow_totals.output_tokens.known_sum, 17);
    assert!(view.flow_totals.output_tokens.complete);
    assert_eq!(view.fan_out_groups.len(), 1);
    assert_eq!(view.fan_out_groups[0].totals.turns, 2);
    assert_eq!(view.fan_out_groups[0].totals.input_tokens.known_sum, 4);
    assert_eq!(view.fan_out_groups[0].totals.output_tokens.known_sum, 6);
    let parent = view
        .nodes
        .iter()
        .find(|n| n.flow_instance_id == root && n.node_id == "plain")
        .unwrap();
    assert_eq!(parent.totals.turns, 0); // physical collector never dispatches a Runtime
    assert_eq!(view.turns.iter().filter(|t| t.parent.is_some()).count(), 2);
    let rows = f.records();
    let sessions: BTreeSet<_> = rows
        .iter()
        .filter(|r| r["kind"] == "session_opened")
        .map(|r| r["session"].as_str().unwrap())
        .collect();
    assert_eq!(sessions.len(), 3);
    assert_eq!(
        rows.iter()
            .filter(|r| r["role"] == "plain"
                && r["kind"] == "declared_env_checked"
                && r["secret_present"] == false)
            .count(),
        2
    );
    assert_eq!(
        rows.iter()
            .filter(|r| r["role"] == "secret"
                && r["kind"] == "declared_env_checked"
                && r["secret_present"] == true)
            .count(),
        1
    );
    assert!(engine.upgrade().is_none());
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires reviewed actual Windows launcher, Python, independent peer and worker0c39"]
async fn independent_family_authorized_cancel_during_two_live_children_drains_original_owner() {
    let f = Fixture::new();
    let (owner, caller, op, root, engine, mut prompts) = f.start("family-cancel").await;
    f.both_prompted().await;
    f.pin_held();
    let control = owner.control();
    // Plain scopes are registered by the real prepared launch nonce; unlike
    // Secret scopes they are not indexed by Scope::bind_native_owner.
    let store = f.store();
    let ids = crate::integration::family_snapshot::validate(&store, &root).unwrap();
    assert_eq!(ids.len(), 3);
    let mut scopes = Vec::new();
    let mut scope_nonces = BTreeSet::new();
    for id in ids.iter().filter(|id| id.as_str() != root) {
        let launches = store.agent_launches(id).unwrap();
        assert_eq!(launches.len(), 1);
        let launch = &launches[0];
        let purpose = launch.purpose.as_ref().expect("actual derived Plain birth");
        let node = store.node(&launch.birth_node_id).unwrap();
        assert_eq!(purpose.root_flow_id, root);
        assert_eq!(purpose.birth_flow_id, *id);
        assert_eq!(purpose.operation_id, op);
        assert_eq!(purpose.controller_epoch, control.authority.epoch);
        assert_eq!(purpose.physical_node_id, node.id);
        assert_eq!(purpose.attempt, launch.birth_attempt);
        assert_eq!(launch.birth_attempt, node.attempt);
        assert_eq!(node.flow_instance_id, *id);
        assert!(!launch.closed);
        let ready = launch.ready.as_ref().unwrap().plain().unwrap();
        assert!(ready.purpose == *purpose, "exact actual Plain origin");
        assert!(
            ready.nonce == launch.nonce,
            "exact actual Plain launch nonce"
        );
        assert!(scope_nonces.insert(launch.nonce.clone()));
        let scope = crate::acp::callback_scope::Scope::registered(&launch.nonce)
            .unwrap()
            .expect("actual live Plain callback scope remains registered");
        assert!(!scopes.iter().any(|prior| Arc::ptr_eq(prior, &scope)));
        scopes.push(scope);
    }
    assert_eq!(scopes.len(), 2);
    for scope in &scopes {
        drop(scope.enter().unwrap());
    }
    assert!(!owner.released());
    assert!(
        crate::integration::mcp::terminal_result(&f.api(), &caller, &op)
            .unwrap()
            .is_none()
    );
    let cancel=Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"cancel","operationId":op,"controllerEpoch":control.authority.epoch})).unwrap()).unwrap();
    let view = control.cancel(&caller, &cancel).unwrap();
    assert_eq!(view.status, FlowStatus::Cancelled);
    owner.request_stop();
    f.release(); // release explicit peer barrier BEFORE awaiting cleanup
    let _business = bounded(owner.wait()).await;
    f.closed(&owner, &caller, &op, &root, false);
    for scope in &scopes {
        assert!(matches!(scope.enter(), Err(Error::AgentCancelled)));
    }
    assert!(
        !control
            .authority
            .live
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(prompts.try_recv().is_err());
    let view = f.store().metering_view(&root).unwrap();
    assert_eq!(view.flow_totals.turns, 2);
    assert_eq!(view.turns.len(), 2); // do not coerce partial/unknown usage to zero
    assert!(!f.records().iter().any(|r| r["role"] == "secret"));
    assert!(engine.upgrade().is_none());
}
