//! Independent A2 metadata-only setup tests; NOT mounted/compiled/executed.
//! Intended child of integration::family_setup. Positive setup/catalog paths
//! use real Store/guard2/Vault/principal/scope APIs. No positive Authority/SQL,
//! native Kernel staging, helper/Runtime/Code execution or new observation hook.
//! External inputs must be the reviewed launcher and actual release Code worker
//! bytes; no current_exe or thin-worker substitute. Every case runs --ignored.
#![cfg(windows)]
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    code::integration_worker::{FAMILY_MODE, MODE},
    definition::LoadedDefinition,
    integration::{
        facade::{Bundle, Integration},
        native::PlainAgentHost,
        question::QuestionPolicy,
        request::Request,
    },
    vault::{UnlockedVault, Vault},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const SECRET: &str = "ACPFLOW_FAMILY_SETUP_TEST";
const PASSWORD: &[u8] = b"public-synthetic-family-setup-only-password";
struct Fixture {
    root: PathBuf,
    database: PathBuf,
    launcher: Asset,
    worker_asset: Asset,
    vault: Arc<UnlockedVault>,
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
        eprintln!("FAMILY_SETUP_TASK_ROOT={}", root.display());
        let private = root.join("private");
        crate::vault::private_file::PrivateFile::create_directory(&private).unwrap();
        let database = root.join("state.db");
        let mut setup = Integration::setup(Store::open(&database).unwrap()).unwrap();
        setup.store.enable_integration_questions().unwrap();
        drop(setup);
        crate::integration::upgrade::guard2(&database, &private.join("original.db")).unwrap();
        let key = Vault::new(&database, &private.join("key.json")).unwrap();
        key.initialize(PASSWORD).unwrap();
        key.register(SECRET, "public-synthetic-family-value", PASSWORD)
            .unwrap();
        let vault = Arc::new(key.unlock(PASSWORD).unwrap());
        let launcher_path = root.join("launcher.exe");
        let worker_path = root.join("worker.exe");
        std::fs::copy(selected("M3_WIN_NORMAL_LAUNCHER"), &launcher_path).unwrap();
        std::fs::copy(selected("M3_PLAIN_CODE_WORKER"), &worker_path).unwrap();
        Self {
            root,
            database,
            launcher: asset(&launcher_path),
            worker_asset: asset(&worker_path),
            vault,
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
            .with_same_process_family_setup(
                self.plain("plain"),
                self.secrets(),
                self.worker(FAMILY_MODE),
            )
            .unwrap()
    }
    fn private_setup(&self) -> FamilySetup {
        FamilySetup::new(
            &self.api().store,
            self.plain("plain"),
            self.secrets(),
            self.worker(FAMILY_MODE),
        )
        .unwrap()
    }
    fn plain_host(&self) -> PlainAgentHost {
        PlainAgentHost::windows_selected(
            &self.api().store,
            BTreeMap::from([(
                "plain".to_owned(),
                Deployment::WindowsJob {
                    launcher: self.launcher.clone(),
                },
            )]),
        )
        .unwrap()
    }
    fn loaded(&self, label: &str, document: Value) -> LoadedDefinition {
        let source = self.root.join(format!("{label}.json"));
        std::fs::write(&source, serde_json::to_vec(&document).unwrap()).unwrap();
        LoadedDefinition::load(&source).unwrap()
    }
    fn document(&self) -> Value {
        json!({"acpflow_version":"1","flow":{"id":"family_setup","contract_version":"1"},
            "runtimes":{"plain_runtime":{"command":self.root.join("never-plain.exe")},
                "secret_runtime":{"command":self.root.join("never-secret.exe"),"secret_env_allowlist":[SECRET]}},
            "nodes":[{"id":"plain","type":"agent","runtime":"plain_runtime","permission":"require_approval",
                "input":{"template":"{{index}}:{{item}}"},"workdir_policy":{"deny":["^private/"]},
                "output_contract":{"structured":"none"},
                "fan_out":{"items":"flow.input.items","max_items":1,"concurrency":1,"failure_policy":"collect"}},
                {"id":"secret","type":"agent","runtime":"secret_runtime","permission":"require_approval",
                "secrets":[SECRET],"input":{"template":"synthetic public input"},"output_contract":{"structured":"none"}},
                {"id":"compute","type":"code","input":{"source":"nodes.secret.output"},"code":"return 137;",
                "limits":{"timeout_ms":5000}}],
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
    fn bundle(&self, id: &str, revision: &str) -> Bundle {
        Bundle::read(&self.api().store.connection, id, revision).unwrap()
    }
}
fn liabilities(api: &Integration) -> Vec<i64> {
    // Read-only exact liability counters, no SQL setup/state fabrication.
    [
        "SELECT count(*) FROM flow_instances",
        "SELECT count(*) FROM integration_operations",
        "SELECT count(*) FROM integration_controllers",
        "SELECT count(*) FROM code_runs",
        "SELECT count(*) FROM secret_pins",
        "SELECT count(*) FROM event_log WHERE kind LIKE 'AgentLaunch%'",
    ]
    .iter()
    .map(|sql| {
        api.store
            .connection
            .query_row(sql, [], |row| row.get(0))
            .unwrap()
    })
    .collect()
}
fn frozen_bytes(bundle: &Bundle) -> String {
    crate::event::canonical_encode(bundle).unwrap()
}

#[test]
#[ignore = "requires reviewed Windows launcher and release worker fixture bytes"]
fn independent_family_setup_registers_real_catalog_but_start_creates_no_liability() {
    let f = Fixture::new();
    let definition = f.loaded("positive", f.document());
    let mut api = f.family();
    let revision = f
        .register(&mut api, "family-positive", &definition)
        .unwrap();
    let bundle = f.bundle("family-positive", &revision);
    assert_eq!(bundle.profile, "interactive_v1");
    assert!(bundle.definition.secret_bindings.is_none());
    assert_eq!(
        bundle.definition.integration_worker.as_ref(),
        Some(&f.worker(FAMILY_MODE))
    );
    let descriptor = bundle.definition.plain_agent_custody.as_ref().unwrap();
    assert_eq!(descriptor.nodes.len(), 1);
    assert!(descriptor.nodes.contains_key("plain"));
    assert!(!descriptor.nodes.contains_key("secret"));
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "family-positive", &revision)
        .unwrap();
    let caller = api.authenticate(&principal, &credential).unwrap();
    let request = Request::parse(
        &serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"family-positive",
        "revision":revision,"input":{"items":["public"]},"idempotencyKey":"family-setup-refusal"}))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(liabilities(&api), vec![0; 6]);
    let before = crate::event::canonical_encode(&api.store.events(None).unwrap()).unwrap();
    assert!(api.start(&caller, &request).is_err());
    assert_eq!(liabilities(&api), vec![0; 6]);
    assert!(crate::event::canonical_encode(&api.store.events(None).unwrap()).unwrap() == before);
    // A reader without setup recognizes the immutable catalog, but cannot Start.
    let mut reader = f.api();
    Bundle::read(&reader.store.connection, "family-positive", &revision).unwrap();
    let fresh = reader.authenticate(&principal, &credential).unwrap();
    assert!(reader.start(&fresh, &request).is_err());
    assert_eq!(liabilities(&reader), vec![0; 6]);
}

#[test]
#[ignore = "requires reviewed Windows launcher and release worker fixture bytes"]
fn independent_family_setup_refuses_foreign_db_installation_worker_and_role() {
    let f = Fixture::new();
    let foreign = Fixture::new();
    assert!(
        foreign
            .api()
            .with_same_process_family_setup(
                foreign.plain("plain"),
                f.secrets(),
                foreign.worker(FAMILY_MODE)
            )
            .is_err()
    );
    assert!(
        f.api()
            .with_same_process_family_setup(f.plain("plain"), f.secrets(), f.worker(MODE))
            .is_err()
    );
    let mut invalid = f.worker(FAMILY_MODE);
    invalid.executor = "invalid-executor".to_owned();
    assert!(
        f.api()
            .with_same_process_family_setup(f.plain("plain"), f.secrets(), invalid)
            .is_err()
    );
    let definition = f.loaded("negative", f.document());
    let mut api = f.family();
    let revision = f
        .register(&mut api, "negative-baseline", &definition)
        .unwrap();
    let bundle = f.bundle("negative-baseline", &revision);
    let mut wrong_worker = bundle.definition.clone();
    wrong_worker
        .integration_worker
        .as_mut()
        .unwrap()
        .asset
        .sha256 = "0".repeat(64);
    assert!(
        f.private_setup()
            .matches_root(&api.store, &wrong_worker, &bundle.workspace)
            .is_err()
    );
    let mut wrong_role = f
        .api()
        .with_same_process_family_setup(f.plain("secret"), f.secrets(), f.worker(FAMILY_MODE))
        .unwrap();
    assert!(
        f.register(&mut wrong_role, "wrong-role", &definition)
            .is_err()
    );
    // Negative cached-identity corruption ONLY; no DB installation or lineage
    // is forged, and this object never enters a positive Integration/capability.
    let mut wrong_install = f.private_setup();
    wrong_install.installation.push('x');
    assert!(wrong_install.matches_store(&api.store).is_err());
    assert_eq!(liabilities(&api), vec![0; 6]);
    assert_eq!(liabilities(&foreign.api()), vec![0; 6]);
}

#[test]
#[ignore = "requires reviewed Windows launcher and release worker fixture bytes"]
fn independent_family_setup_and_every_legacy_setter_refuse_both_orders_and_duplicate() {
    let f = Fixture::new();
    assert!(
        f.family()
            .with_same_process_family_setup(f.plain("plain"), f.secrets(), f.worker(FAMILY_MODE))
            .is_err()
    );
    assert!(f.family().with_secret_agent_host(f.secrets()).is_err());
    assert!(
        f.api()
            .with_secret_agent_host(f.secrets())
            .unwrap()
            .with_same_process_family_setup(f.plain("plain"), f.secrets(), f.worker(FAMILY_MODE))
            .is_err()
    );
    assert!(
        f.family()
            .with_plain_agent_selection(f.plain("plain"))
            .is_err()
    );
    assert!(
        f.api()
            .with_plain_agent_selection(f.plain("plain"))
            .unwrap()
            .with_same_process_family_setup(f.plain("plain"), f.secrets(), f.worker(FAMILY_MODE))
            .is_err()
    );
    assert!(f.family().with_plain_agent_host(f.plain_host()).is_err());
    assert!(
        f.api()
            .with_plain_agent_host(f.plain_host())
            .unwrap()
            .with_same_process_family_setup(f.plain("plain"), f.secrets(), f.worker(FAMILY_MODE))
            .is_err()
    );
    assert!(
        f.family()
            .with_plain_code_selection(f.plain("plain"), f.worker(MODE))
            .is_err()
    );
    assert!(
        f.api()
            .with_plain_code_selection(f.plain("plain"), f.worker(MODE))
            .unwrap()
            .with_same_process_family_setup(f.plain("plain"), f.secrets(), f.worker(FAMILY_MODE))
            .is_err()
    );
    assert_eq!(liabilities(&f.api()), vec![0; 6]);
}

#[test]
#[ignore = "requires reviewed Windows launcher and release worker fixture bytes"]
fn independent_family_setup_preserves_legacy_none_mode_catalog_bytes_and_never_implicitly_combines()
{
    let f = Fixture::new();
    let mut old_none = f.document();
    let old_plain = old_none["nodes"][0].clone();
    old_none["nodes"] = json!([old_plain]);
    old_none["nodes"][0]
        .as_object_mut()
        .unwrap()
        .remove("fan_out");
    old_none["nodes"][0]["input"] = json!({"template":"ordinary public input"});
    old_none["edges"] =
        json!([{"id":"begin","from":"start","to":"plain"},{"id":"end","from":"plain","to":"end"}]);
    let mut old_mode = old_none.clone();
    old_mode["nodes"].as_array_mut().unwrap().push(json!({"id":"compute","type":"code",
        "input":{"source":"nodes.plain.output"},"code":"return 137;","limits":{"timeout_ms":5000}}));
    old_mode["edges"] = json!([{"id":"begin","from":"start","to":"plain"},
        {"id":"pc","from":"plain","to":"compute"},{"id":"end","from":"compute","to":"end"}]);
    let none = f.loaded("old-none", old_none);
    let mode = f.loaded("old-mode", old_mode);
    let mut none_api = f
        .api()
        .with_plain_agent_selection(f.plain("plain"))
        .unwrap();
    let none_revision = f.register(&mut none_api, "old-none", &none).unwrap();
    let mut mode_api = f
        .api()
        .with_plain_code_selection(f.plain("plain"), f.worker(MODE))
        .unwrap();
    let mode_revision = f.register(&mut mode_api, "old-mode", &mode).unwrap();
    let none = f.bundle("old-none", &none_revision);
    let mode = f.bundle("old-mode", &mode_revision);
    assert!(none.definition.integration_worker.is_none());
    assert!(
        serde_json::to_value(&none.definition)
            .unwrap()
            .get("integration_worker")
            .is_none()
    );
    assert_eq!(
        mode.definition.integration_worker.as_ref(),
        Some(&f.worker(MODE))
    );
    let none_before = frozen_bytes(&none);
    let mode_before = frozen_bytes(&mode);
    let family = f.loaded("new-family", f.document());
    let mut installed = f.family();
    f.register(&mut installed, "new-family", &family).unwrap();
    assert!(frozen_bytes(&f.bundle("old-none", &none_revision)) == none_before);
    assert!(frozen_bytes(&f.bundle("old-mode", &mode_revision)) == mode_before);
    let mut implicit = f
        .api()
        .with_plain_agent_selection(f.plain("plain"))
        .unwrap()
        .with_secret_agent_host(f.secrets())
        .unwrap();
    assert!(
        f.register(&mut implicit, "implicit-family", &family)
            .is_err()
    );
    assert_eq!(liabilities(&installed), vec![0; 6]);
}
