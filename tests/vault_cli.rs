//! Developer checks. Independent terminal acceptance uses its own native driver.
use acpflow::{
    Error, Result,
    definition::LoadedDefinition,
    engine::Engine,
    recovery,
    state::FlowStatus,
    store::Store,
    vault::{Resolver, SecretReference, UnlockedVault, Vault, VaultError, VaultResult},
};
use serde_json::json;
use std::{
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use zeroize::Zeroizing;

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_acpflow"))
}
fn definition(root: &Path, extra: &str, source: &str) -> LoadedDefinition {
    std::fs::write(root.join("flow.yaml"),format!("acpflow_version: '1'\nflow: {{id: cli-test, contract_version: '1'}}\nruntimes: {{}}\nnodes:\n  - id: c\n    type: code\n    input: {{source: flow.input}}\n    code: {}\n    limits: {{timeout_ms: 3000}}\n{}\nedges:\n  - {{id: enter, from: start, to: c}}\n  - {{id: end, from: c, to: end}}\n",serde_json::to_string(source).unwrap(),extra)).unwrap();
    LoadedDefinition::load(&root.join("flow.yaml")).unwrap()
}

#[test]
fn forbidden_secret_arguments_and_non_terminal_input_never_initialize_a_vault() {
    let directory = tempfile::tempdir().unwrap();
    let canonical = directory.path().canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    let database = root.join("db.sqlite");
    let key = root.join("private/key.json");
    let output = command()
        .args(["secrets", "init", "--db"])
        .arg(&database)
        .arg("--key-file")
        .arg(&key)
        .args(["--password", "public-command-line-canary"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!database.exists());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("public-command-line-canary"));
    let output = command()
        .args(["secrets", "init", "--db"])
        .arg(&database)
        .arg("--key-file")
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!key.exists());
    assert!(
        Store::open_read_only(&database)
            .unwrap()
            .vault_metadata()
            .unwrap()
            .is_none()
    );
}

#[test]
fn ordinary_run_with_unused_key_path_never_reads_terminal_or_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    definition(root, "", "return {ok:true};");
    std::fs::write(root.join("input.json"), "{}").unwrap();
    let output = command()
        .arg("run")
        .arg(root.join("flow.yaml"))
        .arg("--db")
        .arg(root.join("db.sqlite"))
        .args(["--id", "plain"])
        .arg("--input")
        .arg(root.join("input.json"))
        .arg("--workspace")
        .arg(root.join("workspace"))
        .arg("--key-file")
        .arg(root.join("absent/key.json"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("password"));
    assert!(!root.join("absent").exists());
}

struct RetryCapability {
    ready: UnlockedVault,
    calls: AtomicUsize,
}
impl Resolver for RetryCapability {
    fn matches_database(&self, path: &Path) -> Result<()> {
        self.ready.matches_database(path)
    }
    fn resolve(&self, reference: &SecretReference) -> VaultResult<Zeroizing<Vec<u8>>> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(VaultError::Control(Error::SecretInput));
        }
        self.ready.resolve(reference)
    }
}

#[tokio::test]
async fn input_cancellation_remains_recoverable_and_preparation_fallback_does_not_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let canonical = directory.path().canonicalize().unwrap();
    let root = dunce::simplified(&canonical);
    let database = root.join("db.sqlite");
    let key = root.join("private/key.json");
    drop(Store::open(&database).unwrap());
    let vault = Vault::new(&database, &key).unwrap();
    let pass = b"public-root-cli-test-password";
    vault.initialize(pass).unwrap();
    vault
        .register("CLI_TOKEN", "public-root-cli-value", pass)
        .unwrap();
    let definition = definition(
        root,
        "    secrets: [CLI_TOKEN]",
        "return {length:secrets.CLI_TOKEN.length};",
    );
    let capability = Arc::new(RetryCapability {
        ready: vault.unlock(pass).unwrap(),
        calls: AtomicUsize::new(0),
    });
    let engine = Engine::new(Store::open(&database).unwrap(), Arc::new(|_| Ok(())))
        .with_vault_resolver(capability.clone())
        .unwrap()
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    engine
        .create("retry", &definition, &json!({}), &root.join("work"))
        .unwrap();
    assert!(matches!(
        engine.drive("retry").await,
        Err(Error::SecretInput)
    ));
    engine.shutdown().await;
    drop(engine);
    let store = Store::open(&database).unwrap();
    assert_eq!(store.flow("retry").unwrap().status, FlowStatus::Running);
    assert!(
        !store
            .events(Some("retry"))
            .unwrap()
            .iter()
            .any(|e| e.kind == "NodeFailed")
    );
    recovery::scan(&store).unwrap();
    let engine = Engine::new(store, Arc::new(|_| Ok(())))
        .with_vault_resolver(capability)
        .unwrap()
        .with_code_worker(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    assert_eq!(
        engine.drive("retry").await.unwrap().status,
        FlowStatus::Succeeded
    );
    engine.shutdown().await;
    let backup = key.with_extension("backup");
    std::fs::rename(&key, &backup).unwrap();
    let output = command()
        .args(["secrets", "list", "--db"])
        .arg(&database)
        .arg("--key-file")
        .arg(&key)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("public-root-cli-value"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("password"));
    std::fs::rename(backup, &key).unwrap();
    super_definition_fallback(root);
    std::fs::write(root.join("input.json"), "{}").unwrap();
    let output = command()
        .arg("run")
        .arg(root.join("flow.yaml"))
        .arg("--db")
        .arg(&database)
        .args(["--id", "fallback"])
        .arg("--input")
        .arg(root.join("input.json"))
        .arg("--workspace")
        .arg(root.join("fallback-work"))
        .arg("--key-file")
        .arg(root.join("absent/key.json"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("password"));
}
fn super_definition_fallback(root: &Path) {
    definition(
        root,
        "    secrets: [CLI_TOKEN]\n    artifacts: { missing: { path: missing.txt } }\n    on_failure: { default_output: { structured: { ok: true } } }",
        "return 0;",
    );
}
