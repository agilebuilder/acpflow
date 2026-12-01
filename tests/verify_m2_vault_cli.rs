//! Independent CLI boundary checks. Interactive native evidence is kept outside the crate.
use acpflow::{store::Store, vault::Vault};
use rusqlite::{Connection, types::Value as SqlValue};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
const PASSWORD: &[u8] = b"independent-public-cli-password";
const VALUE: &str = "independent-public-cli-secret";
fn sandbox() -> tempfile::TempDir {
    let base = std::env::temp_dir().canonicalize().unwrap();
    tempfile::tempdir_in(dunce::simplified(&base)).unwrap()
}
fn invoke(args: &[String], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_acpflow"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut pipe = child.stdin.take().unwrap();
    let _ = pipe.write_all(input);
    drop(pipe);
    child.wait_with_output().unwrap()
}
fn asset(db: &Path) -> BTreeMap<String, Vec<Vec<SqlValue>>> {
    let c = Connection::open(db).unwrap();
    let names=c.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut s = c
                .prepare(&format!("SELECT * FROM \"{name}\" ORDER BY rowid"))
                .unwrap();
            let cols = s.column_count();
            let rows = s
                .query_map([], |r| {
                    (0..cols)
                        .map(|i| r.get(i))
                        .collect::<rusqlite::Result<Vec<SqlValue>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}
fn arguments(action: &str, db: &Path, key: &Path) -> Vec<String> {
    vec![
        "secrets".into(),
        action.into(),
        "--db".into(),
        db.to_str().unwrap().into(),
        "--key-file".into(),
        key.to_str().unwrap().into(),
    ]
}
fn no_disclosure(output: &Output) {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for sensitive in [
        std::str::from_utf8(PASSWORD).unwrap(),
        VALUE,
        "rejected-private-cli-argument",
    ] {
        assert!(!text.contains(sensitive), "secret material echoed by CLI");
    }
}
struct Case {
    root: tempfile::TempDir,
    db: PathBuf,
    key: PathBuf,
}
impl Case {
    fn empty() -> Self {
        let root = sandbox();
        let db = root.path().join("state.db");
        let key = root.path().join("private").join("keyring.bin");
        drop(Store::open(&db).unwrap());
        Self { root, db, key }
    }
    fn initialized() -> Self {
        let c = Self::empty();
        let v = Vault::new(&c.db, &c.key).unwrap();
        v.initialize(PASSWORD).unwrap();
        v.register("DEMO_TOKEN", VALUE, PASSWORD).unwrap();
        c
    }
}
#[test]
fn independent_cli_rejects_secret_arguments_and_invalid_shapes_without_mutation() {
    let c = Case::empty();
    let before = asset(&c.db);
    let mut cases = Vec::new();
    for flag in ["--password", "--value", "--get"] {
        let mut a = arguments("set", &c.db, &c.key);
        a.extend([
            "--name".into(),
            "DEMO_TOKEN".into(),
            flag.into(),
            "rejected-private-cli-argument".into(),
        ]);
        cases.push(a);
    }
    cases.push(arguments("get", &c.db, &c.key));
    cases.push(arguments("set", &c.db, &c.key));
    cases.push(arguments("retire-key", &c.db, &c.key));
    let mut epoch = arguments("retire-key", &c.db, &c.key);
    epoch.extend(["--epoch".into(), "0".into()]);
    cases.push(epoch);
    let mut duplicate = arguments("list", &c.db, &c.key);
    duplicate.extend(["--db".into(), c.db.to_str().unwrap().into()]);
    cases.push(duplicate);
    cases.push(arguments("init", &c.db, Path::new("relative-keyring.bin")));
    for args in cases {
        let output = invoke(&args, b"");
        assert!(!output.status.success());
        no_disclosure(&output);
        assert_eq!(asset(&c.db), before);
        assert!(!c.key.exists());
    }
}
#[test]
fn independent_non_tty_never_accepts_password_or_value_and_preserves_assets() {
    let c = Case::initialized();
    let before = asset(&c.db);
    let key = std::fs::read(&c.key).unwrap();
    for action in ["init", "set", "rotate-key", "retire-key", "change-password"] {
        let mut args = arguments(action, &c.db, &c.key);
        if action == "set" {
            args.extend(["--name".into(), "DEMO_TOKEN".into()]);
        }
        if action == "retire-key" {
            args.extend(["--epoch".into(), "1".into()]);
        }
        let input = [PASSWORD, b"\n", PASSWORD, b"\n", VALUE.as_bytes(), b"\x04"].concat();
        let output = invoke(&args, &input);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("interactive terminal"));
        no_disclosure(&output);
        assert_eq!(asset(&c.db), before);
        assert_eq!(std::fs::read(&c.key).unwrap(), key);
    }
}
#[test]
fn independent_list_is_locked_metadata_only_and_does_not_require_keyfile() {
    let c = Case::initialized();
    let before = asset(&c.db);
    std::fs::remove_file(&c.key).unwrap();
    let output = invoke(&arguments("list", &c.db, &c.key), VALUE.as_bytes());
    assert!(output.status.success());
    no_disclosure(&output);
    let metadata: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(metadata.to_string().contains("DEMO_TOKEN"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("password"));
    assert_eq!(asset(&c.db), before);
    assert!(!c.key.exists());
}
fn document(secrets: bool) -> Value {
    json!({"acpflow_version":"1","flow":{"id":"independent-cli","contract_version":"1"},"runtimes":{"unused":{"command":"never-needed"}},"nodes":[{"id":"c","type":"code","input":{"source":"flow.input"},"code":"return {safe:true};","limits":{"timeout_ms":500},"artifacts":{"DATA":{"path":"absent-artifact.txt"}},"secrets":if secrets {vec!["DEMO_TOKEN"]} else {vec![]},"on_failure":{"default_output":{"structured":{"safe":true}}}}],"edges":[{"id":"begin","from":"start","to":"c"},{"id":"done","from":"c","to":"end"}]})
}
#[test]
fn independent_cli_preparation_fallback_plain_and_terminal_paths_never_prompt() {
    let c = Case::initialized();
    std::fs::remove_file(&c.key).unwrap();
    let input = c.root.path().join("input.json");
    std::fs::write(&input, "{}").unwrap();
    for secrets in [false, true] {
        let flow = c
            .root
            .path()
            .join(if secrets { "bound.json" } else { "plain.json" });
        std::fs::write(&flow, document(secrets).to_string()).unwrap();
        let id = if secrets { "bound" } else { "plain" };
        let args = vec![
            "run".into(),
            flow.to_str().unwrap().into(),
            "--input".into(),
            input.to_str().unwrap().into(),
            "--db".into(),
            c.db.to_str().unwrap().into(),
            "--id".into(),
            id.into(),
            "--workspace".into(),
            c.root.path().to_str().unwrap().into(),
            "--key-file".into(),
            c.key.to_str().unwrap().into(),
        ];
        let output = invoke(&args, b"");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        no_disclosure(&output);
        assert!(output.stderr.is_empty());
        let store = Store::open(&c.db).unwrap();
        assert_eq!(
            store.flow(id).unwrap().status,
            acpflow::state::FlowStatus::Succeeded
        );
        assert!(
            !store
                .events(Some(id))
                .unwrap()
                .iter()
                .any(|e| e.kind == "CodeEpisodeStarted")
        );
        let before = asset(&c.db);
        drop(store);
        let resume = vec![
            "resume".into(),
            "--db".into(),
            c.db.to_str().unwrap().into(),
            "--id".into(),
            id.into(),
            "--key-file".into(),
            c.key.to_str().unwrap().into(),
        ];
        let output = invoke(&resume, b"");
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert_eq!(asset(&c.db), before);
    }
    let output = invoke(
        &[
            "status".into(),
            "--db".into(),
            c.db.to_str().unwrap().into(),
        ],
        b"",
    );
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
}
