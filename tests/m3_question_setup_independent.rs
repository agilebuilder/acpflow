#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{profile::LaunchProfile, request::Request},
    store::Store,
};
use rusqlite::{Connection, types::ValueRef};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct Lab {
    _root: tempfile::TempDir,
    root: PathBuf,
    profile: PathBuf,
    db: PathBuf,
    definition: PathBuf,
    policy: PathBuf,
}
fn schema() -> Value {
    json!({"type":"object","properties":{"layout":{"type":"string","enum":["brief","extended"]},"include_notes":{"type":"boolean"}},"required":["layout"]})
}
fn policy() -> Value {
    json!({"v":1,"nodes":{"worker":{"layout_choice":{"non_secret":true,"schema":schema()}}}})
}
impl Lab {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = dunce::canonicalize(temp.path()).unwrap();
        let private = root.join("private");
        LaunchProfile::create_directory(&private).unwrap();
        let definition = root.join("flow.json");
        let policy_path = root.join("policy.json");
        let flow = json!({"acpflow_version":"1","flow":{"id":"independent-question-setup","contract_version":"1"},"runtimes":{"r":{"command":env!("CARGO_BIN_EXE_acp-test-agent")}},"nodes":[{"id":"worker","type":"agent","runtime":"r","input":{"template":"Independent setup only"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"worker"},{"id":"e","from":"worker","to":"end"}]});
        std::fs::write(&definition, serde_json::to_vec(&flow).unwrap()).unwrap();
        std::fs::write(&policy_path, serde_json::to_vec(&policy()).unwrap()).unwrap();
        Self {
            _root: temp,
            profile: private.join("profile.json"),
            db: root.join("state.db"),
            definition,
            policy: policy_path,
            root,
        }
    }
    fn args(&self, mode: Option<&str>, questions: Option<&Path>) -> Vec<OsString> {
        let mut args = vec![
            "init".into(),
            "--profile".into(),
            self.profile.as_os_str().into(),
            "--db".into(),
            self.db.as_os_str().into(),
            "--definition".into(),
            self.definition.as_os_str().into(),
            "--workspace".into(),
            self.root.as_os_str().into(),
            "--workflow".into(),
            "independent".into(),
        ];
        if let Some(mode) = mode {
            args.extend(["--interaction".into(), mode.into()]);
        }
        if let Some(path) = questions {
            args.extend(["--questions".into(), path.as_os_str().into()]);
        }
        args
    }
    fn init(&self, mode: Option<&str>, questions: Option<&Path>) -> Output {
        Command::new(env!("CARGO_BIN_EXE_acpflow-acp"))
            .args(self.args(mode, questions))
            .output()
            .unwrap()
    }
    fn interactive(&self) -> Output {
        self.init(Some("general_input"), Some(&self.policy))
    }
}
fn refused(output: &Output) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "integration_bootstrap_refused"
    );
}
fn succeeded(output: &Output) -> Vec<Value> {
    assert!(
        output.status.success(),
        "setup failed with a fixed machine refusal"
    );
    assert!(output.stderr.is_empty());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    let catalog = value.as_array().unwrap().clone();
    assert_eq!(catalog.len(), 1);
    assert_eq!(catalog[0].as_object().unwrap().len(), 2);
    assert_eq!(catalog[0]["workflow"], "independent");
    assert_eq!(catalog[0]["revision"].as_str().unwrap().len(), 64);
    catalog
}
fn version(path: &Path) -> i32 {
    Connection::open(path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}
fn bundle(path: &Path, revision: &str) -> String {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT bundle FROM integration_catalog WHERE revision=?1",
            [revision],
            |r| r.get(0),
        )
        .unwrap()
}
fn snapshot(path: &Path) -> String {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let names = {
        let mut q=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
        q.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
    };
    let mut data = BTreeMap::new();
    for name in names {
        let mut q = db
            .prepare(&format!(
                "SELECT * FROM \"{}\" ORDER BY rowid",
                name.replace('"', "\"\"")
            ))
            .unwrap();
        let count = q.column_count();
        let rows = q
            .query_map([], |r| {
                Ok((0..count)
                    .map(|i| match r.get_ref(i).unwrap() {
                        ValueRef::Null => json!(["null"]),
                        ValueRef::Integer(v) => json!(["int", v]),
                        ValueRef::Real(v) => json!(["real", v.to_bits().to_string()]),
                        ValueRef::Text(v) => {
                            json!(["text", String::from_utf8(v.to_vec()).unwrap()])
                        }
                        ValueRef::Blob(v) => json!(["blob", v]),
                    })
                    .collect::<Vec<_>>())
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        data.insert(name, rows);
    }
    format!("{:x}", Sha256::digest(serde_json::to_vec(&data).unwrap()))
}

#[test]
fn independent_cli_explicit_setup_freezes_policy_and_profile_without_echoing_private_data() {
    let lab = Lab::new();
    let output = lab.interactive();
    let catalog = succeeded(&output);
    assert_eq!(version(&lab.db), 11);
    let revision = catalog[0]["revision"].as_str().unwrap();
    let original = bundle(&lab.db, revision);
    let value: Value = serde_json::from_str(&original).unwrap();
    assert_eq!(value["profile"], "interactive_v1");
    assert_eq!(value["questions"], policy());
    let material: Value = serde_json::from_slice(&std::fs::read(&lab.profile).unwrap()).unwrap();
    let token = material["token"].as_str().unwrap();
    assert!(!String::from_utf8_lossy(&output.stdout).contains(token));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("layout_choice"));
    let profile = LaunchProfile::open(&lab.profile).unwrap();
    let (mut api, caller) = profile.connect().unwrap();
    let request=Request::parse(serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"independent","revision":revision,"input":{},"idempotencyKey":"frozen-policy"})).unwrap().as_slice()).unwrap();
    let receipt = api.start(&caller, &request).unwrap();
    assert!(receipt.controller.is_some());
    let before = snapshot(&lab.db);
    let mut edited = policy();
    edited["nodes"]["worker"]["layout_choice"]["schema"]["properties"]["layout"]["enum"] =
        json!(["different"]);
    std::fs::write(&lab.policy, serde_json::to_vec(&edited).unwrap()).unwrap();
    assert_eq!(bundle(&lab.db, revision), original);
    Store::open_read_only(&lab.db).unwrap();
    assert_eq!(snapshot(&lab.db), before);
}

#[test]
fn independent_policy_byte_bound_and_ambiguous_json_refuse_before_storage() {
    let lab = Lab::new();
    let mut bytes = serde_json::to_vec(&policy()).unwrap();
    bytes.resize(65536, b' ');
    std::fs::write(&lab.policy, &bytes).unwrap();
    succeeded(&lab.interactive());
    let mut oversized = serde_json::to_vec(&policy()).unwrap();
    oversized.resize(65537, b' ');
    for malformed in [
        oversized,
        b"".to_vec(),
        vec![0xff, 0xfe],
        b"{\"v\":1,\"v\":1,\"nodes\":{}}".to_vec(),
        b"{} trailing".to_vec(),
    ] {
        let bad = Lab::new();
        std::fs::write(&bad.policy, malformed).unwrap();
        refused(&bad.interactive());
        assert!(!bad.db.exists());
        assert!(!bad.profile.exists());
    }
    let missing = Lab::new();
    refused(&missing.init(
        Some("general_input"),
        Some(&missing.root.join("absent.json")),
    ));
    assert!(!missing.db.exists());
    assert!(!missing.profile.exists());
}

#[test]
fn independent_declaration_schema_and_agent_binding_are_validated_before_db_creation() {
    let mut cases = Vec::new();
    let mut p = policy();
    p["nodes"]["worker"]["layout_choice"]["non_secret"] = json!(false);
    cases.push(p);
    let mut p = policy();
    p["unexpected"] = json!(true);
    cases.push(p);
    let mut p = policy();
    p["nodes"]["missing"] = p["nodes"]["worker"].take();
    p["nodes"].as_object_mut().unwrap().remove("worker");
    cases.push(p);
    let mut p = policy();
    p["nodes"]["worker"]["layout_choice"]["schema"]["properties"]["password"] =
        json!({"type":"string"});
    cases.push(p);
    let mut p = policy();
    p["nodes"]["worker"]["layout_choice"]["schema"]["properties"]["nested"] =
        json!({"type":"object"});
    cases.push(p);
    let mut p = policy();
    let d = p["nodes"]["worker"]["layout_choice"].clone();
    p["nodes"]["worker"] = Value::Object((0..17).map(|i| (format!("q{i}"), d.clone())).collect());
    cases.push(p);
    for p in cases {
        let lab = Lab::new();
        std::fs::write(&lab.policy, serde_json::to_vec(&p).unwrap()).unwrap();
        refused(&lab.interactive());
        assert!(!lab.db.exists());
        assert!(!lab.profile.exists());
    }
    let code = Lab::new();
    let mut flow: Value =
        serde_json::from_slice(&std::fs::read(&code.definition).unwrap()).unwrap();
    flow["nodes"] = json!([{"id":"worker","type":"code","input":{"source":"flow.input"},"code":"return input;","limits":{"timeout_ms":5000}}]);
    std::fs::write(&code.definition, serde_json::to_vec(&flow).unwrap()).unwrap();
    LoadedDefinition::load(&code.definition).unwrap();
    refused(&code.interactive());
    assert!(!code.db.exists());
    assert!(!code.profile.exists());
}

#[test]
fn independent_mode_flags_are_explicit_and_legacy_profiles_keep_schema10() {
    for mode in [None, Some("workflow_approval"), Some("tool_permission")] {
        let bad = Lab::new();
        refused(&bad.init(mode, Some(&bad.policy)));
        assert!(!bad.db.exists());
        assert!(!bad.profile.exists());
        let legacy = Lab::new();
        let catalog = succeeded(&legacy.init(mode, None));
        assert_eq!(version(&legacy.db), 10);
        let raw = bundle(&legacy.db, catalog[0]["revision"].as_str().unwrap());
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert!(value.get("questions").is_none());
        let tables:i64=Connection::open(&legacy.db).unwrap().query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='integration_questions'",[],|r|r.get(0)).unwrap();
        assert_eq!(tables, 0);
        LaunchProfile::open(&legacy.profile).unwrap();
    }
    let missing = Lab::new();
    refused(&missing.init(Some("general_input"), None));
    assert!(!missing.db.exists());
    assert!(!missing.profile.exists());
    let unknown = Lab::new();
    refused(&unknown.init(Some("generic_questions"), Some(&unknown.policy)));
    assert!(!unknown.db.exists());
    let duplicate = Lab::new();
    let mut args = duplicate.args(Some("general_input"), Some(&duplicate.policy));
    args.extend(["--questions".into(), duplicate.policy.as_os_str().into()]);
    refused(
        &Command::new(env!("CARGO_BIN_EXE_acpflow-acp"))
            .args(args)
            .output()
            .unwrap(),
    );
    assert!(!duplicate.db.exists());
}

#[test]
fn independent_upgrade_retains_original_events_definitions_catalog_and_profile_file() {
    let mut lab = Lab::new();
    let old_catalog = succeeded(&lab.init(None, None));
    let old_revision = old_catalog[0]["revision"].as_str().unwrap();
    let old_bundle = bundle(&lab.db, old_revision);
    let old_profile = std::fs::read(&lab.profile).unwrap();
    let p = LaunchProfile::open(&lab.profile).unwrap();
    let (mut api, caller) = p.connect().unwrap();
    let request=Request::parse(serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"independent","revision":old_revision,"input":{},"idempotencyKey":"old-before-questions"})).unwrap().as_slice()).unwrap();
    let receipt = api.start(&caller, &request).unwrap();
    let flow = receipt.view.flow_id.clone();
    drop(receipt);
    drop(api);
    drop(p);
    let old_events = Store::open_read_only(&lab.db)
        .unwrap()
        .events(Some(&flow))
        .unwrap();
    let original_events = serde_json::to_string(&old_events).unwrap();
    let frozen: String = Connection::open(&lab.db)
        .unwrap()
        .query_row(
            "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
            [&flow],
            |r| r.get(0),
        )
        .unwrap();
    let original_path = lab.profile.clone();
    lab.profile = lab.profile.with_file_name("interactive.json");
    let new_catalog = succeeded(&lab.interactive());
    assert_eq!(version(&lab.db), 11);
    assert_ne!(new_catalog[0]["revision"], old_catalog[0]["revision"]);
    assert!(std::fs::read(&original_path).unwrap() == old_profile);
    assert_eq!(bundle(&lab.db, old_revision), old_bundle);
    let store = Store::open_read_only(&lab.db).unwrap();
    assert_eq!(
        serde_json::to_string(&store.events(Some(&flow)).unwrap()).unwrap(),
        original_events
    );
    assert_eq!(
        Connection::open(&lab.db)
            .unwrap()
            .query_row::<String, _, _>(
                "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                [&flow],
                |r| r.get(0)
            )
            .unwrap(),
        frozen
    );
    LaunchProfile::open(&original_path).unwrap();
    LaunchProfile::open(&lab.profile).unwrap();
}

#[test]
fn independent_existing_profile_and_missing_namespace_are_never_repaired_or_overwritten() {
    let lab = Lab::new();
    succeeded(&lab.interactive());
    let original = std::fs::read(&lab.profile).unwrap();
    let before = snapshot(&lab.db);
    refused(&lab.interactive());
    assert!(std::fs::read(&lab.profile).unwrap() == original);
    assert_eq!(snapshot(&lab.db), before);
    let mut absent = Lab::new();
    let missing_parent = absent.root.join("missing-parent");
    absent.profile = missing_parent.join("profile.json");
    refused(&absent.interactive());
    assert!(!absent.db.exists());
    assert!(!absent.profile.exists());
    assert!(!missing_parent.exists());
}

async fn rpc(
    stdin: &mut tokio::process::ChildStdin,
    stdout: &mut BufReader<tokio::process::ChildStdout>,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    stdin
        .write_all(
            format!(
                "{}\n",
                json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    loop {
        let mut line = String::new();
        assert_ne!(
            stdout.read_line(&mut line).await.unwrap(),
            0,
            "peer closed before its explicit response"
        );
        let value: Value = serde_json::from_str(&line).unwrap();
        if value.get("id") == Some(&json!(id)) {
            return value;
        }
    }
}
#[tokio::test]
async fn independent_actual_stdio_still_refuses_unimplemented_question_capability_before_admission()
{
    let lab = Lab::new();
    let catalog = succeeded(&lab.interactive());
    for custom in [false, true] {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_acpflow-acp"))
            .arg("serve")
            .arg("--profile")
            .arg(&lab.profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        tokio::time::timeout(Duration::from_secs(20),async{
            let mut init=json!({"protocolVersion":1,"clientCapabilities":{}});if custom{init["_meta"]=json!({"acpflow/integration":{"v":1,"workflowApproval":true,"explicitContinue":true,"toolPermissions":true}});}
            let initialize=rpc(&mut stdin,&mut stdout,1,"initialize",init).await;assert!(initialize.get("result").is_some());assert_eq!(initialize["result"]["_meta"]["acpflow/integration"]["interactions"],false);
            let session=rpc(&mut stdin,&mut stdout,2,"session/new",json!({"cwd":lab.root,"mcpServers":[]})).await;let sid=session["result"]["sessionId"].as_str().unwrap();let before=snapshot(&lab.db);
            let command=json!({"v":1,"action":"start","workflow":"independent","revision":catalog[0]["revision"],"input":{},"idempotencyKey":if custom{"prior-permission-client"}else{"standard-client"}});
            let response=rpc(&mut stdin,&mut stdout,3,"session/prompt",json!({"sessionId":sid,"prompt":[{"type":"text","text":command.to_string()}]})).await;assert_eq!(response["error"]["code"],-32012);assert_eq!(snapshot(&lab.db),before);
            let db=Connection::open(&lab.db).unwrap();let flows:i64=db.query_row("SELECT count(*) FROM flow_instances",[],|r|r.get(0)).unwrap();assert_eq!(flows,0);
        }).await.expect("bounded protocol exchange did not complete");
        drop(stdin);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }
}
