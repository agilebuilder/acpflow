#![cfg(feature = "test-hooks")]
//! Real Store/held-Child kill oracle at the Supervisor finalization fence.
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
struct Actor(Child);
impl Actor {
    fn spawn(command: &mut Command) -> Self {
        Self(
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
    fn wait(&mut self, limit: Duration) -> std::process::ExitStatus {
        let begin = Instant::now();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status;
            }
            assert!(begin.elapsed() < limit, "owned actor exceeded bounded wait");
            thread::sleep(Duration::from_millis(10));
        }
    }
}
impl Drop for Actor {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn file_digest(path: &Path) -> String {
    let mut input = fs::File::open(path).unwrap();
    let mut hash = Sha256::new();
    let mut bytes = [0; 16384];
    loop {
        let n = input.read(&mut bytes).unwrap();
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    format!("{:x}", hash.finalize())
}
fn definition(limit: u64) -> String {
    format!(
        "acpflow_version: \"1\"\nflow: {{id: f02-oracle, contract_version: \"1\"}}\nruntimes: {{}}\nnodes:\n  - id: transform\n    type: code\n    input: {{source: flow.input}}\n    code: 'return {{ f02: 17 }};'\n    limits: {{timeout_ms: {limit}, memory_mb: 64, stack_kb: 256, output_bytes: 1024}}\nedges:\n  - {{id: begin, from: start, to: transform}}\n  - {{id: done, from: transform, to: end}}\n"
    )
}
fn clean_command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_acpflow"));
    command
        .env_remove("ACPFLOW_TEST_PAUSE")
        .env_remove("ACPFLOW_TEST_MARKER");
    command
}
fn start(
    flow: &Path,
    input: &Path,
    db: &Path,
    workspace: &Path,
    id: &str,
    output: &Path,
) -> Command {
    let mut command = clean_command();
    command
        .arg("run")
        .arg(flow)
        .arg("--input")
        .arg(input)
        .arg("--db")
        .arg(db)
        .arg("--id")
        .arg(id)
        .arg("--workspace")
        .arg(workspace)
        .arg("--output")
        .arg(output);
    command
}
struct Snapshot {
    flow_status: String,
    node_status: String,
    attempt: u32,
    frozen_input_hash: String,
    definition_hash: String,
    has_output: bool,
    output_matches: bool,
    limit: u64,
    spent: u64,
    available: u64,
    reserved: usize,
    owner_present: bool,
    nonces: Vec<String>,
}
fn snapshot(db: &Path, id: &str) -> Snapshot {
    let connection = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    connection.busy_timeout(Duration::from_secs(1)).unwrap();
    let (flow_status, definition): (String, String) = connection
        .query_row(
            "SELECT status,definition_snapshot FROM flow_instances WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let(node_id,node_status,attempt,input,output):(String,String,u32,String,Option<String>)=connection.query_row("SELECT id,status,attempt,input_snapshot,output_envelope FROM node_instances WHERE flow_instance_id=?1 AND node_id='transform'",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    let ledger_text: String = connection
        .query_row(
            "SELECT ledger_json FROM code_runs WHERE node_instance_id=?1 AND attempt=?2",
            rusqlite::params![node_id, attempt],
            |r| r.get(0),
        )
        .unwrap();
    let ledger: Value = serde_json::from_str(&ledger_text).unwrap();
    let limit = ledger["limit_ms"].as_u64().unwrap();
    let spent = ledger["spent_ms"].as_u64().unwrap();
    let reservations = ledger["reserved"].as_array().unwrap();
    let unknown: u64 = reservations
        .iter()
        .map(|s| s["milliseconds"].as_u64().unwrap())
        .sum();
    assert!(unknown <= 50 && reservations.len() <= 2 && spent + unknown <= limit);
    let mut statement=connection.prepare("SELECT payload FROM event_log WHERE node_instance_id=?1 AND kind='CodeWorkerOwned' ORDER BY seq").unwrap();
    let rows = statement
        .query_map([&node_id], |r| r.get::<_, String>(0))
        .unwrap();
    let nonces = rows
        .map(|r| {
            let value: Value = serde_json::from_str(&r.unwrap()).unwrap();
            value
                .pointer("/code_control/change/identity/nonce")
                .and_then(Value::as_str)
                .expect("missing owned identity nonce")
                .to_owned()
        })
        .collect();
    let output_matches = output.as_ref().is_some_and(|s| {
        let value: Value = serde_json::from_str(s).unwrap();
        value["structured"] == json!({"f02":17})
    });
    Snapshot {
        flow_status,
        node_status,
        attempt,
        frozen_input_hash: digest(input.as_bytes()),
        definition_hash: digest(definition.as_bytes()),
        has_output: output.is_some(),
        output_matches,
        limit,
        spent,
        available: limit - spent - unknown,
        reserved: reservations.len(),
        owner_present: !ledger["owner"].is_null(),
        nonces,
    }
}
#[test]
fn active_finalization_time_cannot_reappear_as_same_attempt_recovery_credit() {
    let root = tempfile::tempdir().unwrap();
    let workspace = std::env::current_dir().unwrap();
    assert!(root.path().canonicalize().unwrap().is_absolute());
    let input = root.path().join("input.json");
    fs::write(&input, "{}").unwrap();
    let warm_flow = root.path().join("warm.yaml");
    fs::write(&warm_flow, definition(3000)).unwrap();
    acpflow::definition::LoadedDefinition::load(&warm_flow).unwrap();
    let warm_workspace = root.path().join("warm-workspace");
    fs::create_dir(&warm_workspace).unwrap();
    let mut warm = Actor::spawn(&mut start(
        &warm_flow,
        &input,
        &root.path().join("warm.db"),
        &warm_workspace,
        "warm",
        &root.path().join("warm-output.json"),
    ));
    assert!(
        warm.wait(Duration::from_secs(15)).success(),
        "warm control failed"
    );
    let flow = root.path().join("subject.yaml");
    fs::write(&flow, definition(500)).unwrap();
    acpflow::definition::LoadedDefinition::load(&flow).unwrap();
    let db = root.path().join("subject.db");
    let subject_workspace = root.path().join("subject-workspace");
    fs::create_dir(&subject_workspace).unwrap();
    let output = root.path().join("subject-output.json");
    let marker = root.path().join("finalization.marker");
    let cli = PathBuf::from(env!("CARGO_BIN_EXE_acpflow"));
    let worker = PathBuf::from(env!("CARGO_BIN_EXE_acpflow-code-worker"));
    let cli_hash = file_digest(&cli);
    let worker_hash = file_digest(&worker);
    let mut command = start(&flow, &input, &db, &subject_workspace, "subject", &output);
    command
        .env(
            "ACPFLOW_TEST_PAUSE",
            "code-finalization-check:subject:transform",
        )
        .env("ACPFLOW_TEST_MARKER", &marker);
    let mut parent = Actor::spawn(&mut command);
    let marker_wait = Instant::now();
    while !marker.is_file() {
        assert!(
            parent.0.try_wait().unwrap().is_none(),
            "parent exited before the exact finalization marker"
        );
        assert!(
            marker_wait.elapsed() < Duration::from_secs(10),
            "no finalization marker"
        );
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fs::read(&marker).unwrap(), b"paused");
    let before = snapshot(&db, "subject");
    assert_eq!(before.flow_status, "running");
    assert_eq!(before.node_status, "running");
    assert!(
        !before.has_output
            && before.limit == 500
            && before.available > 0
            && before.reserved == 0
            && !before.owner_present
    );
    assert_eq!(before.nonces.len(), 1);
    assert!(parent.0.try_wait().unwrap().is_none());
    let alive = Instant::now();
    while alive.elapsed() < Duration::from_millis(650) {
        assert!(
            parent.0.try_wait().unwrap().is_none(),
            "original held parent stopped during the active interval"
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert!(parent.0.try_wait().unwrap().is_none());
    let alive_ms = alive.elapsed().as_millis();
    let paused = snapshot(&db, "subject");
    assert_eq!(paused.node_status, "running");
    assert!(!paused.has_output);
    assert_eq!(paused.spent, before.spent);
    assert_eq!(paused.available, before.available);
    parent.0.kill().unwrap();
    assert!(!parent.wait(Duration::from_secs(3)).success());
    let mut resume = clean_command();
    resume
        .arg("resume")
        .arg("--db")
        .arg(&db)
        .arg("--id")
        .arg("subject")
        .arg("--output")
        .arg(&output);
    let mut resumed = Actor::spawn(&mut resume);
    let resume_status = resumed.wait(Duration::from_secs(10));
    let after = snapshot(&db, "subject");
    let same_attempt = after.attempt == before.attempt;
    let frozen_same = after.frozen_input_hash == before.frozen_input_hash
        && after.definition_hash == before.definition_hash;
    let second_owned = after.nonces.len() == 2;
    let nonce_distinct = second_owned && after.nonces[0] != after.nonces[1];
    assert!(same_attempt && frozen_same);
    assert_eq!(cli_hash, file_digest(&cli));
    assert_eq!(worker_hash, file_digest(&worker));
    eprintln!(
        "{}",
        json!({"kind":"f02_real_kill_oracle","budget_ms":500,"known_parent_alive_after_marker_ms":alive_ms,"prekill_spent_ms":before.spent,"prekill_available_ms":before.available,"prekill_reserved":before.reserved,"prekill_owner_present":before.owner_present,"resume_exit":resume_status.code(),"post_status":after.flow_status,"post_node_status":after.node_status,"post_spent_ms":after.spent,"post_available_ms":after.available,"same_attempt":same_attempt,"frozen_same":frozen_same,"old_owned_count":before.nonces.len(),"new_owned_count":after.nonces.len(),"new_nonce_distinct":nonce_distinct,"output_matches":after.output_matches,"input_hash":after.frozen_input_hash,"definition_hash":after.definition_hash,"cli_sha256":cli_hash,"worker_sha256":worker_hash})
    );
    let _ = workspace;
    assert_ne!(
        after.flow_status, "succeeded",
        "active pre-crash finalization exceeded the complete500ms budget but same-attempt remainder produced another success"
    );
}
