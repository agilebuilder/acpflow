//! Independent vault rotation/recovery checks. All credentials are public fakes.
use acpflow::{
    Error,
    definition::LoadedDefinition,
    store::Store,
    vault::{
        SecretReference, UnlockedVault, Vault, VaultError, VaultResult, keyring::Keyring,
        operation, private_file::PrivateFile,
    },
};
use rusqlite::{Connection, types::Value as SqlValue};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::PathBuf};

const PASSWORD: &[u8] = b"public-independent-rotation-password";
const NEXT_PASSWORD: &[u8] = b"public-independent-next-password";

struct Case {
    vault: Vault,
    database: PathBuf,
    key_file: PathBuf,
    references: Vec<(SecretReference, String)>,
    root: Option<tempfile::TempDir>,
}
impl Drop for Case {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(root) = self.root.take()
        {
            eprintln!(
                "independent rotation fixture retained: {}",
                root.keep().display()
            );
        }
    }
}
impl Case {
    fn new(count: usize) -> Self {
        let canonical = std::env::temp_dir().canonicalize().unwrap();
        let root = tempfile::tempdir_in(dunce::simplified(&canonical)).unwrap();
        let database = root.path().join("state.sqlite");
        drop(Store::open(&database).unwrap());
        let key_file = root.path().join("private-keyring").join("keys.json");
        let vault = Vault::new(&database, &key_file).unwrap();
        vault.initialize(PASSWORD).unwrap();
        let mut references = Vec::new();
        for (name, value) in [
            ("TOKEN", "public-first-revision-value"),
            ("TOKEN", "public-second-revision-value"),
            ("OTHER", "public-third-revision-value"),
        ]
        .into_iter()
        .take(count)
        {
            references.push((
                vault.register(name, value, PASSWORD).unwrap(),
                value.to_string(),
            ));
        }
        Self {
            vault,
            database,
            key_file,
            references,
            root: Some(root),
        }
    }
    fn connection(&self) -> Connection {
        Connection::open(&self.database).unwrap()
    }
    fn metadata(&self) -> acpflow::vault::registry::Metadata {
        self.vault.metadata().unwrap().unwrap()
    }
    fn ring(&self, password: &[u8]) -> Keyring {
        Keyring::decode(&std::fs::read(&self.key_file).unwrap(), password).unwrap()
    }
    fn write_key(&self, bytes: &[u8]) {
        let cap = PrivateFile::new(&self.key_file).unwrap();
        let guard = cap.lock().unwrap();
        cap.write(bytes, true, &guard).unwrap();
    }
    fn epoch(&self, revision: &str) -> i64 {
        self.connection()
            .query_row(
                "SELECT epoch FROM vault_revisions WHERE revision=?1",
                [revision],
                |r| r.get(0),
            )
            .unwrap()
    }
    fn fail(&self, clause: &str) {
        self.connection().execute_batch(&format!("CREATE TRIGGER independent_rotation_failure {clause} BEGIN SELECT RAISE(ABORT,'independent injected failure'); END;")).unwrap();
    }
    fn clear_failure(&self) {
        self.connection()
            .execute_batch("DROP TRIGGER independent_rotation_failure")
            .unwrap();
    }
    fn check_values(&self, unlocked: &UnlockedVault) {
        for (reference, expected) in &self.references {
            assert!(unlocked.resolve(reference).unwrap().as_slice() == expected.as_bytes());
        }
    }
    fn make_business_fixture(&self) {
        let root = self.root.as_ref().unwrap().path();
        let path = root.join("flow.yaml");
        let metadata = self.metadata();
        let names = metadata
            .entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect::<Vec<_>>();
        assert!(!names.is_empty());
        let declarations = serde_json::to_string(&names).unwrap();
        std::fs::write(&path, format!("acpflow_version: '1'\nflow: {{id: independent-history, contract_version: '1'}}\nruntimes: {{}}\nnodes:\n  - id: body\n    type: code\n    input: {{source: flow.input}}\n    secrets: {declarations}\n    code: 'return input;'\n  - id: tail\n    type: code\n    input: {{source: flow.input}}\n    secrets: {declarations}\n    code: 'return input;'\nedges:\n  - {{id: entry, from: start, to: body}}\n  - {{id: next, from: body, to: tail}}\n  - {{id: exit, from: tail, to: end}}\n")).unwrap();
        let loaded = LoadedDefinition::load(&path).unwrap();
        let mut store = Store::open(&self.database).unwrap();
        store
            .create_flow("history", &loaded, &json!({"public":1}), root)
            .unwrap();
        // Creation itself must supply authentic frozen references and pins.
        // Two nodes share revisions, exercising pin deduplication as a premise.
        let flow = store.flow("history").unwrap();
        let frozen = flow.definition.secret_bindings.unwrap();
        assert_eq!(frozen.vault_uuid, metadata.vault_uuid);
        assert_eq!(frozen.nodes.len(), 2);
        let expected = metadata
            .entries
            .iter()
            .map(|entry| (entry.name.clone(), entry.revision.clone()))
            .collect::<BTreeMap<_, _>>();
        for node in ["body", "tail"] {
            assert_eq!(frozen.nodes[node], expected);
        }
        assert_eq!(rows(&self.connection(), "SELECT node_id,name,vault_uuid,revision FROM secret_bindings WHERE flow_instance_id='history' ORDER BY node_id,name").len(), expected.len() * 2);
        let pins = rows(
            &self.connection(),
            "SELECT revision,released FROM secret_pins WHERE flow_instance_id='history' ORDER BY revision",
        );
        let mut revisions = expected.values().cloned().collect::<Vec<_>>();
        revisions.sort();
        revisions.dedup();
        assert_eq!(
            pins,
            revisions
                .into_iter()
                .map(|revision| vec![SqlValue::Text(revision), SqlValue::Integer(0)])
                .collect::<Vec<_>>()
        );
        assert_eq!(
            rows(
                &self.connection(),
                "SELECT kind FROM event_log WHERE flow_instance_id='history' ORDER BY seq"
            ),
            vec![
                vec![SqlValue::Text("Start".into())],
                vec![SqlValue::Text("SecretBindingsFrozen".into())]
            ]
        );
        let recovered = acpflow::recovery::scan(&store).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].0, "history");
    }
}
fn rows(conn: &Connection, query: &str) -> Vec<Vec<SqlValue>> {
    let mut statement = conn.prepare(query).unwrap();
    let count = statement.column_count();
    statement
        .query_map([], |row| {
            (0..count)
                .map(|i| row.get(i))
                .collect::<rusqlite::Result<Vec<SqlValue>>>()
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn vault_rows(case: &Case) -> BTreeMap<&'static str, Vec<Vec<SqlValue>>> {
    let conn = case.connection();
    [
        "vault_meta",
        "vault_epochs",
        "vault_rotation",
        "vault_revisions",
        "vault_names",
        "vault_audit",
    ]
    .into_iter()
    .map(|table| {
        (
            table,
            rows(&conn, &format!("SELECT * FROM {table} ORDER BY rowid")),
        )
    })
    .collect()
}
fn business_rows(case: &Case) -> BTreeMap<String, Vec<Vec<SqlValue>>> {
    let store = Store::open_read_only(&case.database).unwrap();
    let recovered = acpflow::recovery::scan(&store).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].0, "history");
    let conn = case.connection();
    let mut statement = conn.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'vault_%' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let tables = statement
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    tables
        .into_iter()
        .map(|table| {
            assert!(
                table
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            );
            let data = rows(&conn, &format!("SELECT * FROM {table} ORDER BY rowid"));
            (table, data)
        })
        .collect()
}
fn storage<T>(result: VaultResult<T>) {
    assert!(matches!(result, Err(VaultError::Control(Error::Storage))));
}
fn conflict<T>(result: VaultResult<T>) {
    assert!(matches!(result, Err(VaultError::Control(Error::Conflict))));
}
fn unavailable<T>(result: VaultResult<T>) {
    assert!(matches!(result, Err(VaultError::Unavailable)));
}
fn canonical(value: &Value) -> String {
    match value {
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(map) => {
            let mut keys = map.keys().collect::<Vec<_>>();
            keys.sort();
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|key| format!(
                        "{}:{}",
                        serde_json::to_string(key).unwrap(),
                        canonical(&map[key])
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        other => serde_json::to_string(other).unwrap(),
    }
}
fn checked_audit(case: &Case) -> Vec<Value> {
    let records = Store::open_read_only(&case.database)
        .unwrap()
        .vault_audit()
        .unwrap();
    let mut previous = "0".repeat(64);
    let mut result = Vec::new();
    for (index, record) in records.into_iter().enumerate() {
        assert_eq!(record.seq, index as i64 + 1);
        assert_eq!(record.prev_hash, previous);
        let input = json!([
            "acpflow/vault/audit/v1",
            record.seq,
            record.prev_hash,
            record.ts,
            record.kind,
            record.payload
        ]);
        let hash = format!("{:x}", Sha256::digest(canonical(&input).as_bytes()));
        assert_eq!(record.hash, hash);
        previous = hash;
        let value = serde_json::to_value(record).unwrap();
        let encoded = serde_json::to_string(&value).unwrap();
        assert!(!encoded.contains(std::str::from_utf8(PASSWORD).unwrap()));
        assert!(!encoded.contains(std::str::from_utf8(NEXT_PASSWORD).unwrap()));
        for (_, secret) in &case.references {
            assert!(!encoded.contains(secret));
        }
        result.push(value);
    }
    result
}
fn count_kind(case: &Case, kind: &str) -> i64 {
    case.connection()
        .query_row(
            "SELECT COUNT(*) FROM vault_audit WHERE kind=?1",
            [kind],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn independent_full_cycle_session_reload_and_business_preservation() {
    let case = Case::new(3);
    case.make_business_fixture();
    let session = case.vault.unlock(PASSWORD).unwrap();
    let history = business_rows(&case);
    let names = rows(
        &case.connection(),
        "SELECT * FROM vault_names ORDER BY name",
    );
    let prefix = checked_audit(&case);
    let raw_prefix = rows(&case.connection(), "SELECT * FROM vault_audit ORDER BY seq");
    assert_eq!(format!("{session:?}"), "UnlockedVault([REDACTED])");
    let before_file: Value =
        serde_json::from_slice(&std::fs::read(&case.key_file).unwrap()).unwrap();
    let rotated = case.vault.clone().rotate_key(PASSWORD).unwrap();
    assert_eq!((rotated.active_epoch, rotated.generation), (2, 2));
    assert_eq!(rotated.rotation.as_ref().unwrap().state, "complete");
    assert_eq!(case.ring(PASSWORD).epochs().collect::<Vec<_>>(), [1, 2]);
    let after_file: Value =
        serde_json::from_slice(&std::fs::read(&case.key_file).unwrap()).unwrap();
    assert_eq!(before_file["header"]["salt"], after_file["header"]["salt"]);
    assert_ne!(
        before_file["sealed"]["nonce"],
        after_file["sealed"]["nonce"]
    );
    case.check_values(&session);
    assert_eq!(count_kind(&case, "SecretRewrapped"), 3);
    let audit = checked_audit(&case);
    assert_eq!(&audit[..prefix.len()], prefix.as_slice());
    let raw_after = rows(&case.connection(), "SELECT * FROM vault_audit ORDER BY seq");
    assert_eq!(&raw_after[..raw_prefix.len()], raw_prefix.as_slice());
    let repeated = case.vault.rotate_key(PASSWORD).unwrap();
    assert_eq!(repeated, rotated);
    assert_eq!(checked_audit(&case), audit);
    let guard = operation::acquire_vault(&rotated.vault_uuid).unwrap();
    assert!(matches!(
        case.vault.retire_key(1, PASSWORD),
        Err(VaultError::Control(Error::Busy))
    ));
    drop(guard);
    conflict(case.vault.retire_key(2, PASSWORD));
    let retired = case.vault.retire_key(1, PASSWORD).unwrap();
    assert_eq!(retired.generation, 3);
    assert_eq!(retired.epochs[&1], "retired");
    assert_eq!(case.ring(PASSWORD).epochs().collect::<Vec<_>>(), [2]);
    case.check_values(&session);
    let audit = checked_audit(&case);
    assert_eq!(case.vault.retire_key(1, PASSWORD).unwrap(), retired);
    assert_eq!(checked_audit(&case), audit);
    assert_eq!(business_rows(&case), history);
    assert_eq!(
        rows(
            &case.connection(),
            "SELECT * FROM vault_names ORDER BY name"
        ),
        names
    );
    let next = case.vault.rotate_key(PASSWORD).unwrap();
    assert_eq!((next.active_epoch, next.generation), (3, 4));
    assert_eq!(
        next.epochs
            .values()
            .filter(|s| s.as_str() != "retired")
            .count(),
        2
    );
    case.check_values(&session);
}

#[test]
fn independent_activation_faults_are_atomic_and_file_ahead_still_writes_old_epoch() {
    for clause in [
        "BEFORE UPDATE ON vault_epochs WHEN NEW.state='decrypt_only'",
        "BEFORE INSERT ON vault_epochs WHEN NEW.epoch=2",
        "BEFORE UPDATE ON vault_meta WHEN NEW.active_epoch=2",
        "BEFORE INSERT ON vault_rotation",
        "BEFORE INSERT ON vault_audit WHEN NEW.kind='VaultRotationStarted'",
    ] {
        let case = Case::new(1);
        let session = case.vault.unlock(PASSWORD).unwrap();
        let before = vault_rows(&case);
        case.fail(clause);
        storage(case.vault.rotate_key(PASSWORD));
        assert_eq!(vault_rows(&case), before);
        let ring = case.ring(PASSWORD);
        assert_eq!(ring.generation(), 2);
        assert_eq!(ring.epochs().collect::<Vec<_>>(), [1, 2]);
        case.check_values(&session);
        let added = case
            .vault
            .register("NEW", "public-file-ahead-new-value", PASSWORD)
            .unwrap();
        assert_eq!(case.epoch(&added.revision), 1);
        assert_eq!(case.metadata().active_epoch, 1);
        case.clear_failure();
        let rotated = case.vault.rotate_key(PASSWORD).unwrap();
        assert_eq!(rotated.active_epoch, 2);
        assert_eq!(rotated.epochs.len(), 2);
        assert_eq!(count_kind(&case, "VaultRotationStarted"), 1);
        assert_eq!(case.epoch(&added.revision), 2);
        case.check_values(&session);
        checked_audit(&case);
    }
}

#[test]
fn independent_row_and_completion_faults_preserve_exact_committed_prefix() {
    for (index, audit_failure) in [(0, false), (1, true), (2, false)] {
        let case = Case::new(3);
        let session = case.vault.unlock(PASSWORD).unwrap();
        let mut revisions = case
            .references
            .iter()
            .map(|(r, _)| r.revision.clone())
            .collect::<Vec<_>>();
        revisions.sort();
        let target = &revisions[index];
        let original = rows(
            &case.connection(),
            &format!("SELECT * FROM vault_revisions WHERE revision='{target}'"),
        );
        if audit_failure {
            case.fail(&format!("BEFORE INSERT ON vault_audit WHEN NEW.kind='SecretRewrapped' AND json_extract(NEW.payload,'$.revision')='{target}'"));
        } else {
            case.fail(&format!(
                "BEFORE UPDATE ON vault_revisions WHEN OLD.revision='{target}'"
            ));
        }
        storage(case.vault.rotate_key(PASSWORD));
        assert_eq!(case.metadata().rotation.unwrap().state, "rewrapping");
        assert_eq!(count_kind(&case, "SecretRewrapped"), index as i64);
        assert_eq!(
            rows(
                &case.connection(),
                &format!("SELECT * FROM vault_revisions WHERE revision='{target}'")
            ),
            original
        );
        for (position, revision) in revisions.iter().enumerate() {
            assert_eq!(case.epoch(revision), if position < index { 2 } else { 1 });
        }
        conflict(case.vault.retire_key(1, PASSWORD));
        case.check_values(&session);
        let password = if audit_failure {
            case.vault.change_password(PASSWORD, NEXT_PASSWORD).unwrap();
            unavailable(session.resolve(&case.references[0].0));
            assert_eq!(case.metadata().rotation.unwrap().state, "rewrapping");
            NEXT_PASSWORD
        } else {
            PASSWORD
        };
        case.clear_failure();
        case.vault.rotate_key(password).unwrap();
        assert_eq!(count_kind(&case, "SecretRewrapped"), 3);
        let current = case.vault.unlock(password).unwrap();
        case.check_values(&current);
        checked_audit(&case);
    }
    let case = Case::new(1);
    case.fail("BEFORE UPDATE ON vault_rotation WHEN NEW.state='complete'");
    storage(case.vault.rotate_key(PASSWORD));
    assert_eq!(case.epoch(&case.references[0].0.revision), 2);
    assert_eq!(case.metadata().rotation.unwrap().state, "rewrapping");
    conflict(case.vault.retire_key(1, PASSWORD));
    case.clear_failure();
    case.vault.rotate_key(PASSWORD).unwrap();
    assert_eq!(count_kind(&case, "SecretRewrapped"), 1);
    checked_audit(&case);
}

#[test]
fn independent_retirement_faults_password_rewrap_and_stale_file_rejection() {
    let case = Case::new(2);
    case.make_business_fixture();
    let old_file = std::fs::read(&case.key_file).unwrap();
    let session = case.vault.unlock(PASSWORD).unwrap();
    case.vault.rotate_key(PASSWORD).unwrap();
    let business = business_rows(&case);
    for clause in [
        "BEFORE UPDATE ON vault_epochs WHEN NEW.state='retired'",
        "BEFORE UPDATE ON vault_meta WHEN NEW.generation=3",
        "BEFORE DELETE ON vault_rotation",
        "BEFORE INSERT ON vault_audit WHEN NEW.kind='VaultEpochRetired'",
    ] {
        let before = vault_rows(&case);
        let file = std::fs::read(&case.key_file).unwrap();
        case.fail(clause);
        storage(case.vault.retire_key(1, PASSWORD));
        assert_eq!(vault_rows(&case), before);
        assert_eq!(std::fs::read(&case.key_file).unwrap(), file);
        case.clear_failure();
    }
    let before = rows(
        &case.connection(),
        "SELECT * FROM vault_revisions ORDER BY revision",
    );
    let changed = case.vault.change_password(PASSWORD, NEXT_PASSWORD).unwrap();
    assert_eq!(changed.generation, 3);
    assert_eq!(changed.active_epoch, 2);
    assert_eq!(
        rows(
            &case.connection(),
            "SELECT * FROM vault_revisions ORDER BY revision"
        ),
        before
    );
    unavailable(session.resolve(&case.references[0].0));
    unavailable(case.vault.resolve(&case.references[0].0, PASSWORD));
    let next_session = case.vault.unlock(NEXT_PASSWORD).unwrap();
    case.check_values(&next_session);
    case.vault.retire_key(1, NEXT_PASSWORD).unwrap();
    case.check_values(&next_session);
    let current = std::fs::read(&case.key_file).unwrap();
    case.write_key(&old_file);
    unavailable(case.vault.resolve(&case.references[0].0, PASSWORD));
    case.write_key(&current);
    case.check_values(&next_session);
    assert_eq!(business_rows(&case), business);
    checked_audit(&case);
}

#[test]
fn independent_authenticated_unreachable_file_sets_and_missing_file_do_not_mutate_db() {
    let case = Case::new(1);
    let original = std::fs::read(&case.key_file).unwrap();
    let before = vault_rows(&case);
    let mut invalid = Keyring::decode(&original, PASSWORD).unwrap();
    invalid.add_epoch(3).unwrap();
    case.write_key(&invalid.encode(PASSWORD).unwrap());
    unavailable(case.vault.resolve(&case.references[0].0, PASSWORD));
    assert_eq!(vault_rows(&case), before);
    case.write_key(&original);
    std::fs::remove_file(&case.key_file).unwrap();
    unavailable(case.vault.resolve(&case.references[0].0, PASSWORD));
    assert!(case.vault.metadata().unwrap().is_some());
    assert_eq!(vault_rows(&case), before);
    let cap = PrivateFile::new(&case.key_file).unwrap();
    let lock = cap.lock().unwrap();
    cap.write(&original, false, &lock).unwrap();
    drop(lock);
    let metadata = case.metadata();
    let wrong = Keyring::new(&metadata.vault_uuid)
        .unwrap()
        .encode(PASSWORD)
        .unwrap();
    case.write_key(&wrong);
    assert!(matches!(
        case.vault.resolve(&case.references[0].0, PASSWORD),
        Err(VaultError::Control(Error::Corrupt))
    ));
    assert_eq!(vault_rows(&case), before);
    case.write_key(&original);
}

#[test]
fn independent_forged_valid_hash_chain_cannot_override_rotation_projection() {
    let case = Case::new(1);
    case.vault.rotate_key(PASSWORD).unwrap();
    let records = checked_audit(&case);
    let conn = case.connection();
    conn.execute_batch("DROP TRIGGER vault_audit_immutable_update")
        .unwrap();
    let mut previous = "0".repeat(64);
    for mut record in records {
        if record["kind"] == "SecretRewrapped" {
            record["payload"]["to_epoch"] = json!(1);
        }
        record["prev_hash"] = json!(previous);
        let input = json!([
            "acpflow/vault/audit/v1",
            record["seq"],
            record["prev_hash"],
            record["ts"],
            record["kind"],
            record["payload"]
        ]);
        let hash = format!("{:x}", Sha256::digest(canonical(&input).as_bytes()));
        conn.execute(
            "UPDATE vault_audit SET prev_hash=?1,hash=?2,payload=?3 WHERE seq=?4",
            rusqlite::params![
                record["prev_hash"].as_str().unwrap(),
                hash,
                canonical(&record["payload"]),
                record["seq"].as_i64().unwrap()
            ],
        )
        .unwrap();
        previous = hash;
    }
    assert!(matches!(
        case.vault.metadata(),
        Err(VaultError::Control(Error::Corrupt))
    ));
    assert!(matches!(
        case.vault.resolve(&case.references[0].0, PASSWORD),
        Err(VaultError::Control(Error::Corrupt))
    ));
}

#[cfg(feature = "test-hooks")]
mod native {
    use super::*;
    use std::{
        io::{Read, Write},
        path::Path,
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    struct Paused {
        child: Option<Child>,
    }
    impl Drop for Paused {
        fn drop(&mut self) {
            if let Some(child) = &mut self.child {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
    impl Paused {
        fn start(case: &Case, mode: &str, boundary: &str, node: &str) -> Self {
            let root = case.root.as_ref().unwrap().path();
            let marker = root.join(format!("{boundary}.marker"));
            let log = std::fs::File::create(root.join(format!("{boundary}.actor.log"))).unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "native::independent_private_rotation_actor",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("ACPFLOW_TEST_PAUSE", format!("{boundary}:{node}"))
                .env("ACPFLOW_TEST_MARKER", &marker)
                .env("ACPFLOW_TEST_RELEASE", root.join("never-released"))
                .stdin(Stdio::piped())
                .stdout(Stdio::from(log.try_clone().unwrap()))
                .stderr(Stdio::from(log))
                .spawn()
                .unwrap();
            let input = json!({"database":case.database,"key_file":case.key_file,"mode":mode,"password":std::str::from_utf8(PASSWORD).unwrap(),"new_password":std::str::from_utf8(NEXT_PASSWORD).unwrap()});
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(&input).unwrap())
                .unwrap();
            let mut result = Self { child: Some(child) };
            let deadline = Instant::now() + Duration::from_secs(180);
            while !marker.exists() {
                assert!(
                    result.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                    "actor exited before target marker"
                );
                assert!(Instant::now() < deadline, "target marker not reached");
                std::thread::yield_now();
            }
            assert_eq!(std::fs::read(marker).unwrap(), b"paused");
            result
        }
        fn kill(mut self) {
            let mut child = self.child.take().unwrap();
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
        }
    }
    #[test]
    #[ignore = "private process actor; explicitly run by parent tests"]
    fn independent_private_rotation_actor() {
        let mut input = zeroize::Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut input).unwrap();
        let payload: Value = serde_json::from_str(&input).unwrap();
        let vault = Vault::new(
            Path::new(payload["database"].as_str().unwrap()),
            Path::new(payload["key_file"].as_str().unwrap()),
        )
        .unwrap();
        let password = payload["password"].as_str().unwrap().as_bytes();
        match payload["mode"].as_str().unwrap() {
            "rotate" => {
                vault.rotate_key(password).unwrap();
            }
            "retire" => {
                vault.retire_key(1, password).unwrap();
            }
            "password" => {
                vault
                    .change_password(
                        password,
                        payload["new_password"].as_str().unwrap().as_bytes(),
                    )
                    .unwrap();
            }
            _ => panic!("unknown public actor mode"),
        }
    }
    #[test]
    fn independent_real_kill_rotation_file_activation_row_and_completion() {
        for boundary in [
            "vault-double-key-durable",
            "vault-rotation-activated",
            "vault-row-rewrapped",
            "vault-rotation-completed",
        ] {
            let case = Case::new(3);
            case.make_business_fixture();
            let business = business_rows(&case);
            let session = case.vault.unlock(PASSWORD).unwrap();
            let mut revisions = case
                .references
                .iter()
                .map(|(r, _)| r.revision.clone())
                .collect::<Vec<_>>();
            revisions.sort();
            let id = case.metadata().vault_uuid;
            let node = if boundary == "vault-row-rewrapped" {
                &revisions[1]
            } else {
                &id
            };
            let child = Paused::start(&case, "rotate", boundary, node);
            assert!(matches!(
                session.resolve(&case.references[0].0),
                Err(VaultError::Control(Error::Busy))
            ));
            assert!(matches!(
                case.vault.rotate_key(PASSWORD),
                Err(VaultError::Control(Error::Busy))
            ));
            let metadata = case.metadata();
            assert_eq!(
                metadata.active_epoch,
                if boundary == "vault-double-key-durable" {
                    1
                } else {
                    2
                }
            );
            if boundary == "vault-row-rewrapped" {
                assert_eq!(count_kind(&case, "SecretRewrapped"), 2);
            }
            if boundary == "vault-rotation-activated" {
                assert_eq!(count_kind(&case, "SecretRewrapped"), 0);
            }
            child.kill();
            case.check_values(&session);
            if boundary == "vault-double-key-durable" {
                let added = case
                    .vault
                    .register("AHEAD", "public-new-before-activate", PASSWORD)
                    .unwrap();
                assert_eq!(case.epoch(&added.revision), 1);
            }
            case.vault.rotate_key(PASSWORD).unwrap();
            assert_eq!(count_kind(&case, "VaultRotationStarted"), 1);
            case.check_values(&session);
            assert_eq!(business_rows(&case), business);
            checked_audit(&case);
            case.vault.retire_key(1, PASSWORD).unwrap();
            case.check_values(&session);
        }
    }
    #[test]
    fn independent_real_kill_retire_db_then_file_and_backup_namespace() {
        for boundary in ["vault-epoch-retired", "vault-retirement-file"] {
            let case = Case::new(2);
            let session = case.vault.unlock(PASSWORD).unwrap();
            case.vault.rotate_key(PASSWORD).unwrap();
            let backup = std::fs::read(&case.key_file).unwrap();
            let id = case.metadata().vault_uuid;
            let directory = case.root.as_ref().unwrap().path().join("backup-private");
            PrivateFile::create_directory(&directory).unwrap();
            let backup_path = directory.join("keys.json");
            let cap = PrivateFile::new(&backup_path).unwrap();
            let lock = cap.lock().unwrap();
            cap.write(&backup, false, &lock).unwrap();
            drop(lock);
            let alternate = Vault::new(&case.database, &backup_path).unwrap();
            let child = Paused::start(&case, "retire", boundary, &id);
            assert!(matches!(
                alternate.resolve(&case.references[0].0, PASSWORD),
                Err(VaultError::Control(Error::Busy))
            ));
            let meta = case.metadata();
            assert_eq!((meta.generation, meta.epochs[&1].as_str()), (3, "retired"));
            child.kill();
            case.check_values(&session);
            let added = alternate
                .register("NEW", "public-post-retire-value", PASSWORD)
                .unwrap();
            assert_eq!(case.epoch(&added.revision), 2);
            assert_eq!(case.metadata().epochs[&1], "retired");
            let count = count_kind(&case, "VaultEpochRetired");
            alternate.retire_key(1, PASSWORD).unwrap();
            case.vault.retire_key(1, PASSWORD).unwrap();
            assert_eq!(count_kind(&case, "VaultEpochRetired"), count);
            assert_eq!(case.ring(PASSWORD).epochs().collect::<Vec<_>>(), [2]);
            case.check_values(&session);
            checked_audit(&case);
        }
    }
    #[test]
    fn independent_real_kill_password_file_and_db_rewrap_only() {
        for boundary in ["vault-password-file", "vault-password-committed"] {
            let case = Case::new(2);
            case.make_business_fixture();
            case.vault.rotate_key(PASSWORD).unwrap();
            let session = case.vault.unlock(PASSWORD).unwrap();
            let revisions = rows(
                &case.connection(),
                "SELECT * FROM vault_revisions ORDER BY revision",
            );
            let business = business_rows(&case);
            let id = case.metadata().vault_uuid;
            let child = Paused::start(&case, "password", boundary, &id);
            child.kill();
            unavailable(session.resolve(&case.references[0].0));
            unavailable(case.vault.resolve(&case.references[0].0, PASSWORD));
            let new_session = case.vault.unlock(NEXT_PASSWORD).unwrap();
            case.check_values(&new_session);
            let changed = case.vault.change_password(PASSWORD, NEXT_PASSWORD).unwrap();
            assert_eq!(changed.generation, 3);
            assert_eq!(count_kind(&case, "VaultPasswordRewrapped"), 1);
            assert_eq!(
                rows(
                    &case.connection(),
                    "SELECT * FROM vault_revisions ORDER BY revision"
                ),
                revisions
            );
            assert_eq!(business_rows(&case), business);
            case.vault.retire_key(1, NEXT_PASSWORD).unwrap();
            case.check_values(&new_session);
            checked_audit(&case);
        }
    }
}
