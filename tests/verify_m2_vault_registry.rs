//! Independent epoch-one registry checks. All password/value bytes are public synthetic fixtures.
use acpflow::{
    Error,
    definition::LoadedDefinition,
    store::Store,
    vault::{Vault, VaultError, keyring::Keyring, operation, private_file::PrivateFile},
};
use rusqlite::{Connection, params, types::Value as Cell};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{BufRead, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
const PASSWORD: &[u8] = b"public-synthetic-registry-passphrase-2026";
const FIRST: &str = "public-synthetic-first-registry-value";
const SECOND: &str = "public-synthetic-second-registry-value";
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn ordered(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .map(|(k, v)| (k, ordered(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(ordered).collect()),
        v => v,
    }
}
fn encode(v: Value) -> Vec<u8> {
    serde_json::to_vec(&ordered(v)).unwrap()
}
type Rows = BTreeMap<String, Vec<Vec<Cell>>>;
fn rows(path: &Path) -> Rows {
    let c = Connection::open(path).unwrap();
    let names=c.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
    names
        .into_iter()
        .map(|n| {
            assert!(n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
            let mut st = c
                .prepare(&format!("SELECT * FROM {n} ORDER BY rowid"))
                .unwrap();
            let count = st.column_count();
            let values = st
                .query_map([], |r| {
                    (0..count)
                        .map(|i| r.get(i))
                        .collect::<rusqlite::Result<Vec<Cell>>>()
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (n, values)
        })
        .collect()
}
fn business(path: &Path) -> Rows {
    rows(path)
        .into_iter()
        .filter(|(n, _)| !n.starts_with("vault_"))
        .collect()
}
fn schema(path: &Path) -> Vec<(String, String)> {
    Connection::open(path)
        .unwrap()
        .prepare("SELECT name,sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}
struct Case {
    _dir: tempfile::TempDir,
    db: PathBuf,
    key: PathBuf,
}
impl Case {
    fn new() -> Self {
        let canonical = std::env::temp_dir().canonicalize().unwrap();
        let dir = tempfile::tempdir_in(dunce::simplified(&canonical)).unwrap();
        let db = dir.path().join("state.db");
        let key = dir.path().join("private").join("keyring.bin");
        let def = json!({"acpflow_version":"1","flow":{"id":"registry-ordinary","contract_version":"1"},"runtimes":{"unused":{"command":"never-spawn"}},"nodes":[{"id":"a","type":"agent","runtime":"unused","input":{"template":"ordinary"},"output_contract":{"structured":"none"}}],"edges":[{"id":"begin","from":"start","to":"a"},{"id":"done","from":"a","to":"end"}]});
        let file = dir.path().join("definition.json");
        std::fs::write(&file, def.to_string()).unwrap();
        let loaded = LoadedDefinition::load(&file).unwrap();
        let mut store = Store::open(&db).unwrap();
        store
            .create_flow("ordinary", &loaded, &json!({"ordinary":123}), dir.path())
            .unwrap();
        drop(store);
        Self { _dir: dir, db, key }
    }
    fn vault(&self) -> Vault {
        Vault::new(&self.db, &self.key).unwrap()
    }
    fn initialized() -> Self {
        let c = Self::new();
        c.vault().initialize(PASSWORD).unwrap();
        c
    }
    fn cloned(&self) -> Self {
        let c = Self::new();
        assert!(
            !self.db.with_extension("db-wal").exists()
                || std::fs::metadata(self.db.with_extension("db-wal"))
                    .unwrap()
                    .len()
                    == 0
        );
        std::fs::copy(&self.db, &c.db).unwrap();
        PrivateFile::create_directory(c.key.parent().unwrap()).unwrap();
        let cap = PrivateFile::new(&c.key).unwrap();
        let lock = cap.lock().unwrap();
        cap.write(&std::fs::read(&self.key).unwrap(), false, &lock)
            .unwrap();
        c
    }
}
fn unavailable<T>(r: Result<T, VaultError>) {
    assert!(
        matches!(r, Err(VaultError::Unavailable)),
        "expected unavailable"
    );
}
fn control<T>(r: Result<T, VaultError>, kind: &str) {
    let e = match r {
        Ok(_) => panic!("expected control error"),
        Err(e) => e,
    };
    assert!(
        matches!(
            (&e, kind),
            (VaultError::Control(Error::Corrupt), "Corrupt")
                | (VaultError::Control(Error::Storage), "Storage")
                | (VaultError::Control(Error::Conflict), "Conflict")
                | (VaultError::Control(Error::Busy), "Busy")
        ),
        "unexpected control error {e:?}"
    );
    assert!(!format!("{e:?} {e}").contains(FIRST));
}
fn audit_hash(seq: i64, previous: &str, ts: &str, kind: &str, payload: Value) -> String {
    sha(&encode(json!([
        "acpflow/vault/audit/v1",
        seq,
        previous,
        ts,
        kind,
        payload
    ])))
}
fn frame_hash(nonce: &[u8], cipher: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"acpflow/vault/ciphertext/v1\0");
    h.update(nonce);
    h.update(cipher);
    format!("{:x}", h.finalize())
}
fn check_audit(db: &Path) -> usize {
    let c = Connection::open(db).unwrap();
    let mut st = c
        .prepare("SELECT seq,prev_hash,hash,ts,kind,payload FROM vault_audit ORDER BY seq")
        .unwrap();
    let mut q = st.query([]).unwrap();
    let mut prev = acpflow::event::GENESIS.to_owned();
    let mut count = 0;
    let mut active = BTreeMap::new();
    while let Some(row) = q.next().unwrap() {
        count += 1;
        let seq: i64 = row.get(0).unwrap();
        let old: String = row.get(1).unwrap();
        let hash: String = row.get(2).unwrap();
        let ts: String = row.get(3).unwrap();
        let kind: String = row.get(4).unwrap();
        let raw: String = row.get(5).unwrap();
        let payload: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(seq, count as i64);
        assert_eq!(old, prev);
        assert_eq!(audit_hash(seq, &old, &ts, &kind, payload.clone()), hash);
        assert!(!raw.contains(FIRST));
        assert!(!raw.contains(SECOND));
        if kind == "SecretRegistered" {
            let revision = payload["revision"].as_str().unwrap();
            let(name,epoch,nonce,cipher,claim):(String,i64,Vec<u8>,Vec<u8>,String)=c.query_row("SELECT name,epoch,nonce,ciphertext,ciphertext_hash FROM vault_revisions WHERE revision=?1",[revision],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
            assert_eq!(payload["name"], name);
            assert_eq!(payload["epoch"], epoch);
            assert_eq!(payload["ciphertext_hash"], claim);
            assert_eq!(frame_hash(&nonce, &cipher), claim);
            active.insert(name, revision.to_owned());
        } else {
            assert_eq!(kind, "VaultInitialized");
            assert_eq!(payload["action"], "initialized");
        }
        prev = hash;
    }
    let index = c
        .prepare("SELECT name,revision FROM vault_names ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()
        .unwrap();
    assert_eq!(index, active);
    count
}
#[test]
fn independent_real_registry_preserves_old_revisions_audit_and_business_bytes() {
    let c = Case::new();
    let before = business(&c.db);
    let old_schema = schema(&c.db);
    let v = c.vault();
    let m = v.initialize(PASSWORD).unwrap();
    assert_eq!((m.active_epoch, m.generation), (1, 1));
    let first = v.register("DEMO_TOKEN", FIRST, PASSWORD).unwrap();
    let oldrows = rows(&c.db)["vault_revisions"].clone();
    let second = v.register("DEMO_TOKEN", SECOND, PASSWORD).unwrap();
    assert_ne!(first.revision, second.revision);
    assert_ne!(first.revision, sha(FIRST.as_bytes()));
    assert!(rows(&c.db)["vault_revisions"].contains(&oldrows[0]));
    assert_eq!(&*v.resolve(&first, PASSWORD).unwrap(), FIRST.as_bytes());
    assert_eq!(&*v.resolve(&second, PASSWORD).unwrap(), SECOND.as_bytes());
    let current = v.metadata().unwrap().unwrap();
    assert_eq!(current.entries.len(), 1);
    assert_eq!(current.entries[0].revision, second.revision);
    assert_eq!(check_audit(&c.db), 3);
    assert_eq!(business(&c.db), before);
    assert_eq!(schema(&c.db), old_schema);
    for file in [c.key.clone(), c.db.clone(), c.db.with_extension("db-wal")] {
        if let Ok(raw) = std::fs::read(file) {
            for secret in [PASSWORD, FIRST.as_bytes(), SECOND.as_bytes()] {
                assert!(!raw.windows(secret.len()).any(|w| w == secret));
            }
        }
    }
    let raw = rows(&c.db);
    for cells in raw.values().flatten() {
        for cell in cells {
            let b = match cell {
                Cell::Text(t) => t.as_bytes(),
                Cell::Blob(b) => b,
                _ => continue,
            };
            assert!(!b.windows(FIRST.len()).any(|w| w == FIRST.as_bytes()));
            assert!(!b.windows(PASSWORD.len()).any(|w| w == PASSWORD));
        }
    }
}
#[test]
fn independent_orphan_file_init_retries_same_bytes_and_never_reinitializes_existing_db() {
    let c = Case::new();
    let v = c.vault();
    let business_before = business(&c.db);
    Connection::open(&c.db).unwrap().execute_batch("CREATE TRIGGER independent_init_fault BEFORE INSERT ON vault_audit BEGIN SELECT RAISE(ABORT,'independent'); END").unwrap();
    control(v.initialize(PASSWORD), "Storage");
    let orphan = std::fs::read(&c.key).unwrap();
    assert!(!orphan.is_empty());
    assert!(v.metadata().unwrap().is_none());
    for t in ["vault_meta", "vault_epochs", "vault_audit"] {
        assert!(rows(&c.db)[t].is_empty());
    }
    unavailable(v.initialize(b"public wrong orphan password"));
    assert_eq!(std::fs::read(&c.key).unwrap(), orphan);
    Connection::open(&c.db)
        .unwrap()
        .execute_batch("DROP TRIGGER independent_init_fault")
        .unwrap();
    let m = v.initialize(PASSWORD).unwrap();
    assert_eq!(m.generation, 1);
    assert_eq!(std::fs::read(&c.key).unwrap(), orphan);
    assert_eq!(check_audit(&c.db), 1);
    control(v.initialize(PASSWORD), "Conflict");
    std::fs::remove_file(&c.key).unwrap();
    control(v.initialize(PASSWORD), "Conflict");
    assert!(!c.key.exists());
    assert_eq!(v.metadata().unwrap().unwrap(), m);
    assert_eq!(business(&c.db), business_before);
}
#[test]
fn independent_register_sql_abort_rolls_back_all_projection_and_audit_rows() {
    let c = Case::initialized();
    let v = c.vault();
    let before = rows(&c.db);
    let key = std::fs::read(&c.key).unwrap();
    Connection::open(&c.db).unwrap().execute_batch("CREATE TRIGGER independent_register_fault BEFORE INSERT ON vault_audit WHEN NEW.kind='SecretRegistered' BEGIN SELECT RAISE(ABORT,'independent'); END").unwrap();
    control(v.register("DEMO_TOKEN", FIRST, PASSWORD), "Storage");
    assert_eq!(rows(&c.db), before);
    assert_eq!(std::fs::read(&c.key).unwrap(), key);
    Connection::open(&c.db)
        .unwrap()
        .execute_batch("DROP TRIGGER independent_register_fault")
        .unwrap();
    v.register("DEMO_TOKEN", FIRST, PASSWORD).unwrap();
    assert_eq!(check_audit(&c.db), 2);
}
#[test]
fn independent_locked_missing_and_reference_errors_do_not_modify_metadata() {
    let c = Case::initialized();
    let v = c.vault();
    let reference = v.register("DEMO_TOKEN", FIRST, PASSWORD).unwrap();
    let before = rows(&c.db);
    unavailable(v.resolve(&reference, b"wrong public password"));
    assert!(matches!(
        v.register("bad-name", FIRST, PASSWORD),
        Err(VaultError::Invalid)
    ));
    assert!(matches!(
        v.register("DEMO_TOKEN", "1234567", PASSWORD),
        Err(VaultError::Invalid)
    ));
    assert!(matches!(
        v.register(&"N".repeat(129), FIRST, PASSWORD),
        Err(VaultError::Invalid)
    ));
    assert!(matches!(
        v.register("DEMO_TOKEN", &"x".repeat(16385), PASSWORD),
        Err(VaultError::Invalid)
    ));
    assert_eq!(rows(&c.db), before);
    let mut wrong = reference.clone();
    wrong.name = "OTHER_NAME".into();
    unavailable(v.resolve(&wrong, PASSWORD));
    wrong = reference.clone();
    wrong.revision = uuid::Uuid::new_v4().to_string();
    unavailable(v.resolve(&wrong, PASSWORD));
    let key = std::fs::read(&c.key).unwrap();
    std::fs::remove_file(&c.key).unwrap();
    unavailable(v.resolve(&reference, PASSWORD));
    unavailable(v.register("DEMO_TOKEN", SECOND, PASSWORD));
    assert!(v.metadata().unwrap().is_some());
    drop(Store::open(&c.db).unwrap());
    assert_eq!(rows(&c.db), before);
    let cap = PrivateFile::new(&c.key).unwrap();
    let lock = cap.lock().unwrap();
    cap.write(&key, false, &lock).unwrap();
    drop(lock);
    assert_eq!(&*v.resolve(&reference, PASSWORD).unwrap(), FIRST.as_bytes());
}
#[test]
fn independent_registry_tampering_and_oversize_columns_remain_control_corrupt() {
    let base = Case::initialized();
    let v = base.vault();
    let first = v.register("DEMO_TOKEN", FIRST, PASSWORD).unwrap();
    let second = v.register("DEMO_TOKEN", SECOND, PASSWORD).unwrap();
    let mutations = [
        "DROP TRIGGER vault_audit_immutable_update; UPDATE vault_audit SET payload=json_set(payload,'$.name','FORGED') WHERE kind='SecretRegistered'",
        "DROP TRIGGER vault_audit_immutable_delete; DELETE FROM vault_audit WHERE seq=(SELECT MAX(seq) FROM vault_audit)",
        "UPDATE vault_meta SET generation=2",
        "UPDATE vault_epochs SET state='retired'",
        "UPDATE vault_revisions SET nonce=zeroblob(25)",
        "UPDATE vault_revisions SET ciphertext=zeroblob(16401)",
        "DROP TRIGGER vault_audit_immutable_update; UPDATE vault_audit SET payload=json_quote(printf('%05000d',0)) WHERE seq=1",
        "PRAGMA ignore_check_constraints=ON; INSERT INTO vault_meta SELECT 2,'11111111-1111-4111-8111-111111111111',1,1 FROM vault_meta WHERE singleton=1",
        "INSERT INTO vault_epochs VALUES(2,'decrypt_only'); INSERT INTO vault_rotation VALUES(1,1,2,'rewrapping')",
    ];
    for mutation in mutations {
        let c = base.cloned();
        Connection::open(&c.db)
            .unwrap()
            .execute_batch(mutation)
            .unwrap();
        let before = rows(&c.db);
        control(c.vault().metadata(), "Corrupt");
        control(
            c.vault()
                .resolve(&second, b"wrong password must not hide DB corruption"),
            "Corrupt",
        );
        assert_eq!(rows(&c.db), before);
    }
    let c = base.cloned();
    Connection::open(&c.db)
        .unwrap()
        .execute("UPDATE vault_names SET revision=?1", [&first.revision])
        .unwrap();
    control(c.vault().metadata(), "Corrupt");
    let c = base.cloned();
    let db = Connection::open(&c.db).unwrap();
    let nonce = vec![0u8; 24];
    let cipher = vec![0u8; 24];
    db.execute(
        "UPDATE vault_revisions SET nonce=?1,ciphertext=?2,ciphertext_hash=?3 WHERE revision=?4",
        params![
            nonce,
            cipher,
            frame_hash(&[0; 24], &[0; 24]),
            second.revision
        ],
    )
    .unwrap();
    drop(db);
    control(c.vault().metadata(), "Corrupt");
}
#[cfg(windows)]
#[test]
fn independent_unsafe_keyfile_is_control_storage_not_locked_secret() {
    let c = Case::initialized();
    let v = c.vault();
    let reference = v.register("DEMO_TOKEN", FIRST, PASSWORD).unwrap();
    let before = rows(&c.db);
    let out = Command::new("icacls.exe")
        .arg(&c.key)
        .args(["/grant", "*S-1-1-0:R"])
        .output()
        .unwrap();
    assert!(out.status.success());
    control(v.resolve(&reference, PASSWORD), "Storage");
    control(v.register("DEMO_TOKEN", SECOND, PASSWORD), "Storage");
    assert!(v.metadata().unwrap().is_some());
    assert_eq!(rows(&c.db), before);
}
struct Actor {
    child: Child,
    reader: Option<std::thread::JoinHandle<()>>,
}
impl Actor {
    fn start(kind: &str, value: &std::ffi::OsStr) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "independent_registry_lock_actor",
                "--ignored",
                "--nocapture",
            ])
            .env("ACPFLOW_INDEPENDENT_REGISTRY_LOCK_KIND", kind)
            .env("ACPFLOW_INDEPENDENT_REGISTRY_LOCK_VALUE", value)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                if line.unwrap() == "INDEPENDENT_REGISTRY_READY" {
                    tx.send(()).unwrap();
                }
            }
        });
        if let Err(e) = rx.recv_timeout(Duration::from_secs(30)) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("registry lock actor watchdog: {e}")
        };
        Self {
            child,
            reader: Some(reader),
        }
    }
    fn release(mut self) {
        writeln!(self.child.stdin.take().unwrap(), "release").unwrap();
        assert!(self.child.wait().unwrap().success());
        self.reader.take().unwrap().join().unwrap();
    }
}
impl Drop for Actor {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }
}
#[test]
#[ignore = "private actor entry; parent invokes all lock kinds"]
fn independent_registry_lock_actor() {
    let kind = std::env::var("ACPFLOW_INDEPENDENT_REGISTRY_LOCK_KIND").unwrap();
    let value = std::env::var_os("ACPFLOW_INDEPENDENT_REGISTRY_LOCK_VALUE").unwrap();
    let operation_guard;
    let cap;
    let file_guard;
    if kind == "file" {
        cap = PrivateFile::new(Path::new(&value)).unwrap();
        file_guard = Some(cap.lock().unwrap());
        operation_guard = None;
    } else {
        operation_guard = Some(if kind == "database" {
            operation::acquire_database(Path::new(&value)).unwrap()
        } else {
            operation::acquire_vault(value.to_str().unwrap()).unwrap()
        });
        file_guard = None;
    }
    println!("INDEPENDENT_REGISTRY_READY");
    std::io::stdout().flush().unwrap();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).unwrap();
    assert_eq!(s.trim(), "release");
    drop(file_guard);
    drop(operation_guard);
}
#[test]
fn independent_manager_cross_process_contention_is_busy_and_atomic() {
    let fresh = Case::new();
    let actor = Actor::start("database", fresh.db.as_os_str());
    control(fresh.vault().initialize(PASSWORD), "Busy");
    assert!(!fresh.key.exists());
    actor.release();
    let c = Case::initialized();
    let v = c.vault();
    let reference = v.register("DEMO_TOKEN", FIRST, PASSWORD).unwrap();
    let before = rows(&c.db);
    for (kind, value) in [
        ("vault", std::ffi::OsStr::new(&reference.vault_uuid)),
        ("file", c.key.as_os_str()),
    ] {
        let actor = Actor::start(kind, value);
        control(v.register("DEMO_TOKEN", SECOND, PASSWORD), "Busy");
        control(v.resolve(&reference, PASSWORD), "Busy");
        assert_eq!(rows(&c.db), before);
        actor.release();
    }
    assert_eq!(&*v.resolve(&reference, PASSWORD).unwrap(), FIRST.as_bytes());
}
#[test]
fn independent_sixty_four_names_limit_and_existing_name_update() {
    let c = Case::initialized();
    let ring = Keyring::decode(&std::fs::read(&c.key).unwrap(), PASSWORD).unwrap();
    let db = Connection::open(&c.db).unwrap();
    let mut previous: String = db
        .query_row("SELECT hash FROM vault_audit WHERE seq=1", [], |r| r.get(0))
        .unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    for index in 0..64 {
        let name = format!("ITEM_{index:02}");
        let revision = uuid::Uuid::new_v4().to_string();
        let sealed = ring.seal_value(&name, &revision, 1, FIRST).unwrap();
        let hash = frame_hash(&sealed.nonce, &sealed.ciphertext);
        db.execute("INSERT INTO vault_revisions(revision,name,epoch,nonce,ciphertext,ciphertext_hash)VALUES(?1,?2,1,?3,?4,?5)",params![revision,name,sealed.nonce.as_slice(),sealed.ciphertext,hash]).unwrap();
        db.execute(
            "INSERT INTO vault_names VALUES(?1,?2)",
            params![name, revision],
        )
        .unwrap();
        let seq = index + 2;
        let ts = "independent fixture timestamp";
        let payload = json!({"action":"registered","name":name,"revision":revision,"epoch":1,"ciphertext_hash":hash});
        let audit = audit_hash(seq, &previous, ts, "SecretRegistered", payload.clone());
        db.execute(
            "INSERT INTO vault_audit VALUES(?1,?2,?3,?4,'SecretRegistered',?5)",
            params![
                seq,
                previous,
                audit,
                ts,
                String::from_utf8(encode(payload)).unwrap()
            ],
        )
        .unwrap();
        previous = audit;
    }
    db.execute_batch("COMMIT").unwrap();
    drop(db);
    let v = c.vault();
    assert_eq!(v.metadata().unwrap().unwrap().entries.len(), 64);
    let before = rows(&c.db);
    control(v.register("OVER_LIMIT", FIRST, PASSWORD), "Conflict");
    assert_eq!(rows(&c.db), before);
    let reference = v.register("ITEM_00", SECOND, PASSWORD).unwrap();
    assert_eq!(v.metadata().unwrap().unwrap().entries.len(), 64);
    assert_eq!(
        &*v.resolve(&reference, PASSWORD).unwrap(),
        SECOND.as_bytes()
    );
    assert_eq!(check_audit(&c.db), 66);
}

#[test]
fn independent_authenticated_keyring_but_self_consistent_bad_value_is_control_corrupt() {
    let c = Case::initialized();
    let v = c.vault();
    let reference = v.register("DEMO_TOKEN", FIRST, PASSWORD).unwrap();
    let db = Connection::open(&c.db).unwrap();
    let bad_hash = frame_hash(&[0; 24], &[0; 24]);
    db.execute(
        "UPDATE vault_revisions SET nonce=zeroblob(24),ciphertext=zeroblob(24),ciphertext_hash=?1",
        [&bad_hash],
    )
    .unwrap();
    let (seq, prev, ts, kind, raw): (i64, String, String, String, String) = db
        .query_row(
            "SELECT seq,prev_hash,ts,kind,payload FROM vault_audit WHERE kind='SecretRegistered'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    let mut payload: Value = serde_json::from_str(&raw).unwrap();
    payload["ciphertext_hash"] = json!(bad_hash);
    let hash = audit_hash(seq, &prev, &ts, &kind, payload.clone());
    db.execute_batch("DROP TRIGGER vault_audit_immutable_update")
        .unwrap();
    db.execute(
        "UPDATE vault_audit SET payload=?1,hash=?2 WHERE seq=?3",
        params![String::from_utf8(encode(payload)).unwrap(), hash, seq],
    )
    .unwrap();
    drop(db);
    assert_eq!(check_audit(&c.db), 2);
    assert!(v.metadata().unwrap().is_some());
    control(v.resolve(&reference, PASSWORD), "Corrupt");
    unavailable(v.resolve(&reference, b"wrong public keyring password"));
}
