//! Independent Windows Engine fence tests; contract/public dictionary first.
//! No developer lifetime tests or native PoC helpers are imported.
#![cfg(all(windows, feature = "test-hooks"))]

use acpflow::{code::ledger::Ledger, state::NodeStatus, store::Store};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const ID: &str = "fence-case";
const INSTANCE: &str = "fence-case:compute";
const INPUT_MARKER: &str = "PRIVATE_FENCE_INPUT_73915";
const SOURCE_MARKER: &str = "PRIVATE_FENCE_SOURCE_82641";

fn digest(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes.as_ref()))
}
fn path_digest(path: &Path) -> String {
    let bytes: Vec<u8> = path
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect();
    digest(bytes)
}
fn fixture(root: &Path) {
    let flow = json!({"acpflow_version":"1","flow":{"id":"independent-fence","contract_version":"1"},"runtimes":{},
        "nodes":[{"id":"compute","type":"code","input":{"source":"flow.input"},"code":format!("/*{SOURCE_MARKER}*/return {{result:input.serial*3}};"),"limits":{"timeout_ms":3000}}],
        "edges":[{"id":"begin","from":"start","to":"compute"},{"id":"finish","from":"compute","to":"end"}]});
    fs::write(root.join("flow.yaml"), serde_json::to_vec(&flow).unwrap()).unwrap();
    fs::write(
        root.join("input.json"),
        serde_json::to_vec(&json!({"serial":11,"private":INPUT_MARKER})).unwrap(),
    )
    .unwrap();
}
struct Driver {
    child: Child,
    done: bool,
}
impl Drop for Driver {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
impl Driver {
    fn launch(root: &Path, resume: bool, boundary: &str) -> Self {
        let mut c = Command::new(env!("CARGO_BIN_EXE_acpflow"));
        if resume {
            c.arg("resume");
        } else {
            c.arg("run")
                .arg(root.join("flow.yaml"))
                .arg("--input")
                .arg(root.join("input.json"))
                .arg("--workspace")
                .arg(root.join("work"));
        }
        c.arg("--db")
            .arg(root.join("state.db"))
            .arg("--id")
            .arg(ID)
            .env_remove("ACPFLOW_TEST_PAUSE")
            .env_remove("ACPFLOW_TEST_MARKER")
            .env_remove("ACPFLOW_TEST_RELEASE")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !boundary.is_empty() {
            c.env("ACPFLOW_TEST_PAUSE", format!("{boundary}:{INSTANCE}"))
                .env("ACPFLOW_TEST_MARKER", root.join("pause.marker"))
                .env("ACPFLOW_TEST_RELEASE", root.join("release.marker"));
        }
        Self {
            child: c.spawn().unwrap(),
            done: false,
        }
    }
    fn paused(&mut self, root: &Path) {
        let end = Instant::now() + Duration::from_secs(15);
        while Instant::now() < end {
            if fs::read(root.join("pause.marker")).ok().as_deref() == Some(b"paused") {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "driver exited before fence boundary"
            );
            thread::sleep(Duration::from_millis(5));
        }
        panic!("fence boundary not reached");
    }
    fn kill_wait(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.done = true;
    }
    fn finish(&mut self) -> ExitStatus {
        let end = Instant::now() + Duration::from_secs(30);
        while Instant::now() < end {
            if let Some(s) = self.child.try_wait().unwrap() {
                self.done = true;
                return s;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("fence driver harness timeout");
    }
}
fn active(root: &Path) -> Ledger {
    let s = Store::open_read_only(&root.join("state.db")).unwrap();
    let l = s.code_ledger(INSTANCE).unwrap().unwrap();
    assert_eq!(s.node(INSTANCE).unwrap().status, NodeStatus::Running);
    assert!(l.owner.is_none() && l.episode.is_some() && !l.sealed);
    assert_eq!(l.episode_count, 1);
    assert_eq!(l.spent_ms, 0);
    assert_eq!(l.reserved.iter().map(|s| s.milliseconds).sum::<u64>(), 50);
    l
}
fn fence_path(root: &Path, before: &Ledger) -> PathBuf {
    let db = root.join("state.db").canonicalize().unwrap();
    let nonce = &before.episode.as_ref().unwrap().nonce;
    db.parent()
        .unwrap()
        .join(".acpflow-code-lifetimes")
        .join(format!("{}-{nonce}.lock", path_digest(&db)))
}
fn open_exclusive(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).share_mode(0).open(path)
}
fn await_exclusive(path: &Path) -> File {
    let end = Instant::now() + Duration::from_secs(2);
    loop {
        match open_exclusive(path) {
            Ok(f) => return f,
            Err(e) if e.raw_os_error() == Some(32) && Instant::now() < end => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(_) => panic!("exclusive fence unavailable after owned parent kill/wait"),
        }
    }
}
fn check_reference(root: &Path, before: &Ledger, path: &Path) {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let encoded = serde_json::to_value(before).unwrap();
    let reference = &encoded["episode"]["lifetime"];
    assert_eq!(reference["path_hash"], path_digest(path));
    assert_eq!(reference["file"]["platform"], "windows");
    let f = await_exclusive(path);
    assert_eq!(f.metadata().unwrap().len(), 0);
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    assert_ne!(
        unsafe { GetFileInformationByHandle(f.as_raw_handle().cast(), &mut info) },
        0
    );
    assert_eq!(
        reference["file"]["volume"].as_u64(),
        Some(u64::from(info.dwVolumeSerialNumber))
    );
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    assert_eq!(reference["file"]["index"].as_u64(), Some(index));
    drop(f);
    let s = Store::open_read_only(&root.join("state.db")).unwrap();
    let events = s.events(Some(ID)).unwrap();
    let start = events
        .iter()
        .find(|e| e.kind == "CodeEpisodeStarted")
        .unwrap();
    assert_eq!(
        &start.payload["code_control"]["change"]["lifetime"],
        reference
    );
    for value in [&start.payload["code_control"], reference] {
        let text = serde_json::to_string(value).unwrap();
        assert!(!text.contains(INPUT_MARKER) && !text.contains(SOURCE_MARKER));
        assert!(!text.contains(".acpflow-code-lifetimes") && !text.contains("state.db"));
    }
}
fn prepare_crash(root: &Path, boundary: &str) -> (Ledger, PathBuf) {
    fixture(root);
    let mut p = Driver::launch(root, false, boundary);
    p.paused(root);
    let before = active(root);
    let path = fence_path(root, &before);
    assert!(
        matches!(open_exclusive(&path),Err(e) if e.raw_os_error()==Some(32)),
        "live parent did not exclude independent opener"
    );
    p.kill_wait();
    check_reference(root, &before, &path);
    (before, path)
}
fn business_hash(root: &Path) -> String {
    use rusqlite::{Connection, OpenFlags, types::ValueRef};
    let c = Connection::open_with_flags(root.join("state.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap();
    c.execute_batch("BEGIN DEFERRED").unwrap();
    let mut stmt=c.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
    let names: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut all = vec![];
    for name in names {
        assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        let mut stmt = c.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
        let count = stmt.column_count();
        let mut rows = vec![];
        let mut query = stmt.query([]).unwrap();
        while let Some(row) = query.next().unwrap() {
            let mut fields = vec![];
            for i in 0..count {
                fields.push(match row.get_ref(i).unwrap() {
                    ValueRef::Null => "null".into(),
                    ValueRef::Integer(n) => format!("i:{n}"),
                    ValueRef::Real(n) => format!("r:{:x}", n.to_bits()),
                    ValueRef::Text(b) => format!("t:{b:x?}"),
                    ValueRef::Blob(b) => format!("b:{b:x?}"),
                });
            }
            rows.push(fields);
        }
        rows.sort();
        all.push((name, rows));
    }
    let version: i64 = c
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    digest(serde_json::to_vec(&(version, all)).unwrap())
}
fn recovered_exactly(root: &Path, before: &Ledger, terminal: bool) {
    let s = Store::open_read_only(&root.join("state.db")).unwrap();
    s.verify_chain().unwrap();
    let events = s.events(Some(ID)).unwrap();
    let recovered: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "CodeEpisodeRecovered")
        .collect();
    assert_eq!(recovered.len(), 1);
    let change = &recovered[0].payload["code_control"];
    assert_eq!(
        change["change"]["nonce"],
        before.episode.as_ref().unwrap().nonce
    );
    assert_eq!(
        change["before_hash"],
        digest(serde_json::to_vec(before).unwrap())
    );
    let mut expected = before.clone();
    expected.spent_ms += expected
        .reserved
        .iter()
        .map(|s| s.milliseconds)
        .sum::<u64>();
    expected.reserved.clear();
    expected.owner = None;
    expected.episode = None;
    expected.sealed = terminal;
    assert_eq!(
        change["after_hash"],
        digest(serde_json::to_vec(&expected).unwrap())
    );
    assert_eq!(s.node(INSTANCE).unwrap().attempt, 1);
    assert_eq!(events.iter().filter(|e| e.kind == "NodeStart").count(), 1);
}
fn successful(root: &Path, before: &Ledger) {
    recovered_exactly(root, before, false);
    let s = Store::open_read_only(&root.join("state.db")).unwrap();
    let n = s.node(INSTANCE).unwrap();
    assert_eq!(n.status, NodeStatus::Succeeded);
    assert_eq!(n.output_envelope.unwrap().structured, json!({"result":33}));
    let l = s.code_ledger(INSTANCE).unwrap().unwrap();
    assert!(l.sealed && l.episode.is_none() && l.owner.is_none() && l.reserved.is_empty());
    assert!(
        l.episode_count > before.episode_count
            && l.spent_ms >= l.episode_count
            && l.spent_ms <= l.limit_ms
    );
    let ev = s.events(Some(ID)).unwrap();
    let old = &before.episode.as_ref().unwrap().nonce;
    assert!(
        ev.iter()
            .filter(|e| e.kind == "CodeEpisodeStarted")
            .skip(1)
            .all(|e| e.payload["code_control"]["change"]["nonce"] != *old)
    );
    assert_eq!(ev.iter().filter(|e| e.kind == "NodeComplete").count(), 1);
}

#[test]
fn windows_fence_ownerless_start_and_created_windows_recover_independently() {
    for boundary in ["code-episode-start-postcommit", "code-worker-created"] {
        let d = tempfile::tempdir().unwrap();
        let (before, _) = prepare_crash(d.path(), boundary);
        let mut p = Driver::launch(d.path(), true, "");
        assert_eq!(p.finish().code(), Some(0));
        successful(d.path(), &before);
    }
}
#[test]
fn windows_fence_cancel_before_recover_and_after_success_keep_transaction_order() {
    for cancel_first in [true, false] {
        let d = tempfile::tempdir().unwrap();
        let (before, _) = prepare_crash(d.path(), "code-episode-start-postcommit");
        if !cancel_first {
            fs::remove_file(d.path().join("pause.marker")).unwrap();
        }
        let mut p = if cancel_first {
            None
        } else {
            Some(Driver::launch(
                d.path(),
                true,
                "code-success-close-postcommit",
            ))
        };
        if let Some(p) = p.as_mut() {
            p.paused(d.path());
        }
        let status = Command::new(env!("CARGO_BIN_EXE_acpflow"))
            .arg("cancel")
            .arg("--db")
            .arg(d.path().join("state.db"))
            .arg("--id")
            .arg(ID)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));
        if cancel_first {
            let mut resume = Driver::launch(d.path(), true, "");
            assert_eq!(resume.finish().code(), Some(2));
            recovered_exactly(d.path(), &before, true);
            let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
            assert_eq!(s.node(INSTANCE).unwrap().status, NodeStatus::Cancelled);
            assert_eq!(s.code_ledger(INSTANCE).unwrap().unwrap().episode_count, 1);
            assert_eq!(
                s.events(Some(ID))
                    .unwrap()
                    .iter()
                    .filter(|e| e.kind == "CodeEpisodeStarted")
                    .count(),
                1
            );
        } else {
            fs::write(d.path().join("release.marker"), b"release").unwrap();
            assert_eq!(p.as_mut().unwrap().finish().code(), Some(2));
            successful(d.path(), &before);
        }
    }
}

fn junction(path: &Path, target: &Path) {
    let quoted = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "''"));
    let script = format!(
        "$ErrorActionPreference='Stop'; New-Item -ItemType Junction -Path {} -Target {} | Out-Null",
        quoted(path),
        quoted(target)
    );
    assert!(
        Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success(),
        "private junction fixture failed"
    );
}
#[test]
fn windows_fence_missing_replaced_directory_and_parent_junction_never_prove_death() {
    for mode in ["missing", "replacement", "directory", "parent-junction"] {
        let d = tempfile::tempdir().unwrap();
        let (_before, path) = prepare_crash(d.path(), "code-episode-start-postcommit");
        match mode {
            "missing" => fs::remove_file(&path).unwrap(),
            "replacement" => {
                fs::rename(&path, d.path().join("kept-original-fence")).unwrap();
                fs::write(&path, b"").unwrap();
            }
            "directory" => {
                fs::remove_file(&path).unwrap();
                fs::create_dir(&path).unwrap();
            }
            "parent-junction" => {
                let parent = path.parent().unwrap();
                let relocated = d.path().join("relocated-fences");
                fs::rename(parent, &relocated).unwrap();
                junction(parent, &relocated);
            }
            _ => unreachable!(),
        }
        let original = business_hash(d.path());
        let mut p = Driver::launch(d.path(), true, "");
        assert_eq!(p.finish().code(), Some(1));
        assert_eq!(business_hash(d.path()), original);
        let s = Store::open_read_only(&d.path().join("state.db")).unwrap();
        assert_eq!(s.code_ledger(INSTANCE).unwrap().unwrap().episode_count, 1);
        assert!(
            !s.events(Some(ID))
                .unwrap()
                .iter()
                .any(|e| e.kind == "CodeEpisodeRecovered")
        );
    }
}
struct DenyRead(PathBuf);
impl Drop for DenyRead {
    fn drop(&mut self) {
        let _ = Command::new("icacls.exe")
            .arg(&self.0)
            .args(["/remove:d", "*S-1-1-0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}
#[test]
fn windows_fence_permission_denied_and_external_busy_preserve_unknown_episode() {
    for permission in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let (before, path) = prepare_crash(d.path(), "code-episode-start-postcommit");
        let original = business_hash(d.path());
        let mut busy = None;
        let mut denied = None;
        if permission {
            assert!(
                Command::new("icacls.exe")
                    .arg(&path)
                    .args(["/deny", "*S-1-1-0:(R)"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .unwrap()
                    .success()
            );
            denied = Some(DenyRead(path.clone()));
            assert!(
                matches!(open_exclusive(&path),Err(e)if e.raw_os_error()==Some(5)),
                "ACL fixture did not deny read"
            );
        } else {
            busy = Some(open_exclusive(&path).unwrap());
        }
        let mut p = Driver::launch(d.path(), true, "");
        assert_eq!(p.finish().code(), Some(1));
        assert_eq!(business_hash(d.path()), original);
        drop(busy);
        drop(denied);
        let mut p = Driver::launch(d.path(), true, "");
        assert_eq!(p.finish().code(), Some(0));
        successful(d.path(), &before);
    }
}
