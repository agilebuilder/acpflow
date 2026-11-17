//! Windows owned-parent kill at the real post-batch/pre-return boundary.
#![cfg(all(windows, feature = "test-hooks"))]
use acpflow::code::ledger::Ledger;
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use std::{
    os::windows::io::AsRawHandle,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_TIMEOUT},
    System::Threading::{GetProcessTimes, WaitForSingleObject},
};

struct OwnedParent {
    child: Child,
    reaped: bool,
    creation: u64,
}
impl OwnedParent {
    fn new(child: Child) -> Self {
        let mut times = [FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        }; 4];
        assert_ne!(
            unsafe {
                GetProcessTimes(
                    child.as_raw_handle(),
                    &mut times[0],
                    &mut times[1],
                    &mut times[2],
                    &mut times[3],
                )
            },
            0
        );
        let creation =
            (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime);
        Self {
            child,
            reaped: false,
            creation,
        }
    }
    fn wait_marker(&mut self, path: &Path) {
        let start = Instant::now();
        while !path.exists() {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.reaped = true;
                panic!("owned parent exited before boundary: {:?}", status.code());
            }
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "fixed marker wait exceeded"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            unsafe { WaitForSingleObject(self.child.as_raw_handle(), 0) },
            WAIT_TIMEOUT,
            "parent not alive at pause"
        );
    }
    fn kill_wait(&mut self) {
        self.child.kill().unwrap();
        let start = Instant::now();
        while !self.reaped {
            self.reaped = self.child.try_wait().unwrap().is_some();
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "owned parent reap bound"
            );
            if !self.reaped {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(
            unsafe { WaitForSingleObject(self.child.as_raw_handle(), 0) },
            0
        );
    }
}
impl Drop for OwnedParent {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(2) {
                if self.child.try_wait().ok().flatten().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}
fn ledger(path: &Path) -> (Ledger, i64, i64) {
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let raw: String = c
        .query_row(
            "SELECT ledger_json FROM code_runs WHERE node_instance_id='crash:calc'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let starts = c
        .query_row(
            "SELECT count(*) FROM event_log WHERE kind='CodeEpisodeStarted'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let recovered = c
        .query_row(
            "SELECT count(*) FROM event_log WHERE kind='CodeEpisodeRecovered'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    (serde_json::from_str(&raw).unwrap(), starts, recovered)
}
fn spawn(
    program: &Path,
    arguments: &[&std::ffi::OsStr],
    pause: &str,
    marker: &Path,
) -> OwnedParent {
    let child = Command::new(program)
        .args(arguments)
        .env_clear()
        .env("ACPFLOW_TEST_PAUSE", pause)
        .env("ACPFLOW_TEST_MARKER", marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    OwnedParent::new(child)
}
#[test]
fn durable_window_unseen_by_killed_parent_is_recovered_without_extra_episode() {
    let d = tempfile::tempdir().unwrap();
    let flow = d.path().join("flow.yaml");
    let input = d.path().join("input.json");
    let db = d.path().join("state.db");
    let work = d.path().join("work");
    std::fs::create_dir(&work).unwrap();
    std::fs::write(&flow,"acpflow_version: '1'\nruntimes: {}\nflow: {id: batch-crash, contract_version: '1'}\nnodes:\n  - id: calc\n    type: code\n    input: {source: flow.input}\n    code: 'while(true){}'\n    limits: {timeout_ms: 3000}\nedges:\n  - {id: entry, from: start, to: calc}\n  - {id: done, from: calc, to: end}\n").unwrap();
    std::fs::write(&input, b"{}").unwrap();
    let executable = Path::new(env!("CARGO_BIN_EXE_acpflow"));
    let marker = d.path().join("batch-paused");
    let output = d.path().join("unused-output.json");
    let args: [&std::ffi::OsStr; 12] = [
        "run".as_ref(),
        flow.as_os_str(),
        "--input".as_ref(),
        input.as_os_str(),
        "--db".as_ref(),
        db.as_os_str(),
        "--id".as_ref(),
        "crash".as_ref(),
        "--workspace".as_ref(),
        work.as_os_str(),
        "--output".as_ref(),
        output.as_os_str(),
    ];
    let mut parent = spawn(executable, &args, "code-slice-reserved:crash:calc", &marker);
    parent.wait_marker(&marker);
    let (before, starts_before, recovered_before) = ledger(&db);
    let ep = before.episode.as_ref().unwrap();
    let base = ep.start_spent_ms;
    assert_eq!(ep.granted_ms, 75);
    assert_eq!(before.spent_ms, base + 25);
    assert_eq!(
        before.reserved.iter().map(|s| s.milliseconds).sum::<u64>(),
        50
    );
    let old_count = before.episode_count;
    let old_next = before.next_seq;
    let first_creation = parent.creation;
    parent.kill_wait();
    let second_marker = d.path().join("recovered-paused");
    let args: [&std::ffi::OsStr; 5] = [
        "resume".as_ref(),
        "--db".as_ref(),
        db.as_os_str(),
        "--id".as_ref(),
        "crash".as_ref(),
    ];
    let mut resumed = spawn(
        executable,
        &args,
        "code-episode-recover-postcommit:crash:calc",
        &second_marker,
    );
    resumed.wait_marker(&second_marker);
    let (after, starts_after, recovered_after) = ledger(&db);
    let record = json!({"old_parent_creation":first_creation,"resume_parent_creation":resumed.creation,"limit":after.limit_ms,"before_spent":before.spent_ms,"before_unknown":50,"recovered_spent":after.spent_ms,"available":after.available().unwrap(),"episode_count":after.episode_count,"started_before":starts_before,"started_after":starts_after,"recovered_before":recovered_before,"recovered_after":recovered_after});
    let bytes = serde_json::to_vec(&record).unwrap();
    assert!(bytes.len() <= 4096);
    eprintln!(
        "REAL_BATCH_KILL_RECOVERY {}",
        String::from_utf8(bytes).unwrap()
    );
    assert_eq!(after.spent_ms, base + 75);
    assert_eq!(after.available().unwrap(), 3000 - base - 75);
    assert_eq!(after.episode_count, old_count);
    assert_eq!(after.next_seq, old_next);
    assert_eq!(starts_after, starts_before);
    assert_eq!(recovered_after, recovered_before + 1);
    assert!(after.episode.is_none() && after.owner.is_none() && after.reserved.is_empty());
    assert!(!after.sealed);
    let c = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (attempt, status): (i64, String) = c
        .query_row(
            "SELECT attempt,status FROM node_instances WHERE id='crash:calc'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(attempt, 1);
    assert_eq!(status, "running");
    resumed.kill_wait();
}
