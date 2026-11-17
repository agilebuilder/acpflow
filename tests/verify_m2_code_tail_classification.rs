#![cfg(windows)]
use acpflow::{
    Result,
    code::{
        CodeError, CodeLimits,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{EpisodeFinish, Journal, Request, Supervisor},
    },
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE},
    System::Threading::*,
};
#[repr(C)]
#[derive(Default)]
struct Entry {
    size: u32,
    usage: u32,
    tid: u32,
    pid: u32,
    base: i32,
    delta: i32,
    flags: u32,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> HANDLE;
    fn Thread32First(snapshot: HANDLE, entry: *mut Entry) -> i32;
    fn Thread32Next(snapshot: HANDLE, entry: *mut Entry) -> i32;
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
}
struct Held {
    process: OwnedHandle,
    threads: Vec<OwnedHandle>,
    prior_counts: Vec<u32>,
}
impl Drop for Held {
    fn drop(&mut self) {
        unsafe {
            if WaitForSingleObject(self.process.as_raw_handle(), 0) != 0 {
                TerminateProcess(self.process.as_raw_handle(), 1);
                WaitForSingleObject(self.process.as_raw_handle(), 3000);
            }
        }
    }
}
fn freeze(identity: &WorkerIdentity) -> Held {
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION
                | PROCESS_TERMINATE
                | PROCESS_SYNCHRONIZE
                | PROCESS_SUSPEND_RESUME,
            0,
            identity.pid,
        )
    };
    assert!(!raw.is_null());
    let mut held = Held {
        process: unsafe { OwnedHandle::from_raw_handle(raw) },
        threads: vec![],
        prior_counts: vec![],
    };
    let mut times = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 4];
    assert_ne!(
        unsafe {
            GetProcessTimes(
                raw,
                &mut times[0],
                &mut times[1],
                &mut times[2],
                &mut times[3],
            )
        },
        0
    );
    assert_eq!(
        identity.creation,
        format!(
            "windows:{}",
            (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime)
        )
    );
    assert_eq!(
        unsafe { WaitForSingleObject(raw, 0) },
        258,
        "fixture child already exited"
    );
    assert!(
        unsafe { NtSuspendProcess(raw) } >= 0,
        "own exact process could not be suspended"
    );
    let mut seen = BTreeSet::new();
    let mut stable = 0;
    for _ in 0..6 {
        let snapshot = unsafe { CreateToolhelp32Snapshot(4, 0) };
        assert_ne!(snapshot, INVALID_HANDLE_VALUE);
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = Entry {
            size: std::mem::size_of::<Entry>() as u32,
            ..Default::default()
        };
        let mut ok = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) };
        let before = seen.len();
        while ok != 0 {
            if entry.pid == identity.pid && seen.insert(entry.tid) {
                assert!(seen.len() <= 64);
                let h = unsafe {
                    OpenThread(
                        THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                        0,
                        entry.tid,
                    )
                };
                if h.is_null() {
                    let code = unsafe { GetLastError() };
                    if code == 87 {
                        seen.remove(&entry.tid); // A startup thread retired after the snapshot.
                        ok = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
                        continue;
                    }
                    panic!("own thread could not be opened, win32_error={code}");
                }
                let h = unsafe { OwnedHandle::from_raw_handle(h) };
                assert_eq!(
                    unsafe { GetProcessIdOfThread(h.as_raw_handle()) },
                    identity.pid
                );
                let prior = unsafe { SuspendThread(h.as_raw_handle()) };
                assert!(
                    prior >= 1 && prior != u32::MAX,
                    "thread was not already suspended by process suspension"
                );
                held.prior_counts.push(prior);
                held.threads.push(h);
            }
            ok = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) };
        }
        if before == seen.len() {
            stable += 1
        } else {
            stable = 0
        }
        if stable == 2 {
            break;
        }
    }
    assert!(
        !held.threads.is_empty() && stable == 2,
        "could not fix an owned live suspended window"
    );
    assert_eq!(unsafe { WaitForSingleObject(raw, 0) }, 258);
    held
}
struct Book {
    state: Ledger,
    held: Option<Held>,
    granted_at_own: u64,
    finish: Option<(u64, u64, Value)>,
    own_identity: Option<WorkerIdentity>,
    held_delay_us: u128,
    live_at_own_return: bool,
}
impl Journal for Book {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.state.clone())
    }
    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        let pending: u64 = self.state.reserved.iter().map(|s| s.milliseconds).sum();
        assert!(self.state.reserved.len() < 2 && pending <= 50);
        let available = self.state.limit_ms - self.state.spent_ms - pending;
        assert!(available > 0);
        let slice = Slice {
            seq: self.state.next_seq,
            nonce: nonce.into(),
            milliseconds: available.min(25),
        };
        self.state.next_seq += 1;
        self.state.reserved.push(slice.clone());
        Ok(slice)
    }
    fn own(&mut self, id: WorkerIdentity) -> Result<()> {
        self.granted_at_own = self.state.spent_ms
            + self
                .state
                .reserved
                .iter()
                .map(|s| s.milliseconds)
                .sum::<u64>();
        self.own_identity = Some(id.clone());
        self.held = Some(freeze(&id));
        self.state.owner = Some(id);
        let waiting = Instant::now();
        thread::sleep(Duration::from_millis(200));
        self.held_delay_us = waiting.elapsed().as_micros();
        assert!(
            self.held_delay_us >= 200_000,
            "the original200ms hold was shortened"
        );
        self.live_at_own_return =
            unsafe { WaitForSingleObject(self.held.as_ref().unwrap().process.as_raw_handle(), 0) }
                == 258;
        Ok(())
    }
    fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        assert!(!reaped);
        let s = self.state.reserved.remove(0);
        assert_eq!(s.seq, seq);
        assert_eq!(used, s.milliseconds);
        self.state.spent_ms += used;
        Ok(())
    }
    fn finish(&mut self, f: EpisodeFinish) -> Result<acpflow::code::CodeResult<Value>> {
        if let Some(held) = &self.held {
            assert_eq!(
                unsafe { WaitForSingleObject(held.process.as_raw_handle(), 0) },
                0,
                "finish before owned worker exited"
            );
        }
        let used = self
            .state
            .spent_ms
            .max(f.granted_ms.min(f.elapsed_ms.max(1)));
        self.finish = Some((
            f.elapsed_ms,
            f.granted_ms,
            serde_json::to_value(&f.result).unwrap(),
        ));
        self.state.spent_ms = used;
        self.state.reserved.clear();
        self.state.owner = None;
        Ok(f.result)
    }
}
#[test]
fn late_parent_observation_cannot_exhaust_ungranted_remaining_credit() {
    for sample in 0..4 {
        let mut book = Book {
            state: Ledger::new(83).unwrap(),
            held: None,
            granted_at_own: 0,
            finish: None,
            own_identity: None,
            held_delay_us: 0,
            live_at_own_return: false,
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Supervisor::new(env!("CARGO_BIN_EXE_acpflow-code-worker")).execute_episode_with_schema(
                Request {
                    source: "return 17;".into(),
                    input: Value::Null,
                    secrets: BTreeMap::new(),
                    artifacts: BTreeMap::new(),
                    limits: CodeLimits {
                        timeout_ms: 83,
                        ..Default::default()
                    },
                },
                None,
                &mut book,
                || Ok(false),
            )
        }));
        // Input domain only: none of these fields uses the product outcome.
        let paused = book
            .held
            .as_ref()
            .is_some_and(|h| !h.threads.is_empty() && h.prior_counts.iter().all(|n| *n >= 1));
        let owned_late = paused && book.live_at_own_return && book.held_delay_us >= 200_000;
        let target_valid = owned_late && book.granted_at_own > 0 && book.granted_at_own < 83;
        let result_text = outcome
            .as_ref()
            .map(|r| format!("{r:?}"))
            .unwrap_or_else(|_| "fixture_panic".into());
        let evidence = json!({"scope":"real worker, Supervisor only; in-memory Journal not real Store","sample":sample,"target_input_valid":target_valid,"remaining_at_start":83,"granted_at_own":book.granted_at_own,"own_identity":book.own_identity,"held_delay_us":book.held_delay_us,"live_at_own_return":book.live_at_own_return,"suspended_threads":book.held.as_ref().map(|h|h.threads.len()),"prior_suspend_counts":book.held.as_ref().map(|h|&h.prior_counts),"finish":book.finish,"spent":book.state.spent_ms,"remaining":book.state.available().unwrap(),"outcome":result_text});
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(".local")
            .join("code-tail-classification");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(format!("sample-{sample}.json")), {
            let bytes = serde_json::to_vec_pretty(&evidence).unwrap();
            assert!(bytes.len() <= 16_384);
            bytes
        })
        .unwrap();
        eprintln!("{evidence}");
        let outcome = match outcome {
            Ok(value) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        };
        if owned_late && book.granted_at_own == 83 {
            assert_eq!(
                outcome.unwrap(),
                Err(CodeError::Timeout),
                "fully authorized counter-control classification failed"
            );
            assert_eq!(book.state.available().unwrap(), 0);
            continue;
        }
        if !target_valid {
            continue;
        }
        assert_eq!(outcome.unwrap(), Err(CodeError::LeaseLost));
        assert!(book.state.available().unwrap() > 0);
        return;
    }
    panic!("four bounded samples lacked the required exact owned paused G<remaining input");
}
