//! Cold numeric evidence only; publication failure does not replace business assertions.
use acpflow::code::diagnostics::{Snapshot, Trace};
use serde::Serialize;
use std::{
    ffi::OsStr,
    fs::OpenOptions,
    io::{self, Write},
    sync::Arc,
};

const CAPACITY: usize = 65_536;
const LIMIT: usize = 16 * 1024 * 1024;

pub fn configured() -> Option<Arc<Trace>> {
    match std::env::var_os("ACPFLOW_STARTUP_NUMERIC_TRACE").as_deref() {
        None => None,
        Some(value) if value == OsStr::new("0") => None,
        Some(value) if value == OsStr::new("1") => {
            Some(Trace::new(CAPACITY).unwrap_or_else(|_| panic!("startup_trace_configuration 2")))
        }
        Some(_) => panic!("startup_trace_configuration 1"),
    }
}

#[derive(Serialize)]
struct Envelope<'a> {
    v: u8,
    case_code: u8,
    record_count: usize,
    prefix_end_exclusive: usize,
    index_valid: u8,
    count_consistent: u8,
    covered_points_complete: u8,
    snapshot: &'a Snapshot,
}

struct Limited<W> {
    inner: W,
    written: usize,
    exceeded: bool,
}
impl<W: Write> Write for Limited<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > LIMIT.saturating_sub(self.written) {
            self.exceeded = true;
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        let n = self.inner.write(bytes)?;
        self.written += n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// Codes: 0 published, 1 unknown case, 2 prior output, 3 directory,
// 4 create, 5 encode/write, 6 size, 7 flush, 8 rename.
pub fn save(label: &str, snapshot: Snapshot) {
    let (case_code, name, temporary) = match label {
        "parallel_two" => (1, "parallel_two.json", "parallel_two.tmp"),
        "parallel_sixteen" => (2, "parallel_sixteen.json", "parallel_sixteen.tmp"),
        "serial_negative" => (3, "serial_negative.json", "serial_negative.tmp"),
        "capacity_negative" => (4, "capacity_negative.json", "capacity_negative.tmp"),
        _ => {
            eprintln!("independent_startup_trace 0 1 0 0 0 0 0 0 0 0");
            return;
        }
    };
    let mut seen = vec![false; CAPACITY];
    let mut valid = snapshot.capacity == CAPACITY;
    for row in &snapshot.records {
        if row.index >= CAPACITY || seen[row.index] {
            valid = false;
        } else {
            seen[row.index] = true;
        }
    }
    let prefix = seen.iter().take_while(|present| **present).count();
    let consistent = snapshot.attempted as u128
        == snapshot.records.len() as u128 + u128::from(snapshot.dropped) + snapshot.pending as u128;
    let complete = valid
        && consistent
        && snapshot.pending == 0
        && snapshot.dropped == 0
        && prefix == snapshot.attempted
        && !snapshot.records.is_empty();
    let envelope = Envelope {
        v: 1,
        case_code,
        record_count: snapshot.records.len(),
        prefix_end_exclusive: prefix,
        index_valid: u8::from(valid),
        count_consistent: u8::from(consistent),
        covered_points_complete: u8::from(complete),
        snapshot: &snapshot,
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".verify-evidence/startup-admission-trace");
    let target = root.join(name);
    let temp = root.join(temporary);
    let mut bytes = 0;
    let code = (|| {
        if target.exists() || temp.exists() {
            return 2;
        }
        if std::fs::create_dir_all(&root).is_err() {
            return 3;
        }
        let file = match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => file,
            Err(_) => return 4,
        };
        let mut writer = Limited {
            inner: file,
            written: 0,
            exceeded: false,
        };
        let encoded = serde_json::to_writer(&mut writer, &envelope);
        bytes = writer.written;
        if encoded.is_err() {
            return if writer.exceeded { 6 } else { 5 };
        }
        if writer.flush().is_err() {
            return 7;
        }
        drop(writer);
        if std::fs::rename(&temp, &target).is_err() {
            return 8;
        }
        0
    })();
    eprintln!(
        "independent_startup_trace {} {} {} {} {} {} {} {} {} {}",
        case_code,
        code,
        bytes,
        snapshot.attempted,
        snapshot.records.len(),
        snapshot.dropped,
        snapshot.pending,
        prefix,
        u8::from(consistent),
        u8::from(complete)
    );
}
