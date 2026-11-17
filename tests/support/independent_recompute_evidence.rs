use acpflow::{code::CodeError, state::FlowStatus, store::Store};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const CAP: usize = 2 * 1024 * 1024;
#[derive(Default)]
struct Limited(Vec<u8>);
impl Write for Limited {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > CAP - self.0.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}
fn reason(value: &Value) -> ExportResult<Value> {
    // Accept only the machine enum, never persist arbitrary exception text.
    serde_json::to_value(
        serde_json::from_value::<CodeError>(value.clone()).map_err(|_| ExportError::Schema)?,
    )
    .map_err(|_| ExportError::Encoding)
}
fn decision(value: &Value) -> ExportResult<Value> {
    Ok(
        match value["decision"].as_str().ok_or(ExportError::Schema)? {
            "retry" => json!({"decision":"retry"}),
            "failed" => json!({"decision":"failed","reason":reason(&value["reason"])?}),
            "success" => json!({"decision":"success"}),
            "cancelled" => json!({"decision":"cancelled"}),
            _ => return Err(ExportError::Schema),
        },
    )
}
fn capture_inner(
    store: &Store,
    seen: &super::Seen,
    db: &Path,
    status: &FlowStatus,
    case: Case,
) -> ExportResult<PathBuf> {
    let connection = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|_| ExportError::Sql)?;
    let (raw,revision,last):(String,i64,i64)=connection.query_row("SELECT ledger_json,revision,last_event_seq FROM code_runs WHERE node_instance_id='case:calculate' AND attempt=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_| ExportError::Sql)?;
    if revision <= 0 || last <= 0 {
        return Err(ExportError::Schema);
    }
    if raw.len() > 8192 {
        return Err(ExportError::Limit);
    }
    let ledger: Value = serde_json::from_str(&raw).map_err(|_| ExportError::Encoding)?;
    let events = store.events(None).map_err(|_| ExportError::Store)?;
    if events.len() > 16_384 {
        return Err(ExportError::Limit);
    }
    let mut timeline = Vec::new();
    for e in &events {
        let c = &e.payload["code_control"]["change"];
        let data = match e.kind.as_str() {
            "CodeEpisodeStarted" => json!({"nonce":c["nonce"],"slices":c["slices"]}),
            "CodeWorkerOwned" => json!({"identity":c["identity"]}),
            "CodeSliceReserved" => {
                json!({"slice":{"seq":c["slice"]["seq"],"nonce":c["slice"]["nonce"],"milliseconds":c["slice"]["milliseconds"]}})
            }
            "CodeSliceSettled" => {
                json!({"seq":c["seq"],"milliseconds":c["milliseconds"],"reaped":c["reaped"]})
            }
            "CodeEpisodeClosed" => {
                json!({"nonce":c["nonce"],"elapsed_ms":c["elapsed_ms"],"decision":decision(&c["decision"])?})
            }
            "CodeEpisodeRecovered" => {
                json!({"nonce":c["nonce"],"decision":decision(&c["decision"])?})
            }
            _ => continue,
        };
        timeline.push(json!({"event_seq":e.seq,"kind":e.kind,"control":data}));
    }
    let failed = events.iter().rfind(|e| e.kind == "NodeFailed");
    let failed_reason = failed.map(|e| reason(&e.payload["reason"])).transpose()?;
    let node = store
        .node("case:calculate")
        .map_err(|_| ExportError::Store)?;
    let value = json!({
        "format_version":1,"configuration":configuration(),"cfg_test_hooks":cfg!(feature = "test-hooks"),"case":case.label(),"complete":true,
        "scope":"self-generated control evidence; no executable definition, source, inputs, secret values or host argv/env",
        "flow_status":format!("{status:?}"),
        "code_runs":{"node_instance_id":"case:calculate","attempt":1,"ledger_json":ledger,"revision":revision,"last_event_seq":last},
        "node":{"status":format!("{:?}",node.status),"attempt":node.attempt,"last_node_failed_seq":failed.map(|e|e.seq),"last_node_failed_reason":failed_reason},
        "counts":{"episodes":ledger["episode_count"],"observed_starts":super::starts(&seen.events),"owned":seen.owners,"distinct_owned_nonces":seen.nonces.len(),"close":seen.close_observations.len()},
        "slot_observation":{"configured_capacity":1,"active_owned_identity":seen.active,"direct_semaphore_inspection":false,"unowned_child_identity_observable":false},
        "raw_worker_exit_codes_observable":false,
        "timeline":timeline,"close_os_observations":seen.close_observations,
    });
    let mut machine = Limited::default();
    serde_json::to_writer_pretty(&mut machine, &value).map_err(|_| ExportError::Encoding)?;
    let mut sql = Limited::default();
    writeln!(sql,"-- configuration={} case={} complete=true\n-- Synthetic diagnostic projection, not a resumable Engine database.\nBEGIN;\nCREATE TABLE code_runs(node_instance_id TEXT,attempt INTEGER,ledger_json TEXT,revision INTEGER,last_event_seq INTEGER);\nCREATE TABLE diagnostic_json(kind TEXT,data TEXT);",configuration(),case.label()).map_err(|_| ExportError::Limit)?;
    writeln!(
        sql,
        "INSERT INTO code_runs VALUES('case:calculate',1,{},{revision},{last});",
        quote(&raw)
    )
    .map_err(|_| ExportError::Limit)?;
    for (kind, data) in [
        ("summary", &value["node"]),
        ("counts", &value["counts"]),
        ("slots", &value["slot_observation"]),
    ] {
        writeln!(
            sql,
            "INSERT INTO diagnostic_json VALUES({},{});",
            quote(kind),
            quote(&data.to_string())
        )
        .map_err(|_| ExportError::Limit)?;
    }
    for row in value["timeline"].as_array().ok_or(ExportError::Schema)? {
        writeln!(
            sql,
            "INSERT INTO diagnostic_json VALUES('event',{});",
            quote(&row.to_string())
        )
        .map_err(|_| ExportError::Limit)?;
    }
    for row in value["close_os_observations"]
        .as_array()
        .ok_or(ExportError::Schema)?
    {
        writeln!(
            sql,
            "INSERT INTO diagnostic_json VALUES('os_close',{});",
            quote(&row.to_string())
        )
        .map_err(|_| ExportError::Limit)?;
    }
    writeln!(sql, "COMMIT;").map_err(|_| ExportError::Limit)?;
    let verify = Connection::open_in_memory().map_err(|_| ExportError::Sql)?;
    verify
        .execute_batch(std::str::from_utf8(&sql.0).map_err(|_| ExportError::Encoding)?)
        .map_err(|_| ExportError::Sql)?;
    let restored: String = verify
        .query_row("SELECT ledger_json FROM code_runs", [], |r| r.get(0))
        .map_err(|_| ExportError::Sql)?;
    if restored != raw {
        return Err(ExportError::RoundTrip);
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".verify-evidence/recompute")
        .join(configuration())
        .join(case.label());
    fs::create_dir_all(&path).map_err(|_| ExportError::Io)?;
    for (name, bytes) in [("machine.json", machine.0), ("control.sql", sql.0)] {
        if bytes.len() > CAP {
            return Err(ExportError::Limit);
        }
        fs::write(path.join(name), &bytes).map_err(|_| ExportError::Io)?;
        eprintln!(
            "RECOMPUTE_FILE configuration={} case={} file={} bytes={} sha256={:x}",
            configuration(),
            case.label(),
            name,
            bytes.len(),
            Sha256::digest(&bytes)
        );
    }
    eprintln!(
        "recompute_classification reason={}, episodes={}, owned={}, projection_owner_empty={}, observed_active_empty={}",
        value["node"]["last_node_failed_reason"],
        value["counts"]["episodes"],
        seen.owners,
        value["code_runs"]["ledger_json"]["owner"].is_null(),
        seen.active.is_none()
    );
    Ok(path)
}

#[derive(Clone, Copy)]
pub(super) enum Case {
    PermanentJs,
    PermanentSchema,
    PermanentSecret,
    ExhaustedTotal,
    RepeatedGap,
}
impl Case {
    fn label(self) -> &'static str {
        match self {
            Self::PermanentJs => "permanent-js",
            Self::PermanentSchema => "permanent-schema",
            Self::PermanentSecret => "permanent-secret",
            Self::ExhaustedTotal => "exhausted-total",
            Self::RepeatedGap => "repeated-gap",
        }
    }
}
fn configuration() -> &'static str {
    if cfg!(feature = "test-hooks") {
        "all-features"
    } else {
        "default"
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportError {
    Io,
    Encoding,
    Limit,
    Sql,
    Store,
    Schema,
    RoundTrip,
}
type ExportResult<T> = std::result::Result<T, ExportError>;
fn export_status(case: Case, result: ExportResult<PathBuf>) -> bool {
    if let Err(error) = result {
        eprintln!(
            "RECOMPUTE_EXPORT configuration={} case={} export_ok=false class={:?}",
            configuration(),
            case.label(),
            error
        );
        false
    } else {
        true
    }
}
pub(super) fn capture(
    store: &Store,
    seen: &super::Seen,
    db: &Path,
    status: &FlowStatus,
    case: Case,
) -> bool {
    export_status(case, capture_inner(store, seen, db, status, case))
}
pub(super) fn diagnostic_gate(ok: bool) {
    assert!(ok, "bounded diagnostic export failed");
}
#[test]
fn export_failure_preserves_original_assertion_priority_and_never_passes_silently() {
    for error in [
        ExportError::Io,
        ExportError::Encoding,
        ExportError::Limit,
        ExportError::Sql,
        ExportError::Store,
        ExportError::Schema,
        ExportError::RoundTrip,
    ] {
        let result = std::panic::catch_unwind(|| {
            let ok = export_status(Case::ExhaustedTotal, Err(error));
            assert_eq!(1, 2, "original oracle sentinel");
            diagnostic_gate(ok);
        });
        let payload = result.unwrap_err();
        assert!(
            payload
                .downcast_ref::<String>()
                .unwrap()
                .contains("original oracle sentinel")
        );
        let ok = export_status(Case::ExhaustedTotal, Err(error));
        assert!(std::panic::catch_unwind(|| diagnostic_gate(ok)).is_err());
    }
    diagnostic_gate(export_status(Case::ExhaustedTotal, Ok(PathBuf::new())));
    assert_eq!(
        reason(&json!("not-a-machine-reason")),
        Err(ExportError::Schema)
    );
    assert_eq!(
        decision(&json!({"decision":"unknown"})),
        Err(ExportError::Schema)
    );
    let mut limited = Limited(vec![0; CAP]);
    assert!(limited.write_all(&[1]).is_err());
    let missing =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(".verify-evidence/no-such-directory/no-such-db");
    assert!(Connection::open_with_flags(missing, OpenFlags::SQLITE_OPEN_READ_ONLY).is_err());
}
