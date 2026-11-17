//! Data-only evidence for this independent pool fixture. No Engine database copy.
use acpflow::{
    code::{
        CodeError,
        ledger::{Ledger, Slice, WorkerIdentity},
        lifetime::Identity,
    },
    state::{ErrorClass, NodeStatus},
};
use rusqlite::{Connection, OpenFlags};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};
const EVENTS: i64 = 4096;
const BYTES: usize = 16 * 1024 * 1024;
struct Bounded(Vec<u8>);
impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > BYTES - self.0.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn typed<T: DeserializeOwned + Serialize>(v: &Value) -> Result<Value, &'static str> {
    serde_json::to_value(serde_json::from_value::<T>(v.clone()).map_err(|_| "machine_type")?)
        .map_err(|_| "machine_encode")
}
fn number(v: &Value) -> Result<Value, &'static str> {
    v.as_u64().map(|n| json!(n)).ok_or("machine_number")
}
fn boolean(v: &Value) -> Result<Value, &'static str> {
    v.as_bool().map(|n| json!(n)).ok_or("machine_boolean")
}
fn hex(v: &Value, len: usize) -> Result<Value, &'static str> {
    let text = v.as_str().ok_or("machine_hex")?;
    if text.len() != len
        || !text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("machine_hex");
    }
    Ok(json!(text))
}
fn decision(v: &Value) -> Result<Value, &'static str> {
    let tag = v["decision"].as_str().ok_or("decision_tag")?;
    let mut out = json!({"decision":tag});
    match tag {
        "retry" => {}
        "success" | "cancelled" => {
            out["output_hash"] = hex(&v["output_hash"], 64)?;
        }
        "failed" => {
            out["output_hash"] = hex(&v["output_hash"], 64)?;
            out["reason"] = typed::<CodeError>(&v["reason"])?;
        }
        _ => return Err("decision_tag"),
    }
    Ok(out)
}
fn control(v: &Value) -> Result<Value, &'static str> {
    let c = &v["change"];
    let action = c["action"].as_str().ok_or("action")?;
    let mut change = json!({"action":action});
    match action {
        "initialize" => change["limit_ms"] = number(&c["limit_ms"])?,
        "start_episode" => {
            change["nonce"] = hex(&c["nonce"], 32)?;
            change["slices"] = typed::<Vec<Slice>>(&c["slices"])?;
            if !c["lifetime"].is_null() {
                change["lifetime"] = typed::<Identity>(&c["lifetime"])?;
            }
        }
        "reserve" => change["slice"] = typed::<Slice>(&c["slice"])?,
        "own" => change["identity"] = typed::<WorkerIdentity>(&c["identity"])?,
        "settle" => {
            change["seq"] = number(&c["seq"])?;
            change["milliseconds"] = number(&c["milliseconds"])?;
            change["reaped"] = boolean(&c["reaped"])?;
        }
        "close_episode" => {
            change["nonce"] = hex(&c["nonce"], 32)?;
            change["elapsed_ms"] = number(&c["elapsed_ms"])?;
            change["request_hash"] = hex(&c["request_hash"], 64)?;
            change["decision"] = decision(&c["decision"])?;
        }
        "recover_episode" => {
            change["nonce"] = hex(&c["nonce"], 32)?;
            change["decision"] = decision(&c["decision"])?;
        }
        // Legacy controls remain explicit machine forms, never payload passthrough.
        "recover" => {}
        _ => return Err("unknown_control_action"),
    }
    Ok(
        json!({"revision":number(&v["revision"])?,"before_hash":if v["before_hash"].is_null() && action=="initialize" {Value::Null} else {hex(&v["before_hash"],64)?},"after_hash":hex(&v["after_hash"],64)?,"change":change}),
    )
}
pub(super) fn capture(
    db: &Path,
    capacity: usize,
    outcomes: &[Value],
) -> Result<String, &'static str> {
    let connection = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| "open")?;
    connection
        .execute_batch("BEGIN DEFERRED")
        .map_err(|_| "begin")?;
    let mut flows = Vec::new();
    let mut complete = true;
    for index in 0..5 {
        let flow = format!("pool{index}");
        let node = format!("{flow}:transform");
        let (status, attempt, class): (String, u32, Option<String>) = connection
            .query_row(
                "SELECT status,attempt,error_class FROM node_instances WHERE id=?1",
                [&node],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|_| "node")?;
        let status = typed::<NodeStatus>(&json!(status))?;
        let class = class.map(|s| typed::<ErrorClass>(&json!(s))).transpose()?;
        let (raw,revision,last):(String,i64,i64)=connection.query_row("SELECT ledger_json,revision,last_event_seq FROM code_runs WHERE node_instance_id=?1 AND attempt=?2",rusqlite::params![node,attempt],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).map_err(|_|"ledger")?;
        if raw.len() > 8192 {
            return Err("ledger_bound");
        }
        let ledger: Ledger = serde_json::from_str(&raw).map_err(|_| "ledger_decode")?;
        ledger.validate().map_err(|_| "ledger_validate")?;
        let total: i64 = connection
            .query_row(
                "SELECT count(*) FROM event_log WHERE flow_instance_id=?1",
                [&flow],
                |r| r.get(0),
            )
            .map_err(|_| "count")?;
        let mut query=connection.prepare("SELECT seq,ts,kind,payload FROM event_log WHERE flow_instance_id=?1 ORDER BY seq LIMIT ?2").map_err(|_|"events")?;
        let rows = query
            .query_map(rusqlite::params![flow, EVENTS], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|_| "events_query")?;
        let mut timeline = Vec::new();
        let mut scanned = 0;
        for row in rows {
            let (seq, ts, kind, raw) = row.map_err(|_| "event_read")?;
            scanned += 1;
            let allowed = matches!(
                kind.as_str(),
                "NodeStart"
                    | "CodeInitialized"
                    | "CodeEpisodeStarted"
                    | "CodeSliceReserved"
                    | "CodeWorkerOwned"
                    | "CodeSliceSettled"
                    | "CodeEpisodeClosed"
                    | "CodeEpisodeRecovered"
                    | "NodeFailed"
                    | "NodeComplete"
                    | "NodeCancelled"
                    | "FlowFailed"
                    | "FlowComplete"
                    | "FlowCancelled"
                    | "CancelRequested"
            );
            if !allowed {
                continue;
            }
            // UTC retained as numeric event chronology only; not a duration oracle.
            let utc_ms = ts
                .strip_suffix('Z')
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|s| (s * 1000.0).round() as u64);
            let payload: Value = serde_json::from_str(&raw).map_err(|_| "event_decode")?;
            let mut event = json!({"seq":seq,"utc_ms":utc_ms,"kind":kind});
            if kind.starts_with("Code") {
                event["code_control"] = control(&payload["code_control"])?;
            }
            if kind == "NodeFailed" {
                event["reason"] = typed::<CodeError>(&payload["reason"])?;
                event["is_code_error"] = json!(payload["code"] == "code_error");
            }
            timeline.push(event);
        }
        let all = scanned == total;
        complete &= all;
        flows.push(json!({"flow":flow,"node":{"status":status,"attempt":attempt,"error_class":class},"code_runs":{"ledger":ledger,"revision":revision,"last_event_seq":last},"total_events":total,"scanned_events":scanned,"complete":all,"timeline":timeline,"cleanup":{"owner_none":ledger.owner.is_none(),"episode_none":ledger.episode.is_none(),"reserved_empty":ledger.reserved.is_empty()}}));
    }
    let value = json!({"format":1,"scope":"self-generated pool machine evidence; no business database/source/input/secrets/argv/env","capacity":capacity,"complete":complete,"event_bound_per_flow":EVENTS,"file_bound_bytes":BYTES,"cleanup":{"joined_tasks":outcomes.len(),"shutdown_completed":true,"independent_os_wait_observed":false},"outcomes":outcomes,"flows":flows});
    let mut buffer = Bounded(Vec::new());
    serde_json::to_writer_pretty(&mut buffer, &value).map_err(|_| "file_bound_or_encode")?;
    let digest = format!("{:x}", Sha256::digest(&buffer.0));
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".verify-evidence/pool");
    fs::create_dir_all(&dir).map_err(|_| "mkdir")?;
    let filename = format!("capacity-{capacity}.json");
    fs::write(dir.join(&filename), &buffer.0).map_err(|_| "write")?;
    let summary = format!(
        "pool_machine_evidence file=.verify-evidence/pool/{filename} bytes={} sha256={digest} complete={complete}",
        buffer.0.len()
    );
    eprintln!("{summary}");
    Ok(summary)
}
