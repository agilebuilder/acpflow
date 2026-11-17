//! Cold, hash-checked replay of the two fixed test flows. No Store or OS access.
use acpflow::{
    code::ledger::{Ledger, Slice, WorkerIdentity},
    event::{self, Event},
};
use serde_json::{Value, json};
use std::collections::VecDeque;

const TOTAL_BYTES: usize = 65_536;
const EXTRA_BYTES: usize = 16_384;
type CloseRow = [u64; 14];

#[derive(Default)]
struct Retained {
    first: Vec<CloseRow>,
    last: VecDeque<CloseRow>,
    total: u64,
}
impl Retained {
    fn push(&mut self, row: CloseRow) {
        self.total += 1;
        if self.first.len() < 16 {
            self.first.push(row);
        } else {
            if self.last.len() == 16 {
                self.last.pop_front();
            }
            self.last.push_back(row);
        }
    }
    fn rows(&self) -> Vec<CloseRow> {
        self.first.iter().chain(self.last.iter()).copied().collect()
    }
}
#[derive(Default)]
struct Flow {
    ledger: Option<Ledger>,
    node: Option<String>,
    revision: u64,
    starts: u64,
    decisions: [u64; 5],
    reasons: [u64; 19],
    node_status: u64,
    node_class: u64,
    node_reason: u64,
    node_stop: u64,
    closed: Retained,
}
fn number(value: &Value, key: &str) -> Result<u64, u8> {
    value[key].as_u64().ok_or(3u8)
}
fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, u8> {
    value[key].as_str().ok_or(3u8)
}
fn reason(value: &Value) -> u64 {
    match value.as_str() {
        None => 255,
        Some("invalid_limits") => 1,
        Some("source_limit") => 2,
        Some("input_limit") => 3,
        Some("input_missing") => 4,
        Some("schema") => 5,
        Some("invalid_output") => 6,
        Some("output_limit") => 7,
        Some("secret_output") => 8,
        Some("provider_missing") => 9,
        Some("invalid_secret") => 10,
        Some("invalid_artifact") => 11,
        Some("js_error") => 12,
        Some("timeout") => 13,
        Some("lease_lost") => 14,
        Some("cancelled") => 15,
        Some("worker") => 16,
        Some("incompatible_executor") => 17,
        Some(_) => 255,
    }
}
fn decision(value: &Value) -> Result<(u64, u64), u8> {
    match value["decision"].as_str() {
        Some("success") => Ok((1, 0)),
        Some("failed") => Ok((2, reason(&value["reason"]))),
        Some("cancelled") => Ok((3, 15)),
        // Retry is the persisted B decision for LeaseLost, not a raw VM reason.
        Some("retry") => Ok((4, 14)),
        _ => Err(4),
    }
}
fn ledger_hash(ledger: &Ledger) -> Result<String, u8> {
    event::encode(ledger)
        .map(|s| event::digest(s.as_bytes()))
        .map_err(|_| 5u8)
}
fn creation(identity: Option<&WorkerIdentity>) -> (u64, u64, u64) {
    let Some(identity) = identity else {
        return (0, 0, 0);
    };
    match identity
        .creation
        .strip_prefix("windows:")
        .and_then(|s| s.parse::<u64>().ok())
    {
        Some(ticks) => (u64::from(identity.pid), ticks, 1),
        None => (u64::from(identity.pid), 0, 0),
    }
}
impl Flow {
    fn apply(&mut self, slot: u64, entry: &Event) -> Result<(), u8> {
        // Node machine fields only: never read/serialize envelope or output text.
        match entry.kind.as_str() {
            "NodeStart" => self.node_status = 4,
            "NodeComplete" => {
                self.node_status = 1;
                self.node_stop = 1;
            }
            "NodeCancelled" => {
                self.node_status = 3;
                self.node_stop = 3;
            }
            "NodeFailed" => {
                self.node_status = 2;
                self.node_stop = 2;
                self.node_reason = reason(&entry.payload["reason"]);
                self.node_class = match entry.payload["error_class"].as_str() {
                    Some("permanent") => 1,
                    Some("transient") => 2,
                    None => 0,
                    Some(_) => 255,
                };
            }
            _ => {}
        }
        let control = &entry.payload["code_control"];
        if control.is_null() {
            return Ok(());
        }
        let node = entry.node_instance_id.as_ref().ok_or(2u8)?;
        if self.node.as_ref().is_some_and(|old| old != node) {
            return Err(2);
        }
        let seq = u64::try_from(entry.seq).map_err(|_| 2u8)?;
        let revision = self.revision.checked_add(1).ok_or(2u8)?;
        if control["revision"].as_u64() != Some(revision) {
            return Err(2);
        }
        let before_hash = match &self.ledger {
            Some(ledger) => Value::String(ledger_hash(ledger)?),
            None => Value::Null,
        };
        if control["before_hash"] != before_hash {
            return Err(5);
        }
        let change = &control["change"];
        let action = string(change, "action")?;
        let mut next = self.ledger.clone();
        let mut pending = None;
        let mut started = false;
        match action {
            "initialize" => {
                if entry.kind != "CodeInitialized" || next.is_some() {
                    return Err(4);
                }
                next = Some(Ledger::new(number(change, "limit_ms")?).map_err(|_| 6u8)?);
            }
            _ => {
                let ledger = next.as_mut().ok_or(6u8)?;
                match action {
                    "start_episode" => {
                        if entry.kind != "CodeEpisodeStarted" {
                            return Err(4);
                        }
                        let nonce = string(change, "nonce")?;
                        let slices: Vec<Slice> =
                            serde_json::from_value(change["slices"].clone()).map_err(|_| 3u8)?;
                        if ledger.start_episode(nonce).map_err(|_| 6u8)? != slices {
                            return Err(6);
                        }
                        // The public start method uses None; attach the event's
                        // typed metadata before hash validation. No new lifetime
                        // object is created, opened, queried or recovered here.
                        ledger.episode.as_mut().ok_or(6u8)?.lifetime = serde_json::from_value(
                            change.get("lifetime").cloned().unwrap_or(Value::Null),
                        )
                        .map_err(|_| 3u8)?;
                        started = true;
                    }
                    "reserve" => {
                        if entry.kind != "CodeSliceReserved" {
                            return Err(4);
                        }
                        let slice: Slice =
                            serde_json::from_value(change["slice"].clone()).map_err(|_| 3u8)?;
                        if ledger.reserve(&slice.nonce).map_err(|_| 6u8)? != slice {
                            return Err(6);
                        }
                    }
                    "own" => {
                        if entry.kind != "CodeWorkerOwned" {
                            return Err(4);
                        }
                        let identity: WorkerIdentity =
                            serde_json::from_value(change["identity"].clone()).map_err(|_| 3u8)?;
                        ledger.own(identity).map_err(|_| 6u8)?;
                    }
                    "settle" => {
                        if entry.kind != "CodeSliceSettled" {
                            return Err(4);
                        }
                        ledger
                            .settle(
                                number(change, "seq")?,
                                number(change, "milliseconds")?,
                                change["reaped"].as_bool().ok_or(3u8)?,
                            )
                            .map_err(|_| 6u8)?;
                    }
                    "close_episode" | "recover_episode" => {
                        let kind = if action == "close_episode" { 1 } else { 2 };
                        let expected_kind = if kind == 1 {
                            "CodeEpisodeClosed"
                        } else {
                            "CodeEpisodeRecovered"
                        };
                        if entry.kind != expected_kind {
                            return Err(4);
                        }
                        let nonce = string(change, "nonce")?;
                        let episode = ledger.episode.as_ref().ok_or(6u8)?;
                        if episode.nonce != nonce {
                            return Err(6);
                        }
                        let start_spent = episode.start_spent_ms;
                        let granted = episode.granted_ms;
                        let already = ledger.spent_ms.checked_sub(start_spent).ok_or(6u8)?;
                        let unknown: u64 = ledger.reserved.iter().map(|s| s.milliseconds).sum();
                        let ordinal = ledger.episode_count;
                        let (pid, ticks, known) = creation(ledger.owner.as_ref());
                        let (choice, cause) = decision(&change["decision"])?;
                        if kind == 1 {
                            ledger
                                .close_episode(nonce, number(change, "elapsed_ms")?, choice != 4)
                                .map_err(|_| 6u8)?;
                        } else {
                            ledger.recover().map_err(|_| 6u8)?;
                            ledger.sealed = choice != 4;
                        }
                        // E is replayed total debit for this episode. It is
                        // neither sampled CPU nor a new t_reap measurement.
                        let used = ledger.spent_ms.checked_sub(start_spent).ok_or(6u8)?;
                        pending = Some([
                            slot,
                            ordinal,
                            seq,
                            kind,
                            granted,
                            already,
                            unknown,
                            used,
                            ledger.spent_ms,
                            choice,
                            cause,
                            pid,
                            ticks,
                            known,
                        ]);
                    }
                    _ => return Err(4),
                }
            }
        }
        let after = next.as_ref().ok_or(6u8)?;
        after.validate().map_err(|_| 6u8)?;
        if control["after_hash"].as_str() != Some(ledger_hash(after)?.as_str()) {
            return Err(5);
        }
        self.node = Some(node.clone());
        self.ledger = next;
        self.revision = revision;
        if started {
            self.starts += 1;
        }
        if let Some(row) = pending {
            self.decisions[row[9] as usize] += 1;
            self.reasons[if row[10] <= 17 { row[10] as usize } else { 18 }] += 1;
            self.closed.push(row);
        }
        Ok(())
    }
    fn summary(&self, slot: u64) -> Vec<u64> {
        let (limit, spent) = self
            .ledger
            .as_ref()
            .map_or((0, 0), |l| (l.limit_ms, l.spent_ms));
        vec![
            slot,
            self.starts,
            self.closed.total,
            self.decisions[1],
            self.decisions[2],
            self.decisions[3],
            self.decisions[4],
            self.node_status,
            self.node_class,
            self.node_reason,
            self.node_stop,
            limit,
            spent,
            self.revision,
        ]
    }
}
fn build(events: &[Event]) -> Value {
    let mut flows = [Flow::default(), Flow::default()];
    let mut invalid = 0u8;
    for entry in events {
        let slot = match entry.flow_instance_id.as_str() {
            "amber" => 0,
            "cobalt" => 1,
            _ => continue,
        };
        if let Err(code) = flows[slot].apply(slot as u64, entry) {
            invalid = code;
            break;
        }
    }
    let mut rows: Vec<CloseRow> = flows.iter().flat_map(|f| f.closed.rows()).collect();
    rows.sort_by_key(|row| row[2]);
    let total: u64 = flows.iter().map(|f| f.closed.total).sum();
    let omitted = total.saturating_sub(rows.len() as u64);
    json!({"v":1,"invalid":invalid,"truncated":u8::from(omitted!=0 || invalid!=0),
           "total":total,"omitted":omitted,"rows":rows,
           "flow":[flows[0].summary(0),flows[1].summary(1)],
           "reason_counts":[flows[0].reasons,flows[1].reasons]})
}
fn bytes(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}
/// Returns [attached,truncated,known_closes,emitted_rows,invalid,extra_bytes].
/// The caller emits this fixed numeric status even if no JSON field can fit.
pub fn attach(target: &mut Value, events: &[Event]) -> [u64; 6] {
    let base = bytes(target);
    let mut evidence = build(events);
    let total = evidence["total"].as_u64().unwrap_or(0);
    let invalid = evidence["invalid"].as_u64().unwrap_or(255);
    let mut minimal = false;
    // At most 64 retained rows, plus one fixed minimal fallback.
    for _ in 0..66 {
        let mut trial = target.clone();
        if let Some(object) = trial.as_object_mut() {
            object.insert("closure_v1".into(), evidence.clone());
            let size = bytes(&trial);
            if size <= TOTAL_BYTES && size.saturating_sub(base) <= EXTRA_BYTES {
                let emitted = evidence["rows"].as_array().map_or(0, |r| r.len()) as u64;
                let truncated = evidence["truncated"].as_u64().unwrap_or(1);
                *target = trial;
                return [
                    1,
                    truncated,
                    total,
                    emitted,
                    invalid,
                    size.saturating_sub(base) as u64,
                ];
            }
        }
        let removed = if let Some(rows) = evidence["rows"].as_array_mut() {
            if rows.is_empty() {
                false
            } else {
                rows.remove(rows.len() / 2);
                true
            }
        } else {
            false
        };
        if removed {
            let emitted = evidence["rows"].as_array().map_or(0, |r| r.len()) as u64;
            evidence["omitted"] = json!(total.saturating_sub(emitted));
            evidence["truncated"] = json!(1);
        } else if !minimal {
            minimal = true;
            evidence = json!({"v":1,"invalid":invalid,"truncated":1,"total":total,
                              "omitted":total,"rows":[],"flow":[],"reason_counts":[]});
        } else {
            break;
        }
    }
    // Existing content and original size assertion remain unchanged.
    [0, 1, total, 0, invalid, 0]
}
