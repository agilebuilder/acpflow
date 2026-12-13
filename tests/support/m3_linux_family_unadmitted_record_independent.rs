//! Own DATA-CODEC tests only. Synthetic Events are not a verified chain,
//! admission, witness, native/Code closure, history exception or write proof.
use super::*;
use crate::agent_process::plain_model::Asset;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const INSTALL: &str = "0123456789abcdef0123456789abcdef";
const OP: &str = "op_0123456789abcdef0123456789abcdef";
const FLOW: &str = "f_0123456789abcdef0123456789abcdef";
const WORKFLOW: &str = "own_record_codec";
const PRINCIPAL: &str = "pr_0123456789abcdef0123456789abcdef";
const SESSION: &str = "ses_0123456789abcdef0123456789abcdef";
const KEYS: [&str; 18] = [
    "version",
    "domain",
    "origin_id",
    "installation_id",
    "operation_id",
    "flow_id",
    "workflow_id",
    "revision",
    "principal_id",
    "session_id",
    "controller_epoch",
    "admission_event_id",
    "admission_seq",
    "admission_hash",
    "q_event_id",
    "q_seq",
    "q_hash",
    "worker_binding_sha256",
];
const HASHES: [&str; 4] = [
    "origin_id",
    "admission_hash",
    "q_hash",
    "worker_binding_sha256",
];

struct Data {
    worker: IntegrationWorker,
    record: Value,
    events: [Event; 4],
    raw: [String; 3],
}
fn encode(value: &Value) -> String {
    serde_json::to_string(value).unwrap()
}
fn worker_digest(worker: &IntegrationWorker) -> String {
    // Contract's existing canonical domain, independently selected literal.
    event::digest(
        event::canonical_encode(&("linux-family-worker-binding/v1", worker))
            .unwrap()
            .as_bytes(),
    )
}
fn row(seq: i64, id: String, kind: &str, payload: Value, previous: String, hash: String) -> Event {
    Event {
        seq,
        event_id: id,
        prev_hash: previous,
        hash,
        content_hash: "8".repeat(64),
        ts: "2000-01-01T00:00:00Z".into(),
        flow_instance_id: FLOW.into(),
        node_instance_id: None,
        kind: kind.into(),
        payload,
    }
}
impl Data {
    fn new() -> Self {
        Self::at(20, 21)
    }
    fn at(q_seq: i64, marker_seq: i64) -> Self {
        let worker = IntegrationWorker {
            version: 1,
            mode: "linux_same_process_family_v1".into(),
            executor: crate::code::EXECUTOR_VERSION.into(),
            asset: Asset {
                path: "/codec-unopened/worker".into(),
                sha256: "f".repeat(64),
                bytes: 77,
            },
        };
        let admission_id = format!("{FLOW}:integration-bound");
        let q_id = format!("{FLOW}:controller-quiescing:1");
        let bound = json!({"version":1,"operation_id":OP,"revision":"4".repeat(64),"principal_id":PRINCIPAL,"session_id":SESSION});
        let stopped =
            json!({"version":1,"operation_id":OP,"controller_epoch":1,"reason":"detach_driver"});
        let record = json!({"version":1,"domain":"linux-family-unadmitted/v1","origin_id":"0f".repeat(32),
            "installation_id":INSTALL,"operation_id":OP,"flow_id":FLOW,"workflow_id":WORKFLOW,"revision":"4".repeat(64),
            "principal_id":PRINCIPAL,"session_id":SESSION,"controller_epoch":1,"admission_event_id":admission_id,"admission_seq":10,
            "admission_hash":"1".repeat(64),"q_event_id":q_id,"q_seq":q_seq,"q_hash":"2".repeat(64),"worker_binding_sha256":worker_digest(&worker)});
        // Global chain is NOT reconstructed here. In a gap, the omitted other
        // flow's immediate global tip is H18 (represented by the 6 digest).
        let marker_prev = if q_seq.checked_add(1) == Some(marker_seq) {
            "2".repeat(64)
        } else {
            "6".repeat(64)
        };
        let events = [
            row(
                10,
                admission_id,
                "IntegrationOperationBound",
                bound.clone(),
                "0".repeat(64),
                "1".repeat(64),
            ),
            row(
                q_seq,
                q_id,
                "IntegrationDriverQuiescing",
                stopped.clone(),
                "9".repeat(64),
                "2".repeat(64),
            ),
            row(
                marker_seq,
                format!("{FLOW}:unadmitted-family:1"),
                "IntegrationDriverUnadmittedFamily",
                record.clone(),
                marker_prev,
                "3".repeat(64),
            ),
            row(
                marker_seq.checked_add(1).unwrap(),
                format!("{FLOW}:controller-closed:1"),
                "IntegrationDriverDetached",
                stopped.clone(),
                "3".repeat(64),
                "5".repeat(64),
            ),
        ];
        Self {
            worker,
            record,
            events,
            raw: [encode(&bound), encode(&stopped), encode(&stopped)],
        }
    }
    fn binding(&self) -> Binding<'_> {
        Binding {
            installation: INSTALL,
            operation: OP,
            flow: FLOW,
            workflow: WORKFLOW,
            revision: self.record["revision"].as_str().unwrap(),
            principal: PRINCIPAL,
            session: SESSION,
            worker: &self.worker,
        }
    }
    fn parsed(&self) -> Record {
        Record::parse(&encode(&self.record)).unwrap()
    }
    fn matches(&self) -> Result<()> {
        invoke(self, &self.parsed(), &self.binding())
    }
    fn reset_worker_digest(&mut self) {
        self.record["worker_binding_sha256"] = json!(worker_digest(&self.worker));
        self.events[2].payload = self.record.clone();
    }
}
fn invoke(data: &Data, record: &Record, binding: &Binding<'_>) -> Result<()> {
    record.match_references(
        binding,
        &data.events[0],
        &data.raw[0],
        &data.events[1],
        &data.raw[1],
        &data.events[2],
        &data.events[3],
        &data.raw[2],
    )
}
fn duplicate(raw: &str, key: &str) -> String {
    let value: Value = serde_json::from_str(raw).unwrap();
    format!(
        "{{{}:{},{}",
        encode(&json!(key)),
        encode(&value[key]),
        &raw[1..]
    )
}
fn token(data: &Data, key: &str, replacement: &str) -> String {
    let raw = encode(&data.record);
    let old = format!("{}:{}", encode(&json!(key)), encode(&data.record[key]));
    assert_eq!(raw.matches(&old).count(), 1);
    raw.replacen(&old, &format!("{}:{replacement}", encode(&json!(key))), 1)
}
fn bad_record(data: &Data, key: &str, value: Value) {
    let mut changed = data.record.clone();
    changed[key] = value;
    assert!(
        Record::parse(&encode(&changed)).is_err(),
        "Record field {key}"
    );
}

#[test]
fn independent_unadmitted_record_closed_dto_original_bytes_and_numeric_domains() {
    let d = Data::new();
    let raw = encode(&d.record);
    assert_eq!(
        d.record
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        KEYS.into_iter().collect()
    );
    for key in KEYS {
        let mut missing = d.record.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert!(Record::parse(&encode(&missing)).is_err(), "missing {key}");
        bad_record(&d, key, Value::Null);
        assert!(
            Record::parse(&duplicate(&raw, key)).is_err(),
            "duplicate original spelling {key}"
        );
    }
    let mut unknown = d.record.clone();
    unknown["authority"] = json!({"native_closed":true});
    assert!(Record::parse(&encode(&unknown)).is_err());
    let escaped = raw.replacen("\"version\":1", "\"version\":1,\"\\u0076ersion\":1", 1);
    assert!(
        Record::parse(&escaped).is_err(),
        "escaped duplicate cannot disappear through Value"
    );
    bad_record(&d, "version", json!(2));
    bad_record(&d, "domain", json!("linux-family-unadmitted/v2"));
    for key in ["version", "controller_epoch", "admission_seq", "q_seq"] {
        let original = encode(&d.record[key]);
        for number in [
            format!("{original}.0"),
            format!("{original}e0"),
            "-1".into(),
            "18446744073709551616".into(),
        ] {
            assert!(
                Record::parse(&token(&d, key, &number)).is_err(),
                "original noninteger/negative/overflow {key}"
            );
        }
    }
    for key in ["controller_epoch", "admission_seq"] {
        bad_record(&d, key, json!(0));
    }
    bad_record(&d, "controller_epoch", json!(2));
    bad_record(&d, "q_seq", json!(10));
    for key in HASHES {
        for value in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            "F".repeat(64),
            format!("{}g", "a".repeat(63)),
        ] {
            bad_record(&d, key, json!(value));
        }
    }
    for key in [
        "installation_id",
        "operation_id",
        "flow_id",
        "workflow_id",
        "revision",
        "principal_id",
        "session_id",
        "admission_event_id",
        "q_event_id",
    ] {
        bad_record(&d, key, json!(""));
    }
}

#[test]
fn independent_unadmitted_record_positive_immediate_and_global_gap_are_only_data() {
    let immediate = Data::new();
    let before = encode(&immediate.record);
    immediate.worker.validate().unwrap();
    assert_eq!(LINUX_FAMILY_MODE, "linux_same_process_family_v1");
    immediate.matches().unwrap();
    assert_eq!(
        serde_json::to_value(immediate.parsed()).unwrap(),
        immediate.record
    );
    assert_eq!(encode(&immediate.record), before);
    let gap = Data::at(17, 19);
    assert_ne!(gap.events[2].prev_hash, gap.events[1].hash);
    gap.matches()
        .expect("other flow may occupy global seq18; root-stream verification is later");
    // Neither tuple supplies omitted global rows/root admission prefix, checked
    // custody, projection, witness or unconsumed origin. Success is DATA ONLY.
}

#[test]
fn independent_unadmitted_record_every_event_reference_and_marker_payload_is_exact() {
    for index in 0..4 {
        let mut d = Data::new();
        d.events[index].flow_instance_id = "another_root".into();
        assert!(d.matches().is_err(), "flow {index}");
        let mut d = Data::new();
        d.events[index].node_instance_id = Some("node".into());
        assert!(d.matches().is_err(), "node {index}");
        let mut d = Data::new();
        d.events[index].event_id.push_str("-other");
        assert!(d.matches().is_err(), "id {index}");
        let mut d = Data::new();
        d.events[index].kind.push_str("Other");
        assert!(d.matches().is_err(), "kind {index}");
        let mut d = Data::new();
        d.events[index].hash = "Z".repeat(64);
        assert!(d.matches().is_err(), "hash spelling {index}");
        let mut d = Data::new();
        d.events[index].prev_hash = "short".into();
        assert!(d.matches().is_err(), "previous hash spelling {index}");
    }
    for index in [0, 1] {
        let mut d = Data::new();
        d.events[index].hash = "a".repeat(64);
        assert!(d.matches().is_err(), "exact referenced hash {index}");
        let mut d = Data::new();
        d.events[index].seq += 1;
        assert!(d.matches().is_err(), "exact referenced seq {index}");
    }
    let mut d = Data::new();
    d.events[2].payload["origin_id"] = json!("a".repeat(64));
    assert!(d.matches().is_err());
    let mut d = Data::new();
    d.events[2].payload["extra"] = Value::Null;
    assert!(d.matches().is_err());
    let mut d = Data::new();
    d.events[2].hash = "b".repeat(64);
    assert!(
        d.matches().is_err(),
        "D global prev must refer to actual marker row"
    );
    for (raw_index, event_index) in [(0, 0), (1, 1), (2, 3)] {
        let mut d = Data::new();
        d.events[event_index].payload["extra"] = json!(false);
        assert!(
            d.matches().is_err(),
            "raw SQL/event payload equality {raw_index}"
        );
    }
}

#[test]
fn independent_unadmitted_record_all_three_raw_sql_payload_decoders_are_closed() {
    // Synchronize Event.payload to each changed raw Value, so rejection of a
    // bad FIELD cannot accidentally pass solely on raw/event inequality.
    for (raw_index, event_index, keys) in [
        (
            0,
            0,
            vec![
                "version",
                "operation_id",
                "revision",
                "principal_id",
                "session_id",
            ],
        ),
        (
            1,
            1,
            vec!["version", "operation_id", "controller_epoch", "reason"],
        ),
        (
            2,
            3,
            vec!["version", "operation_id", "controller_epoch", "reason"],
        ),
    ] {
        for key in keys {
            for mutation in 0..5 {
                let mut d = Data::new();
                let mut value: Value = serde_json::from_str(&d.raw[raw_index]).unwrap();
                match mutation {
                    0 => {
                        value[key] = if matches!(key, "version" | "controller_epoch") {
                            json!(2)
                        } else {
                            json!("different")
                        };
                    }
                    1 => {
                        value[key] = Value::Null;
                    }
                    2 => {
                        value.as_object_mut().unwrap().remove(key);
                    }
                    3 => {
                        value[key] = json!(1.0);
                    }
                    4 => {}
                    _ => unreachable!(),
                }
                d.raw[raw_index] = if mutation == 4 {
                    duplicate(&d.raw[raw_index], key)
                } else {
                    encode(&value)
                };
                d.events[event_index].payload = serde_json::from_str(&d.raw[raw_index]).unwrap();
                assert!(
                    d.matches().is_err(),
                    "raw decoder {raw_index} field {key} mutation {mutation}"
                );
            }
        }
        let mut d = Data::new();
        let mut value: Value = serde_json::from_str(&d.raw[raw_index]).unwrap();
        value["_engine_audit_only"] = json!(true);
        d.raw[raw_index] = encode(&value);
        d.events[event_index].payload = value;
        assert!(
            d.matches().is_err(),
            "joined-terminal audit field is outside unadmitted raw codec {raw_index}"
        );
        let mut d = Data::new();
        d.raw[raw_index] = format!(" \n{}\t ", d.raw[raw_index]);
        d.matches().unwrap();
    }
}

#[test]
fn independent_unadmitted_record_binding_and_frozen_worker_do_not_cross_platforms() {
    let d = Data::new();
    let record = d.parsed();
    macro_rules! mismatch {
        ($field:ident) => {{
            let mut b = d.binding();
            b.$field = "different";
            assert!(invoke(&d, &record, &b).is_err(), stringify!($field));
        }};
    }
    mismatch!(installation);
    mismatch!(operation);
    mismatch!(flow);
    mismatch!(workflow);
    mismatch!(revision);
    mismatch!(principal);
    mismatch!(session);
    let mut changed = Data::new();
    changed.worker.asset.bytes += 1;
    assert!(
        changed.matches().is_err(),
        "exact frozen worker binding digest"
    );
    let mut wrong_domain = Data::new();
    wrong_domain.record["worker_binding_sha256"] = json!(event::digest(
        event::canonical_encode(&("wrong-worker-domain", &wrong_domain.worker))
            .unwrap()
            .as_bytes()
    ));
    wrong_domain.events[2].payload = wrong_domain.record.clone();
    assert!(wrong_domain.matches().is_err());
    let mut windows = Data::new();
    windows.worker.mode = "windows_same_process_family_v1".into();
    windows.worker.asset.path = r"C:\codec-unopened\worker.exe".into();
    windows.worker.validate().unwrap();
    windows.reset_worker_digest();
    assert!(
        windows.matches().is_err(),
        "even correctly rebound Windows metadata is not this Linux record"
    );
    let mut unknown = Data::new();
    unknown.worker.mode = "future_family".into();
    unknown.reset_worker_digest();
    assert!(unknown.matches().is_err());
    let mut invalid = Data::new();
    invalid.worker.asset.bytes = 0;
    invalid.reset_worker_digest();
    assert!(invalid.matches().is_err());
}

#[test]
fn independent_unadmitted_record_global_pair_adjacency_immediate_link_and_overflow() {
    let mut d = Data::new();
    d.events[3].seq += 1;
    assert!(
        d.matches().is_err(),
        "marker and D must be globally consecutive"
    );
    let mut d = Data::new();
    d.events[2].prev_hash = "6".repeat(64);
    assert!(
        d.matches().is_err(),
        "immediate Q must be actual marker global predecessor"
    );
    let mut d = Data::new();
    d.events[3].prev_hash = "6".repeat(64);
    assert!(d.matches().is_err(), "D predecessor is marker");
    let mut d = Data::new();
    d.events[2].seq = d.events[1].seq;
    d.events[3].seq = d.events[2].seq + 1;
    assert!(d.matches().is_err(), "Q strictly precedes marker");
    Data::at(i64::MAX - 2, i64::MAX - 1)
        .matches()
        .expect("last representable adjacent marker/D pair");
    let mut overflow = Data::at(i64::MAX - 2, i64::MAX - 1);
    overflow.events[2].seq = i64::MAX;
    overflow.events[3].seq = i64::MIN;
    assert!(overflow.matches().is_err(), "marker+1 cannot wrap to D");
    let mut order = Data::new();
    order.record["admission_seq"] = json!(20);
    order.events[0].seq = 20;
    order.events[2].payload = order.record.clone();
    assert!(
        Record::parse(&encode(&order.record)).is_err(),
        "admission before Q"
    );
}

#[test]
fn independent_unadmitted_record_post_parse_mutation_cannot_skip_shape_checks() {
    for field in [
        "version",
        "domain",
        "origin_id",
        "admission_seq",
        "admission_hash",
        "q_hash",
    ] {
        let mut d = Data::new();
        let mut record = d.parsed();
        match field {
            "version" => record.version = 2,
            "domain" => record.domain = "other".into(),
            "origin_id" => record.origin_id = "bad".into(),
            "admission_seq" => {
                record.admission_seq = 0;
                d.events[0].seq = 0;
            }
            "admission_hash" => {
                record.admission_hash = "bad".into();
                d.events[0].hash = "bad".into();
            }
            "q_hash" => {
                record.q_hash = "bad".into();
                d.events[1].hash = "bad".into();
                d.events[2].prev_hash = "bad".into();
            }
            _ => unreachable!(),
        }
        // Keep exact marker equality; only rechecking shape can reject several
        // of these in-memory mutations after an originally successful parse.
        d.events[2].payload = serde_json::to_value(&record).unwrap();
        assert!(
            invoke(&d, &record, &d.binding()).is_err(),
            "mutated parsed Record {field}"
        );
    }
}
