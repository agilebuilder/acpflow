//! Independent adopted Plain section 6 grammar vectors; include under journal.
//! All objects below are claimed metadata, never receipts/native authentication.
use super::*;
use crate::agent_process::plain_protocol::{PlainReady, StoredReady};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const NONCE: &str = "13572468-2468-1357-aaaa-0123456789ab";
const PROTOCOL: &str = "agent-plain-v1/linux-cgroup-v1";
// Independently calculated with recursively sorted UTF-8 JSON and bare SHA256.
const READY_HASH: &str = "acf0ab737d873a0954e7b2eca1fed1cc83b15ff9b3e673a30beda523beaff7e3";

fn binding() -> Value {
    json!({"v":1,"purpose":"plain-agent-custody/v1",
        "operation_id":"op_0123456789abcdef0123456789abcdef",
        "root_flow_id":"record_root","birth_flow_id":"record_root",
        "physical_node_id":"record_root:agent","attempt":1,"controller_epoch":7,
        "descriptor_hash":"a".repeat(64),"definition_hash":"b".repeat(64)})
}
fn origin() -> Value {
    json!({"nonce":NONCE,"parent_pid":71,
        "parent_creation":format!("linux:{NONCE}:901"),
        "credential":{"platform":"linux","device":11,"inode":12,"changed_ns":13},
        "linux":{"root":{"path":"/sys/fs/cgroup/record_public",
          "identity":{"boot":NONCE,"mount":21,"device":22,"inode":23}},
          "group":{"boot":NONCE,"mount":21,"device":22,"inode":24},
          "uid":501,"credential_path":"/synthetic/credential"},"purpose":binding()})
}
fn ready() -> Value {
    let origin = origin();
    json!({"v":1,"protocol":PROTOCOL,"nonce":NONCE,"purpose":binding(),
        "native":{"protocol":PROTOCOL,"nonce":NONCE,"pid":72,
        "creation":format!("linux:{NONCE}:902"),
        "container":{"platform":"linux_cgroup","root":origin["linux"]["root"],
          "group":origin["linux"]["group"],"name":"case-1357246824681357aaaa0123456789ab"},
        "credential":origin["credential"]}})
}
fn pending() -> Value {
    json!({"nonce":NONCE,"birth_node_id":"record_root:agent","birth_attempt":1,
        "request_hash":"c".repeat(64),"origin":origin(),"ready":null,
        "authorized":false,"purpose":binding()})
}
fn owned_closed() -> Value {
    let mut record = pending();
    record["ready"] = json!({"plain_v1":ready()});
    record["authorized"] = json!(true);
    record["closed"] = json!(true);
    record
}
// Test-side canonical encoder: no product canonicalizer/hash is the oracle.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(v)))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        _ => serde_json::to_string(value).unwrap(),
    }
}

#[test]
fn independent_linux_plain_tagged_ready_closed_and_pending_golden_bytes() {
    let raw_ready = ready();
    assert_eq!(
        format!("{:x}", Sha256::digest(canonical(&raw_ready).as_bytes())),
        READY_HASH
    );
    let parsed = PlainReady::parse(&serde_json::to_vec(&raw_ready).unwrap()).unwrap();
    assert_eq!(parsed.close_hash().unwrap(), READY_HASH);
    let stored =
        StoredReady::parse(&serde_json::to_vec(&json!({"plain_v1":raw_ready})).unwrap()).unwrap();
    assert_eq!(stored.plain().unwrap(), &parsed);
    assert!(stored.legacy().is_err());
    assert_eq!(stored.close_hash().unwrap(), READY_HASH);
    assert_eq!(
        serde_json::to_value(&stored).unwrap(),
        json!({"plain_v1":ready()})
    );

    let mut empty_closed = pending();
    empty_closed["closed"] = json!(true);
    let empty: LaunchRecord = serde_json::from_value(empty_closed).unwrap();
    assert!(empty.closed && !empty.authorized && empty.ready.is_none());
    let claimed: LaunchRecord = serde_json::from_value(owned_closed()).unwrap();
    validate_plain_ready(&claimed, &parsed).unwrap();
    assert!(claimed.closed && claimed.authorized && !claimed.revoked);
    assert_eq!(serde_json::to_value(&claimed).unwrap(), owned_closed());

    let own_value = json!({"action":"own","nonce":NONCE,"ready":{"plain_v1":ready()}});
    let own: Change = serde_json::from_value(own_value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&own).unwrap(), own_value);
    let event = own.new_event("record_root", "record_root:agent").unwrap();
    assert_eq!(event.event_id, format!("agent:{NONCE}:AgentLaunchOwned"));
    assert_eq!(event.payload, json!({"agent_control":own_value}));

    let close: Change = serde_json::from_value(json!({"action":"close","nonce":NONCE,
        "ready_hash":READY_HASH,"callbacks":"scope"}))
    .unwrap();
    assert_eq!(
        serde_json::to_string(&close).unwrap(),
        concat!(
            "{\"action\":\"close\",\"nonce\":\"13572468-2468-1357-aaaa-0123456789ab\",",
            "\"ready_hash\":\"acf0ab737d873a0954e7b2eca1fed1cc83b15ff9b3e673a30beda523beaff7e3\",\"callbacks\":\"scope\"}"
        )
    );
    for callbacks in ["scope", "parent_exited"] {
        let value = json!({"action":"close","nonce":NONCE,"ready_hash":null,"callbacks":callbacks});
        let change: Change = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(change).unwrap(), value);
    }
    // No journal application: these bytes cannot assert proven-empty/native D.
}

#[test]
fn independent_linux_plain_record_native_binding_and_cross_purpose_refusals() {
    let baseline = owned_closed();
    let mut invalid = Vec::new();
    for (pointer, value) in [
        ("/purpose/controller_epoch", json!(8)),
        ("/origin/purpose/controller_epoch", json!(8)),
        ("/birth_attempt", json!(2)),
        ("/birth_node_id", json!("record_root:other")),
        (
            "/origin/nonce",
            json!("00112233-4455-6677-8899-aabbccddeeff"),
        ),
        ("/revoked", json!(true)),
        ("/ready", Value::Null),
        ("/ready/plain_v1/purpose/attempt", json!(2)),
        (
            "/ready/plain_v1/nonce",
            json!("00112233-4455-6677-8899-aabbccddeeff"),
        ),
        ("/ready/plain_v1/native/pid", json!(71)),
        (
            "/ready/plain_v1/native/protocol",
            json!(crate::agent_process::LINUX_PROTOCOL),
        ),
        ("/ready/plain_v1/native/credential/inode", json!(99)),
        (
            "/ready/plain_v1/native/container/root/path",
            json!("/sys/fs/cgroup/other"),
        ),
        ("/ready/plain_v1/native/container/group/inode", json!(99)),
        ("/ready/plain_v1/native/container/name", json!("case-wrong")),
        (
            "/ready/plain_v1/native/creation",
            json!(format!("linux:{NONCE}:0902")),
        ),
        (
            "/ready/plain_v1/protocol",
            json!("agent-plain-v1/windows-job-v1"),
        ),
        (
            "/ready/plain_v1/native/credential",
            json!({"platform":"windows","volume":11,"index":12}),
        ),
    ] {
        let mut record = baseline.clone();
        if pointer == "/revoked" {
            record["revoked"] = value;
        } else {
            *record.pointer_mut(pointer).unwrap() = value;
        }
        invalid.push(record);
    }
    for record in invalid {
        assert!(serde_json::from_value::<LaunchRecord>(record).is_err());
    }
    let parsed: LaunchRecord = serde_json::from_value(baseline.clone()).unwrap();
    // Individually well-formed native metadata still must match the original.
    for pointer in [
        "/native/container/root/path",
        "/native/container/group/inode",
        "/native/credential/inode",
    ] {
        let mut changed = ready();
        *changed.pointer_mut(pointer).unwrap() = if pointer.ends_with("path") {
            json!("/other")
        } else {
            json!(99)
        };
        let value = PlainReady::parse(&serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(validate_plain_ready(&parsed, &value).is_err());
    }
    let mut untagged = baseline;
    untagged["ready"] = ready()["native"].clone();
    assert!(serde_json::from_value::<LaunchRecord>(untagged).is_err());
    for value in [
        json!({"plain_v1":null}),
        json!({"plain_v1":ready(),"extra":1}),
        json!({"plain_v1":ready(),"protocol":"agent-secret-v1"}),
    ] {
        assert!(StoredReady::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let encoded = serde_json::to_string(&json!({"plain_v1":ready()})).unwrap();
    let duplicate = encoded.replacen("\"attempt\":1", "\"attempt\":1,\"attempt\":1", 1);
    assert_ne!(duplicate, encoded);
    assert!(StoredReady::parse(duplicate.as_bytes()).is_err());
    let float = encoded.replacen("\"attempt\":1", "\"attempt\":1.0", 1);
    assert_ne!(float, encoded);
    assert!(StoredReady::parse(float.as_bytes()).is_err());
    for value in [
        json!({"action":"close","nonce":NONCE,"ready_hash":1,"callbacks":"scope"}),
        json!({"action":"close","nonce":NONCE,"ready_hash":null,"callbacks":"scope","extra":1}),
    ] {
        assert!(serde_json::from_value::<Change>(value).is_err());
    }
    // Close hash/callback authentication needs actual journal history and typed
    // native receipts; generic Change decoding deliberately is not that gate.
}
