//! Independent journal Change composition checks, included below journal.
//! These synthetic bytes create no native responsibility or authorization.
use super::Change;
use serde_json::{Value, json};

const NONCE: &str = "24681357-1357-4246-8ace-0123456789ab";
fn old_ready() -> String {
    r#"{"protocol":"agent-launch-v1","nonce":"NONCE","pid":47,"creation":"windows:53","container":{"platform":"windows_job","name":"Global\\acpflow-agent-NONCE"},"credential":{"platform":"windows","volume":59,"index":61}}"#.replace("NONCE",NONCE)
}
fn old_record() -> String {
    r#"{"nonce":"NONCE","birth_node_id":"change_flow:worker","birth_attempt":1,"request_hash":"HASH","origin":{"nonce":"NONCE","parent_pid":41,"parent_creation":"windows:43","credential":{"platform":"windows","volume":59,"index":61}},"ready":null,"authorized":false}"#
        .replace("NONCE",NONCE).replace("HASH",&"a".repeat(64))
}
fn old_changes() -> Vec<String> {
    vec![
        r#"{"action":"start","record":RECORD}"#.replace("RECORD", &old_record()),
        r#"{"action":"own","nonce":"NONCE","ready":READY}"#
            .replace("NONCE", NONCE)
            .replace("READY", &old_ready()),
        r#"{"action":"authorize","nonce":"NONCE"}"#.replace("NONCE", NONCE),
        r#"{"action":"revoke","nonce":"NONCE"}"#.replace("NONCE", NONCE),
        r#"{"action":"close","nonce":"NONCE","ready_hash":null,"callbacks":"parent_exited"}"#
            .replace("NONCE", NONCE),
        r#"{"action":"close","nonce":"NONCE","ready_hash":"HASH","callbacks":"scope"}"#
            .replace("NONCE", NONCE)
            .replace("HASH", &"b".repeat(64)),
    ]
}
fn binding() -> Value {
    json!({"v":1,"purpose":"plain-agent-custody/v1","operation_id":"op_13572468abcdef0113572468abcdef01",
        "root_flow_id":"change_root","birth_flow_id":"change_flow","physical_node_id":"change_flow:worker",
        "attempt":1,"controller_epoch":5,"descriptor_hash":"c".repeat(64),"definition_hash":"d".repeat(64)})
}
fn plain_start() -> Value {
    let mut record: Value = serde_json::from_str(&old_record()).unwrap();
    record["purpose"] = binding();
    record["origin"]["purpose"] = binding();
    json!({"action":"start","record":record})
}
fn plain_own() -> Value {
    let protocol = "agent-plain-v1/windows-job-v1";
    let mut native: Value = serde_json::from_str(&old_ready()).unwrap();
    native["protocol"] = json!(protocol);
    json!({"action":"own","nonce":NONCE,"ready":{"plain_v1":{"v":1,"protocol":protocol,"nonce":NONCE,"purpose":binding(),"native":native}}})
}
fn modes(raw: &str) -> [Change; 4] {
    [
        serde_json::from_str(raw).unwrap(),
        serde_json::from_slice(raw.as_bytes()).unwrap(),
        serde_json::from_reader(raw.as_bytes()).unwrap(),
        serde_json::from_value(serde_json::from_str::<Value>(raw).unwrap()).unwrap(),
    ]
}

#[test]
fn independent_change_all_legacy_actions_keep_exact_old_bytes_in_all_json_modes() {
    for raw in old_changes() {
        for decoded in modes(&raw) {
            assert_eq!(serde_json::to_string(&decoded).unwrap(), raw);
            let expected: Value = serde_json::from_str(&raw).unwrap();
            let event = decoded
                .new_event("change_flow", "change_flow:worker")
                .unwrap();
            assert_eq!(event.payload, json!({"agent_control":expected}));
            assert_eq!(event.event_id, format!("agent:{NONCE}:{}", decoded.kind()));
        }
    }
}

#[test]
fn independent_change_new_purpose_start_and_tagged_own_preserve_nested_raw_decoders() {
    for value in [plain_start(), plain_own()] {
        let raw = serde_json::to_string(&value).unwrap();
        for decoded in modes(&raw) {
            assert_eq!(serde_json::to_value(&decoded).unwrap(), value);
            match &decoded {
                Change::Start { record } => {
                    assert!(record.ready.is_none());
                    assert!(record.legacy_ready().is_err());
                }
                Change::Own { ready, .. } => {
                    assert!(ready.legacy().is_err());
                    assert!(ready.plain().is_ok());
                }
                _ => panic!("unexpected fixture branch"),
            }
        }
    }
}

#[test]
fn independent_change_action_and_body_closed_fields_refuse_unknown_duplicate_or_wrong_types() {
    for raw in old_changes().into_iter().chain([
        serde_json::to_string(&plain_start()).unwrap(),
        serde_json::to_string(&plain_own()).unwrap(),
    ]) {
        let valid: Value = serde_json::from_str(&raw).unwrap();
        let keys = valid
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        for key in keys {
            // Legacy close.ready_hash is the existing nullable/optional hash.
            if key == "ready_hash" {
                continue;
            }
            let mut bad = valid.clone();
            bad.as_object_mut().unwrap().remove(&key);
            assert!(
                serde_json::from_value::<Change>(bad).is_err(),
                "missing {key}"
            );
            let mut bad = valid.clone();
            bad[&key] = Value::Null;
            assert!(serde_json::from_value::<Change>(bad).is_err(), "null {key}");
        }
        let mut bad = valid.clone();
        bad["foreign"] = json!(1);
        assert!(serde_json::from_value::<Change>(bad).is_err());
        let mut bad = valid;
        bad["action"] = json!("foreign");
        assert!(serde_json::from_value::<Change>(bad).is_err());
        let duplicate = raw.replacen("\"action\":", "\"action\":\"authorize\",\"action\":", 1);
        assert!(serde_json::from_str::<Change>(&duplicate).is_err());
    }
    assert!(serde_json::from_str::<Change>("null").is_err());
    assert!(serde_json::from_slice::<Change>(&[0xff]).is_err());
}

#[test]
fn independent_change_nested_duplicates_limits_and_presence_null_refuse_before_normalization() {
    let raw = old_changes().remove(1);
    assert!(
        serde_json::from_str::<Change>(&raw.replacen("\"pid\":47", "\"pid\":47,\"pid\":47", 1))
            .is_err()
    );
    let raw = serde_json::to_string(&plain_start()).unwrap();
    assert!(
        serde_json::from_str::<Change>(&raw.replacen(
            "\"controller_epoch\":5",
            "\"controller_epoch\":5.0",
            1
        ))
        .is_err()
    );
    let needle = "\"purpose\":{";
    for index in [raw.find(needle).unwrap(), raw.rfind(needle).unwrap()] {
        let mut bad = raw.clone();
        bad.insert_str(index + needle.len(), &" ".repeat(1024 * 1024));
        assert!(serde_json::from_str::<Change>(&bad).is_err());
        assert!(serde_json::from_reader::<_, Change>(bad.as_bytes()).is_err());
    }
    let mut bad = plain_start();
    bad["record"]["purpose"] = Value::Null;
    assert!(serde_json::from_value::<Change>(bad).is_err());
    let mut bad = plain_start();
    bad["record"]["origin"]["purpose"] = Value::Null;
    assert!(serde_json::from_value::<Change>(bad).is_err());
    let mut bad = plain_start();
    bad["record"]["purpose"]["controller_epoch"] = json!(6);
    assert!(serde_json::from_value::<Change>(bad).is_err());
    let mut bad = plain_start();
    bad["record"]["unknown"] = json!(true);
    assert!(serde_json::from_value::<Change>(bad).is_err());
    let raw = serde_json::to_string(&plain_own()).unwrap();
    let bad = raw.replacen(
        "\"plain_v1\":{",
        &format!("\"plain_v1\":{{{}", " ".repeat(1024 * 1024)),
        1,
    );
    assert!(serde_json::from_str::<Change>(&bad).is_err());
    let bad = raw.replacen("\"plain_v1\":", "\"plain_v1\":null,\"plain_v1\":", 1);
    assert!(serde_json::from_str::<Change>(&bad).is_err());
}
