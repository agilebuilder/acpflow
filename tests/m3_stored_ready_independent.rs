//! Independent StoredReady union checks: metadata does not authenticate custody.
//! Golden SHA256 values were calculated with Python json.dumps(sort_keys=True,
//! separators=(',',':')) and hashlib; no product expected-hash helper is used.
use acpflow::agent_process::{Ready, journal::LaunchRecord, plain_protocol::StoredReady};
use serde::Serialize;
use serde_json::{Value, json};

const NONCE: &str = "11223344-5566-4788-99aa-bbccddeeff00";
const BOOT: &str = "aabbccdd-1122-4344-8566-778899aabbcc";
fn binding() -> Value {
    json!({"v":1,"purpose":"plain-agent-custody/v1","operation_id":"op_9876543210abcdef9876543210abcdef",
        "root_flow_id":"stored_root","birth_flow_id":"stored_birth","physical_node_id":"stored_birth:agent",
        "attempt":2,"controller_epoch":9,"descriptor_hash":"d".repeat(64),"definition_hash":"e".repeat(64)})
}
fn native(platform: &str) -> Value {
    let (protocol, creation, container, credential) = match platform {
        "windows" => (
            "agent-launch-v1",
            "windows:19".to_owned(),
            json!({"platform":"windows_job","name":format!("Global\\acpflow-agent-{NONCE}")}),
            json!({"platform":"windows","volume":13,"index":17}),
        ),
        "linux" => (
            "agent-launch-v2/linux-cgroup-v1",
            format!("linux:{BOOT}:23"),
            json!({"platform":"linux_cgroup","root":{"path":"/sys/fs/cgroup/stored","identity":{"boot":BOOT,"mount":3,"device":5,"inode":7}},
                "group":{"boot":BOOT,"mount":3,"device":5,"inode":11},"name":"case-112233445566478899aabbccddeeff00"}),
            json!({"platform":"linux","device":13,"inode":17,"changed_ns":19}),
        ),
        "macos" => (
            "agent-launch-v3/macos-hvf-v1",
            format!("macos:{BOOT}:29:31"),
            json!({"platform":"macos_hvf","profile_sha256":"f".repeat(64),"witness":{"boot":BOOT,"pid":29,"uniqueid":31,"version":1,"audit":[501,501,501,501,501,29,0,1]},
                "credential":{"device":13,"inode":17}}),
            json!({"platform":"macos","device":13,"inode":17}),
        ),
        _ => unreachable!(),
    };
    json!({"protocol":protocol,"nonce":NONCE,"pid":29,"creation":creation,"container":container,"credential":credential})
}
fn plain(win: bool) -> Value {
    let protocol = if win {
        "agent-plain-v1/windows-job-v1"
    } else {
        "agent-plain-v1/linux-cgroup-v1"
    };
    let mut native = native(if win { "windows" } else { "linux" });
    native["protocol"] = json!(protocol);
    json!({"v":1,"protocol":protocol,"nonce":NONCE,"purpose":binding(),"native":native})
}
fn stored(value: &Value) -> serde_json::Result<StoredReady> {
    serde_json::from_value(value.clone())
}

#[test]
fn independent_stored_legacy_bytes_and_fixed_close_hashes_keep_all_platform_branches() {
    for (platform, expected) in [
        (
            "windows",
            "b9f0608b5c4e76d6c6fff27a027c09495e8a115bafee5cc35aa52456ccca97ec",
        ),
        (
            "linux",
            "b29ff79ce2215cffeeb8edc4bdcd6edbb434991d04f10c4eec90207b2d2bc09f",
        ),
        (
            "macos",
            "d51d288ae8b745650cd4ebbb6dcb81678c969a580e8a20f2b3bf32d3ab00d69f",
        ),
    ] {
        let value = native(platform);
        let old: Ready = serde_json::from_value(value.clone()).unwrap();
        let previous_bytes = serde_json::to_vec(&old).unwrap();
        let parsed: StoredReady = serde_json::from_slice(&previous_bytes).unwrap();
        assert_eq!(parsed.legacy().unwrap(), &old);
        assert!(parsed.plain().is_err());
        assert_eq!(serde_json::to_vec(&parsed).unwrap(), previous_bytes);
        assert_eq!(parsed.close_hash().unwrap(), expected);
        assert_eq!(
            serde_json::to_vec(&StoredReady::from(old)).unwrap(),
            previous_bytes
        );
        assert_eq!(stored(&value).unwrap(), parsed);
    }
}

#[test]
fn independent_stored_plain_closed_tag_and_inner_close_hash_are_exact() {
    for (win, inner, wrapper) in [
        (
            true,
            "5243ac67bd3791d36f70eab43cf87c2c1bd3c8772265c9ffecff1f118bc0b46d",
            "04c516df725b08d676586887ab43bf2257a67218ea8ea9bfb689612dff0d844d",
        ),
        (
            false,
            "4a69c5c15cfa2e913903a69adf2a872b06297d0f72f969483aca1f7e3e1d1edc",
            "2ff7608ab08f975abc568a66ccb4972e64c58ac3d1f76f794405d9de7f2dbe9e",
        ),
    ] {
        let value = json!({"plain_v1":plain(win)});
        let raw = serde_json::to_string(&value).unwrap();
        for parsed in [
            serde_json::from_str::<StoredReady>(&raw).unwrap(),
            serde_json::from_slice(raw.as_bytes()).unwrap(),
            serde_json::from_reader(raw.as_bytes()).unwrap(),
            stored(&value).unwrap(),
        ] {
            assert!(parsed.legacy().is_err());
            assert_eq!(
                serde_json::to_value(parsed.plain().unwrap()).unwrap(),
                plain(win)
            );
            assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
            assert_eq!(parsed.close_hash().unwrap(), inner);
            assert_ne!(parsed.close_hash().unwrap(), wrapper);
        }
        assert!(stored(&plain(win)).is_err()); // untagged PlainReady is never legacy.
        assert!(stored(&plain(win)["native"]).is_err()); // native projection retains plain protocol.
    }
}

#[test]
fn independent_stored_unknown_null_duplicates_platform_and_raw_limits_refuse() {
    for win in [true, false] {
        let good = json!({"plain_v1":plain(win)});
        for bad in [
            Value::Null,
            json!({}),
            json!({"plain_v1":null}),
            json!({"plain_v1":plain(win),"extra":1}),
            json!({"plain_v1":plain(win),"protocol":"agent-launch-v1"}),
            json!({"legacy":native("windows")}),
            json!({"plain_v2":plain(win)}),
        ] {
            assert!(stored(&bad).is_err());
        }
        for (pointer, change) in [
            ("/plain_v1/protocol", json!("agent-launch-v1")),
            ("/plain_v1/purpose/purpose", json!("secret")),
            (
                "/plain_v1/native/credential",
                native(if win { "linux" } else { "windows" })["credential"].clone(),
            ),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(pointer).unwrap() = change;
            assert!(stored(&bad).is_err());
        }
        let raw = serde_json::to_string(&good).unwrap();
        let duplicated = raw.replacen("\"plain_v1\":", "\"plain_v1\":null,\"plain_v1\":", 1);
        assert!(serde_json::from_str::<StoredReady>(&duplicated).is_err());
        for (needle, replacement) in [
            ("\"v\":1", "\"v\":1,\"v\":1"),
            ("\"attempt\":2", "\"attempt\":2.0"),
            ("\"pid\":29", "\"pid\":29,\"pid\":29"),
        ] {
            assert!(raw.contains(needle));
            assert!(
                serde_json::from_str::<StoredReady>(&raw.replacen(needle, replacement, 1)).is_err()
            );
        }
        let huge = raw.replacen(
            "\"plain_v1\":{",
            &format!("\"plain_v1\":{{{}", " ".repeat(1024 * 1024)),
            1,
        );
        assert!(serde_json::from_str::<StoredReady>(&huge).is_err());
        assert!(serde_json::from_reader::<_, StoredReady>(huge.as_bytes()).is_err());
    }
    let raw = serde_json::to_string(&native("windows")).unwrap();
    assert!(
        serde_json::from_str::<StoredReady>(&raw.replacen(
            "\"pid\":29",
            "\"pid\":29,\"pid\":29",
            1
        ))
        .is_err()
    );
    assert!(serde_json::from_slice::<StoredReady>(&[0xff]).is_err());
}

fn record() -> Value {
    json!({"nonce":NONCE,"birth_node_id":"stored_birth:agent","birth_attempt":2,"request_hash":"c".repeat(64),
        "origin":{"nonce":NONCE,"parent_pid":31,"parent_creation":"windows:37","credential":{"platform":"windows","volume":13,"index":17}},
        "ready":native("windows"),"authorized":true})
}
// Frozen pre-union record layout; Ready still uses its original old serializer.
#[derive(Serialize)]
struct OldRecord<'a> {
    nonce: &'a str,
    birth_node_id: &'a str,
    birth_attempt: u32,
    request_hash: String,
    origin: Value,
    ready: Option<Ready>,
    authorized: bool,
}
#[test]
fn independent_stored_actual_record_legacy_bytes_and_wrong_purpose_refusal() {
    let value = record();
    let old = OldRecord {
        nonce: NONCE,
        birth_node_id: "stored_birth:agent",
        birth_attempt: 2,
        request_hash: "c".repeat(64),
        origin: value["origin"].clone(),
        ready: Some(serde_json::from_value(native("windows")).unwrap()),
        authorized: true,
    };
    let bytes = serde_json::to_vec(&old).unwrap();
    let mut decoded: LaunchRecord = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
    assert!(decoded.legacy_ready().unwrap().is_some());
    decoded.ready = Some(stored(&json!({"plain_v1":plain(true)})).unwrap());
    assert!(decoded.legacy_ready().is_err());
    assert!(
        serde_json::from_value::<LaunchRecord>(serde_json::to_value(&decoded).unwrap()).is_err()
    );
    for (outer, inner) in [(true, false), (false, true), (true, true)] {
        let mut bad = value.clone();
        if outer {
            bad["purpose"] = binding();
        }
        if inner {
            bad["origin"]["purpose"] = binding();
        }
        assert!(serde_json::from_value::<LaunchRecord>(bad).is_err()); // wrong pairing or forbidden plain Owned.
    }
    let mut pending = value;
    pending["ready"] = Value::Null;
    pending["authorized"] = json!(false);
    pending["purpose"] = binding();
    pending["origin"]["purpose"] = binding();
    let decoded: LaunchRecord = serde_json::from_value(pending.clone()).unwrap();
    assert!(decoded.legacy_ready().is_err());
    // A matching tagged Ready represents Owned, before authorization.
    let mut owned = pending;
    owned["ready"] = json!({"plain_v1":plain(true)});
    let decoded: LaunchRecord = serde_json::from_value(owned.clone()).unwrap();
    assert!(!decoded.authorized && !decoded.revoked && !decoded.closed);
    assert!(decoded.legacy_ready().is_err());
    assert_eq!(serde_json::to_value(&decoded).unwrap(), owned);

    let mut wrong_epoch = owned.clone();
    wrong_epoch["ready"]["plain_v1"]["purpose"]["controller_epoch"] = json!(10);
    assert!(serde_json::from_value::<LaunchRecord>(wrong_epoch).is_err());
    let mut wrong_credential = owned;
    wrong_credential["ready"]["plain_v1"]["native"]["credential"]["index"] = json!(18);
    assert!(serde_json::from_value::<LaunchRecord>(wrong_credential).is_err());
}
