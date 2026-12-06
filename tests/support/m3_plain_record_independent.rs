//! Independently authored B2a schema and refusal checks; no native proof or process.
//! Include as a descendant of agent_process::journal, not an integration crate.
use super::*;
use crate::agent_process::{self, Container, Credential, plain_protocol};
use serde::Serialize;
use serde_json::{Value, json};

const NONCE: &str = "13572468-2468-1357-aaaa-0123456789ab";

fn binding() -> Value {
    json!({"v":1,"purpose":"plain-agent-custody/v1",
        "operation_id":"op_0123456789abcdef0123456789abcdef",
        "root_flow_id":"record_root","birth_flow_id":"record_root",
        "physical_node_id":"record_root:agent","attempt":1,"controller_epoch":7,
        "descriptor_hash":"a".repeat(64),"definition_hash":"b".repeat(64)})
}
fn windows_origin() -> Value {
    json!({"nonce":NONCE,"parent_pid":71,"parent_creation":"windows:901",
        "credential":{"platform":"windows","volume":11,"index":12}})
}
fn linux_origin() -> Value {
    json!({"nonce":NONCE,"parent_pid":71,
        "parent_creation":format!("linux:{NONCE}:901"),
        "credential":{"platform":"linux","device":11,"inode":12,"changed_ns":13},
        "linux":{"root":{"path":"/sys/fs/cgroup/record_public",
          "identity":{"boot":NONCE,"mount":21,"device":22,"inode":23}},
          "group":{"boot":NONCE,"mount":21,"device":22,"inode":24},
          "uid":501,"credential_path":"/synthetic/credential"}})
}
fn mac_origin() -> Value {
    let vector: Value =
        serde_json::from_str(include_str!("fixtures/macos_profile_v1.json")).unwrap();
    let request = vector["request_metadata"].clone();
    let nonce = request["nonce"].as_str().unwrap();
    let request_hash = vector["request_sha256"].clone();
    json!({"nonce":nonce,"parent_pid":71,
        "parent_creation":format!("macos:{NONCE}:71:901"),
        "credential":{"platform":"macos","device":11,"inode":12},
        "macos":{"mode":"production","boot":NONCE,
          "controller":{"boot":NONCE,"pid":71,"uniqueid":901,"version":1,
             "audit":[501,501,501,501,501,71,0,1]},
          "directory":{"path":"/synthetic/mac-record","device":11,"inode":14},
          "credential":{"device":11,"inode":12},"witness":{"device":11,"inode":13},
          "request":request,"request_sha256":request_hash}})
}
fn legacy_record(origin: Value) -> Value {
    json!({"nonce":origin["nonce"],"birth_node_id":"record_root:agent",
       "birth_attempt":1,"request_hash":"c".repeat(64),"origin":origin,
       "ready":null,"authorized":false})
}
fn marked(origin: Value) -> Value {
    let mut value = legacy_record(origin);
    value["purpose"] = binding();
    value["origin"]["purpose"] = binding();
    value
}

// Frozen pre-B2a field layout, authored independently of the new TryFrom DTO.
#[derive(Serialize)]
struct OldOrigin {
    nonce: String,
    parent_pid: u32,
    parent_creation: String,
    credential: Credential,
    #[serde(skip_serializing_if = "Option::is_none")]
    linux: Option<agent_process::LinuxOrigin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    macos: Option<Box<agent_process::macos_model::MacOrigin>>,
}
#[derive(Serialize)]
struct OldRecord {
    nonce: String,
    birth_node_id: String,
    birth_attempt: u32,
    request_hash: String,
    origin: OldOrigin,
    ready: Option<Ready>,
    authorized: bool,
    #[serde(skip_serializing_if = "old_false")]
    revoked: bool,
    #[serde(skip_serializing_if = "old_false")]
    closed: bool,
}
fn old_false(value: &bool) -> bool {
    !*value
}
fn old_bytes(value: &Value) -> Vec<u8> {
    let origin = &value["origin"];
    serde_json::to_vec(&OldRecord {
        nonce: value["nonce"].as_str().unwrap().into(),
        birth_node_id: "record_root:agent".into(),
        birth_attempt: 1,
        request_hash: "c".repeat(64),
        origin: OldOrigin {
            nonce: origin["nonce"].as_str().unwrap().into(),
            parent_pid: 71,
            parent_creation: origin["parent_creation"].as_str().unwrap().into(),
            credential: serde_json::from_value(origin["credential"].clone()).unwrap(),
            linux: origin
                .get("linux")
                .map(|v| serde_json::from_value(v.clone()).unwrap()),
            macos: origin
                .get("macos")
                .map(|v| serde_json::from_value(v.clone()).unwrap()),
        },
        ready: value
            .get("ready")
            .filter(|v| !v.is_null())
            .map(|v| serde_json::from_value(v.clone()).unwrap()),
        authorized: value["authorized"].as_bool().unwrap(),
        revoked: value
            .get("revoked")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        closed: value
            .get("closed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
    .unwrap()
}
fn golden(origin: Value, expected_protocol: &str) {
    let pending = legacy_record(origin);
    for flags in [(false, false, false), (true, true, true)] {
        let mut value = pending.clone();
        value["authorized"] = json!(flags.0);
        if flags.0 {
            let origin = &value["origin"];
            let container = if let Some(linux) = origin.get("linux") {
                json!({"platform":"linux_cgroup","root":linux["root"],"group":linux["group"],"name":"case-public"})
            } else if let Some(mac) = origin.get("macos") {
                json!({"platform":"macos_hvf","profile_sha256":mac["request"]["profile_sha256"],
                    "witness":mac["controller"],"credential":mac["credential"]})
            } else {
                json!({"platform":"windows_job","name":format!("Global\\acpflow-agent-{NONCE}")})
            };
            value["ready"] = json!({"protocol":expected_protocol,"nonce":value["nonce"],
                "pid":72,"creation":origin["parent_creation"],"container":container,"credential":origin["credential"]});
        }
        if flags.1 {
            value["revoked"] = json!(true);
        }
        if flags.2 {
            value["closed"] = json!(true);
        }
        let original = old_bytes(&value);
        let decoded: LaunchRecord = serde_json::from_slice(&original).unwrap();
        assert!(decoded.purpose.is_none() && decoded.origin.purpose.is_none());
        assert_eq!(decoded.origin.protocol(), expected_protocol);
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), original);
        assert_eq!(
            crate::event::canonical_encode(&decoded).unwrap(),
            crate::event::canonical_encode(&value).unwrap()
        );
        let change = Change::Start {
            record: Box::new(decoded),
        };
        let event = change
            .new_event("record_root", "record_root:agent")
            .unwrap();
        assert_eq!(
            event.event_id,
            format!(
                "agent:{}:AgentLaunchStarted",
                value["nonce"].as_str().unwrap()
            )
        );
        assert_eq!(
            event.payload,
            json!({"agent_control":{"action":"start","record":value}})
        );
    }
}

#[test]
fn independent_b2a_windows_legacy_bytes() {
    golden(windows_origin(), agent_process::PROTOCOL);
}
#[test]
fn independent_b2a_linux_legacy_bytes() {
    golden(linux_origin(), agent_process::LINUX_PROTOCOL);
}
#[test]
fn independent_b2a_mac_legacy_bytes() {
    golden(mac_origin(), agent_process::macos_model::EXECUTOR);
}

#[test]
fn independent_b2a_null_unknown_duplicate_presence_refused() {
    for base in [legacy_record(windows_origin()), marked(windows_origin())] {
        for location in ["record", "origin", "binding"] {
            let mut value = base.clone();
            match location {
                "record" => value["purpose"] = Value::Null,
                "origin" => value["origin"]["purpose"] = Value::Null,
                _ => {
                    value["purpose"] = binding();
                    value["purpose"]["unexpected"] = json!(1);
                }
            }
            assert!(
                serde_json::from_value::<LaunchRecord>(value).is_err(),
                "{location}"
            );
        }
        for location in ["record", "origin"] {
            let mut value = base.clone();
            if location == "record" {
                value["unexpected"] = json!(1);
            } else {
                value["origin"]["unexpected"] = json!(1);
            }
            assert!(serde_json::from_value::<LaunchRecord>(value).is_err());
        }
    }
    let raw = serde_json::to_string(&marked(windows_origin())).unwrap();
    for needle in ["\"purpose\":{", "\"attempt\":1", "\"nonce\":"] {
        let replacement = match needle {
            "\"purpose\":{" => format!("\"purpose\":{},\"purpose\":{{", binding()),
            "\"attempt\":1" => "\"attempt\":1,\"attempt\":1".into(),
            _ => format!("\"nonce\":\"{NONCE}\",\"nonce\":"),
        };
        let duplicate = raw.replacen(needle, &replacement, 1);
        assert_ne!(duplicate, raw);
        assert!(serde_json::from_str::<LaunchRecord>(&duplicate).is_err());
    }
}

#[test]
fn independent_b2a_new_purpose_only_matching_pending_shape() {
    for origin in [windows_origin(), linux_origin()] {
        let value = marked(origin);
        let parsed: LaunchRecord = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(parsed.purpose, parsed.origin.purpose);
        for location in ["record", "origin"] {
            let mut bad = value.clone();
            if location == "record" {
                bad.as_object_mut().unwrap().remove("purpose");
            } else {
                bad["origin"].as_object_mut().unwrap().remove("purpose");
            }
            assert!(serde_json::from_value::<LaunchRecord>(bad).is_err());
        }
        for field in ["birth_node_id", "birth_attempt", "nonce"] {
            let mut bad = value.clone();
            bad[field] = match field {
                "birth_attempt" => json!(2),
                "nonce" => json!("ffffffff-ffff-ffff-ffff-ffffffffffff"),
                _ => json!("record_root:other"),
            };
            assert!(serde_json::from_value::<LaunchRecord>(bad).is_err());
        }
        let mut mismatch = value.clone();
        mismatch["purpose"]["controller_epoch"] = json!(8);
        assert!(serde_json::from_value::<LaunchRecord>(mismatch).is_err());
        for flag in ["authorized", "revoked"] {
            let mut bad = value.clone();
            bad[flag] = json!(true);
            assert!(
                serde_json::from_value::<LaunchRecord>(bad).is_err(),
                "new purpose flag {flag}"
            );
        }
        // C3 adds Windows proven-empty Pending Close. A parsed historical
        // record is syntax only, never a native CleanupReceipt.
        let mut closed = value.clone();
        closed["closed"] = json!(true);
        if value["origin"].get("linux").is_some() {
            assert!(serde_json::from_value::<LaunchRecord>(closed).is_err());
        } else {
            let parsed: LaunchRecord = serde_json::from_value(closed).unwrap();
            assert!(parsed.closed && parsed.ready.is_none());
        }
        let mut bad = value.clone();
        bad["ready"] = serde_json::to_value(old_ready()).unwrap();
        assert!(serde_json::from_value::<LaunchRecord>(bad).is_err());
    }
    assert!(serde_json::from_value::<LaunchRecord>(marked(mac_origin())).is_err());
}
fn old_ready() -> Ready {
    Ready {
        protocol: agent_process::PROTOCOL.into(),
        nonce: NONCE.into(),
        pid: 72,
        creation: "windows:902".into(),
        container: Container::WindowsJob {
            name: format!("Global\\acpflow-agent-{NONCE}"),
        },
        credential: Credential::Windows {
            volume: 11,
            index: 12,
        },
    }
}

#[test]
fn independent_b2a_parsed_metadata_cannot_enter_legacy_authority() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::open(&root.path().join("ordinary.sqlite3")).unwrap();
    let path = root.path().join("flow.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&json!({
            "acpflow_version":"1","flow":{"id":"record_definition","contract_version":"1"},
            "runtimes":{},"nodes":[{"type":"approval","id":"agent",
              "input":{"template":"public review"},"approve_edge":"yes","reject_edge":"no"}],
            "edges":[{"id":"entry","from":"start","to":"agent"},
              {"id":"yes","from":"agent","to":"end"},{"id":"no","from":"agent","to":"end"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let definition = crate::definition::LoadedDefinition::load(&path).unwrap();
    store
        .create_flow("record_root", &definition, &json!({}), root.path())
        .unwrap();
    let before = serde_json::to_vec(&store.events(Some("record_root")).unwrap()).unwrap();
    for origin in [windows_origin(), linux_origin()] {
        let parsed: LaunchRecord = serde_json::from_value(marked(origin)).unwrap();
        assert!(!agent_process::known_protocol(parsed.origin.protocol()));
        assert!(parsed.origin.validate().is_err());
        assert!(
            spec(
                &store.connection,
                "record_root",
                "record_root:agent",
                &parsed.origin
            )
            .is_err()
        );
        let origin = LaunchOrigin(parsed.origin);
        assert!(
            store
                .start_agent_launch("record_root:agent", &origin)
                .is_err()
        );
        let event = Change::Start {
            record: Box::new(serde_json::from_value(marked(windows_origin())).unwrap()),
        }
        .new_event("record_root", "record_root:agent")
        .unwrap();
        let projected = Event {
            seq: 100,
            event_id: event.event_id.clone(),
            prev_hash: crate::event::GENESIS.into(),
            hash: crate::event::GENESIS.into(),
            content_hash: event.content_hash().unwrap(),
            ts: "2026-12-07T00:00:00Z".into(),
            flow_instance_id: event.flow_instance_id,
            node_instance_id: event.node_instance_id,
            kind: event.kind,
            payload: event.payload,
        };
        // Direct replay of a self-consistent hostile record, not persisted forged history.
        assert!(replay_verified(&store.connection, "record_root", &[projected]).is_err());
        let mut ready = old_ready();
        ready.protocol = origin.0.protocol().into();
        assert!(ready_shape(&ready).is_err());
        // Synthetic fields exercise refusal only; this is not native Accepted proof.
        let accepted = Accepted {
            ready,
            controller_pid: 71,
            controller_creation: "windows:901".into(),
        };
        assert!(store.own_agent_launch("record_root", &accepted).is_err());
        assert!(store.authorize_agent_launch("record_root", NONCE).is_err());
    }
    let after = serde_json::to_vec(&store.events(Some("record_root")).unwrap()).unwrap();
    assert_eq!(before, after);
}

#[test]
fn independent_b2a_legacy_ready_and_secret_wire_stay_separate() {
    let ready = old_ready();
    ready_shape(&ready).unwrap();
    let old = serde_json::to_vec(&ready).unwrap();
    let copied: Ready = serde_json::from_slice(&old).unwrap();
    assert_eq!(serde_json::to_vec(&copied).unwrap(), old);
    assert!(serde_json::from_value::<Ready>(json!({"plain_v1":ready})).is_err());
    for protocol in [
        plain_protocol::WINDOWS_PROTOCOL,
        plain_protocol::LINUX_PROTOCOL,
    ] {
        let auth = agent_process::Authorization {
            protocol: protocol.into(),
            nonce: NONCE.into(),
            runtime: crate::definition::Runtime {
                command: "public-peer".into(),
                args: vec![],
                idle_ttl: "5m".into(),
                secret_env_allowlist: vec!["PUBLIC_KEY".into()],
            },
            workspace: std::env::current_dir().unwrap(),
            references: BTreeMap::from([("PUBLIC_KEY".into(), NONCE.into())]),
            values: BTreeMap::from([("PUBLIC_KEY".into(), "synthetic-value".into())]),
        };
        assert!(auth.validate(NONCE).is_err());
        assert!(!agent_process::known_protocol(protocol));
    }
}
