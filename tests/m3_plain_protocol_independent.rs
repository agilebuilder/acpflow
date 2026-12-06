//! Contract-derived B1 codec checks; synthetic metadata is not native proof.
//! Fixed vectors: Python json.dumps(sort_keys=True,separators=(',',':')) + hashlib.
use acpflow::agent_process::{
    self, Authorization,
    plain_protocol::{MAX_FRAME_BYTES, PlainAuthorization, PlainOriginBinding, PlainReady},
};
use serde_json::{Value, json};
use std::io::Cursor;

const NONCE: &str = "12345678-9abc-4def-8123-456789abcdef";
const BOOT: &str = "abcdef01-2345-4678-89ab-cdef01234567";
const RH: &str = "22e8beb714fc3526c7fddf39500374901729c7defec657b2feecc12368e786c4";
fn protocol(win: bool) -> &'static str {
    if win {
        "agent-plain-v1/windows-job-v1"
    } else {
        "agent-plain-v1/linux-cgroup-v1"
    }
}
fn request_hash(win: bool) -> &'static str {
    if win {
        "228e2a0be0c822bd62550cb489310e835fb603fc5f033467f62e35e0fb63256c"
    } else {
        "25859c7dbd03d72d882a17cab4c119092c03aff1286ddbd3bdfa9e97fa5baa81"
    }
}
fn origin(win: bool) -> Value {
    json!({"v":1,"purpose":"plain-agent-custody/v1","operation_id":"op_0123456789abcdef0123456789abcdef",
        "root_flow_id":"independent_root","birth_flow_id":"independent_birth","physical_node_id":"independent_birth:worker",
        "attempt":7,"controller_epoch":11,"descriptor_hash":if win {"1032215ca1aa2bcab910f640023344b898d0d7f7e8c206f63c895cb67fbc5726"} else {"864f0fab73e11ef5ea1fe1f79f276147018064aa75d3fbcec18adde94c78df14"},"definition_hash":"3".repeat(64)})
}
fn authorization(win: bool) -> Value {
    let runtime = json!({"command":"independent-b1","args":["one","two"],"idle_ttl":"23s"});
    let mut deployment = json!({"backend":if win {"windows-job-v1"} else {"linux-cgroup-v1"},
        "launcher":{"path":if win {"C:/synthetic/b1helper.exe"} else {"/synthetic/b1helper"},"sha256":"1".repeat(64),"bytes":23}});
    if !win {
        deployment["cgroup_root"] = json!("/sys/fs/cgroup/independent_b1");
    }
    json!({"v":1,"protocol":protocol(win),"nonce":NONCE,"origin":origin(win),
        "descriptor":{"executor":protocol(win),"runtime_sha256":RH,"deployment_sha256":if win {"5b934aa03000888ad9fddb83f07e8281c873a1a94df3b0b8fcf1ba318637c7ef"} else {"222685cd0f7858c70c01b31544d7ee411e59c11ef12acee972837c40da9c1d5b"},"environment":"inherit-host-parent-v1","workspace":"host-unchanged-v1","scope_sha256":"2".repeat(64)},
        "deployment":deployment,"original_runtime":runtime,"execution_runtime":runtime,
        "execution_workspace":if win {"C:/synthetic/workspace"} else {"/synthetic/workspace"},"request_hash":request_hash(win)})
}
fn ready(win: bool) -> Value {
    let container = if win {
        json!({"platform":"windows_job","name":format!("Global\\acpflow-agent-{NONCE}")})
    } else {
        json!({"platform":"linux_cgroup","root":{"path":"/sys/fs/cgroup/independent_b1","identity":{"boot":BOOT,"mount":17,"device":19,"inode":23}},
            "group":{"boot":BOOT,"mount":17,"device":19,"inode":29},"name":"case-123456789abc4def8123456789abcdef"})
    };
    let credential = if win {
        json!({"platform":"windows","volume":41,"index":43})
    } else {
        json!({"platform":"linux","device":31,"inode":37,"changed_ns":41})
    };
    json!({"v":1,"protocol":protocol(win),"nonce":NONCE,"purpose":origin(win),"native":{"protocol":protocol(win),"nonce":NONCE,"pid":37,
        "creation":if win {"windows:12345678".into()} else {format!("linux:{BOOT}:98765")},"container":container,"credential":credential}})
}
fn auth(value: &Value) -> acpflow::Result<PlainAuthorization> {
    PlainAuthorization::parse(&serde_json::to_vec(value).unwrap())
}
fn read(value: &Value) -> acpflow::Result<PlainReady> {
    PlainReady::parse(&serde_json::to_vec(value).unwrap())
}
fn reordered(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .rev()
                .map(|(k, v)| (k.clone(), reordered(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(reordered).collect()),
        other => other.clone(),
    }
}

#[test]
fn independent_b1_windows_linux_request_and_close_golden_vectors() {
    for win in [true, false] {
        let value = authorization(win);
        let parsed = auth(&value).unwrap();
        assert_eq!(parsed.fingerprint().unwrap(), request_hash(win));
        assert_eq!(
            auth(&reordered(&value)).unwrap().fingerprint().unwrap(),
            request_hash(win)
        );
        let ready = read(&ready(win)).unwrap();
        assert_eq!(
            ready.close_hash().unwrap(),
            if win {
                "771727e45764c614631e5d3d44add210f83cabdeaba013c768f9678b9a11233f"
            } else {
                "8cf30a88fe4d76833f114b39d636feec80f9de523ba8297e7293f0bfaa542938"
            }
        );
        assert_eq!(
            read(&reordered(&serde_json::to_value(&ready).unwrap()))
                .unwrap()
                .close_hash()
                .unwrap(),
            ready.close_hash().unwrap()
        );
        let mut frame = Vec::new();
        parsed.write_frame(&mut frame).unwrap();
        assert_eq!(
            u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize,
            frame.len() - 4
        );
        assert_eq!(
            PlainAuthorization::read_frame(&mut Cursor::new(frame))
                .unwrap()
                .request_hash,
            request_hash(win)
        );
        let mut frame = Vec::new();
        ready.write_frame(&mut frame).unwrap();
        assert_eq!(
            u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize,
            frame.len() - 4
        );
        assert_eq!(
            PlainReady::read_frame(&mut Cursor::new(frame)).unwrap(),
            ready
        );
    }
}

#[test]
fn independent_b1_binding_namespaces_and_epoch_digest_sensitivity() {
    for win in [true, false] {
        let mut value = authorization(win);
        value["origin"]["controller_epoch"] = json!(12);
        assert!(auth(&value).is_err()); // stale hash cannot replay across epochs.
        let typed: PlainAuthorization = serde_json::from_value(value.clone()).unwrap();
        let foreign_hash = if win {
            "8840f33d04a14bd4dcf345aa72fc7027adac81a700cafd98e4c1f8af9ce518d6"
        } else {
            "a794a81e101ffc55bd22cd310fc1db10d3947205e05eaa87146b1808cb7f628e"
        };
        assert_eq!(typed.fingerprint().unwrap(), foreign_hash);
        value["request_hash"] = json!(foreign_hash);
        assert!(auth(&value).is_ok()); // integrity, not owner authority.
    }
    for physical in [
        "independent_birth:worker",
        "independent_birth:@loop/repeat/3/worker",
    ] {
        let mut value = origin(false);
        value["physical_node_id"] = json!(physical);
        assert!(PlainOriginBinding::parse(&serde_json::to_vec(&value).unwrap()).is_ok());
    }
    for physical in [
        "other:worker",
        "independent_birth:",
        "independent_birth:@loop/repeat/0/worker",
        "independent_birth:@loop/repeat/03/worker",
    ] {
        let mut value = origin(false);
        value["physical_node_id"] = json!(physical);
        assert!(PlainOriginBinding::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}

#[test]
fn independent_b1_closed_objects_require_each_field_and_refuse_extra_secret_fields() {
    for win in [true, false] {
        for valid in [authorization(win), ready(win)] {
            let pointers = if valid.get("origin").is_some() {
                vec![
                    "",
                    "/origin",
                    "/descriptor",
                    "/deployment",
                    "/deployment/launcher",
                    "/original_runtime",
                    "/execution_runtime",
                ]
            } else {
                vec![
                    "",
                    "/purpose",
                    "/native",
                    "/native/container",
                    "/native/credential",
                ]
            };
            for pointer in pointers {
                let keys = valid
                    .pointer(pointer)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>();
                for key in keys {
                    let mut missing = valid.clone();
                    missing
                        .pointer_mut(pointer)
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove(&key);
                    let mut null = valid.clone();
                    null.pointer_mut(pointer).unwrap()[&key] = Value::Null;
                    for bad in [missing, null] {
                        if valid.get("origin").is_some() {
                            assert!(auth(&bad).is_err(), "auth {pointer}/{key}");
                        } else {
                            assert!(read(&bad).is_err(), "ready {pointer}/{key}");
                        }
                    }
                }
                for key in ["unexpected", "vault_uuid", "values", "references"] {
                    let mut bad = valid.clone();
                    bad.pointer_mut(pointer).unwrap()[key] = json!({});
                    if valid.get("origin").is_some() {
                        assert!(auth(&bad).is_err());
                    } else {
                        assert!(read(&bad).is_err());
                    }
                }
            }
        }
    }
}

#[test]
fn independent_b1_identity_and_platform_confusion_refuse() {
    for win in [true, false] {
        for (pointer, change) in [
            ("/origin/purpose", json!("agent-launch-v1")),
            ("/origin/operation_id", json!("op_not_hex")),
            ("/origin/root_flow_id", json!("bad/root")),
            ("/origin/attempt", json!(0)),
            ("/origin/attempt", json!(4294967296u64)),
            ("/origin/controller_epoch", json!(0)),
            ("/origin/descriptor_hash", json!("4".repeat(64))),
            ("/descriptor/runtime_sha256", json!("0".repeat(64))),
            ("/descriptor/environment", json!("clear")),
            ("/deployment/launcher/sha256", json!("f".repeat(64))),
            ("/deployment/launcher/bytes", json!(0)),
            ("/original_runtime/command", json!("nul\0command")),
            ("/original_runtime/args", json!(["two", "one"])),
            ("/execution_runtime/args", json!(["two", "one"])),
            ("/execution_workspace", json!("relative")),
            ("/protocol", json!(protocol(!win))),
            ("/protocol", json!("agent-launch-v1")),
            ("/nonce", json!("not-a-nonce")),
        ] {
            let mut bad = authorization(win);
            *bad.pointer_mut(pointer).unwrap() = change;
            assert!(auth(&bad).is_err(), "{pointer}");
        }
        for (pointer, change) in [
            ("/protocol", json!("agent-launch-v1")),
            ("/native/protocol", json!(protocol(!win))),
            ("/native/nonce", json!(BOOT)),
            ("/native/pid", json!(0)),
            ("/native/creation", json!("windows:0")),
            (
                "/native/container",
                ready(!win)["native"]["container"].clone(),
            ),
            (
                "/native/credential",
                ready(!win)["native"]["credential"].clone(),
            ),
            ("/purpose/purpose", json!("secret")),
            ("/purpose/attempt", json!(0)),
            ("/purpose/controller_epoch", json!(0)),
        ] {
            let mut bad = ready(win);
            *bad.pointer_mut(pointer).unwrap() = change;
            assert!(read(&bad).is_err(), "ready {pointer}");
        }
    }
    for path in [
        "relative",
        "/sys/../cgroup",
        "/sys/./cgroup",
        "/sys//cgroup",
    ] {
        let mut bad = ready(false);
        bad["native"]["container"]["root"]["path"] = json!(path);
        assert!(read(&bad).is_err());
    }
    for (pointer, value) in [
        ("/native/container/group/boot", json!(NONCE)),
        ("/native/container/group/inode", json!(0)),
        ("/native/credential/changed_ns", json!(0)),
    ] {
        let mut bad = ready(false);
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(read(&bad).is_err());
    }
}

#[test]
fn independent_b1_raw_nested_limits_duplicates_numbers_and_utf8_refuse() {
    for win in [true, false] {
        let raw = serde_json::to_string(&authorization(win)).unwrap();
        for field in [
            "origin",
            "descriptor",
            "deployment",
            "original_runtime",
            "execution_runtime",
        ] {
            let needle = format!("\"{field}\":{{");
            let replacement = format!("{needle}{}", " ".repeat(1024 * 1024));
            assert!(raw.contains(&needle));
            let bad = raw.replacen(&needle, &replacement, 1);
            assert!(
                PlainAuthorization::parse(bad.as_bytes()).is_err(),
                "raw size {field}"
            );
        }
        for (needle, replacement) in [
            ("\"v\":1", "\"v\":1,\"v\":1"),
            ("\"attempt\":7", "\"attempt\":7.0"),
            ("\"bytes\":23", "\"bytes\":23e0"),
            (
                "\"controller_epoch\":11",
                "\"controller_epoch\":18446744073709551616",
            ),
        ] {
            assert!(raw.contains(needle));
            assert!(
                PlainAuthorization::parse(raw.replacen(needle, replacement, 1).as_bytes()).is_err()
            );
        }
        let raw = serde_json::to_string(&ready(win)).unwrap();
        for field in ["purpose", "native"] {
            let needle = format!("\"{field}\":{{");
            let replacement = format!("{needle}{}", " ".repeat(1024 * 1024));
            assert!(raw.contains(&needle));
            assert!(PlainReady::parse(raw.replacen(&needle, &replacement, 1).as_bytes()).is_err());
        }
        assert!(
            PlainReady::parse(
                raw.replacen("\"pid\":37", "\"pid\":37,\"pid\":37", 1)
                    .as_bytes()
            )
            .is_err()
        );
    }
    for bad in [b"null".as_slice(), b"{}", b"\xff", b"{\"v\":1} trailing"] {
        assert!(PlainAuthorization::parse(bad).is_err());
        assert!(PlainReady::parse(bad).is_err());
    }
}

#[test]
fn independent_b1_little_endian_frames_refuse_bad_lengths_before_body_reads() {
    for size in [0u32, MAX_FRAME_BYTES as u32 + 1, u32::MAX] {
        assert!(PlainAuthorization::read_frame(&mut Cursor::new(size.to_le_bytes())).is_err());
        assert!(PlainReady::read_frame(&mut Cursor::new(size.to_le_bytes())).is_err());
    }
    for bytes in [
        vec![],
        vec![1, 0, 0],
        vec![1, 0, 0, 0],
        vec![1, 0, 0, 0, 0xff],
        vec![0, 0, 0, 1],
    ] {
        assert!(PlainAuthorization::read_frame(&mut Cursor::new(bytes.clone())).is_err());
        assert!(PlainReady::read_frame(&mut Cursor::new(bytes)).is_err());
    }
    let mut typed: PlainAuthorization = serde_json::from_value(authorization(false)).unwrap();
    typed.original_runtime.command = "x".repeat(1024 * 1024 + 1);
    let mut sink = Vec::new();
    assert!(typed.write_frame(&mut sink).is_err());
    assert!(sink.is_empty());
}

#[test]
fn independent_b1_old_secret_encoding_and_nonempty_grant_refusal_stay_exact() {
    let workspace = if cfg!(windows) {
        "C:/synthetic/workspace"
    } else {
        "/synthetic/workspace"
    };
    let value = json!({"protocol":"agent-launch-v1","nonce":NONCE,"runtime":{"command":"legacy-demo","args":[],"idle_ttl":"5m","secret_env_allowlist":["TOKEN"]},
        "workspace":workspace,"references":{"TOKEN":NONCE},"values":{"TOKEN":"public-synthetic-value"}});
    let mut old: Authorization = serde_json::from_value(value).unwrap();
    assert!(old.validate(NONCE).is_ok());
    let expected = r#"{"protocol":"agent-launch-v1","nonce":"NONCE","runtime":{"command":"legacy-demo","args":[],"idle_ttl":"5m","secret_env_allowlist":["TOKEN"]},"workspace":"WORKSPACE","references":{"TOKEN":"NONCE"},"values":{"TOKEN":"public-synthetic-value"}}"#
        .replace("NONCE", NONCE).replace("WORKSPACE", workspace);
    assert_eq!(serde_json::to_string(&old).unwrap(), expected);
    for win in [true, false] {
        old.protocol = protocol(win).into();
        assert!(old.validate(NONCE).is_err());
        assert!(serde_json::from_value::<Authorization>(authorization(win)).is_err());
        assert!(PlainAuthorization::parse(expected.as_bytes()).is_err());
        assert!(serde_json::from_value::<agent_process::Ready>(ready(win)).is_err());
    }
    old.protocol = "agent-launch-v1".into();
    old.values.clear();
    old.references.clear();
    assert!(old.validate(NONCE).is_err());
}
