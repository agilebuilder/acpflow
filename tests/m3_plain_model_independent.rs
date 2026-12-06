//! Contract-derived, public API checks. No native resources or Runtime process.
//! Fixed vectors were calculated independently with Python json.dumps(sort_keys=True,
//! separators=(',', ':'), ensure_ascii=False) and hashlib.sha256(domain + b'\0' + JSON).
use acpflow::{
    agent_process::plain_model::*,
    definition::{Permission, Runtime, WorkdirPolicy},
    permission::ExecutionPolicy,
};
use serde_json::{Value, json};

const RUNTIME: &str = "4bb53128d25ee27c1d523ddc3c1736faf98bcb7dad5f9e1fbeecbe138c3c4203";
const LINUX: &str = "a92d114bc10a516fe4e03bdc5db8c97d01734686087b319424e579861fca9d9b";
const WINDOWS: &str = "56fd0ea1e58f3693c04b898d53d3ed5af597e269905ff26dfcec041f980ef342";

fn linux() -> Value {
    json!({"backend":"linux-cgroup-v1","launcher":{"path":"/synthetic/independent-launcher",
        "sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","bytes":1073741824u64},
        "cgroup_root":"/sys/fs/cgroup/independent"})
}
fn windows() -> Value {
    json!({"backend":"windows-job-v1","launcher":{"path":"C:/Synthetic/independent-launcher.exe",
        "sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","bytes":1}})
}
fn node() -> Value {
    json!({"executor":"agent-plain-v1/linux-cgroup-v1","runtime_sha256":RUNTIME,"deployment_sha256":LINUX,
        "environment":"inherit-host-parent-v1","workspace":"host-unchanged-v1","scope_sha256":"1".repeat(64)})
}
fn descriptor() -> Value {
    json!({"v":1,"nodes":{"reviewer_7":node()},"deployments":{LINUX:linux()}})
}
fn parse(v: &Value) -> acpflow::Result<Descriptor> {
    Descriptor::parse(&serde_json::to_vec(v).unwrap())
}
fn profile(v: Value) -> Deployment {
    serde_json::from_value(v).unwrap()
}

#[test]
fn independently_fixed_digest_vectors() {
    let runtime: Runtime = serde_json::from_value(json!({"command":"independent-demo",
        "args":["\u{03b2}","--mode","one"],"idle_ttl":"17s","secret_env_allowlist":["ALPHA","ZETA"]})).unwrap();
    assert_eq!(runtime_fingerprint(&runtime).unwrap(), RUNTIME);
    let mut reversed = runtime.clone();
    reversed.args.reverse();
    assert_eq!(
        runtime_fingerprint(&reversed).unwrap(),
        "bef52bf4800408e47bb0291230341be97278b89d9567eb2150bac8b7ec750c59"
    );
    reversed = runtime.clone();
    reversed.secret_env_allowlist.reverse();
    assert_ne!(runtime_fingerprint(&reversed).unwrap(), RUNTIME);
    assert_eq!(profile(linux()).fingerprint().unwrap(), LINUX);
    assert_eq!(profile(windows()).fingerprint().unwrap(), WINDOWS);
    let parsed = parse(&descriptor()).unwrap();
    assert_eq!(
        parsed.nodes["reviewer_7"].fingerprint().unwrap(),
        "661a4abd0a4a725e7d4870fbc6a8378e2d70318932a5aa914e14a6ef8569c0a0"
    );
    assert_eq!(
        definition_fingerprint("{\n \"revision\":7,\"label\":\"\u{03b2}\"\n}").unwrap(),
        "c0eca0adbcff06e1f5376e20bd3c41e2373e9b774ee6da82fcef764b56bad34e"
    );
    assert_eq!(
        definition_fingerprint("{\"revision\":7,\"label\":\"\u{03b2}\"}").unwrap(),
        "115073ffe7e47c9f8654ab9fcb7339ea650a7520a3e8d45f6364ae9aa6f8a188"
    );
}

#[test]
fn scope_complete_policy_and_explicit_absent_policy_vectors() {
    let workdir: WorkdirPolicy =
        serde_json::from_value(json!({"base":"flow_workspace","deny":["private/**","cache/**"]}))
            .unwrap();
    let permission = Permission::RequireApproval;
    let policy: Option<ExecutionPolicy> = Some(
        serde_json::from_value(json!({"permission_policy":"human","simulated_host":"pending"}))
            .unwrap(),
    );
    let absent = None;
    let path = if cfg!(windows) {
        "C:/Synthetic/workspace"
    } else {
        "/synthetic/workspace"
    };
    let mut input = ScopeInput {
        executor: Executor::LinuxCgroup,
        runtime_sha256: RUNTIME,
        deployment_sha256: LINUX,
        environment: Environment::InheritHostParent,
        workspace: Workspace::HostUnchanged,
        workspace_path: path,
        workdir_policy: &workdir,
        permission: &permission,
        execution_policy: &policy,
    };
    let expected = if cfg!(windows) {
        "6613381da792cd9f6b620862e5bec8fd9e3c0d7b4675a109eef1af96aeac0280"
    } else {
        "c85b16844a03d07c6c963a996bb568a9fe4e3cef740204bcba7c5350a2dc1e9b"
    };
    assert_eq!(input.fingerprint().unwrap(), expected);
    input.execution_policy = &absent;
    assert_eq!(
        input.fingerprint().unwrap(),
        if cfg!(windows) {
            "fcb09a6af7fb6025fe15413572725c0048b678a44f5d0be51fb9fafc57e9b869"
        } else {
            "d998ecbb8a29c448d502ac709fc49cc254c7db44f296370ec7c73c70cc2ae9e9"
        }
    );
    input.workspace_path = "relative";
    assert!(input.fingerprint().is_err());
}

#[test]
fn calibration_normalizes_only_existing_typed_runtime_defaults() {
    for value in [
        json!({"command":"demo"}),
        json!({"command":"demo","args":[],"idle_ttl":"5m","secret_env_allowlist":[]}),
    ] {
        let runtime: Runtime = serde_json::from_value(value).unwrap();
        assert_eq!(
            runtime_fingerprint(&runtime).unwrap(),
            "4d799a99296a5cff53923c1379f5df51ac016d063f210e46c4964cbf94a15136"
        );
        assert_eq!(
            serde_json::to_value(runtime).unwrap(),
            json!({"command":"demo","args":[],"idle_ttl":"5m"})
        );
    }
    assert!(serde_json::from_value::<Runtime>(json!({"command":"demo","unknown":true})).is_err());
    assert!(
        serde_json::from_value::<Runtime>(json!({"command":"demo","secret_env_allowlist":null}))
            .is_err()
    );
}

fn reverse_objects(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .rev()
                .map(|(k, v)| (k.clone(), reverse_objects(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(reverse_objects).collect()),
        other => other.clone(),
    }
}
#[test]
fn object_order_never_changes_descriptor_or_deployment_hash() {
    let original = parse(&descriptor()).unwrap();
    let reordered = parse(&reverse_objects(&descriptor())).unwrap();
    assert_eq!(original, reordered);
    assert_eq!(
        original.nodes["reviewer_7"].fingerprint().unwrap(),
        reordered.nodes["reviewer_7"].fingerprint().unwrap()
    );
    assert_eq!(
        original.deployments[LINUX].fingerprint().unwrap(),
        reordered.deployments[LINUX].fingerprint().unwrap()
    );
}

#[test]
fn all_closed_fields_are_required_nonnull_and_unknown_fields_refuse() {
    for pointer in [
        "",
        "/nodes/reviewer_7",
        &format!("/deployments/{LINUX}"),
        &format!("/deployments/{LINUX}/launcher"),
    ] {
        let valid = descriptor();
        let keys: Vec<_> = valid
            .pointer(pointer)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for key in keys {
            let mut bad = valid.clone();
            bad.pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(&key);
            assert!(parse(&bad).is_err(), "missing {pointer}/{key}");
            let mut bad = valid.clone();
            bad.pointer_mut(pointer).unwrap()[&key] = Value::Null;
            assert!(parse(&bad).is_err(), "null {pointer}/{key}");
        }
        for key in ["unknown", "vault_uuid", "values", "purpose", "request_hash"] {
            let mut bad = valid.clone();
            bad.pointer_mut(pointer).unwrap()[key] = json!({});
            assert!(parse(&bad).is_err(), "unknown {pointer}/{key}");
        }
    }
}

#[test]
fn reject_duplicate_maps_float_spellings_overflow_size_and_invalid_utf8() {
    let valid = serde_json::to_string(&descriptor()).unwrap();
    for (needle, replacement) in [
        ("\"v\":1", "\"v\":1,\"v\":1"),
        ("\"v\":1", "\"v\":1.0"),
        ("\"v\":1", "\"v\":1e0"),
        ("\"v\":1", "\"v\":4294967296"),
        ("\"bytes\":1073741824", "\"bytes\":18446744073709551616"),
        ("\"bytes\":1073741824", "\"bytes\":1073741824.0"),
        (
            "\"backend\":\"linux-cgroup-v1\"",
            "\"backend\":\"linux-cgroup-v1\",\"backend\":\"linux-cgroup-v1\"",
        ),
    ] {
        assert!(valid.contains(needle));
        assert!(
            Descriptor::parse(valid.replacen(needle, replacement, 1).as_bytes()).is_err(),
            "{replacement}"
        );
    }
    let n = serde_json::to_string(&node()).unwrap();
    let p = serde_json::to_string(&linux()).unwrap();
    for template in [
        r#"{"v":1,"nodes":{"reviewer_7":NODE,"reviewer_7":NODE},"deployments":{"DIGEST":PROFILE}}"#,
        r#"{"v":1,"nodes":{"reviewer_7":NODE},"deployments":{"DIGEST":PROFILE,"DIGEST":PROFILE}}"#,
    ] {
        let raw = template
            .replace("NODE", &n)
            .replace("DIGEST", LINUX)
            .replace("PROFILE", &p);
        assert!(Descriptor::parse(raw.as_bytes()).is_err());
    }
    let mut exact = valid.as_bytes().to_vec();
    exact.resize(MAX_METADATA_BYTES, b' ');
    assert!(Descriptor::parse(&exact).is_ok());
    exact.push(b' ');
    assert!(Descriptor::parse(&exact).is_err());
    assert!(Descriptor::parse(&[0xff]).is_err());
    assert!(Descriptor::parse(b"null").is_err());
    assert!(Descriptor::parse(b"{}").is_err());
}

#[test]
fn references_markers_names_hashes_and_foreign_backends_refuse() {
    for (pointer, value) in [
        ("/v", json!(2)),
        ("/nodes", json!({})),
        ("/deployments", json!({})),
        (
            "/nodes/reviewer_7/executor",
            json!("agent-plain-v1/macos-hvf-v1"),
        ),
        (
            "/nodes/reviewer_7/executor",
            json!("agent-plain-v1/windows-job-v1"),
        ),
        ("/nodes/reviewer_7/environment", json!("inherit")),
        ("/nodes/reviewer_7/workspace", json!("guest")),
        ("/nodes/reviewer_7/runtime_sha256", json!("A".repeat(64))),
        ("/nodes/reviewer_7/scope_sha256", json!("f".repeat(63))),
        ("/nodes/reviewer_7/deployment_sha256", json!("2".repeat(64))),
    ] {
        let mut bad = descriptor();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(parse(&bad).is_err(), "{pointer}");
    }
    for name in ["", "bad.name", "x/y", &"a".repeat(129)] {
        let mut bad = descriptor();
        bad["nodes"] = json!({name:node()});
        assert!(parse(&bad).is_err());
    }
    let mut bad = descriptor();
    bad["deployments"] = json!({"0".repeat(64):linux()});
    assert!(parse(&bad).is_err());
}

#[test]
fn asset_bounds_platform_paths_and_local_refusal_without_files() {
    for bytes in [1, MAX_ASSET_BYTES] {
        let mut p = linux();
        p["launcher"]["bytes"] = json!(bytes);
        assert!(profile(p).validate_shape().is_ok());
    }
    for bytes in [0, MAX_ASSET_BYTES + 1] {
        let mut p = linux();
        p["launcher"]["bytes"] = json!(bytes);
        assert!(profile(p).validate_shape().is_err());
    }
    for path in ["relative", "C:/foreign", "/bad\0path"] {
        let mut p = linux();
        p["launcher"]["path"] = json!(path);
        assert!(profile(p).validate_shape().is_err());
    }
    for path in ["relative", "C:relative", "/posix", "C:/bad\0path"] {
        let mut p = windows();
        p["launcher"]["path"] = json!(path);
        assert!(profile(p).validate_shape().is_err());
    }
    for path in [
        "C:/Synthetic/independent-launcher.exe",
        r"C:\Synthetic\independent-launcher.exe",
        r"\\server\share\launcher.exe",
    ] {
        let mut p = windows();
        p["launcher"]["path"] = json!(path);
        assert!(profile(p).validate_shape().is_ok(), "{path}");
    }
    assert_eq!(
        profile(linux()).validate_local().is_ok(),
        cfg!(target_os = "linux")
    );
    assert_eq!(profile(windows()).validate_local().is_ok(), cfg!(windows));
}
