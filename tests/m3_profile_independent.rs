#![cfg(feature = "integration")]
//! Independently authored protected-profile checks; no model/network calls.
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::Integration,
        profile::{LaunchProfile, Registration},
        request::Request,
    },
    store::Store,
    vault::private_file::PrivateFile,
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

struct Fixture {
    _root: tempfile::TempDir,
    root: PathBuf,
    db: PathBuf,
    profile: PathBuf,
    workspace: PathBuf,
    definition: LoadedDefinition,
}
fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(temp.path()).unwrap();
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    let private = root.join("private");
    LaunchProfile::create_directory(&private).unwrap();
    let profile = private.join("launch.json");
    let db = root.join("profile.db");
    let missing = root.join("runtime-not-installed");
    let document = json!({"acpflow_version":"1","flow":{"id":"independent-bootstrap","contract_version":"1","input_schema":{"type":"object","required":["value"],"properties":{"value":{"type":"integer"}},"additionalProperties":false}},"runtimes":{"peer":{"command":missing}},"nodes":[{"id":"inspect","type":"agent","runtime":"peer","input":{"template":"fixed"},"output_contract":{"structured":"none"}}],"edges":[{"id":"entry","from":"start","to":"inspect"},{"id":"end","from":"inspect","to":"end"}]});
    let source = root.join("workflow.json");
    std::fs::write(&source, serde_json::to_vec(&document).unwrap()).unwrap();
    let definition = LoadedDefinition::load(&source).unwrap();
    Fixture {
        _root: temp,
        root,
        db,
        profile,
        workspace,
        definition,
    }
}
fn provision(f: &Fixture) {
    LaunchProfile::provision(
        &f.profile,
        &f.db,
        &[Registration {
            id: "owned-profile",
            definition: &f.definition,
            workspace: &f.workspace,
        }],
        None,
    )
    .unwrap();
}
fn raw(f: &Fixture) -> Value {
    serde_json::from_slice(&std::fs::read(&f.profile).unwrap()).unwrap()
}
fn replace(f: &Fixture, value: &Value) {
    let file = PrivateFile::new(&f.profile).unwrap();
    let lock = file.lock().unwrap();
    file.write(&serde_json::to_vec(value).unwrap(), true, &lock)
        .unwrap();
}
fn count(db: &Path, table: &str) -> i64 {
    Connection::open(db)
        .unwrap()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}
fn version(db: &Path) -> i32 {
    Connection::open(db)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap()
}
fn rejected_profile(f: &Fixture) {
    let result = LaunchProfile::open(&f.profile);
    assert!(result.is_err(), "untrusted profile unexpectedly accepted");
    if let Err(error) = result {
        let formatted = format!("{error:?}:{error}");
        assert!(!formatted.contains("untrusted-bootstrap-sentinel"));
        if let Some(token) = raw(f).get("token").and_then(Value::as_str)
            && token.len() == 64
        {
            assert!(!formatted.contains(token));
        }
    }
}

#[test]
fn independent_valid_profile_opens_read_only_then_mints_scoped_sessions() {
    let f = fixture();
    provision(&f);
    let original = std::fs::read(&f.profile).unwrap();
    let material = raw(&f);
    assert_eq!(version(&f.db), 10);
    assert_eq!(count(&f.db, "integration_sessions"), 0);
    let profile = LaunchProfile::open(&f.profile).unwrap();
    assert_eq!(count(&f.db, "integration_sessions"), 0);
    let token = material["token"].as_str().unwrap();
    assert_eq!(token.len(), 64);
    assert!(!format!("{profile:?}").contains(token));
    assert!(profile.worker().is_none());
    assert_eq!(profile.catalog().len(), 1);
    assert_eq!(profile.catalog()[0].workflow, "owned-profile");
    let (mut api, caller) = profile.connect().unwrap();
    assert_eq!(count(&f.db, "integration_sessions"), 1);
    let request=Request::parse(&serde_json::to_vec(&json!({"v":1,"action":"start","workflow":"owned-profile","revision":profile.catalog()[0].revision,"input":{"value":9},"idempotencyKey":"bootstrap-owned"})).unwrap()).unwrap();
    let receipt = api.start(&caller, &request).unwrap();
    assert!(receipt.controller.is_some());
    let events = Store::open_read_only(&f.db).unwrap().events(None).unwrap();
    assert!(!serde_json::to_string(&events).unwrap().contains(token));
    assert_eq!(std::fs::read(&f.profile).unwrap(), original);
}

#[test]
fn independent_profile_existing_or_invalid_registration_refuses_before_db_creation() {
    let f = fixture();
    let file = PrivateFile::new(&f.profile).unwrap();
    let lock = file.lock().unwrap();
    let retained = b"operator-owned-existing-file";
    file.write(retained, false, &lock).unwrap();
    drop(lock);
    assert!(
        LaunchProfile::provision(
            &f.profile,
            &f.db,
            &[Registration {
                id: "owned-profile",
                definition: &f.definition,
                workspace: &f.workspace
            }],
            None
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&f.profile).unwrap(), retained);
    assert!(!f.db.exists());
    let other = f.profile.with_file_name("other.json");
    assert!(LaunchProfile::provision(&other, &f.db, &[], None).is_err());
    assert!(
        LaunchProfile::provision(
            &other,
            &f.db,
            &[
                Registration {
                    id: "same",
                    definition: &f.definition,
                    workspace: &f.workspace
                },
                Registration {
                    id: "same",
                    definition: &f.definition,
                    workspace: &f.workspace
                },
            ],
            None
        )
        .is_err()
    );
    assert!(!f.db.exists());
    assert!(!other.exists());
}

#[test]
fn independent_strict_profile_shape_token_and_worker_validation() {
    let f = fixture();
    provision(&f);
    let original = raw(&f);
    for (field, value) in [
        ("version", json!(2)),
        ("token", json!("0".repeat(64))),
        ("token", json!("a".repeat(63))),
        ("token", json!("A".repeat(64))),
        ("worker", json!("relative-worker")),
        ("catalog", json!([])),
        ("expiresAt", json!(0)),
        ("unknown", json!("untrusted-bootstrap-sentinel")),
    ] {
        let mut changed = original.clone();
        changed[field] = value;
        replace(&f, &changed);
        rejected_profile(&f);
        assert_eq!(count(&f.db, "integration_sessions"), 0);
    }
    replace(&f, &original);
    assert!(LaunchProfile::open(&f.profile).is_ok());
}

#[test]
fn independent_wrong_database_never_creates_or_migrates_it() {
    let f = fixture();
    provision(&f);
    let original = raw(&f);
    let missing = f.root.join("missing.db");
    let mut value = original.clone();
    value["database"] = json!(missing);
    replace(&f, &value);
    rejected_profile(&f);
    assert!(!missing.exists());
    let legacy = f.root.join("legacy.db");
    drop(Store::open(&legacy).unwrap());
    assert_eq!(version(&legacy), 9);
    value["database"] = json!(legacy);
    replace(&f, &value);
    rejected_profile(&f);
    assert_eq!(version(&legacy), 9);
    let n: i64 = Connection::open(&legacy)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'integration_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(n, 0);
    replace(&f, &original);
    assert!(LaunchProfile::open(&f.profile).is_ok());
}

#[test]
fn independent_profile_rechecks_revocation_and_installation_on_connect() {
    for change in ["principal", "installation"] {
        let f = fixture();
        provision(&f);
        let profile = LaunchProfile::open(&f.profile).unwrap();
        let before = std::fs::read(&f.profile).unwrap();
        let connection = Connection::open(&f.db).unwrap();
        match change {
            "principal" => {
                connection
                    .execute("UPDATE integration_principals SET enabled=0", [])
                    .unwrap();
            }
            "installation" => {
                connection
                    .execute(
                        "UPDATE integration_installation SET installation_id=?1",
                        ["f".repeat(32)],
                    )
                    .unwrap();
            }
            _ => unreachable!(),
        }
        assert!(LaunchProfile::open(&f.profile).is_err());
        assert!(profile.connect().is_err());
        assert_eq!(count(&f.db, "integration_sessions"), 0);
        assert_eq!(std::fs::read(&f.profile).unwrap(), before);
    }
}

#[test]
fn independent_profile_scope_and_principal_cannot_be_substituted() {
    let f = fixture();
    provision(&f);
    let original = raw(&f);
    let mut api = Integration::open(&f.db).unwrap();
    let (principal, _token) = api.create_principal().unwrap();
    let mut changed = original.clone();
    changed["principal"] = json!(principal);
    replace(&f, &changed);
    rejected_profile(&f);
    changed = original.clone();
    changed["catalog"][0]["revision"] = json!("b".repeat(64));
    replace(&f, &changed);
    rejected_profile(&f);
    changed = original.clone();
    changed["installation"] = json!("c".repeat(32));
    replace(&f, &changed);
    rejected_profile(&f);
    assert_eq!(count(&f.db, "integration_sessions"), 0);
    replace(&f, &original);
    assert!(LaunchProfile::open(&f.profile).is_ok());
}

#[test]
fn independent_provisioning_scope_failure_retains_only_disabled_authority() {
    let f = fixture();
    let _api = Integration::setup(Store::open(&f.db).unwrap()).unwrap();
    let connection = Connection::open(&f.db).unwrap();
    connection.execute_batch("CREATE TRIGGER fixture_scope_abort BEFORE INSERT ON integration_scopes BEGIN SELECT RAISE(ABORT,'independent scope failure'); END").unwrap();
    assert!(
        LaunchProfile::provision(
            &f.profile,
            &f.db,
            &[Registration {
                id: "owned-profile",
                definition: &f.definition,
                workspace: &f.workspace
            }],
            None
        )
        .is_err()
    );
    assert!(!f.profile.exists());
    let enabled: i64 = connection
        .query_row(
            "SELECT count(*) FROM integration_principals WHERE enabled=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(enabled, 0);
    assert_eq!(count(&f.db, "integration_operations"), 0);
    assert_eq!(count(&f.db, "flow_instances"), 0);
    connection
        .execute_batch("DROP TRIGGER fixture_scope_abort")
        .unwrap();
    provision(&f);
    assert!(LaunchProfile::open(&f.profile).is_ok());
}

#[test]
fn independent_activation_failure_leaves_profile_unusable_without_enabling_or_overwrite() {
    let f = fixture();
    let _api = Integration::setup(Store::open(&f.db).unwrap()).unwrap();
    let connection = Connection::open(&f.db).unwrap();
    connection.execute_batch("CREATE TRIGGER fixture_enable_abort BEFORE UPDATE OF enabled ON integration_principals WHEN NEW.enabled=1 BEGIN SELECT RAISE(ABORT,'independent enable failure'); END").unwrap();
    assert!(
        LaunchProfile::provision(
            &f.profile,
            &f.db,
            &[Registration {
                id: "owned-profile",
                definition: &f.definition,
                workspace: &f.workspace
            }],
            None
        )
        .is_err()
    );
    let enabled: i64 = connection
        .query_row(
            "SELECT count(*) FROM integration_principals WHERE enabled=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(enabled, 0);
    assert!(
        f.profile.is_file(),
        "activation fault was not reached after the profile became visible"
    );
    assert_eq!(
        count(&f.db, "integration_principals"),
        1,
        "fixture did not mint exactly one disabled credential"
    );
    let original = std::fs::read(&f.profile).unwrap();
    assert!(LaunchProfile::open(&f.profile).is_err());
    assert!(
        LaunchProfile::provision(
            &f.profile,
            &f.db,
            &[Registration {
                id: "owned-profile",
                definition: &f.definition,
                workspace: &f.workspace
            }],
            None
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&f.profile).unwrap(), original);
}

#[test]
fn independent_profile_aliases_and_repository_paths_are_rejected() {
    let f = fixture();
    provision(&f);
    let original = std::fs::read(&f.profile).unwrap();
    assert!(LaunchProfile::open(&f.profile).is_ok());
    let alias = f.profile.with_file_name("hardlink.json");
    std::fs::hard_link(&f.profile, &alias).unwrap();
    assert!(LaunchProfile::open(&alias).is_err());
    assert!(LaunchProfile::open(&f.profile).is_err());
    assert_eq!(std::fs::read(&f.profile).unwrap(), original);
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("profile-must-not-be-created.json");
    assert!(LaunchProfile::open(&repository).is_err());
    assert!(!repository.exists());
    let repo = fixture();
    provision(&repo);
    let retained = std::fs::read(&repo.profile).unwrap();
    assert!(LaunchProfile::open(&repo.profile).is_ok());
    std::fs::create_dir(repo.root.join(".git")).unwrap();
    assert!(LaunchProfile::open(&repo.profile).is_err());
    assert_eq!(std::fs::read(&repo.profile).unwrap(), retained);
}

#[cfg(unix)]
#[test]
fn independent_unix_symlink_and_permissive_profile_are_rejected_without_repair() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let f = fixture();
    provision(&f);
    let original = std::fs::read(&f.profile).unwrap();
    let link = f.profile.with_file_name("symlink.json");
    symlink(&f.profile, &link).unwrap();
    assert!(LaunchProfile::open(&link).is_err());
    std::fs::set_permissions(&f.profile, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(LaunchProfile::open(&f.profile).is_err());
    assert_eq!(
        std::fs::metadata(&f.profile).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(std::fs::read(&f.profile).unwrap(), original);
}

#[cfg(windows)]
#[test]
fn independent_windows_permissive_acl_is_refused_without_profile_repair() {
    let f = fixture();
    provision(&f);
    let original = std::fs::read(&f.profile).unwrap();
    let executable = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32")
        .join("icacls.exe");
    let result = std::process::Command::new(executable)
        .arg(&f.profile)
        .args(["/grant", "*S-1-1-0:(R)"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "could not establish explicitly permissive test ACL"
    );
    assert!(LaunchProfile::open(&f.profile).is_err());
    assert_eq!(std::fs::read(&f.profile).unwrap(), original);
}

#[test]
fn independent_oversized_profile_is_bounded_before_any_new_session() {
    let f = fixture();
    provision(&f);
    std::fs::write(&f.profile, vec![b'x'; 64 * 1024 + 1]).unwrap();
    assert!(LaunchProfile::open(&f.profile).is_err());
    assert_eq!(count(&f.db, "integration_sessions"), 0);
}

#[test]
fn independent_profile_setup_busy_is_refused_before_db_or_credential_creation() {
    let f = fixture();
    let file = PrivateFile::new(&f.profile).unwrap();
    let lock = file.lock().unwrap();
    let blocked = LaunchProfile::provision(
        &f.profile,
        &f.db,
        &[Registration {
            id: "owned-profile",
            definition: &f.definition,
            workspace: &f.workspace,
        }],
        None,
    );
    assert!(matches!(blocked, Err(acpflow::Error::Busy)));
    assert!(!f.db.exists());
    assert!(!f.profile.exists());
    drop(lock);
    provision(&f);
    assert!(LaunchProfile::open(&f.profile).is_ok());
}
