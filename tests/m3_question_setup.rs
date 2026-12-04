#![cfg(feature = "integration")]
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        profile::{LaunchProfile, Registration},
        question::QuestionPolicy,
    },
};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Command, Output},
};
fn definition(path: &Path) {
    std::fs::write(path,serde_json::to_vec(&json!({"acpflow_version":"1","flow":{"id":"setup","contract_version":"1"},"runtimes":{"r":{"command":"unused"}},"nodes":[{"id":"work","type":"agent","runtime":"r","input":{"template":"hello"},"output_contract":{"structured":"none"}}],"edges":[{"id":"s","from":"start","to":"work"},{"id":"e","from":"work","to":"end"}]})).unwrap()).unwrap();
}
fn policy() -> Value {
    json!({"v":1,"nodes":{"work":{"choose":{"non_secret":true,"schema":{"type":"object","properties":{"format":{"type":"string","enum":["brief","full"]}}}}}}})
}
fn run(root: &Path, extra: &[&str]) -> Output {
    let mut args: Vec<OsString> = vec![
        "init".into(),
        "--profile".into(),
        root.join("owner/profile.json").into_os_string(),
        "--db".into(),
        root.join("state.db").into_os_string(),
        "--definition".into(),
        root.join("flow.json").into_os_string(),
        "--workspace".into(),
        root.into(),
        "--workflow".into(),
        "setup".into(),
    ];
    args.extend(extra.iter().map(OsString::from));
    Command::new(env!("CARGO_BIN_EXE_acpflow-acp"))
        .args(args)
        .output()
        .unwrap()
}
fn root() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let path = dunce::canonicalize(temp.path()).unwrap();
    LaunchProfile::create_directory(&path.join("owner")).unwrap();
    definition(&path.join("flow.json"));
    (temp, path)
}
#[test]
fn real_cli_interactive_setup_freezes_policy_and_emits_catalog_only() {
    let (_tmp, root) = root();
    let file = root.join("questions.json");
    std::fs::write(&file, serde_json::to_vec(&policy()).unwrap()).unwrap();
    let out = run(
        &root,
        &[
            "--interaction",
            "general_input",
            "--questions",
            file.to_str().unwrap(),
        ],
    );
    assert!(out.status.success());
    assert!(out.stderr.is_empty());
    let public: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(public.as_array().unwrap().len(), 1);
    assert_eq!(public[0]["workflow"], "setup");
    assert_eq!(public[0].as_object().unwrap().len(), 2);
    let db = rusqlite::Connection::open(root.join("state.db")).unwrap();
    assert_eq!(
        db.query_row::<i32, _, _>("PRAGMA user_version", [], |r| r.get(0))
            .unwrap(),
        11
    );
    let raw: String = db
        .query_row("SELECT bundle FROM integration_catalog", [], |r| r.get(0))
        .unwrap();
    let bundle: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(bundle["profile"], "interactive_v1");
    assert_eq!(bundle["questions"], policy());
    let owner: Value =
        serde_json::from_slice(&std::fs::read(root.join("owner/profile.json")).unwrap()).unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout).contains(owner["token"].as_str().unwrap()));
    std::fs::write(&file, b"edited source file").unwrap();
    assert_eq!(
        db.query_row::<String, _, _>("SELECT bundle FROM integration_catalog", [], |r| r.get(0))
            .unwrap(),
        raw
    );
    LaunchProfile::open(&root.join("owner/profile.json")).unwrap();
}
#[test]
fn invalid_policy_and_cross_mode_flags_refuse_before_database_creation() {
    for extra in [
        vec!["--interaction", "general_input"],
        vec!["--questions", "absent"],
        vec!["--interaction", "tool_permission", "--questions", "absent"],
    ] {
        let (_tmp, root) = root();
        let out = run(&root, &extra);
        assert_eq!(out.status.code(), Some(2));
        assert!(!root.join("state.db").exists());
        assert!(!root.join("owner/profile.json").exists());
    }
    for body in [vec![b' ';65537],b"{\"v\":1,\"v\":1,\"nodes\":{}}".to_vec(),serde_json::to_vec(&json!({"v":1,"nodes":{"missing":{"q":{"non_secret":true,"schema":{"type":"object","properties":{}}}}}})).unwrap()]{
        let (_tmp,root)=root();let file=root.join("questions.json");std::fs::write(&file,body).unwrap();let out=run(&root,&["--interaction","general_input","--questions",file.to_str().unwrap()]);assert_eq!(out.status.code(),Some(2));assert_eq!(out.stderr,b"integration_bootstrap_refused\n");assert!(!root.join("state.db").exists());assert!(!root.join("owner/profile.json").exists());
    }
}
#[test]
fn trusted_profile_api_applies_policy_to_every_registration_before_side_effects() {
    let (_tmp, root) = root();
    let loaded = LoadedDefinition::load(&root.join("flow.json")).unwrap();
    let declared =
        QuestionPolicy::parse(serde_json::to_vec(&policy()).unwrap().as_slice()).unwrap();
    let mut invalid = policy();
    invalid["nodes"] = json!({"another":invalid["nodes"]["work"]});
    let invalid = QuestionPolicy::parse(serde_json::to_vec(&invalid).unwrap().as_slice()).unwrap();
    let regs = [
        Registration {
            id: "one",
            definition: &loaded,
            workspace: &root,
        },
        Registration {
            id: "two",
            definition: &loaded,
            workspace: &root,
        },
    ];
    let profile = root.join("owner/profile.json");
    let db = root.join("state.db");
    assert!(LaunchProfile::provision_interactive(&profile, &db, &regs, &invalid, None).is_err());
    assert!(!db.exists());
    assert!(!profile.exists());
    let catalog =
        LaunchProfile::provision_interactive(&profile, &db, &regs, &declared, None).unwrap();
    assert_eq!(catalog.len(), 2);
    assert!(LaunchProfile::open(&profile).unwrap().connect().is_ok());
}
