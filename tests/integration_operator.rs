#![cfg(feature = "integration")]
use serde_json::json;
use std::{
    ffi::OsStr,
    path::Path,
    process::{Command, Output},
};
fn cli(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_acpflow-acp"))
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn pairing_material_is_private_bounded_origin_scoped_and_never_printed() {
    let root = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(root.path()).unwrap();
    let owner = root.join("owner");
    assert!(
        cli(&["private-dir".as_ref(), "--path".as_ref(), owner.as_os_str()])
            .status
            .success()
    );
    let file = owner.join("pair.json");
    let args = [
        "pair".as_ref(),
        "--file".as_ref(),
        file.as_os_str(),
        "--origin".as_ref(),
        "http://127.0.0.1:12345".as_ref(),
    ];
    let created = cli(&args);
    assert!(created.status.success());
    let before = std::fs::read(&file).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&before).unwrap();
    let code = value["code"].as_str().unwrap();
    assert!(code.len() == 64 && code.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        value["expiresAt"].as_u64().unwrap() - value["createdAt"].as_u64().unwrap(),
        300000
    );
    assert!(!String::from_utf8_lossy(&created.stdout).contains(code));
    assert!(!String::from_utf8_lossy(&created.stderr).contains(code));
    assert!(!cli(&args).status.success());
    assert!(std::fs::read(&file).unwrap() == before);
    assert!(
        acpflow::vault::private_file::PrivateFile::new(&file)
            .unwrap()
            .read()
            .unwrap()
            == before
    );
}
#[test]
fn operator_refuses_unknown_duplicate_flags_and_cross_origin_pairing() {
    let root = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(root.path()).unwrap();
    let owner = root.join("owner");
    assert!(
        cli(&["private-dir".as_ref(), "--path".as_ref(), owner.as_os_str()])
            .status
            .success()
    );
    let file = owner.join("pair.json");
    for origin in [
        "https://127.0.0.1:12345",
        "http://localhost:12345",
        "http://127.0.0.1:12345/extra",
        "http://127.0.0.1:12345?x=1",
    ] {
        assert!(
            !cli(&[
                "pair".as_ref(),
                "--file".as_ref(),
                file.as_os_str(),
                "--origin".as_ref(),
                origin.as_ref()
            ])
            .status
            .success()
        );
        assert!(!file.exists());
    }
    assert!(
        !cli(&[
            "private-dir".as_ref(),
            "--path".as_ref(),
            owner.as_os_str(),
            "--path".as_ref(),
            owner.as_os_str()
        ])
        .status
        .success()
    );
    assert!(
        !cli(&[
            "private-dir".as_ref(),
            "--other".as_ref(),
            owner.as_os_str()
        ])
        .status
        .success()
    );
}
#[test]
fn init_returns_only_catalog_and_existing_profile_is_preserved() {
    let root = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(root.path()).unwrap();
    let owner = root.join("owner");
    assert!(
        cli(&["private-dir".as_ref(), "--path".as_ref(), owner.as_os_str()])
            .status
            .success()
    );
    let definition = root.join("flow.json");
    let flow = json!({"acpflow_version":"1","flow":{"id":"operator","contract_version":"1"},"runtimes":{},"nodes":[{"id":"code","type":"code","input":{"source":"flow.input"},"code":"return input;"}],"edges":[{"id":"s","from":"start","to":"code"},{"id":"e","from":"code","to":"end"}]});
    std::fs::write(&definition, serde_json::to_vec(&flow).unwrap()).unwrap();
    let profile = owner.join("profile.json");
    let db = root.join("state.db");
    let args = [
        OsStr::new("init"),
        OsStr::new("--profile"),
        profile.as_os_str(),
        OsStr::new("--db"),
        db.as_os_str(),
        OsStr::new("--definition"),
        definition.as_os_str(),
        OsStr::new("--workspace"),
        Path::new(&root).as_os_str(),
        OsStr::new("--workflow"),
        OsStr::new("demo"),
    ];
    let created = cli(&args);
    assert!(created.status.success());
    let catalog: serde_json::Value = serde_json::from_slice(&created.stdout).unwrap();
    assert_eq!(catalog[0]["workflow"], "demo");
    let before = std::fs::read(&profile).unwrap();
    let material: serde_json::Value = serde_json::from_slice(&before).unwrap();
    assert!(
        !String::from_utf8_lossy(&created.stdout).contains(material["token"].as_str().unwrap())
    );
    assert!(!cli(&args).status.success());
    assert!(std::fs::read(profile).unwrap() == before);
}
