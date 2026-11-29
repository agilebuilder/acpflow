//! Independent regression checks for the retained deployment snapshot boundary.
use super::*;
use std::os::unix::fs::PermissionsExt;

fn deployment() -> (tempfile::TempDir, DeploymentFiles) {
    let parent = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
    let root = tempfile::tempdir_in(parent).unwrap();
    let config_path = root.path().join("independent-profile.json");
    std::fs::write(&config_path, b"{}").unwrap();
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = secure_open(&config_path).unwrap();
    let config_id = identity(&config.metadata().unwrap());
    let mut assets = BTreeMap::new();
    for (name, bytes) in [("first", b"independent-a"), ("second", b"independent-b")] {
        let path = root.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let expected = Asset {
            path: path.to_str().unwrap().into(),
            bytes: bytes.len() as u64,
            sha256: format!("{:x}", Sha256::digest(bytes)),
        };
        let opened = OpenAsset::open(&expected, false).unwrap();
        assets.insert(expected.path.clone(), opened);
    }
    (
        root,
        DeploymentFiles {
            profiles: ProfileSet {
                format: super::super::macos_model::PROFILE_FORMAT.into(),
                runtimes: BTreeMap::new(),
            },
            config_path: config_path.to_str().unwrap().into(),
            config_id,
            config,
            assets,
        },
    )
}

#[test]
fn independent_snapshot_is_metadata_only_but_each_full_check_rehashes_every_asset() {
    let (_root, files) = deployment();
    reset_static_work();
    for _ in 0..3 {
        files.profile_snapshot().unwrap();
    }
    assert_eq!(static_work(), (0, 0));
    files.reauthenticate().unwrap();
    assert_eq!(static_work(), (2, 0));
    files.profile_snapshot().unwrap();
    assert_eq!(static_work(), (2, 0));
    files.reauthenticate().unwrap();
    assert_eq!(static_work(), (4, 0));
}

#[test]
fn independent_snapshot_checks_noncode_assets_and_keeps_the_original_proof() {
    let (_root, files) = deployment();
    let path = files.assets.keys().last().unwrap();
    let original = &files.assets[path];
    let before = original.id;
    // Change size deterministically; no filesystem timestamp granularity assumption.
    std::fs::write(path, b"different size").unwrap();
    reset_static_work();
    assert!(files.profile_snapshot().is_err());
    assert_eq!(static_work(), (0, 0));
    assert!(files.reauthenticate().is_err());
    assert!(files.profile_snapshot().is_err());
    assert!(files.assets[path].id == before);
}

#[test]
fn independent_snapshot_rejects_config_replacement_and_initial_wrong_digest() {
    let (root, files) = deployment();
    let original = root.path().join("original-config");
    std::fs::rename(&files.config_path, &original).unwrap();
    std::fs::write(&files.config_path, b"{}").unwrap();
    std::fs::set_permissions(&files.config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(files.profile_snapshot().is_err());
    assert!(files.reauthenticate().is_err());
    let asset = files.assets.values().next().unwrap();
    let mut invalid = asset.expected.clone();
    invalid.sha256 = "0".repeat(64);
    reset_static_work();
    assert!(OpenAsset::open(&invalid, false).is_err());
    assert_eq!(static_work(), (1, 0));
}
