use acpflow::{
    Error,
    store::Store,
    vault::{SecretReference, Vault, VaultError},
};
use rusqlite::Connection;
use std::path::Path;

const PASSWORD: &[u8] = b"public-root-fixture-passphrase";
fn unavailable<T>(result: Result<T, VaultError>) {
    assert!(matches!(result, Err(VaultError::Unavailable)));
}
fn contains(path: &Path, text: &str) -> bool {
    std::fs::read(path)
        .unwrap_or_default()
        .windows(text.len())
        .any(|window| window == text.as_bytes())
}

#[test]
fn revisions_are_immutable_and_metadata_remains_available_without_key_file() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let path = dunce::simplified(&path);
    let database = path.join("vault.sqlite");
    let key = path.join("private").join("keyring.json");
    drop(Store::open(&database).unwrap());
    let vault = Vault::new(&database, &key).unwrap();
    assert!(vault.metadata().unwrap().is_none());
    let initial = vault.initialize(PASSWORD).unwrap();
    let first_value = "public-root-fixture-first-value";
    let second_value = "public-root-fixture-second-value";
    let first = vault.register("ROOT_TOKEN", first_value, PASSWORD).unwrap();
    let second = vault
        .register("ROOT_TOKEN", second_value, PASSWORD)
        .unwrap();
    assert_ne!(first.revision, second.revision);
    assert_eq!(first.vault_uuid, initial.vault_uuid);
    assert!(vault.resolve(&first, PASSWORD).unwrap().as_slice() == first_value.as_bytes());
    assert!(vault.resolve(&second, PASSWORD).unwrap().as_slice() == second_value.as_bytes());
    unavailable(vault.resolve(&first, b"wrong-public-fixture-passphrase"));
    let metadata = vault.metadata().unwrap().unwrap();
    assert_eq!(metadata.entries.len(), 1);
    assert_eq!(metadata.entries[0].revision, second.revision);
    let backup = key.with_extension("backup");
    std::fs::rename(&key, &backup).unwrap();
    assert_eq!(vault.metadata().unwrap().unwrap(), metadata);
    unavailable(vault.resolve(&first, PASSWORD));
    drop(Store::open(&database).unwrap());
    std::fs::rename(backup, &key).unwrap();
    let connection = Connection::open(&database).unwrap();
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM event_log", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM vault_revisions", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    let audit = Store::open_read_only(&database)
        .unwrap()
        .vault_audit()
        .unwrap();
    assert_eq!(audit.len(), 3);
    let encoded = serde_json::to_string(&audit).unwrap();
    for value in [first_value, second_value] {
        assert!(!encoded.contains(value));
        for file in [&database, &database.with_extension("sqlite-wal"), &key] {
            assert!(!contains(file, value));
        }
    }
    connection
        .execute(
            "UPDATE vault_names SET revision=?1 WHERE name='ROOT_TOKEN'",
            [&first.revision],
        )
        .unwrap();
    assert!(matches!(
        vault.resolve(&second, PASSWORD),
        Err(VaultError::Control(Error::Corrupt))
    ));
}

#[test]
fn audit_insert_failure_rolls_back_revision_and_active_index() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap();
    let path = dunce::simplified(&path);
    let database = path.join("vault.sqlite");
    let key = path.join("private").join("keyring.json");
    drop(Store::open(&database).unwrap());
    let vault = Vault::new(&database, &key).unwrap();
    vault.initialize(PASSWORD).unwrap();
    let first = vault
        .register("ROOT_TOKEN", "public-root-original-fixture", PASSWORD)
        .unwrap();
    let before = vault.metadata().unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TRIGGER fixture_vault_abort BEFORE INSERT ON vault_audit WHEN NEW.kind='SecretRegistered' BEGIN SELECT RAISE(ABORT,'fixture abort'); END;").unwrap();
    assert!(matches!(
        vault.register("ROOT_TOKEN", "public-root-replacement-fixture", PASSWORD),
        Err(VaultError::Control(Error::Storage))
    ));
    assert_eq!(vault.metadata().unwrap(), before);
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM vault_revisions", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        Store::open_read_only(&database)
            .unwrap()
            .vault_audit()
            .unwrap()
            .len(),
        2
    );
    connection
        .execute_batch("DROP TRIGGER fixture_vault_abort;")
        .unwrap();
    let reference = SecretReference {
        vault_uuid: first.vault_uuid.clone(),
        name: first.name.clone(),
        revision: first.revision.clone(),
    };
    assert!(
        vault.resolve(&reference, PASSWORD).unwrap().as_slice() == b"public-root-original-fixture"
    );
}
