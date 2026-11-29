use acpflow::{
    Error,
    store::Store,
    vault::{Vault, VaultError, keyring::Keyring},
};
use rusqlite::Connection;

const PASSWORD: &[u8] = b"public-root-rotation-password";
fn fixture() -> (
    tempfile::TempDir,
    Vault,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let root = tempfile::tempdir().unwrap();
    let canonical = root.path().canonicalize().unwrap();
    let path = dunce::simplified(&canonical);
    let database = path.join("rotation.sqlite");
    let key = path.join("private").join("keyring.json");
    drop(Store::open(&database).unwrap());
    let vault = Vault::new(&database, &key).unwrap();
    vault.initialize(PASSWORD).unwrap();
    (root, vault, database, key)
}

#[test]
fn repeated_rotation_keeps_revisions_and_reloadable_sessions_until_password_change() {
    let (_root, vault, database, key) = fixture();
    let first = vault
        .register("TOKEN", "public-root-first-rotation-value", PASSWORD)
        .unwrap();
    let second = vault
        .register("TOKEN", "public-root-second-rotation-value", PASSWORD)
        .unwrap();
    let session = vault.unlock(PASSWORD).unwrap();
    let rotated = vault.rotate_key(PASSWORD).unwrap();
    assert_eq!((rotated.active_epoch, rotated.generation), (2, 2));
    assert_eq!(rotated.rotation.as_ref().unwrap().state, "complete");
    assert!(session.resolve(&first).unwrap().as_slice() == b"public-root-first-rotation-value");
    let before = Store::open_read_only(&database)
        .unwrap()
        .vault_audit()
        .unwrap()
        .len();
    assert_eq!(vault.rotate_key(PASSWORD).unwrap(), rotated);
    assert_eq!(
        Store::open_read_only(&database)
            .unwrap()
            .vault_audit()
            .unwrap()
            .len(),
        before
    );
    assert!(matches!(
        vault.retire_key(2, PASSWORD),
        Err(VaultError::Control(Error::Conflict))
    ));
    let retired = vault.retire_key(1, PASSWORD).unwrap();
    assert_eq!((retired.active_epoch, retired.generation), (2, 3));
    assert_eq!(vault.retire_key(1, PASSWORD).unwrap(), retired);
    assert_eq!(
        Keyring::decode(&std::fs::read(&key).unwrap(), PASSWORD)
            .unwrap()
            .epochs()
            .collect::<Vec<_>>(),
        [2]
    );
    assert!(session.resolve(&second).unwrap().as_slice() == b"public-root-second-rotation-value");
    vault.rotate_key(PASSWORD).unwrap();
    let final_rotation = vault.retire_key(2, PASSWORD).unwrap();
    assert_eq!(
        (final_rotation.active_epoch, final_rotation.generation),
        (3, 5)
    );
    let connection = Connection::open(&database).unwrap();
    let revisions = || {
        connection.prepare("SELECT revision,name,epoch,nonce,ciphertext,ciphertext_hash FROM vault_revisions ORDER BY revision").unwrap()
            .query_map([], |row| Ok((row.get::<_,String>(0)?, row.get::<_,String>(1)?, row.get::<_,i64>(2)?,row.get::<_,Vec<u8>>(3)?,row.get::<_,Vec<u8>>(4)?,row.get::<_,String>(5)?))).unwrap()
            .collect::<Result<Vec<_>,_>>().unwrap()
    };
    let original = revisions();
    let changed = vault
        .change_password(PASSWORD, b"public-root-new-password")
        .unwrap();
    assert_eq!(changed.generation, 6);
    assert_eq!(original, revisions());
    assert!(matches!(
        session.resolve(&first),
        Err(VaultError::Unavailable)
    ));
    let fresh = vault.unlock(b"public-root-new-password").unwrap();
    assert!(fresh.resolve(&first).unwrap().as_slice() == b"public-root-first-rotation-value");
    assert_eq!(
        vault
            .change_password(PASSWORD, b"public-root-new-password")
            .unwrap(),
        changed
    );
    assert_eq!(format!("{fresh:?}"), "UnlockedVault([REDACTED])");
}

#[test]
fn double_key_file_before_failed_activation_still_authorizes_only_old_writes() {
    let (_root, vault, database, key) = fixture();
    let first = vault
        .register("TOKEN", "public-root-prepared-value", PASSWORD)
        .unwrap();
    let session = vault.unlock(PASSWORD).unwrap();
    let connection = Connection::open(&database).unwrap();
    connection.execute_batch("CREATE TRIGGER fixture_rotation_abort BEFORE INSERT ON vault_audit WHEN NEW.kind='VaultRotationStarted' BEGIN SELECT RAISE(ABORT,'fixture'); END;").unwrap();
    assert!(matches!(
        vault.rotate_key(PASSWORD),
        Err(VaultError::Control(Error::Storage))
    ));
    let prepared = std::fs::read(&key).unwrap();
    let ring = Keyring::decode(&prepared, PASSWORD).unwrap();
    assert_eq!(
        (ring.generation(), ring.epochs().collect::<Vec<_>>()),
        (2, vec![1, 2])
    );
    let metadata = vault.metadata().unwrap().unwrap();
    assert_eq!((metadata.active_epoch, metadata.generation), (1, 1));
    assert!(metadata.rotation.is_none());
    let extra = vault
        .register("OTHER", "public-root-while-prepared", PASSWORD)
        .unwrap();
    assert_eq!(
        connection
            .query_row(
                "SELECT epoch FROM vault_revisions WHERE revision=?1",
                [&extra.revision],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert!(session.resolve(&first).unwrap().as_slice() == b"public-root-prepared-value");
    connection
        .execute_batch("DROP TRIGGER fixture_rotation_abort;")
        .unwrap();
    vault.rotate_key(PASSWORD).unwrap();
    assert_eq!(std::fs::read(&key).unwrap(), prepared);
    assert!(session.resolve(&extra).unwrap().as_slice() == b"public-root-while-prepared");
}
