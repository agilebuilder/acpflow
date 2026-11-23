//! Private, empty, readonly bootstrap credentials. They contain no secret bytes.
use crate::{Error, Result, event, vault::private_file::ProcessCredential};
use std::{
    fs::File,
    path::{Path, PathBuf},
};

pub(crate) struct Guard {
    pub(crate) file: File,
    // Keep validated ancestors anchored through native creation and ownership.
    _anchors: Vec<File>,
}
fn path(database: &Path, nonce: &str) -> Result<PathBuf> {
    if !super::valid_nonce(nonce) || !database.is_absolute() {
        return Err(Error::Corrupt);
    }
    let canonical = database.canonicalize().map_err(|_| Error::Storage)?;
    let database = dunce::simplified(&canonical);
    let name = format!(
        "{}-{nonce}.cred",
        event::digest(database.to_str().ok_or(Error::Storage)?.as_bytes())
    );
    Ok(database
        .parent()
        .ok_or(Error::Storage)?
        .join(".acpflow-agent-lifetimes")
        .join(name))
}
pub(crate) fn create(database: &Path, nonce: &str) -> Result<Guard> {
    let path = path(database, nonce)?;
    let (file, anchors) = ProcessCredential::create(&path).map_err(|_| Error::Storage)?;
    Ok(Guard {
        file,
        _anchors: anchors,
    })
}
/// An exclusive readonly open proves all continuously inherited references have
/// gone. It is ONLY one part of cleanup: native container and callback proofs
/// are independently required after authorization.
pub(crate) fn vacant(database: &Path, nonce: &str) -> Result<Guard> {
    let (file, anchors) = ProcessCredential::vacant(&path(database, nonce)?)
        .map_err(|_| Error::Storage)?
        .ok_or(Error::Busy)?;
    Ok(Guard {
        file,
        _anchors: anchors,
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn readonly_guard_cannot_become_vacant_while_any_inherited_reference_lives() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.sqlite");
        File::create(&database).unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        let mut guard = create(&database, &nonce).unwrap();
        assert!(guard.file.write_all(b"forbidden").is_err());
        let expected = super::super::windows_control::credential_identity(&guard.file).unwrap();
        assert!(matches!(vacant(&database, &nonce), Err(Error::Busy)));
        let inherited = guard.file.try_clone().unwrap();
        drop(guard);
        assert!(matches!(vacant(&database, &nonce), Err(Error::Busy)));
        drop(inherited);
        let vacant = vacant(&database, &nonce).unwrap();
        assert_eq!(
            super::super::windows_control::credential_identity(&vacant.file).unwrap(),
            expected
        );
        assert_eq!(vacant.file.metadata().unwrap().len(), 0);
    }
    #[test]
    fn missing_credential_never_becomes_a_successful_vacancy_proof() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.sqlite");
        File::create(&database).unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        let guard = create(&database, &nonce).unwrap();
        drop(guard);
        let credential = path(&database, &nonce).unwrap();
        std::fs::remove_file(&credential).unwrap();
        assert!(matches!(vacant(&database, &nonce), Err(Error::Storage)));
        assert!(!credential.exists());
    }
    #[test]
    fn nonempty_credential_is_not_a_vacancy_proof() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("state.sqlite");
        File::create(&database).unwrap();
        let nonce = uuid::Uuid::new_v4().to_string();
        drop(create(&database, &nonce).unwrap());
        std::fs::write(path(&database, &nonce).unwrap(), b"invalid metadata").unwrap();
        assert!(matches!(vacant(&database, &nonce), Err(Error::Storage)));
    }
}
