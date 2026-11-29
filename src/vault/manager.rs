//! Local vault operations. File/crypto work is outside every SQLite transaction.
use super::{
    crypto,
    keyring::{Keyring, WrappingKey},
    operation,
    private_file::{NamespaceError, PrivateFile},
    registry::{self, Metadata, Snapshot},
};
use crate::{Error, store::Store};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("secret vault is unavailable or locked")]
    Unavailable,
    #[error("invalid secret declaration or value")]
    Invalid,
    #[error(transparent)]
    Control(#[from] Error),
}
pub type VaultResult<T> = std::result::Result<T, VaultError>;
impl From<crypto::Unavailable> for VaultError {
    fn from(_: crypto::Unavailable) -> Self {
        Self::Unavailable
    }
}
impl From<NamespaceError> for VaultError {
    fn from(error: NamespaceError) -> Self {
        Self::Control(match error {
            NamespaceError::Busy => Error::Busy,
            NamespaceError::Unavailable => Error::Storage,
        })
    }
}

/// Stable metadata, suitable for freezing. Contains no value or value hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretReference {
    pub vault_uuid: String,
    pub name: String,
    pub revision: String,
}

/// An opened database identity, not an unlocked secret session. Constructing it
/// does not read a password/key-file or create/migrate a database.
#[derive(Clone)]
pub struct Vault {
    database: PathBuf,
    identity: String,
    _database: Arc<File>,
    key_file: PathBuf,
}
impl Vault {
    pub fn new(database: &Path, key_file: &Path) -> VaultResult<Self> {
        if !key_file.is_absolute() || key_file.file_name().is_none() {
            return Err(VaultError::Invalid);
        }
        let database = database.canonicalize().map_err(|_| Error::Storage)?;
        let (identity, file) = operation::database_identity(&database)?;
        Ok(Self {
            database,
            identity,
            _database: Arc::new(file),
            key_file: key_file.into(),
        })
    }
    /// Match the already opened database identity without reading a key file.
    pub fn matches_database(&self, database: &Path) -> crate::Result<()> {
        let (identity, _) = operation::database_identity(database)?;
        if identity != self.identity {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn check_identity(&self) -> VaultResult<()> {
        let (identity, _) = operation::database_identity(&self.database)?;
        if identity != self.identity {
            return Err(Error::Conflict.into());
        }
        Ok(())
    }
    fn store(&self, read_only: bool) -> VaultResult<Store> {
        self.check_identity()?;
        let store = if read_only {
            Store::open_read_only(&self.database)?
        } else {
            Store::open(&self.database)?
        };
        self.check_identity()?;
        Ok(store)
    }
    fn key_capability(&self, create_parent: bool) -> VaultResult<PrivateFile> {
        let parent = self.key_file.parent().ok_or(VaultError::Invalid)?;
        match std::fs::symlink_metadata(parent) {
            Ok(_) => (),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && create_parent => {
                PrivateFile::create_directory(parent).map_err(|_| Error::Storage)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(VaultError::Unavailable);
            }
            Err(_) => return Err(Error::Storage.into()),
        }
        PrivateFile::new(&self.key_file).map_err(|_| Error::Storage.into())
    }
    fn authorize(snapshot: &Snapshot, ring: &Keyring) -> VaultResult<FileState> {
        if ring.vault_id() != snapshot.metadata.vault_uuid {
            return Err(VaultError::Unavailable);
        }
        let epochs = ring.epochs().collect::<Vec<_>>();
        let live = snapshot.live_epochs();
        let generation = snapshot.metadata.generation;
        if ring.generation() == generation && epochs == live {
            return Ok(FileState::Ready);
        }
        if generation < i64::MAX as u64 && generation.checked_add(1) == Some(ring.generation()) {
            if epochs == live {
                return Ok(FileState::PreparedPassword);
            }
            if snapshot.metadata.rotation.is_none()
                && live.len() == 1
                && epochs == [live[0], snapshot.next_epoch()?]
            {
                return Ok(FileState::PreparedRotation);
            }
        }
        if ring.generation().checked_add(1) == Some(generation)
            && snapshot.metadata.rotation.is_none()
            && live.len() == 1
            && epochs.len() == 2
            && epochs[1] == live[0]
            && snapshot
                .metadata
                .epochs
                .get(&epochs[0])
                .is_some_and(|state| state == "retired")
        {
            let transition = snapshot.audit.iter().rev().find(|entry| {
                matches!(
                    entry.kind.as_str(),
                    "VaultInitialized"
                        | "VaultRotationStarted"
                        | "VaultEpochRetired"
                        | "VaultPasswordRewrapped"
                )
            });
            if transition.is_some_and(|entry| {
                entry.kind == "VaultEpochRetired"
                    && entry.payload["epoch"].as_u64() == Some(epochs[0])
                    && entry.payload["generation"].as_u64() == Some(generation)
            }) {
                return Ok(FileState::RetirementCleanup(epochs[0]));
            }
        }
        Err(VaultError::Unavailable)
    }
    fn read_ring(capability: &PrivateFile, password: &[u8]) -> VaultResult<Keyring> {
        let encoded = capability
            .read_if_exists()
            .map_err(|_| Error::Storage)?
            .ok_or(VaultError::Unavailable)?;
        Ok(Keyring::decode(&encoded, password)?)
    }
    /// Metadata remains readable with a missing/locked/wrong-password key-file.
    pub fn metadata(&self) -> VaultResult<Option<Metadata>> {
        Ok(self.store(true)?.vault_metadata()?)
    }
    /// File first, then the initialization audit and metadata in one SQL COMMIT.
    /// A file-only crash can be resumed with the same authenticated epoch-one file.
    pub fn initialize(&self, password: &[u8]) -> VaultResult<Metadata> {
        let _initialization = operation::acquire_database(&self.database)?;
        let mut store = self.store(false)?;
        if store.vault_snapshot()?.is_some() {
            return Err(Error::Conflict.into());
        }
        let capability = self.key_capability(true)?;
        // Inspect only an untrusted public ID before taking the UUID lock. No
        // key is decoded or authorized until both operation locks are held.
        let preview = capability.read_if_exists().map_err(|_| Error::Storage)?;
        let id = match &preview {
            Some(bytes) => Keyring::vault_id_hint(bytes)?,
            None => random_id()?,
        };
        let _operation = operation::acquire_vault(&id)?;
        let file_lock = capability.try_lock()?;
        let current = capability.read_if_exists().map_err(|_| Error::Storage)?;
        let ring = match current {
            Some(bytes) => {
                let ring = Keyring::decode(&bytes, password)?;
                if ring.vault_id() != id
                    || ring.generation() != 1
                    || ring.epochs().collect::<Vec<_>>() != [1]
                {
                    return Err(VaultError::Unavailable);
                }
                ring
            }
            None if preview.is_none() => {
                let ring = Keyring::new(&id)?;
                let encoded = ring.encode(password)?;
                capability
                    .write(&encoded, false, &file_lock)
                    .map_err(|_| Error::Storage)?;
                ring
            }
            None => return Err(VaultError::Unavailable),
        };
        self.check_identity()?;
        let snapshot = store.vault_initialize(ring.vault_id())?;
        Self::authorize(&snapshot, &ring)?;
        Ok(snapshot.metadata)
    }
    /// Registration creates a new random immutable revision. Existing revisions
    /// remain readable; changing the name index never changes a frozen reference.
    pub fn register(
        &self,
        name: &str,
        value: &str,
        password: &[u8],
    ) -> VaultResult<SecretReference> {
        if !registry::valid_name(name) || value.chars().count() < 8 || value.len() > 16 * 1024 {
            return Err(VaultError::Invalid);
        }
        let preview = self
            .store(true)?
            .vault_snapshot()?
            .ok_or(VaultError::Unavailable)?;
        let _operation = operation::acquire_vault(&preview.metadata.vault_uuid)?;
        let capability = self.key_capability(false)?;
        let _file_lock = capability.try_lock()?;
        let mut store = self.store(false)?;
        let snapshot = store.vault_snapshot()?.ok_or(VaultError::Unavailable)?;
        if snapshot.metadata.vault_uuid != preview.metadata.vault_uuid {
            return Err(Error::Corrupt.into());
        }
        let ring = Self::read_ring(&capability, password)?;
        Self::authorize(&snapshot, &ring)?;
        if snapshot.metadata.entries.len() >= 64
            && !snapshot
                .metadata
                .entries
                .iter()
                .any(|entry| entry.name == name)
        {
            return Err(Error::Conflict.into());
        }
        let revision = random_id()?;
        let sealed = ring.seal_value(name, &revision, snapshot.metadata.active_epoch, value)?;
        self.check_identity()?;
        store.vault_register(&snapshot, name, &revision, &sealed)?;
        Ok(SecretReference {
            vault_uuid: snapshot.metadata.vault_uuid,
            name: name.into(),
            revision,
        })
    }
    /// Explicitly erase an inactive, fully unpinned revision. Historical
    /// references and the authenticated ciphertext hash remain as a tombstone.
    pub fn collect_revision(&self, revision: &str, password: &[u8]) -> VaultResult<()> {
        if !registry::valid_id(revision) {
            return Err(VaultError::Invalid);
        }
        let preview = self
            .store(true)?
            .vault_snapshot()?
            .ok_or(VaultError::Unavailable)?;
        let _operation = operation::acquire_vault(&preview.metadata.vault_uuid)?;
        let capability = self.key_capability(false)?;
        let _file_lock = capability.try_lock()?;
        let mut store = self.store(false)?;
        let snapshot = store.vault_snapshot()?.ok_or(VaultError::Unavailable)?;
        if snapshot.metadata.vault_uuid != preview.metadata.vault_uuid {
            return Err(Error::Corrupt.into());
        }
        let ring = Self::read_ring(&capability, password)?;
        Self::authorize(&snapshot, &ring)?;
        self.check_identity()?;
        store.vault_collect(&snapshot, revision)?;
        Ok(())
    }
    /// Intended for node adapters, not a default plaintext CLI getter. The
    /// returned buffer is cleared on drop; the caller controls its consumption.
    pub fn resolve(
        &self,
        reference: &SecretReference,
        password: &[u8],
    ) -> VaultResult<Zeroizing<Vec<u8>>> {
        self.resolve_using(reference, |bytes| Keyring::decode(bytes, password))
    }
    fn resolve_using(
        &self,
        reference: &SecretReference,
        decode: impl FnOnce(&[u8]) -> crypto::Result<Keyring>,
    ) -> VaultResult<Zeroizing<Vec<u8>>> {
        if !registry::valid_id(&reference.vault_uuid)
            || !registry::valid_name(&reference.name)
            || !registry::valid_id(&reference.revision)
        {
            return Err(VaultError::Invalid);
        }
        let _operation = operation::acquire_vault(&reference.vault_uuid)?;
        let store = self.store(true)?;
        let snapshot = store.vault_snapshot()?.ok_or(VaultError::Unavailable)?;
        if snapshot.metadata.vault_uuid != reference.vault_uuid {
            return Err(VaultError::Unavailable);
        }
        let capability = self.key_capability(false)?;
        let _file_lock = capability.try_lock()?;
        let bytes = capability
            .read_if_exists()
            .map_err(|_| Error::Storage)?
            .ok_or(VaultError::Unavailable)?;
        let ring = decode(&bytes)?;
        Self::authorize(&snapshot, &ring)?;
        let (name, epoch, sealed) = snapshot
            .revisions
            .get(&reference.revision)
            .ok_or(VaultError::Unavailable)?;
        if name != &reference.name {
            return Err(VaultError::Unavailable);
        }
        if snapshot
            .metadata
            .epochs
            .get(epoch)
            .is_none_or(|state| state == "retired")
        {
            return Err(Error::Corrupt.into());
        }
        // The wrapping key has already authenticated and matched this vault.
        // Invalid stored value material is a control-plane corruption, not a
        // missing secret that a node handler may silently replace.
        let value = ring
            .open_value(name, &reference.revision, *epoch, sealed)
            .map_err(|_| Error::Corrupt)?;
        self.check_identity()?;
        Ok(value)
    }
    /// Retain only an opaque KEK, never the password or a stale data-key cache.
    pub fn unlock(&self, password: &[u8]) -> VaultResult<UnlockedVault> {
        let preview = self
            .store(true)?
            .vault_snapshot()?
            .ok_or(VaultError::Unavailable)?;
        let _operation = operation::acquire_vault(&preview.metadata.vault_uuid)?;
        let capability = self.key_capability(false)?;
        let _file_lock = capability.try_lock()?;
        let snapshot = self
            .store(true)?
            .vault_snapshot()?
            .ok_or(VaultError::Unavailable)?;
        if snapshot.metadata.vault_uuid != preview.metadata.vault_uuid {
            return Err(Error::Corrupt.into());
        }
        let bytes = capability
            .read_if_exists()
            .map_err(|_| Error::Storage)?
            .ok_or(VaultError::Unavailable)?;
        let (ring, wrapping) = Keyring::unlock(&bytes, password)?;
        Self::authorize(&snapshot, &ring)?;
        self.check_identity()?;
        Ok(UnlockedVault {
            vault: self.clone(),
            wrapping,
            vault_uuid: snapshot.metadata.vault_uuid,
        })
    }

    /// Finish one rotation or resume its exact durable prefix; never add K3
    /// during an overlap. Each rewrapped revision and audit record share a TX.
    pub fn rotate_key(&self, password: &[u8]) -> VaultResult<Metadata> {
        let preview = self
            .store(true)?
            .vault_snapshot()?
            .ok_or(VaultError::Unavailable)?;
        let _operation = operation::acquire_vault(&preview.metadata.vault_uuid)?;
        let capability = self.key_capability(false)?;
        let file_lock = capability.try_lock()?;
        let mut store = self.store(false)?;
        let mut snapshot = store.vault_snapshot()?.ok_or(VaultError::Unavailable)?;
        if snapshot.metadata.vault_uuid != preview.metadata.vault_uuid {
            return Err(Error::Corrupt.into());
        }
        let bytes = capability
            .read_if_exists()
            .map_err(|_| Error::Storage)?
            .ok_or(VaultError::Unavailable)?;
        let (mut ring, wrapping) = Keyring::unlock(&bytes, password)?;
        let mut state = Self::authorize(&snapshot, &ring)?;
        if let FileState::RetirementCleanup(epoch) = state {
            ring.remove_epoch(epoch)?;
            self.persist_ring(&capability, &file_lock, &ring, &wrapping)?;
            state = Self::authorize(&snapshot, &ring)?;
        }
        if state == FileState::PreparedPassword {
            return Err(Error::Conflict.into());
        }
        if snapshot.metadata.rotation.is_none() {
            if state == FileState::Ready {
                snapshot.next_generation()?;
                ring.add_epoch(snapshot.next_epoch()?)?;
                self.persist_ring(&capability, &file_lock, &ring, &wrapping)?;
                crate::engine::fault_hook("vault-double-key-durable", ring.vault_id());
            }
            self.check_identity()?;
            snapshot = store.vault_begin_rotation(&snapshot)?;
            crate::engine::fault_hook("vault-rotation-activated", ring.vault_id());
        }
        Self::authorize(&snapshot, &ring)?;
        let rotation = snapshot.metadata.rotation.clone().ok_or(Error::Corrupt)?;
        if rotation.state == "complete" {
            return Ok(snapshot.metadata);
        }
        while let Some((revision, (name, epoch, sealed))) = snapshot
            .revisions
            .iter()
            .find(|(_, (_, epoch, _))| *epoch == rotation.from_epoch)
        {
            let revision = revision.clone();
            let value = ring
                .open_value(name, &revision, *epoch, sealed)
                .map_err(|_| Error::Corrupt)?;
            let text = std::str::from_utf8(&value).map_err(|_| Error::Corrupt)?;
            let rewritten = ring.seal_value(name, &revision, rotation.to_epoch, text)?;
            self.check_identity()?;
            snapshot = store.vault_rewrap(&snapshot, &revision, &rewritten)?;
            crate::engine::fault_hook("vault-row-rewrapped", &revision);
        }
        snapshot = store.vault_complete_rotation(&snapshot)?;
        crate::engine::fault_hook("vault-rotation-completed", ring.vault_id());
        Ok(snapshot.metadata)
    }

    pub fn retire_key(&self, epoch: u64, password: &[u8]) -> VaultResult<Metadata> {
        let preview = self
            .store(true)?
            .vault_snapshot()?
            .ok_or(VaultError::Unavailable)?;
        let _operation = operation::acquire_vault(&preview.metadata.vault_uuid)?;
        let capability = self.key_capability(false)?;
        let file_lock = capability.try_lock()?;
        let mut store = self.store(false)?;
        let mut snapshot = store.vault_snapshot()?.ok_or(VaultError::Unavailable)?;
        if snapshot.metadata.vault_uuid != preview.metadata.vault_uuid {
            return Err(Error::Corrupt.into());
        }
        let bytes = capability
            .read_if_exists()
            .map_err(|_| Error::Storage)?
            .ok_or(VaultError::Unavailable)?;
        let (mut ring, wrapping) = Keyring::unlock(&bytes, password)?;
        let state = Self::authorize(&snapshot, &ring)?;
        let status = snapshot
            .metadata
            .epochs
            .get(&epoch)
            .ok_or(Error::Conflict)?;
        if status == "retired" {
            if state == FileState::RetirementCleanup(epoch) {
                ring.remove_epoch(epoch)?;
                self.persist_ring(&capability, &file_lock, &ring, &wrapping)?;
                crate::engine::fault_hook("vault-retirement-file", ring.vault_id());
            }
            return Ok(snapshot.metadata);
        }
        if state != FileState::Ready {
            return Err(Error::Conflict.into());
        }
        self.check_identity()?;
        snapshot = store.vault_retire_epoch(&snapshot, epoch)?;
        crate::engine::fault_hook("vault-epoch-retired", ring.vault_id());
        ring.remove_epoch(epoch)?;
        self.persist_ring(&capability, &file_lock, &ring, &wrapping)?;
        crate::engine::fault_hook("vault-retirement-file", ring.vault_id());
        Self::authorize(&snapshot, &ring)?;
        Ok(snapshot.metadata)
    }

    /// A file-first password change can be retried with the desired new password.
    /// Data keys and revisions remain unchanged; old contexts cannot decode it.
    pub fn change_password(
        &self,
        current_password: &[u8],
        new_password: &[u8],
    ) -> VaultResult<Metadata> {
        let preview = self
            .store(true)?
            .vault_snapshot()?
            .ok_or(VaultError::Unavailable)?;
        let _operation = operation::acquire_vault(&preview.metadata.vault_uuid)?;
        let capability = self.key_capability(false)?;
        let file_lock = capability.try_lock()?;
        let mut store = self.store(false)?;
        let snapshot = store.vault_snapshot()?.ok_or(VaultError::Unavailable)?;
        if snapshot.metadata.vault_uuid != preview.metadata.vault_uuid {
            return Err(Error::Corrupt.into());
        }
        let bytes = capability
            .read_if_exists()
            .map_err(|_| Error::Storage)?
            .ok_or(VaultError::Unavailable)?;
        let (mut ring, old_wrapping) = match Keyring::unlock(&bytes, current_password) {
            Ok(value) => value,
            Err(_) => {
                let value = Keyring::unlock(&bytes, new_password)?;
                match Self::authorize(&snapshot, &value.0)? {
                    FileState::Ready => return Ok(snapshot.metadata),
                    FileState::PreparedPassword => (),
                    _ => return Err(VaultError::Unavailable),
                }
                value
            }
        };
        let mut state = Self::authorize(&snapshot, &ring)?;
        if let FileState::RetirementCleanup(epoch) = state {
            ring.remove_epoch(epoch)?;
            self.persist_ring(&capability, &file_lock, &ring, &old_wrapping)?;
            state = Self::authorize(&snapshot, &ring)?;
        }
        match state {
            FileState::Ready => {
                if current_password == new_password {
                    return Ok(snapshot.metadata);
                }
                snapshot.next_generation()?;
                let wrapping = WrappingKey::new(new_password)?;
                ring.advance_generation()?;
                self.persist_ring(&capability, &file_lock, &ring, &wrapping)?;
                crate::engine::fault_hook("vault-password-file", ring.vault_id());
            }
            FileState::PreparedPassword => {
                Keyring::decode(&bytes, new_password)?;
            }
            _ => return Err(Error::Conflict.into()),
        }
        self.check_identity()?;
        let result = store.vault_password_rewrapped(&snapshot)?;
        crate::engine::fault_hook("vault-password-committed", ring.vault_id());
        Ok(result.metadata)
    }
    fn persist_ring(
        &self,
        capability: &PrivateFile,
        lock: &super::private_file::OperationLock<'_>,
        ring: &Keyring,
        wrapping: &WrappingKey,
    ) -> VaultResult<()> {
        self.check_identity()?;
        let bytes = ring.encode_with_wrapping(wrapping)?;
        capability
            .write(&bytes, true, lock)
            .map_err(|_| Error::Storage)?;
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileState {
    Ready,
    PreparedRotation,
    PreparedPassword,
    RetirementCleanup(u64),
}

pub struct UnlockedVault {
    vault: Vault,
    wrapping: WrappingKey,
    vault_uuid: String,
}
impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnlockedVault([REDACTED])")
    }
}
impl UnlockedVault {
    pub(crate) fn matches_database(&self, path: &Path) -> crate::Result<()> {
        self.vault.matches_database(path)
    }
    pub fn resolve(&self, reference: &SecretReference) -> VaultResult<Zeroizing<Vec<u8>>> {
        if reference.vault_uuid != self.vault_uuid {
            return Err(VaultError::Unavailable);
        }
        self.vault.resolve_using(reference, |bytes| {
            Keyring::decode_with_wrapping(bytes, &self.wrapping)
        })
    }
}
fn random_id() -> VaultResult<String> {
    let random = crypto::salt()?;
    Ok(uuid::Builder::from_random_bytes(random)
        .into_uuid()
        .to_string())
}
