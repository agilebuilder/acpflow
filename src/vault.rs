//! Vault building blocks. Persistent storage and binding integration are staged
//! separately; these primitives never read passwords from the environment.
pub mod bindings;
pub mod crypto;
pub mod keyring;
mod manager;
pub mod operation;
mod pins;
#[cfg(feature = "integration")]
pub(crate) use pins::cleanup_release;
pub mod private_file;
pub mod registry;
pub use manager::{SecretReference, UnlockedVault, Vault, VaultError, VaultResult};

/// A local secret capability. Checking the database must not unlock or prompt;
/// resolution happens outside the engine Store mutex and may acquire a keyring.
pub trait Resolver: Send + Sync {
    fn matches_database(&self, database: &std::path::Path) -> crate::Result<()>;
    fn resolve(&self, reference: &SecretReference) -> VaultResult<zeroize::Zeroizing<Vec<u8>>>;
}
impl Resolver for UnlockedVault {
    fn matches_database(&self, database: &std::path::Path) -> crate::Result<()> {
        self.matches_database(database)
    }
    fn resolve(&self, reference: &SecretReference) -> VaultResult<zeroize::Zeroizing<Vec<u8>>> {
        self.resolve(reference)
    }
}
