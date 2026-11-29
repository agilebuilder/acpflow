//! Fixed Argon2id and authenticated encryption for the local vault format.
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 24;
pub const KEY_BYTES: usize = 32;
pub const MEMORY_KIB: u32 = 65_536;
pub const ITERATIONS: u32 = 3;
pub const LANES: u32 = 4;
const FRAME_BYTES: usize = 64 * 1024;
const TAG_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("vault cryptography unavailable")]
pub struct Unavailable;
pub type Result<T> = std::result::Result<T, Unavailable>;

/// Opaque key material: no Serialize, Clone, or value-bearing Debug implementation.
pub struct SecretKey(Zeroizing<Box<[u8]>>);
impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}
impl SecretKey {
    fn empty() -> Self {
        Self(Zeroizing::new(vec![0; KEY_BYTES].into_boxed_slice()))
    }
    /// Import only an already authenticated, exact-sized keyring entry.
    pub fn import(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != KEY_BYTES {
            return Err(Unavailable);
        }
        let mut key = Self::empty();
        key.0.copy_from_slice(bytes);
        Ok(key)
    }
    pub fn generate() -> Result<Self> {
        Self::generate_with(fill_random)
    }
    fn generate_with(fill: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<Self> {
        let mut key = Self::empty();
        fill(key.0.as_mut())?;
        Ok(key)
    }
    /// Derive a KEK with the format's fixed parameters, never a parsed PHC string.
    pub fn derive(password: &[u8], salt: &[u8; SALT_BYTES]) -> Result<Self> {
        if password.len() > FRAME_BYTES {
            return Err(Unavailable);
        }
        let params =
            Params::new(MEMORY_KIB, ITERATIONS, LANES, Some(KEY_BYTES)).map_err(|_| Unavailable)?;
        let count = params.block_count();
        if count.checked_mul(std::mem::size_of::<Block>()) != Some(64 * 1024 * 1024) {
            return Err(Unavailable);
        }
        // The upstream allocating convenience method does not wipe the entire
        // memory matrix. Own and clear it explicitly, including error unwinding.
        let mut workspace = Zeroizing::new(Vec::<Block>::new());
        workspace
            .try_reserve_exact(count)
            .map_err(|_| Unavailable)?;
        workspace.resize(count, Block::default());
        let mut key = Self::empty();
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                password,
                salt,
                key.0.as_mut(),
                workspace.as_mut_slice(),
            )
            .map_err(|_| Unavailable)?;
        Ok(key)
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    pub nonce: [u8; NONCE_BYTES],
    /// Ciphertext with its 16-byte authentication tag appended.
    pub ciphertext: Vec<u8>,
}
impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealed")
            .field("ciphertext_bytes", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}
fn fill_random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|_| Unavailable)
}
pub fn salt() -> Result<[u8; SALT_BYTES]> {
    let mut salt = [0; SALT_BYTES];
    fill_random(&mut salt)?;
    Ok(salt)
}
pub fn seal(key: &SecretKey, plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
    if plaintext.len() > FRAME_BYTES - TAG_BYTES || aad.len() > FRAME_BYTES {
        return Err(Unavailable);
    }
    let mut nonce = [0; NONCE_BYTES];
    fill_random(&mut nonce)?;
    seal_with_nonce(key, plaintext, aad, nonce)
}
fn seal_with_nonce(
    key: &SecretKey,
    plaintext: &[u8],
    aad: &[u8],
    nonce: [u8; NONCE_BYTES],
) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new_from_slice(key.bytes()).map_err(|_| Unavailable)?;
    let ciphertext = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Unavailable)?;
    Ok(Sealed { nonce, ciphertext })
}
pub fn open(key: &SecretKey, sealed: &Sealed, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !(TAG_BYTES..=FRAME_BYTES).contains(&sealed.ciphertext.len()) || aad.len() > FRAME_BYTES {
        return Err(Unavailable);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(key.bytes()).map_err(|_| Unavailable)?;
    let plaintext = cipher
        .decrypt(
            (&sealed.nonce).into(),
            Payload {
                msg: &sealed.ciphertext,
                aad,
            },
        )
        .map_err(|_| Unavailable)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_context_nonce_ciphertext_and_key_are_required() {
        let key = SecretKey::import(&[7; KEY_BYTES]).unwrap();
        let wrong = SecretKey::import(&[8; KEY_BYTES]).unwrap();
        let nonce = [11; NONCE_BYTES];
        let aad = br#"["vault/v1","vault-id","NAME","revision-id",1]"#;
        let sealed = seal_with_nonce(&key, b"fixture plaintext", aad, nonce).unwrap();
        assert_eq!(&*open(&key, &sealed, aad).unwrap(), b"fixture plaintext");
        assert!(matches!(open(&wrong, &sealed, aad), Err(Unavailable)));
        for changed in [
            br#"["vault/v2","vault-id","NAME","revision-id",1]"#.as_slice(),
            br#"["vault/v1","other-id","NAME","revision-id",1]"#,
            br#"["vault/v1","vault-id","OTHER","revision-id",1]"#,
            br#"["vault/v1","vault-id","NAME","other-revision",1]"#,
            br#"["vault/v1","vault-id","NAME","revision-id",2]"#,
        ] {
            assert!(matches!(open(&key, &sealed, changed), Err(Unavailable)));
        }
        let mut changed = sealed.clone();
        changed.nonce[0] ^= 1;
        assert!(matches!(open(&key, &changed, aad), Err(Unavailable)));
        let mut changed = sealed;
        changed.ciphertext[0] ^= 1;
        assert!(matches!(open(&key, &changed, aad), Err(Unavailable)));
        assert_eq!(format!("{key:?}"), "SecretKey([REDACTED])");
    }

    #[test]
    fn entropy_failure_and_oversize_input_fail_closed() {
        assert!(matches!(
            SecretKey::generate_with(|_| Err(Unavailable)),
            Err(Unavailable)
        ));
        assert!(matches!(SecretKey::import(&[0; 31]), Err(Unavailable)));
        let key = SecretKey::import(&[9; KEY_BYTES]).unwrap();
        assert!(matches!(
            seal(&key, &vec![0; FRAME_BYTES], b"aad"),
            Err(Unavailable)
        ));
        let invalid = Sealed {
            nonce: [0; NONCE_BYTES],
            ciphertext: vec![0; 15],
        };
        assert!(matches!(open(&key, &invalid, b"aad"), Err(Unavailable)));
    }
}
