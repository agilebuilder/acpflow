//! Strict authenticated keyring encoding. Database authorization of epochs and
//! retirement is deliberately a separate layer: a file alone never grants use.
use super::crypto::{self, Result, Sealed, SecretKey, Unavailable};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const VERSION: u32 = 1;
const MAX_FILE: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    algorithm: String,
    version: u32,
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
    output_bytes: u32,
}
impl Kdf {
    fn fixed() -> Self {
        Self {
            algorithm: "argon2id".into(),
            version: 19,
            memory_kib: crypto::MEMORY_KIB,
            iterations: crypto::ITERATIONS,
            lanes: crypto::LANES,
            output_bytes: 32,
        }
    }
    fn validate(&self) -> Result<()> {
        if self.algorithm != "argon2id"
            || self.version != 19
            || self.memory_kib != crypto::MEMORY_KIB
            || self.iterations != crypto::ITERATIONS
            || self.lanes != crypto::LANES
            || self.output_bytes != 32
        {
            return Err(Unavailable);
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    format: u32,
    vault_id: String,
    generation: u64,
    salt: [u8; crypto::SALT_BYTES],
    kdf: Kdf,
}
impl Header {
    fn validate(&self) -> Result<()> {
        canonical_id(&self.vault_id)?;
        if self.format != VERSION || self.generation == 0 {
            return Err(Unavailable);
        }
        self.kdf.validate()
    }
    fn aad(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&("acpflow/vault/keyring", self)).map_err(|_| Unavailable)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    header: Header,
    sealed: Sealed,
}

fn canonical_id(value: &str) -> Result<()> {
    let parsed = uuid::Uuid::parse_str(value).map_err(|_| Unavailable)?;
    if parsed.is_nil() || parsed.to_string() != value {
        return Err(Unavailable);
    }
    Ok(())
}

/// Only authenticated keys live here. Debug, errors and metadata never reveal
/// key bytes, KEKs or password material. Callers still must check DB generation.
pub struct Keyring {
    vault_id: String,
    generation: u64,
    entries: Vec<(u64, SecretKey)>,
}
/// An unlocked wrapping context, never a retained password or serialized key.
pub struct WrappingKey {
    key: SecretKey,
    salt: [u8; crypto::SALT_BYTES],
}
impl std::fmt::Debug for WrappingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WrappingKey([REDACTED])")
    }
}
impl WrappingKey {
    pub fn new(password: &[u8]) -> Result<Self> {
        let salt = crypto::salt()?;
        Ok(Self {
            key: SecretKey::derive(password, &salt)?,
            salt,
        })
    }
}
impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keyring([REDACTED])")
    }
}
impl Keyring {
    /// Unauthenticated metadata hint for choosing a synchronization namespace.
    /// Never use this as database or epoch authorization; decode again under lock.
    pub(crate) fn vault_id_hint(bytes: &[u8]) -> Result<String> {
        if bytes.len() > MAX_FILE {
            return Err(Unavailable);
        }
        let document: Document = serde_json::from_slice(bytes).map_err(|_| Unavailable)?;
        document.header.validate()?;
        Ok(document.header.vault_id)
    }
    pub fn new(vault_id: &str) -> Result<Self> {
        canonical_id(vault_id)?;
        Ok(Self {
            vault_id: vault_id.into(),
            generation: 1,
            entries: vec![(1, SecretKey::generate()?)],
        })
    }
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn epochs(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries.iter().map(|(epoch, _)| *epoch)
    }

    /// Create the two-key file before the DB activates the new epoch. This
    /// method does not activate an epoch or retire any database authorization.
    pub fn add_epoch(&mut self, epoch: u64) -> Result<()> {
        if self.entries.len() != 1 || epoch <= self.entries[0].0 {
            return Err(Unavailable);
        }
        let generation = self.generation.checked_add(1).ok_or(Unavailable)?;
        let key = SecretKey::generate()?;
        self.entries.push((epoch, key));
        self.generation = generation;
        Ok(())
    }
    /// Called only after durable DB retirement and pin/read checks. Keeping a
    /// residual file key never overrides the database's retired-epoch decision.
    pub fn remove_epoch(&mut self, epoch: u64) -> Result<()> {
        if self.entries.len() != 2 || self.entries[0].0 != epoch {
            return Err(Unavailable);
        }
        let generation = self.generation.checked_add(1).ok_or(Unavailable)?;
        self.entries.remove(0);
        self.generation = generation;
        Ok(())
    }
    pub fn encode(&self, password: &[u8]) -> Result<Vec<u8>> {
        self.encode_with_wrapping(&WrappingKey::new(password)?)
    }
    /// Epoch rotation retains the wrapping salt/KEK and always uses a fresh
    /// AEAD nonce. Changing the password uses a newly derived context instead.
    pub fn encode_with_wrapping(&self, wrapping: &WrappingKey) -> Result<Vec<u8>> {
        let header = Header {
            format: VERSION,
            vault_id: self.vault_id.clone(),
            generation: self.generation,
            salt: wrapping.salt,
            kdf: Kdf::fixed(),
        };
        // A bounded binary payload avoids transient plaintext JSON key copies.
        let mut payload = Zeroizing::new(Vec::with_capacity(83));
        payload.push(self.entries.len() as u8);
        for (epoch, key) in &self.entries {
            payload.extend_from_slice(&epoch.to_be_bytes());
            payload.extend_from_slice(key.bytes());
        }
        let document = Document {
            sealed: crypto::seal(&wrapping.key, &payload, &header.aad()?)?,
            header,
        };
        let bytes = serde_json::to_vec(&document).map_err(|_| Unavailable)?;
        if bytes.len() > MAX_FILE {
            return Err(Unavailable);
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8], password: &[u8]) -> Result<Self> {
        Ok(Self::unlock(bytes, password)?.0)
    }
    pub fn unlock(bytes: &[u8], password: &[u8]) -> Result<(Self, WrappingKey)> {
        if bytes.len() > MAX_FILE {
            return Err(Unavailable);
        }
        let document: Document = serde_json::from_slice(bytes).map_err(|_| Unavailable)?;
        document.header.validate()?;
        let kek = SecretKey::derive(password, &document.header.salt)?;
        let wrapping = WrappingKey {
            key: kek,
            salt: document.header.salt,
        };
        Ok((Self::decode_document(document, &wrapping)?, wrapping))
    }
    pub fn decode_with_wrapping(bytes: &[u8], wrapping: &WrappingKey) -> Result<Self> {
        if bytes.len() > MAX_FILE {
            return Err(Unavailable);
        }
        let document: Document = serde_json::from_slice(bytes).map_err(|_| Unavailable)?;
        document.header.validate()?;
        Self::decode_document(document, wrapping)
    }
    fn decode_document(document: Document, wrapping: &WrappingKey) -> Result<Self> {
        if document.header.salt != wrapping.salt {
            return Err(Unavailable);
        }
        let payload = crypto::open(&wrapping.key, &document.sealed, &document.header.aad()?)?;
        let count = *payload.first().ok_or(Unavailable)? as usize;
        if !(1..=2).contains(&count) || payload.len() != 1 + count * 40 {
            return Err(Unavailable);
        }
        let mut entries = Vec::with_capacity(count);
        let mut last = 0;
        for entry in payload[1..].as_chunks::<40>().0 {
            let epoch = u64::from_be_bytes(entry[..8].try_into().map_err(|_| Unavailable)?);
            if epoch <= last {
                return Err(Unavailable);
            }
            entries.push((epoch, SecretKey::import(&entry[8..])?));
            last = epoch;
        }
        Ok(Self {
            vault_id: document.header.vault_id,
            generation: document.header.generation,
            entries,
        })
    }
    pub(crate) fn advance_generation(&mut self) -> Result<()> {
        self.generation = self.generation.checked_add(1).ok_or(Unavailable)?;
        Ok(())
    }
    fn key(&self, epoch: u64) -> Result<&SecretKey> {
        self.entries
            .iter()
            .find(|(id, _)| *id == epoch)
            .map(|(_, key)| key)
            .ok_or(Unavailable)
    }
    fn value_aad(&self, name: &str, revision: &str, epoch: u64) -> Result<Vec<u8>> {
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(Unavailable);
        }
        canonical_id(revision)?;
        serde_json::to_vec(&(
            "acpflow/vault/value",
            VERSION,
            &self.vault_id,
            name,
            revision,
            epoch,
        ))
        .map_err(|_| Unavailable)
    }
    pub fn seal_value(
        &self,
        name: &str,
        revision: &str,
        epoch: u64,
        value: &str,
    ) -> Result<Sealed> {
        if value.chars().count() < 8 || value.len() > 16 * 1024 {
            return Err(Unavailable);
        }
        crypto::seal(
            self.key(epoch)?,
            value.as_bytes(),
            &self.value_aad(name, revision, epoch)?,
        )
    }
    pub fn open_value(
        &self,
        name: &str,
        revision: &str,
        epoch: u64,
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let value = crypto::open(
            self.key(epoch)?,
            sealed,
            &self.value_aad(name, revision, epoch)?,
        )?;
        let text = std::str::from_utf8(&value).map_err(|_| Unavailable)?;
        if text.chars().count() < 8 || text.len() > 16 * 1024 {
            return Err(Unavailable);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const VAULT: &str = "b5c38fd9-46fb-4bde-98ad-3b8372868001";
    const REVISION: &str = "b5c38fd9-46fb-4bde-98ad-3b8372868002";

    #[test]
    fn authenticated_header_and_bounded_epochs() {
        let mut ring = Keyring::new(VAULT).unwrap();
        let old = ring
            .seal_value("TOKEN", REVISION, 1, "synthetic-value-only")
            .unwrap();
        ring.add_epoch(2).unwrap();
        assert!(ring.add_epoch(3).is_err());
        let encoded = ring.encode(b"synthetic-passphrase-only").unwrap();
        let mut restored = Keyring::decode(&encoded, b"synthetic-passphrase-only").unwrap();
        assert_eq!(restored.epochs().collect::<Vec<_>>(), [1, 2]);
        assert!(restored.open_value("TOKEN", REVISION, 1, &old).is_ok());
        let current = restored
            .seal_value("TOKEN", REVISION, 2, "synthetic-value-only")
            .unwrap();
        for (name, revision, epoch) in [
            ("OTHER", REVISION, 2),
            ("TOKEN", VAULT, 2),
            ("TOKEN", REVISION, 1),
        ] {
            assert!(
                restored
                    .open_value(name, revision, epoch, &current)
                    .is_err()
            );
        }
        restored.remove_epoch(1).unwrap();
        assert!(restored.open_value("TOKEN", REVISION, 1, &old).is_err());
        assert!(restored.open_value("TOKEN", REVISION, 2, &current).is_ok());
        assert!(restored.remove_epoch(2).is_err());
        assert!(Keyring::decode(&encoded, b"wrong-synthetic-passphrase").is_err());
        let mut changed: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        changed["header"]["generation"] = 99.into();
        assert!(
            Keyring::decode(
                &serde_json::to_vec(&changed).unwrap(),
                b"synthetic-passphrase-only"
            )
            .is_err()
        );
    }

    #[test]
    fn hostile_format_parameters_and_values_fail_closed() {
        let ring = Keyring::new(VAULT).unwrap();
        let encoded = ring.encode(b"synthetic-passphrase-only").unwrap();
        for pointer in [
            "/header/format",
            "/header/kdf/memory_kib",
            "/header/kdf/output_bytes",
        ] {
            let mut changed: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
            *changed.pointer_mut(pointer).unwrap() = u64::MAX.into();
            assert!(
                Keyring::decode(
                    &serde_json::to_vec(&changed).unwrap(),
                    b"synthetic-passphrase-only"
                )
                .is_err()
            );
        }
        let mut changed: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        changed["header"]["unexpected"] = true.into();
        assert!(
            Keyring::decode(
                &serde_json::to_vec(&changed).unwrap(),
                b"synthetic-passphrase-only"
            )
            .is_err()
        );
        assert!(Keyring::decode(&vec![0; MAX_FILE + 1], b"unused").is_err());
        for value in ["short".to_string(), "x".repeat(16 * 1024 + 1)] {
            assert!(ring.seal_value("TOKEN", REVISION, 1, &value).is_err());
        }
        assert_eq!(format!("{ring:?}"), "Keyring([REDACTED])");
    }
}
