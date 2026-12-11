//! Reuse pure compiled validators, never authorization or validation results.
use jsonschema::Validator;
use serde::Serialize;
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Arc, Mutex, OnceLock},
};

const MAX_ENTRIES: usize = 16;
const MAX_KEY_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Domain {
    FrozenDraft7,
    #[cfg(feature = "integration")]
    QuestionDraft7Formats,
}

struct Entry {
    domain: Domain,
    key: Vec<u8>,
    validator: Arc<Validator>,
}

#[derive(Default)]
struct Cache {
    entries: VecDeque<Entry>,
}
impl Cache {
    fn get(&mut self, domain: Domain, key: &[u8]) -> Option<Arc<Validator>> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.domain == domain && entry.key == key)?;
        let entry = self.entries.remove(index)?;
        let validator = entry.validator.clone();
        self.entries.push_back(entry);
        Some(validator)
    }
    fn remember(
        &mut self,
        domain: Domain,
        mut key: Vec<u8>,
        validator: Arc<Validator>,
    ) -> Arc<Validator> {
        if key.len() > MAX_KEY_BYTES {
            return validator;
        }
        if key.capacity() > MAX_KEY_BYTES {
            key = key.into_boxed_slice().into_vec();
        }
        // Concurrent misses may compile independently; keep only one entry.
        if let Some(existing) = self.get(domain, &key) {
            return existing;
        }
        while self.entries.len() >= MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(Entry {
            domain,
            key,
            validator: validator.clone(),
        });
        validator
    }
}

fn cache() -> &'static Mutex<Cache> {
    static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

/// Exact serialized input, with bounded temporary storage as well as retention.
/// A serialization/size failure only disables reuse; it never validates input.
pub(crate) fn key(value: &impl Serialize) -> Option<Vec<u8>> {
    struct Bounded(Vec<u8>);
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > MAX_KEY_BYTES - self.0.len() {
                return Err(io::Error::other("validator cache key limit"));
            }
            let needed = self.0.len() + bytes.len();
            if needed > self.0.capacity() {
                let capacity = needed.max((self.0.capacity() * 2).min(MAX_KEY_BYTES));
                self.0.reserve_exact(capacity - self.0.len());
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Bounded(Vec::with_capacity(1024));
    serde_json::to_writer(&mut writer, value).ok()?;
    Some(writer.0)
}

pub(crate) fn get(domain: Domain, key: &[u8]) -> Option<Arc<Validator>> {
    cache().lock().ok()?.get(domain, key)
}

pub(crate) fn remember(domain: Domain, key: Vec<u8>, validator: Arc<Validator>) -> Arc<Validator> {
    match cache().lock() {
        Ok(mut cache) => cache.remember(domain, key, validator),
        // Poison is a cache miss, not permission to skip ordinary compilation.
        Err(_) => validator,
    }
}

#[cfg(test)]
#[path = "../../tests/support/m3_validator_cache_independent.rs"]
mod independent;
