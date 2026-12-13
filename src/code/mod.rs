//! Embedded code execution primitives. VM evaluation is worker-only; the engine
//! must supervise the worker before using this module to execute workflow code.
mod artifact;
pub(crate) mod compat;
#[cfg(feature = "test-hooks")]
pub mod diagnostics;
pub mod frozen;
pub mod integration_worker;
pub mod journal;
pub mod ledger;
pub mod lifetime;
#[cfg(all(target_os = "linux", feature = "integration"))]
pub(crate) mod linux_worker_image;
#[cfg(target_os = "macos")]
mod macos_process;
mod platform;
#[cfg(feature = "test-hooks")]
mod probe;
pub mod supervisor;
mod vm;
#[cfg(all(windows, feature = "test-hooks"))]
pub mod vm_progress;
#[cfg(windows)]
mod windows_process;
mod worker;
pub use worker::worker_main;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
};

/// Frozen executor identity. A replay must require this exact implementation.
pub const EXECUTOR_VERSION: &str =
    "code-v5/rquickjs-0.14.0/quickjs-ng-0.16.2/accounting-authorized-v1/memory-platform-v2";
pub(crate) const MEMORY_ORIGINAL_EXECUTOR: &str =
    "code-v5/rquickjs-0.14.0/quickjs-ng-0.16.2/accounting-authorized-v1/memory-original-v1";
pub(crate) fn known_executor(version: &str) -> bool {
    matches!(
        version,
        EXECUTOR_VERSION
            | MEMORY_ORIGINAL_EXECUTOR
            | "code-v1/rquickjs-0.14.0/quickjs-ng-0.16.2"
            | "code-v2/rquickjs-0.14.0/quickjs-ng-0.16.2"
            | "code-v3/rquickjs-0.14.0/quickjs-ng-0.16.2"
    )
}
pub const SOURCE_BYTES: usize = 128 * 1024;
pub const INPUT_BYTES: usize = 1024 * 1024;
pub const FRAME_BYTES: usize = 4 * 1024 * 1024;
pub(crate) fn valid_artifact_path(path: &std::path::Path) -> bool {
    artifact::relative(path)
}

/// Machine-only reasons: user code and provider errors never become diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeError {
    InvalidLimits,
    SourceLimit,
    InputLimit,
    InputMissing,
    Schema,
    InvalidOutput,
    OutputLimit,
    SecretOutput,
    ProviderMissing,
    InvalidSecret,
    InvalidArtifact,
    JsError,
    Timeout,
    /// Trusted supervision classification, never derived from JS error text.
    LeaseLost,
    Cancelled,
    Worker,
    IncompatibleExecutor,
}
pub type CodeResult<T> = std::result::Result<T, CodeError>;
pub(crate) fn confirm_worker_exit(identity: &ledger::WorkerIdentity) -> CodeResult<()> {
    platform::confirm_exit(identity)
}
pub(crate) fn envelope_meta(
    node: &crate::store::NodeInstance,
    finished_at: String,
) -> crate::envelope::EnvelopeMeta {
    crate::envelope::EnvelopeMeta {
        node_id: node.node_id.clone(),
        attempt: node.attempt,
        events_ref: format!(
            "eventlog://{}/{}/{}",
            node.flow_instance_id,
            node.event_node_key(),
            node.attempt
        ),
        started_at: node.started_at.clone().unwrap_or_default(),
        finished_at,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CodeLimits {
    pub timeout_ms: u64,
    pub memory_mb: u32,
    pub stack_kb: u32,
    pub output_bytes: usize,
}
impl Default for CodeLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 500,
            memory_mb: 64,
            stack_kb: 256,
            output_bytes: INPUT_BYTES,
        }
    }
}
impl CodeLimits {
    pub fn validate(&self) -> CodeResult<()> {
        if !(1..=60_000).contains(&self.timeout_ms)
            || !(8..=256).contains(&self.memory_mb)
            || !(64..=512).contains(&self.stack_kb)
            || !(1..=INPUT_BYTES).contains(&self.output_bytes)
        {
            return Err(CodeError::InvalidLimits);
        }
        Ok(())
    }
    /// Whole-worker commitment/address-space bound, distinct from VM allocation.
    pub fn process_memory_bytes(&self) -> CodeResult<u64> {
        self.validate()?;
        Ok((4 * u64::from(self.memory_mb) + 64) * 1024 * 1024)
    }
}

/// Providers expose stable, non-secret version references before resolving values.
/// Implementations must bound external reads; callers validate every returned value.
pub trait SecretProvider: Send + Sync {
    fn version(&self, name: &str) -> CodeResult<String>;
    fn resolve(&self, name: &str, version: &str) -> CodeResult<String>;
}
pub struct DenySecrets;
impl SecretProvider for DenySecrets {
    fn version(&self, _: &str) -> CodeResult<String> {
        Err(CodeError::ProviderMissing)
    }
    fn resolve(&self, _: &str, _: &str) -> CodeResult<String> {
        Err(CodeError::ProviderMissing)
    }
}
pub type SecretRefs = BTreeMap<String, String>;

fn declaration_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}
pub fn freeze_secret_refs(
    names: &[String],
    provider: &dyn SecretProvider,
) -> CodeResult<SecretRefs> {
    if names.len() > 64 {
        return Err(CodeError::InvalidSecret);
    }
    let mut refs = BTreeMap::new();
    for name in names {
        if !declaration_name(name) || refs.contains_key(name) {
            return Err(CodeError::InvalidSecret);
        }
        let version = provider.version(name)?;
        if version.is_empty() || version.len() > 256 {
            return Err(CodeError::InvalidSecret);
        }
        refs.insert(name.clone(), version);
    }
    Ok(refs)
}
pub fn resolve_secrets(
    refs: &SecretRefs,
    provider: &dyn SecretProvider,
) -> CodeResult<BTreeMap<String, String>> {
    if refs.len() > 64 {
        return Err(CodeError::InvalidSecret);
    }
    let mut values = BTreeMap::new();
    for (name, version) in refs {
        if !declaration_name(name) || version.is_empty() || version.len() > 256 {
            return Err(CodeError::InvalidSecret);
        }
        let value = provider.resolve(name, version)?;
        // Short values are unfit for reliable exact-output detection.
        if value.chars().count() < 8 || value.len() > 16 * 1024 {
            return Err(CodeError::InvalidSecret);
        }
        values.insert(name.clone(), value);
    }
    Ok(values)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Payload {
    pub executor: String,
    pub source: String,
    pub input: Value,
    pub secrets: BTreeMap<String, String>,
    pub artifacts: BTreeMap<String, String>,
    pub limits: CodeLimits,
    #[serde(default)]
    pub schema: Option<crate::schema::SchemaSnapshot>,
}
impl Payload {
    pub fn validate(&self) -> CodeResult<()> {
        if self.executor != EXECUTOR_VERSION {
            return Err(CodeError::IncompatibleExecutor);
        }
        self.limits.validate()?;
        if self.source.len() > SOURCE_BYTES {
            return Err(CodeError::SourceLimit);
        }
        encoded_json(&self.input, INPUT_BYTES, CodeError::InputLimit)?;
        if self.secrets.len() > 64
            || self
                .secrets
                .iter()
                .any(|(n, v)| !declaration_name(n) || v.chars().count() < 8 || v.len() > 16 * 1024)
        {
            return Err(CodeError::InvalidSecret);
        }
        if self.artifacts.len() > 4
            || self.artifacts.values().any(|v| v.len() > 256 * 1024)
            || self.artifacts.values().map(String::len).sum::<usize>() > INPUT_BYTES
        {
            return Err(CodeError::InvalidArtifact);
        }
        Ok(())
    }
}

/// Serialization stops at the limit rather than allocating an oversized frame
/// and checking its length afterwards. Used on both ends of the private pipe.
fn encoded_json(value: &impl Serialize, cap: usize, error: CodeError) -> CodeResult<Vec<u8>> {
    struct Buffer {
        bytes: Vec<u8>,
        cap: usize,
    }
    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.cap.saturating_sub(self.bytes.len()) {
                return Err(std::io::Error::other("code frame limit"));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = Buffer {
        bytes: Vec::new(),
        cap,
    };
    serde_json::to_writer(&mut output, value).map_err(|_| error)?;
    Ok(output.bytes)
}

pub(crate) fn contains_secret(value: &Value, secrets: &BTreeSet<&str>) -> bool {
    match value {
        Value::String(v) => secrets.iter().any(|s| v.contains(s)),
        Value::Array(v) => v.iter().any(|v| contains_secret(v, secrets)),
        Value::Object(v) => v
            .iter()
            .any(|(k, v)| secrets.iter().any(|s| k.contains(s)) || contains_secret(v, secrets)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct FakeProvider;
    impl SecretProvider for FakeProvider {
        fn version(&self, name: &str) -> CodeResult<String> {
            if name == "DECLARED" {
                Ok("v1".into())
            } else {
                Err(CodeError::ProviderMissing)
            }
        }
        fn resolve(&self, name: &str, version: &str) -> CodeResult<String> {
            if name == "DECLARED" && version == "v1" {
                Ok("declared-fake-canary".into())
            } else {
                Err(CodeError::ProviderMissing)
            }
        }
    }
    #[test]
    fn secret_versions_are_pinned_and_only_declared_names_are_resolved() {
        let refs = freeze_secret_refs(&["DECLARED".into()], &FakeProvider).unwrap();
        assert_eq!(refs, BTreeMap::from([("DECLARED".into(), "v1".into())]));
        assert_eq!(resolve_secrets(&refs, &FakeProvider).unwrap().len(), 1);
        let mut rotated = refs.clone();
        rotated.insert("DECLARED".into(), "v2".into());
        assert_eq!(
            resolve_secrets(&rotated, &FakeProvider),
            Err(CodeError::ProviderMissing)
        );
        assert_eq!(
            resolve_secrets(&refs, &DenySecrets),
            Err(CodeError::ProviderMissing)
        );
        assert!(
            freeze_secret_refs(&["DECLARED".into(), "DECLARED".into()], &FakeProvider).is_err()
        );
        assert!(freeze_secret_refs(&["UNDECLARED".into()], &FakeProvider).is_err());
        assert_eq!(
            resolve_secrets(&BTreeMap::new(), &DenySecrets)
                .unwrap()
                .len(),
            0
        );
        let encoded = serde_json::to_string(&refs).unwrap();
        assert!(!encoded.contains("declared-fake-canary"));
    }
    #[test]
    fn invalid_limits_and_secret_values_are_rejected_without_clamping() {
        for value in [
            serde_json::json!({"timeout_ms":0}),
            serde_json::json!({"memory_mb":257}),
            serde_json::json!({"stack_kb":63}),
            serde_json::json!({"output_bytes":0}),
        ] {
            assert_eq!(
                serde_json::from_value::<CodeLimits>(value)
                    .unwrap()
                    .validate(),
                Err(CodeError::InvalidLimits)
            );
        }
        for field in ["budget", "retry", "memory"] {
            assert!(serde_json::from_value::<CodeLimits>(serde_json::json!({field:1})).is_err());
        }
        assert_eq!(
            CodeLimits::default().process_memory_bytes().unwrap(),
            320 * 1024 * 1024
        );
        struct ShortProvider;
        impl SecretProvider for ShortProvider {
            fn version(&self, _: &str) -> CodeResult<String> {
                Ok("v1".into())
            }
            fn resolve(&self, _: &str, _: &str) -> CodeResult<String> {
                Ok("short".into())
            }
        }
        let refs = freeze_secret_refs(&["DECLARED".into()], &ShortProvider).unwrap();
        assert_eq!(
            resolve_secrets(&refs, &ShortProvider),
            Err(CodeError::InvalidSecret)
        );
    }
}
