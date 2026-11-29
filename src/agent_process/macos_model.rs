//! Strict, value-free Mac VM deployment and launch metadata.
//! These types do not enable a dispatcher or construct execution permits.
use crate::{
    Error, Result,
    definition::{Permission, Runtime},
};
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

pub const EXECUTOR: &str = "agent-launch-v3/macos-hvf-v1";
pub const PROFILE_FORMAT: &str = "acpflow-macos-vm/v1";
pub const GUEST_PROTOCOL: &str = "agent-guest-v1";
pub const CONFIG_BYTES: usize = 1024 * 1024;

// The legacy Runtime intentionally permits definition defaults. New Mac wire
// metadata has mandatory normalized fields and must not inherit those defaults.
pub(super) fn required_runtime<'de, D: de::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Runtime, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Required {
        command: String,
        args: Vec<String>,
        idle_ttl: String,
        #[serde(default)]
        secret_env_allowlist: Vec<String>,
    }
    let value = Required::deserialize(d)?;
    Ok(Runtime {
        command: value.command,
        args: value.args,
        idle_ttl: value.idle_ttl,
        secret_env_allowlist: value.secret_env_allowlist,
    })
}

/// Configuration parsing is separate from the secret-bearing grant parser.
/// Reject duplicate keys and floating-point spellings before typed decoding.
pub fn parse_metadata<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    parse_integer_json(bytes, CONFIG_BYTES)
}

pub(super) fn parse_integer_json<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T> {
    if bytes.is_empty() || bytes.len() > limit {
        return Err(Error::Configuration);
    }
    struct Strict;
    impl<'de> Deserialize<'de> for Strict {
        fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Check;
            impl<'de> Visitor<'de> for Check {
                type Value = Strict;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("integer JSON without duplicate keys")
                }
                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<Strict, A::Error> {
                    let mut names = BTreeSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !names.insert(key) {
                            return Err(de::Error::custom("duplicate metadata key"));
                        }
                        map.next_value::<Strict>()?;
                    }
                    Ok(Strict)
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<Strict, A::Error> {
                    while seq.next_element::<Strict>()?.is_some() {}
                    Ok(Strict)
                }
                fn visit_bool<E: de::Error>(self, _: bool) -> std::result::Result<Strict, E> {
                    Ok(Strict)
                }
                fn visit_i64<E: de::Error>(self, _: i64) -> std::result::Result<Strict, E> {
                    Ok(Strict)
                }
                fn visit_u64<E: de::Error>(self, _: u64) -> std::result::Result<Strict, E> {
                    Ok(Strict)
                }
                fn visit_str<E: de::Error>(self, _: &str) -> std::result::Result<Strict, E> {
                    Ok(Strict)
                }
                fn visit_string<E: de::Error>(
                    self,
                    value: String,
                ) -> std::result::Result<Strict, E> {
                    drop(zeroize::Zeroizing::new(value));
                    Ok(Strict)
                }
                fn visit_unit<E: de::Error>(self) -> std::result::Result<Strict, E> {
                    Ok(Strict)
                }
            }
            d.deserialize_any(Check)
        }
    }
    let _: Strict = serde_json::from_slice(bytes).map_err(|_| Error::Configuration)?;
    serde_json::from_slice(bytes).map_err(|_| Error::Configuration)
}

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Configuration)
    }
}
pub fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn posix(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\0')
        && (path == "/"
            || path[1..]
                .split('/')
                .all(|p| !p.is_empty() && p != "." && p != ".."))
        && path.chars().count() <= 4096
}
fn text(value: &str, max: usize) -> bool {
    !value.contains('\0') && value.chars().count() <= max
}
fn nonce(value: &str) -> bool {
    super::valid_nonce(value)
}
fn env_names(names: &[String], nonempty: bool) -> Result<()> {
    require((!nonempty || !names.is_empty()) && names.windows(2).all(|p| p[0] < p[1]))?;
    crate::vault::bindings::validate_allowlist(names)
}
fn runtime_shape(runtime: &Runtime) -> Result<()> {
    require(
        !runtime.command.is_empty()
            && text(&runtime.command, 65536)
            && runtime.args.len() <= 256
            && runtime.args.iter().all(|a| text(a, 65536))
            && !runtime.idle_ttl.is_empty()
            && text(&runtime.idle_ttl, 64),
    )?;
    crate::vault::bindings::validate_allowlist(&runtime.secret_env_allowlist)
}
fn integer_tree(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::Object(map) => map.values().all(integer_tree),
        Value::Array(items) => items.iter().all(integer_tree),
        _ => true,
    }
}
fn digest(domain: &str, value: &impl Serialize) -> Result<String> {
    let value = serde_json::to_value(value).map_err(|_| Error::Configuration)?;
    require(integer_tree(&value))?;
    let bytes = crate::event::canonical_encode(&value)?;
    let mut hash = Sha256::new();
    hash.update(domain.as_bytes());
    hash.update([0]);
    hash.update(bytes.as_bytes());
    Ok(format!("{:x}", hash.finalize()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}
impl Asset {
    pub fn validate(&self) -> Result<()> {
        require(
            posix(&self.path)
                && valid_digest(&self.sha256)
                && (1..=1_073_741_824).contains(&self.bytes),
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub device: u64,
    pub inode: u64,
}
impl Object {
    pub fn validate(&self) -> Result<()> {
        require(self.inode > 0)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    pub path: String,
    pub device: u64,
    pub inode: u64,
}
impl Directory {
    pub fn validate(&self) -> Result<()> {
        require(posix(&self.path) && self.inode > 0)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Birth {
    pub boot: String,
    pub pid: u32,
    pub uniqueid: u64,
    pub version: u32,
    pub audit: [u32; 8],
}
impl Birth {
    pub fn validate(&self) -> Result<()> {
        require(
            nonce(&self.boot)
                && self.pid > 0
                && self.uniqueid > 0
                && self.version > 0
                && self.audit[5] == self.pid
                && self.audit[7] == self.version,
        )
    }
    pub fn creation(&self) -> String {
        format!("macos:{}:{}:{}", self.boot, self.pid, self.uniqueid)
    }
    pub fn same_process(&self, other: &Self) -> bool {
        self.boot == other.boot && self.pid == other.pid && self.uniqueid == other.uniqueid
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    None,
    User,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scratch {
    pub mode: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestProfile {
    pub command: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub manifest_sha256: String,
    pub bootstrap_sha256: String,
    pub allowed_env: Vec<String>,
}
impl GuestProfile {
    pub fn validate(&self) -> Result<()> {
        require(
            posix(&self.command)
                && self.cwd == "/workspace"
                && self.args.len() <= 256
                && self.args.iter().all(|a| text(a, 65536))
                && valid_digest(&self.manifest_sha256)
                && valid_digest(&self.bootstrap_sha256),
        )?;
        env_names(&self.allowed_env, true)
    }
    pub fn runtime(&self, original: &Runtime) -> Result<Runtime> {
        self.validate()?;
        runtime_shape(original)?;
        let mut names = original.secret_env_allowlist.clone();
        names.sort();
        require(names == self.allowed_env)?;
        Ok(Runtime {
            command: self.command.clone(),
            args: self.args.clone(),
            idle_ttl: original.idle_ttl.clone(),
            secret_env_allowlist: self.allowed_env.clone(),
        })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileCore {
    pub vmm: Asset,
    pub code: Vec<Asset>,
    pub kernel: Asset,
    pub initramfs: Asset,
    pub guest: GuestProfile,
    pub cpus: u32,
    pub memory_mib: u32,
    pub network: Network,
    pub workspace: Scratch,
}
impl ProfileCore {
    pub fn validate(&self) -> Result<()> {
        self.vmm.validate()?;
        self.kernel.validate()?;
        self.initramfs.validate()?;
        self.guest.validate()?;
        require(
            (1..=256).contains(&self.code.len())
                && self.code.windows(2).all(|p| p[0].path < p[1].path)
                && self.cpus == 1
                && [256, 512, 1024, 2048].contains(&self.memory_mib)
                && self.workspace.mode == "scratch",
        )?;
        for code in &self.code {
            code.validate()?;
        }
        require(self.code.iter().any(|a| {
            a.path == self.vmm.path && a.sha256 == self.vmm.sha256 && a.bytes == self.vmm.bytes
        }))
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.validate()?;
        digest("acpflow.mac-profile-core/v1", self)
    }
    pub fn check_fingerprint(&self) -> Result<String> {
        self.validate()?;
        digest("acpflow.mac-check-profile/v1", self)
    }
}
// Explicit fields (rather than serde flatten) preserve deny_unknown_fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfile {
    pub vmm: Asset,
    pub code: Vec<Asset>,
    pub kernel: Asset,
    pub initramfs: Asset,
    pub guest: GuestProfile,
    pub cpus: u32,
    pub memory_mib: u32,
    pub network: Network,
    pub workspace: Scratch,
    pub qualification: Asset,
}
impl RuntimeProfile {
    pub fn core(&self) -> ProfileCore {
        ProfileCore {
            vmm: self.vmm.clone(),
            code: self.code.clone(),
            kernel: self.kernel.clone(),
            initramfs: self.initramfs.clone(),
            guest: self.guest.clone(),
            cpus: self.cpus,
            memory_mib: self.memory_mib,
            network: self.network,
            workspace: self.workspace.clone(),
        }
    }
    pub fn validate(&self) -> Result<()> {
        self.core().validate()?;
        self.qualification.validate()
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.validate()?;
        digest("acpflow.mac-profile/v1", self)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSet {
    pub format: String,
    pub runtimes: BTreeMap<String, RuntimeProfile>,
}

/// vm-check accepts an explicit nullable qualification, while production
/// ProfileSet requires an Asset. Neither type itself grants launch authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckCandidateProfile {
    pub vmm: Asset,
    pub code: Vec<Asset>,
    pub kernel: Asset,
    pub initramfs: Asset,
    pub guest: GuestProfile,
    pub cpus: u32,
    pub memory_mib: u32,
    pub network: Network,
    pub workspace: Scratch,
    #[serde(deserialize_with = "required_nullable_asset")]
    pub qualification: Option<Asset>,
}
fn required_nullable_asset<'de, D: de::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Asset>, D::Error> {
    Option::<Asset>::deserialize(d)
}
impl CheckCandidateProfile {
    pub fn core(&self) -> ProfileCore {
        ProfileCore {
            vmm: self.vmm.clone(),
            code: self.code.clone(),
            kernel: self.kernel.clone(),
            initramfs: self.initramfs.clone(),
            guest: self.guest.clone(),
            cpus: self.cpus,
            memory_mib: self.memory_mib,
            network: self.network,
            workspace: self.workspace.clone(),
        }
    }
    pub fn validate(&self) -> Result<()> {
        self.core().validate()?;
        if let Some(asset) = &self.qualification {
            asset.validate()?;
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckCandidateSet {
    pub format: String,
    pub runtimes: BTreeMap<String, CheckCandidateProfile>,
}
impl CheckCandidateSet {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse_metadata(bytes)?;
        require(value.format == PROFILE_FORMAT && value.runtimes.len() <= 64)?;
        for (name, profile) in &value.runtimes {
            require(!name.is_empty() && text(name, 128))?;
            profile.validate()?;
        }
        Ok(value)
    }
}
impl ProfileSet {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = parse_metadata(bytes)?;
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<()> {
        require(self.format == PROFILE_FORMAT && self.runtimes.len() <= 64)?;
        for (name, profile) in &self.runtimes {
            require(!name.is_empty() && text(name, 128))?;
            profile.validate()?;
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checks {
    pub code_closure: bool,
    pub continuous_credential: bool,
    pub private_channels: bool,
    pub runtime_initialize: bool,
    pub runtime_new_session: bool,
    pub network_backend: bool,
}
impl Checks {
    fn passed(&self) -> bool {
        self.code_closure
            && self.continuous_credential
            && self.private_channels
            && self.runtime_initialize
            && self.runtime_new_session
            && self.network_backend
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Qualification {
    pub format: String,
    pub checker: String,
    pub profile_core_sha256: String,
    pub bootstrap_sha256: String,
    pub guest_manifest_sha256: String,
    pub guest_abi: String,
    pub cpus: u32,
    pub memory_mib: u32,
    pub network: Network,
    pub checks: Checks,
}
impl Qualification {
    pub fn matches(&self, core: &ProfileCore) -> Result<()> {
        core.validate()?;
        require(
            self.format == "acpflow-macos-capability/v1"
                && self.checker == "acpflow-vm-check/v1"
                && self.profile_core_sha256 == core.fingerprint()?
                && self.bootstrap_sha256 == core.guest.bootstrap_sha256
                && self.guest_manifest_sha256 == core.guest.manifest_sha256
                && self.guest_abi == "linux-aarch64"
                && self.cpus == core.cpus
                && self.memory_mib == core.memory_mib
                && self.network == core.network
                && self.checks.passed(),
        )
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenBinding {
    pub runtime_sha256: String,
    pub profile_sha256: String,
    pub manifest_sha256: String,
}
impl FrozenBinding {
    pub fn validate(&self) -> Result<()> {
        require(
            valid_digest(&self.runtime_sha256)
                && valid_digest(&self.profile_sha256)
                && valid_digest(&self.manifest_sha256),
        )
    }
}
pub fn runtime_fingerprint(name: &str, runtime: &Runtime) -> Result<String> {
    require(!name.is_empty() && text(name, 128))?;
    runtime_shape(runtime)?;
    digest(
        "acpflow.mac-runtime/v1",
        &serde_json::json!({"name":name,"runtime":runtime}),
    )
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostScope {
    #[serde(deserialize_with = "required_runtime")]
    pub runtime: Runtime,
    pub workspace: String,
    pub deny: Vec<String>,
    pub permission: Permission,
    pub vault_uuid: String,
    pub references: BTreeMap<String, String>,
    pub privacy_format: String,
}
pub(crate) fn host_scope(
    frozen: &crate::definition::FrozenDefinition,
    agent: &crate::definition::AgentNode,
    workspace: &std::path::Path,
) -> Result<HostScope> {
    let permission = match (&agent.permission, &frozen.execution_policy) {
        (Permission::AutoApprove, _) => Permission::AutoApprove,
        (Permission::RequireApproval, _) => Permission::RequireApproval,
        (_, Some(policy))
            if policy.permission_policy == crate::permission::PermissionPolicy::Auto =>
        {
            Permission::AutoApprove
        }
        (_, Some(_)) => Permission::RequireApproval,
        _ => Permission::Inherit,
    };
    let binding = frozen.secret_bindings.as_ref().ok_or(Error::Corrupt)?;
    Ok(HostScope {
        runtime: frozen
            .runtimes
            .get(&agent.runtime)
            .ok_or(Error::Corrupt)?
            .clone(),
        workspace: workspace.to_str().ok_or(Error::Corrupt)?.to_owned(),
        deny: agent.workdir_policy.deny.clone(),
        permission,
        vault_uuid: binding.vault_uuid.clone(),
        references: binding.nodes.get(&agent.id).ok_or(Error::Corrupt)?.clone(),
        privacy_format: super::privacy::FORMAT.into(),
    })
}
impl HostScope {
    pub fn fingerprint(&self) -> Result<String> {
        runtime_shape(&self.runtime)?;
        require(
            posix(&self.workspace)
                && nonce(&self.vault_uuid)
                && self.privacy_format == super::privacy::FORMAT,
        )?;
        references(&self.references, &self.runtime.secret_env_allowlist)?;
        digest("acpflow.mac-host-scope/v1", self)
    }
}
fn references(refs: &BTreeMap<String, String>, allowed: &[String]) -> Result<()> {
    require(!refs.is_empty() && refs.len() <= 64 && refs.values().all(|v| nonce(v)))?;
    let names: Vec<_> = refs.keys().cloned().collect();
    crate::vault::bindings::validate_allowlist(&names)?;
    require(names.iter().all(|name| allowed.contains(name)))
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestMetadata {
    pub executor: String,
    pub nonce: String,
    pub profile_sha256: String,
    pub runtime_sha256: String,
    pub host_scope_sha256: String,
    #[serde(deserialize_with = "required_runtime")]
    pub guest_runtime: Runtime,
    pub guest_workspace: String,
    pub references: BTreeMap<String, String>,
}
impl RequestMetadata {
    pub fn validate(&self) -> Result<()> {
        require(
            self.executor == EXECUTOR
                && nonce(&self.nonce)
                && valid_digest(&self.profile_sha256)
                && valid_digest(&self.runtime_sha256)
                && valid_digest(&self.host_scope_sha256)
                && self.guest_workspace == "/workspace"
                && posix(&self.guest_runtime.command),
        )?;
        runtime_shape(&self.guest_runtime)?;
        env_names(&self.guest_runtime.secret_env_allowlist, true)?;
        references(&self.references, &self.guest_runtime.secret_env_allowlist)
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.validate()?;
        digest("acpflow.mac-request/v1", self)
    }
    pub fn matches(
        &self,
        name: &str,
        original: &Runtime,
        profile: &RuntimeProfile,
        scope: &HostScope,
    ) -> Result<()> {
        self.validate()?;
        require(
            self.runtime_sha256 == runtime_fingerprint(name, original)?
                && self.profile_sha256 == profile.fingerprint()?
                && self.host_scope_sha256 == scope.fingerprint()?
                && self.references == scope.references
                && crate::event::canonical_encode(original)?
                    == crate::event::canonical_encode(&scope.runtime)?
                && crate::event::canonical_encode(&self.guest_runtime)?
                    == crate::event::canonical_encode(&profile.guest.runtime(original)?)?,
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Production,
    Qualification,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacOrigin {
    pub mode: Mode,
    pub boot: String,
    pub controller: Birth,
    pub directory: Directory,
    pub credential: Object,
    pub witness: Object,
    pub request: RequestMetadata,
    pub request_sha256: String,
}
impl MacOrigin {
    pub fn validate(&self, expected_mode: Mode) -> Result<()> {
        self.controller.validate()?;
        self.directory.validate()?;
        self.credential.validate()?;
        self.witness.validate()?;
        require(
            self.mode == expected_mode
                && self.boot == self.controller.boot
                && self.credential != self.witness
                && self.request_sha256 == self.request.fingerprint()?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../tests/support/fixtures/macos_profile_v1.json"
        ))
        .unwrap()
    }
    fn read<T: DeserializeOwned>(value: &Value) -> T {
        parse_metadata(&serde_json::to_vec(value).unwrap()).unwrap()
    }
    #[test]
    fn public_contract_golden_domains_match() {
        let v = vectors();
        let profile: RuntimeProfile = read(&v["profile"]);
        let scope: HostScope = read(&v["host_scope"]);
        let request: RequestMetadata = read(&v["request_metadata"]);
        let original: Runtime = read(&v["original_runtime"]);
        assert_eq!(
            profile.core().fingerprint().unwrap(),
            v["profile_core_sha256"]
        );
        assert_eq!(profile.fingerprint().unwrap(), v["profile_sha256"]);
        assert_eq!(scope.fingerprint().unwrap(), v["host_scope_sha256"]);
        assert_eq!(request.fingerprint().unwrap(), v["request_sha256"]);
        assert_eq!(
            runtime_fingerprint(v["runtime_name"].as_str().unwrap(), &original).unwrap(),
            v["runtime_sha256"]
        );
        request
            .matches(
                v["runtime_name"].as_str().unwrap(),
                &original,
                &profile,
                &scope,
            )
            .unwrap();
        let qualification: Qualification = read(&v["qualification"]);
        qualification.matches(&profile.core()).unwrap();
        assert_ne!(
            profile.core().check_fingerprint().unwrap(),
            profile.fingerprint().unwrap()
        );
    }
    #[test]
    fn lexical_and_deployment_errors_fail_before_files_or_permits() {
        for bytes in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"a":1.0}"#,
            br#"{"a":1e0}"#,
            br#"{"a":NaN}"#,
            br#"{"a":0}null"#,
        ] {
            assert!(parse_metadata::<Value>(bytes).is_err());
        }
        let mut v = vectors()["profile"].clone();
        v["qualification"] = Value::Null;
        assert!(parse_metadata::<RuntimeProfile>(&serde_json::to_vec(&v).unwrap()).is_err());
        let mut p: RuntimeProfile = read(&vectors()["profile"]);
        p.code.push(p.vmm.clone());
        assert!(p.validate().is_err());
        p = read(&vectors()["profile"]);
        p.guest.command = "/x/../escape".into();
        assert!(p.validate().is_err());
        let mut q: Qualification = read(&vectors()["qualification"]);
        q.checks.runtime_initialize = false;
        assert!(
            q.matches(&read::<RuntimeProfile>(&vectors()["profile"]).core())
                .is_err()
        );
    }
    #[test]
    fn check_candidates_require_explicit_qualification_and_cannot_be_production_null() {
        let mut profile = vectors()["profile"].clone();
        profile["qualification"] = Value::Null;
        let set = serde_json::json!({"format": PROFILE_FORMAT, "runtimes": {"vm": profile}});
        let bytes = serde_json::to_vec(&set).unwrap();
        let candidate = CheckCandidateSet::parse(&bytes).unwrap();
        assert!(candidate.runtimes["vm"].qualification.is_none());
        assert!(ProfileSet::parse(&bytes).is_err());
        let mut missing = set;
        missing["runtimes"]["vm"]
            .as_object_mut()
            .unwrap()
            .remove("qualification");
        assert!(CheckCandidateSet::parse(&serde_json::to_vec(&missing).unwrap()).is_err());
    }
}
