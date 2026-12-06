//! Value-free Windows/Linux plain-custody metadata and domain fingerprints.
//! Parsing a descriptor neither admits execution nor creates native authority.
use crate::{
    Error, Result,
    definition::{Permission, Runtime, WorkdirPolicy},
    permission::ExecutionPolicy,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, Visitor},
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, path::Path};

pub const MAX_METADATA_BYTES: usize = 1024 * 1024;
pub const MAX_ASSET_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Executor {
    #[serde(rename = "agent-plain-v1/windows-job-v1")]
    WindowsJob,
    #[serde(rename = "agent-plain-v1/linux-cgroup-v1")]
    LinuxCgroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Environment {
    #[serde(rename = "inherit-host-parent-v1")]
    InheritHostParent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Workspace {
    #[serde(rename = "host-unchanged-v1")]
    HostUnchanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

impl Asset {
    fn validate_shape(&self) -> Result<()> {
        require(
            !self.path.is_empty()
                && !self.path.contains('\0')
                && valid_digest(&self.sha256)
                && (1..=MAX_ASSET_BYTES).contains(&self.bytes),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "backend", deny_unknown_fields)]
pub enum Deployment {
    #[serde(rename = "windows-job-v1")]
    WindowsJob { launcher: Asset },
    #[serde(rename = "linux-cgroup-v1")]
    LinuxCgroup {
        launcher: Asset,
        cgroup_root: String,
    },
}

impl Deployment {
    pub fn executor(&self) -> Executor {
        match self {
            Self::WindowsJob { .. } => Executor::WindowsJob,
            Self::LinuxCgroup { .. } => Executor::LinuxCgroup,
        }
    }
    pub fn launcher(&self) -> &Asset {
        match self {
            Self::WindowsJob { launcher } | Self::LinuxCgroup { launcher, .. } => launcher,
        }
    }
    /// Host-local configuration validation, without opening or trusting assets.
    /// Foreign deployment metadata may be decoded but cannot pass local admission.
    pub fn validate_local(&self) -> Result<()> {
        self.validate_shape()?;
        match self {
            Self::WindowsJob { launcher } => {
                require(cfg!(windows) && Path::new(&launcher.path).is_absolute())
            }
            Self::LinuxCgroup {
                launcher,
                cgroup_root,
            } => require(
                cfg!(target_os = "linux")
                    && Path::new(&launcher.path).is_absolute()
                    && Path::new(cgroup_root).is_absolute(),
            ),
        }
    }
    pub fn validate_shape(&self) -> Result<()> {
        self.launcher().validate_shape()?;
        match self {
            Self::WindowsJob { launcher } => require(windows_absolute(&launcher.path)),
            Self::LinuxCgroup {
                launcher,
                cgroup_root,
            } => require(posix_absolute(&launcher.path) && posix_absolute(cgroup_root)),
        }
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.validate_shape()?;
        hash("plain-agent-deployment/v1", self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeBinding {
    pub executor: Executor,
    pub runtime_sha256: String,
    pub deployment_sha256: String,
    pub environment: Environment,
    pub workspace: Workspace,
    pub scope_sha256: String,
}
impl NodeBinding {
    pub fn validate(&self) -> Result<()> {
        require(
            valid_digest(&self.runtime_sha256)
                && valid_digest(&self.deployment_sha256)
                && valid_digest(&self.scope_sha256),
        )
    }
    pub fn fingerprint(&self) -> Result<String> {
        self.validate()?;
        hash("plain-agent-descriptor/v1", self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub v: u32,
    #[serde(deserialize_with = "unique_map")]
    pub nodes: BTreeMap<String, NodeBinding>,
    #[serde(deserialize_with = "unique_map")]
    pub deployments: BTreeMap<String, Deployment>,
}
impl Descriptor {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value: Self = super::macos_model::parse_metadata(bytes)?;
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<()> {
        require(self.v == 1 && !self.nodes.is_empty() && !self.deployments.is_empty())?;
        require(crate::event::canonical_encode(self)?.len() <= MAX_METADATA_BYTES)?;
        for (digest, profile) in &self.deployments {
            require(valid_digest(digest) && profile.fingerprint()? == *digest)?;
        }
        for (name, binding) in &self.nodes {
            require(crate::definition::identifier(name))?;
            binding.validate()?;
            let deployment = self
                .deployments
                .get(&binding.deployment_sha256)
                .ok_or(Error::Configuration)?;
            require(deployment.executor() == binding.executor)?;
        }
        Ok(())
    }
}

fn unique_map<'de, D, T>(d: D) -> std::result::Result<BTreeMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Unique<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for Unique<T> {
        type Value = BTreeMap<String, T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object with unique metadata keys")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, T>()? {
                if result.insert(key, value).is_some() {
                    return Err(de::Error::custom("duplicate metadata key"));
                }
            }
            Ok(result)
        }
    }
    d.deserialize_map(Unique(std::marker::PhantomData))
}

#[derive(Serialize)]
pub struct ScopeInput<'a> {
    pub executor: Executor,
    pub runtime_sha256: &'a str,
    pub deployment_sha256: &'a str,
    pub environment: Environment,
    pub workspace: Workspace,
    pub workspace_path: &'a str,
    pub workdir_policy: &'a WorkdirPolicy,
    pub permission: &'a Permission,
    pub execution_policy: &'a Option<ExecutionPolicy>,
}
impl ScopeInput<'_> {
    pub fn fingerprint(&self) -> Result<String> {
        require(
            valid_digest(self.runtime_sha256)
                && valid_digest(self.deployment_sha256)
                && !self.workspace_path.contains('\0')
                && Path::new(self.workspace_path).is_absolute(),
        )?;
        hash("plain-agent-scope/v1", self)
    }
}

pub fn runtime_fingerprint(runtime: &Runtime) -> Result<String> {
    hash("plain-agent-runtime/v1", runtime)
}
pub fn definition_fingerprint(snapshot: &str) -> Result<String> {
    #[derive(Serialize)]
    struct Exact<'a> {
        snapshot_utf8: &'a str,
    }
    hash(
        "plain-agent-definition/v1",
        &Exact {
            snapshot_utf8: snapshot,
        },
    )
}
fn hash<T: Serialize>(domain: &str, value: &T) -> Result<String> {
    let mut result = Sha256::new();
    result.update(domain.as_bytes());
    result.update([0]);
    result.update(crate::event::canonical_encode(value)?.as_bytes());
    Ok(format!("{:x}", result.finalize()))
}
fn valid_digest(value: &str) -> bool {
    super::macos_model::valid_digest(value)
}
fn require(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(Error::Configuration)
    }
}
fn posix_absolute(value: &str) -> bool {
    value.starts_with('/')
        && !value.starts_with("//")
        && !value.contains('\0')
        && !value.contains('\\')
}
fn windows_absolute(value: &str) -> bool {
    if value.contains('\0') || value.is_empty() {
        return false;
    }
    if cfg!(windows) {
        return Path::new(value).is_absolute();
    }
    // Shape-only decoding on another host. Local admission still uses its native
    // Path parser and rejects a foreign executor; this check grants no file access.
    let bytes = value.as_bytes();
    (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/'))
        || value.strip_prefix("\\\\").is_some_and(|tail| {
            let mut pieces = tail.split('\\');
            matches!((pieces.next(), pieces.next()), (Some(a), Some(b)) if !a.is_empty() && !b.is_empty())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn public_descriptor() -> serde_json::Value {
        json!({"v":1,"nodes":{"agent":{
            "executor":"agent-plain-v1/linux-cgroup-v1",
            "runtime_sha256":"4d799a99296a5cff53923c1379f5df51ac016d063f210e46c4964cbf94a15136",
            "deployment_sha256":"3664e1998fd4fe0356bbeaa56333158c14b42391099770ae8f65398fc38f9765",
            "environment":"inherit-host-parent-v1","workspace":"host-unchanged-v1",
            "scope_sha256":"b".repeat(64)}},"deployments":{
            "3664e1998fd4fe0356bbeaa56333158c14b42391099770ae8f65398fc38f9765":{
                "backend":"linux-cgroup-v1","launcher":{"path":"/test/launcher","sha256":"a".repeat(64),"bytes":1},
                "cgroup_root":"/sys/fs/cgroup/demo"}}})
    }

    #[test]
    fn domain_vectors_preserve_exact_snapshot_and_runtime_array_order() {
        let runtime = Runtime {
            command: "demo".into(),
            args: vec![],
            idle_ttl: "5m".into(),
            secret_env_allowlist: vec![],
        };
        assert_eq!(
            runtime_fingerprint(&runtime).unwrap(),
            "4d799a99296a5cff53923c1379f5df51ac016d063f210e46c4964cbf94a15136"
        );
        let descriptor =
            Descriptor::parse(&serde_json::to_vec(&public_descriptor()).unwrap()).unwrap();
        let profile = descriptor.deployments.values().next().unwrap();
        assert_eq!(
            profile.fingerprint().unwrap(),
            "3664e1998fd4fe0356bbeaa56333158c14b42391099770ae8f65398fc38f9765"
        );
        assert_eq!(
            descriptor.nodes["agent"].fingerprint().unwrap(),
            "aef90bb58874985e7515e1f7d581664cb10693f585d7bf13b3c0947aa4572c7c"
        );
        assert_eq!(
            definition_fingerprint("{\"a\":1}").unwrap(),
            "8a10ebd6efe557ff89403f7f9e48bba1bb913eda3a234c43b30e77213bd916cc"
        );
        assert_eq!(
            definition_fingerprint("{ \"a\": 1 }").unwrap(),
            "2d68f4149161f50192d95066ba6556556f376c8686a7e2aea78cdae1a3c3e168"
        );
        let mut ordered = runtime.clone();
        ordered.args = vec!["first".into(), "second".into()];
        let mut reversed = ordered.clone();
        reversed.args.reverse();
        assert_ne!(
            runtime_fingerprint(&ordered).unwrap(),
            runtime_fingerprint(&reversed).unwrap()
        );
    }

    #[test]
    fn rejects_confused_metadata_and_asset_boundaries() {
        let bytes = serde_json::to_vec(&public_descriptor()).unwrap();
        let valid = String::from_utf8(bytes).unwrap();
        for bad in [
            valid.replacen("\"v\":1", "\"v\":1,\"v\":1", 1),
            valid.replacen("\"v\":1", "\"v\":1.0", 1),
            valid.replacen("\"v\":1", "\"v\":null", 1),
            valid.replacen("\"v\":1", "\"v\":1,\"auth\":{}", 1),
        ] {
            assert!(Descriptor::parse(bad.as_bytes()).is_err());
        }
        let mut huge = vec![b' '; MAX_METADATA_BYTES];
        huge.extend_from_slice(valid.as_bytes());
        assert!(Descriptor::parse(&huge).is_err());
        for path in ["relative", "", "//foreign", "/bad\0path"] {
            let profile = Deployment::LinuxCgroup {
                launcher: Asset {
                    path: path.into(),
                    sha256: "a".repeat(64),
                    bytes: 1,
                },
                cgroup_root: "/cgroup".into(),
            };
            assert!(profile.validate_shape().is_err());
        }
        let mut value = public_descriptor();
        value["nodes"]["agent"]["executor"] = json!("agent-plain-v1/windows-job-v1");
        assert!(Descriptor::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        value = public_descriptor();
        value["nodes"]["agent"]["environment"] = json!("clear-and-inject");
        assert!(Descriptor::parse(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
