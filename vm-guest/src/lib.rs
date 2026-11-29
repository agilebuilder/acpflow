//! Internal fixed guest bootstrap support, never a Runtime SDK or host agent.
use serde::{Deserialize, Serialize};
#[derive(Debug)]
pub enum Error {
    Configuration,
    Corrupt,
    Storage,
    Transition,
    AgentTimeout,
    Definition(String),
}
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn valid_nonce(nonce: &str) -> bool {
    uuid::Uuid::parse_str(nonce).is_ok_and(|id| id.to_string() == nonce)
}
pub mod privacy {
    pub const FORMAT: &str = "agent-redacted/v1";
}
pub mod definition {
    use super::*;
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Runtime {
        pub command: String,
        pub args: Vec<String>,
        pub idle_ttl: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub secret_env_allowlist: Vec<String>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum Permission {
        Inherit,
        AutoApprove,
        RequireApproval,
    }
}
pub mod event {
    use super::*;
    use serde_json::Value;
    pub fn canonical_encode<T: Serialize>(value: &T) -> Result<String> {
        fn ordered(value: Value) -> Value {
            match value {
                Value::Object(map) => Value::Object(
                    map.into_iter()
                        .collect::<std::collections::BTreeMap<_, _>>()
                        .into_iter()
                        .map(|(key, value)| (key, ordered(value)))
                        .collect(),
                ),
                Value::Array(values) => Value::Array(values.into_iter().map(ordered).collect()),
                other => other,
            }
        }
        serde_json::to_string(&ordered(
            serde_json::to_value(value).map_err(|_| Error::Storage)?,
        ))
        .map_err(|_| Error::Storage)
    }
}
pub mod vault {
    pub mod bindings {
        use crate::{Error, Result};
        use std::collections::BTreeSet;
        fn invalid() -> Error {
            Error::Definition("invalid or unavailable secret declaration".into())
        }
        fn env_name(name: &str) -> bool {
            !name.is_empty()
                && name.len() <= 128
                && name.bytes().enumerate().all(|(i, b)| {
                    b.is_ascii_uppercase() || b == b'_' || (i > 0 && b.is_ascii_digit())
                })
                && ![
                    "PATH",
                    "SYSTEMROOT",
                    "COMSPEC",
                    "HOME",
                    "USERPROFILE",
                    "TEMP",
                    "TMP",
                    "NODE_OPTIONS",
                    "PYTHONPATH",
                    "PYTHONHOME",
                    "SHELL",
                    "PWD",
                    "OLDPWD",
                    "PS1",
                    "PS2",
                    "PS4",
                    "PROMPT",
                    "USER",
                    "USERNAME",
                    "LOGNAME",
                    "HOMEDRIVE",
                    "HOMEPATH",
                    "HOMESHARE",
                    "PYTHONSTARTUP",
                    "PYTHONINSPECT",
                    "PYTHONBREAKPOINT",
                    "PYTHONWARNINGS",
                    "PYTHONUSERBASE",
                    "PYTHONPLATLIBDIR",
                    "PYTHONPYCACHEPREFIX",
                    "PYTHONEXECUTABLE",
                    "PYTHONIOENCODING",
                    "NODE_PATH",
                    "NODE_EXTRA_CA_CERTS",
                    "NODE_ICU_DATA",
                    "NODE_REPL_HISTORY",
                    "NODE_TLS_REJECT_UNAUTHORIZED",
                    "NODE_V8_COVERAGE",
                    "WINDIR",
                    "SYSTEMDRIVE",
                    "PATHEXT",
                    "APPDATA",
                    "LOCALAPPDATA",
                    "PROGRAMDATA",
                    "ALLUSERSPROFILE",
                    "PSMODULEPATH",
                    "ENV",
                    "BASH_ENV",
                    "SHELLOPTS",
                    "BASHOPTS",
                    "CDPATH",
                    "IFS",
                    "RUBYOPT",
                    "RUBYLIB",
                    "PERL5OPT",
                    "PERL5LIB",
                    "JAVA_TOOL_OPTIONS",
                    "JDK_JAVA_OPTIONS",
                    "_JAVA_OPTIONS",
                ]
                .contains(&name)
                && !["LD_", "DYLD_", "GIT_", "SSH_", "DOTNET_", "COMPLUS_"]
                    .iter()
                    .any(|p| name.starts_with(p))
        }
        pub(crate) fn validate_allowlist(names: &[String]) -> Result<()> {
            if names.len() > 64
                || names.iter().any(|name| !env_name(name))
                || names.iter().collect::<BTreeSet<_>>().len() != names.len()
            {
                return Err(invalid());
            }
            Ok(())
        }
    }
}
#[path = "../../src/agent_process/macos_model.rs"]
pub mod macos_model;
#[path = "../../src/agent_process/macos_wire.rs"]
pub mod macos_wire;
pub mod manifest;

pub mod preparing;

pub mod relay;

#[cfg(unix)]
pub mod relay_unix;
