//! Trusted local operator helpers. None are reachable over integration RPC.
use super::profile::{LaunchProfile, Registration};
use crate::{Error, Result, definition::LoadedDefinition, vault::private_file::PrivateFile};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

/// Non-serving CLI commands return only public catalog metadata, never a token.
pub fn command(name: &str, args: &[OsString]) -> Result<serde_json::Value> {
    let mut flags = BTreeMap::<String, OsString>::new();
    if !args.len().is_multiple_of(2) {
        return Err(Error::Configuration);
    }
    for pair in args.as_chunks::<2>().0 {
        let flag = pair[0].to_str().ok_or(Error::Configuration)?;
        if !flag.starts_with("--") || flags.insert(flag.into(), pair[1].clone()).is_some() {
            return Err(Error::Configuration);
        }
    }
    let mut path = |key: &str| -> Result<PathBuf> {
        flags
            .remove(key)
            .map(PathBuf::from)
            .ok_or(Error::Configuration)
    };
    match name {
        "guard-upgrade" => {
            let database = path("--db")?;
            let backup = path("--backup")?;
            if !flags.is_empty() {
                return Err(Error::Configuration);
            }
            Ok(serde_json::json!({"guardFormat":super::upgrade::guard2(&database,&backup)?}))
        }
        "private-dir" => {
            let directory = path("--path")?;
            if !flags.is_empty() {
                return Err(Error::Configuration);
            }
            LaunchProfile::create_directory(&directory)?;
            Ok(serde_json::json!({"created":true}))
        }
        "plain-host" | "plain-code-host" => {
            let database = path("--db")?;
            let node = flags
                .remove("--node")
                .and_then(|value| value.into_string().ok())
                .ok_or(Error::Configuration)?;
            let launcher = flags
                .remove("--launcher")
                .map(PathBuf::from)
                .ok_or(Error::Configuration)?;
            let output = flags
                .remove("--out")
                .map(PathBuf::from)
                .ok_or(Error::Configuration)?;
            let worker = if name == "plain-code-host" {
                Some(
                    flags
                        .remove("--code-worker")
                        .map(PathBuf::from)
                        .ok_or(Error::Configuration)?,
                )
            } else {
                None
            };
            if !flags.is_empty() {
                return Err(Error::Configuration);
            }
            if let Some(worker) = worker {
                super::plain_code_host_file::PlainCodeHostFile::create(
                    &output, &database, &node, &launcher, &worker,
                )?;
            } else {
                super::plain_host_file::PlainHostFile::create(
                    &output, &database, &node, &launcher,
                )?;
            }
            Ok(serde_json::json!({"created":true}))
        }
        "init" => {
            let profile = path("--profile")?;
            let db = path("--db")?;
            let definition = path("--definition")?;
            let workspace = path("--workspace")?;
            let workflow = flags
                .remove("--workflow")
                .and_then(|s| s.into_string().ok())
                .ok_or(Error::Configuration)?;
            let worker = flags.remove("--worker").map(PathBuf::from);
            let interaction = match flags
                .remove("--interaction")
                .map(|s| s.into_string().map_err(|_| Error::Configuration))
                .transpose()?
            {
                None => 0,
                Some(value) if value == "workflow_approval" => 1,
                Some(value) if value == "tool_permission" => 2,
                Some(value) if value == "general_input" => 3,
                _ => return Err(Error::Configuration),
            };
            let questions = flags.remove("--questions").map(PathBuf::from);
            let plain_host = flags.remove("--plain-agent-host").map(PathBuf::from);
            let mixed = flags.remove("--plain-code-host").map(PathBuf::from);
            if mixed.is_some() && (plain_host.is_some() || worker.is_some() || interaction != 3) {
                return Err(Error::Configuration);
            }
            if plain_host.is_some() && (interaction != 3 || worker.is_some()) {
                return Err(Error::Configuration);
            }
            if (interaction == 3) != questions.is_some() {
                return Err(Error::Configuration);
            }
            if !flags.is_empty() {
                return Err(Error::Configuration);
            }
            let definition = LoadedDefinition::load(&definition)?;
            if let Some(questions) = questions {
                let mut bytes = Vec::new();
                std::fs::File::open(questions)
                    .map_err(|_| Error::Configuration)?
                    .take((super::question::MAX_POLICY_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map_err(|_| Error::Configuration)?;
                let questions = super::question::QuestionPolicy::parse(&bytes)
                    .map_err(|_| Error::Configuration)?;
                if let Some(host) = mixed {
                    let catalog = LaunchProfile::provision_plain_code_interactive(
                        &profile,
                        &db,
                        &[Registration {
                            id: &workflow,
                            definition: &definition,
                            workspace: &workspace,
                        }],
                        &questions,
                        &host,
                    )?;
                    return serde_json::to_value(catalog).map_err(|_| Error::Storage);
                }
                if let Some(host) = plain_host {
                    let catalog = LaunchProfile::provision_plain_interactive(
                        &profile,
                        &db,
                        &[Registration {
                            id: &workflow,
                            definition: &definition,
                            workspace: &workspace,
                        }],
                        &questions,
                        &host,
                    )?;
                    return serde_json::to_value(catalog).map_err(|_| Error::Storage);
                }
                let catalog = LaunchProfile::provision_interactive(
                    &profile,
                    &db,
                    &[Registration {
                        id: &workflow,
                        definition: &definition,
                        workspace: &workspace,
                    }],
                    &questions,
                    worker.as_deref(),
                )?;
                return serde_json::to_value(catalog).map_err(|_| Error::Storage);
            }
            let provision = match interaction {
                0 => LaunchProfile::provision,
                1 => LaunchProfile::provision_approvals,
                2 => LaunchProfile::provision_permissions,
                _ => return Err(Error::Configuration),
            };
            let catalog = provision(
                &profile,
                &db,
                &[Registration {
                    id: &workflow,
                    definition: &definition,
                    workspace: &workspace,
                }],
                worker.as_deref(),
            )?;
            serde_json::to_value(catalog).map_err(|_| Error::Storage)
        }
        "pair" => {
            let file = path("--file")?;
            let origin = flags
                .remove("--origin")
                .and_then(|s| s.into_string().ok())
                .ok_or(Error::Configuration)?;
            if !flags.is_empty() {
                return Err(Error::Configuration);
            }
            create_pairing_code(&file, &origin)?;
            Ok(serde_json::json!({"created":true}))
        }
        _ => Err(Error::Configuration),
    }
}

fn create_pairing_code(path: &Path, origin: &str) -> Result<()> {
    let url = url::Url::parse(origin).map_err(|_| Error::Configuration)?;
    if url.scheme() != "http"
        || url.host_str() != Some("127.0.0.1")
        || url.port().is_none()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || origin != url.origin().ascii_serialization()
    {
        return Err(Error::Configuration);
    }
    let file = PrivateFile::new(path).map_err(|_| Error::Configuration)?;
    let lock = file.try_lock().map_err(|_| Error::Busy)?;
    if file
        .read_if_exists()
        .map_err(|_| Error::Configuration)?
        .is_some()
    {
        return Err(Error::Conflict);
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|_| Error::Configuration)?;
    let code = Zeroizing::new(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Configuration)?
        .as_millis();
    let material = Zeroizing::new(
        serde_json::to_vec(
        &serde_json::json!({"v":1,"code":*code,"origin":origin,"createdAt":now,"expiresAt":now+300_000}),
        )
        .map_err(|_| Error::Storage)?,
    );
    file.write(&material, false, &lock)
        .map_err(|_| Error::Configuration)
}
