mod cli_secrets;
use acpflow::{
    Error, Result,
    definition::LoadedDefinition,
    engine::{Engine, Observer, Outcome},
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::Write,
    path::Path,
    process::ExitCode,
    sync::{Arc, Mutex},
};
fn usage() -> Error {
    Error::Definition("usage: acpflow vm-check --agent-vm-profiles <absolute-candidate> --runtime <name> --out <new-absolute-file> | validate <flow> [--input <json>] | run <flow> --input <json> --db <db> --id <id> --workspace <dir> [--events <jsonl>] [--output <json>] [--agent-cgroup-root <absolute-domain>] [--agent-vm-profiles <absolute-file>] | resume --db <db> [--id <id>] [--events <jsonl>] [--output <json>] [--key-file <absolute-keyring>] [--agent-cgroup-root <absolute-domain>] [--agent-vm-profiles <absolute-file>] | secrets init/set/list/rotate-key/retire-key/change-password --db <db> --key-file <absolute-keyring> [--name <name>] [--epoch <epoch>] | status/events/cancel --db <db> [--id <id>]".into())
}
struct Args {
    positional: Vec<OsString>,
    options: BTreeMap<String, OsString>,
}
impl Args {
    fn parse(values: impl Iterator<Item = OsString>) -> Result<Self> {
        let mut args = Self {
            positional: Vec::new(),
            options: BTreeMap::new(),
        };
        let mut values = values;
        while let Some(value) = values.next() {
            if value.to_string_lossy().starts_with("--") {
                let key = value.to_str().ok_or_else(usage)?.to_string();
                let value = if matches!(key.as_str(), "--approve" | "--reject" | "--details") {
                    OsString::from("true")
                } else {
                    values.next().ok_or_else(usage)?
                };
                if value.to_string_lossy().starts_with("--")
                    || args.options.insert(key, value).is_some()
                {
                    return Err(usage());
                }
            } else {
                args.positional.push(value);
            }
        }
        Ok(args)
    }
    fn allow(&self, keys: &[&str], positional: usize) -> Result<()> {
        if self.positional.len() != positional
            || self.options.keys().any(|k| !keys.contains(&k.as_str()))
        {
            return Err(usage());
        }
        Ok(())
    }
    fn required(&self, key: &str) -> Result<&OsString> {
        self.options.get(key).ok_or_else(usage)
    }
    fn text(&self, key: &str) -> Result<&str> {
        self.required(key)?.to_str().ok_or_else(usage)
    }
    fn path(&self, key: &str) -> Result<&Path> {
        Ok(Path::new(self.required(key)?))
    }
    fn optional_text(&self, key: &str) -> Result<Option<&str>> {
        self.options
            .get(key)
            .map(|v| v.to_str().ok_or_else(usage))
            .transpose()
    }
}
fn json_file(path: &Path) -> Result<Value> {
    serde_json::from_slice(&std::fs::read(path).map_err(|_| Error::Configuration)?)
        .map_err(|_| Error::Configuration)
}
fn print(value: &impl serde::Serialize) -> Result<()> {
    let text = serde_json::to_string(value).map_err(|_| Error::Storage)?;
    writeln!(std::io::stdout().lock(), "{text}").map_err(|_| Error::Storage)
}
fn observer(path: Option<&OsString>) -> Result<Observer> {
    let file = path
        .map(|p| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .map(Mutex::new)
                .map_err(|_| Error::Storage)
        })
        .transpose()?;
    Ok(Arc::new(move |event| {
        print(event)?;
        if let Some(file) = &file {
            let text = serde_json::to_string(event).map_err(|_| Error::Storage)?;
            writeln!(file.lock().unwrap(), "{text}").map_err(|_| Error::Storage)?;
        }
        Ok(())
    }))
}
fn result(outcome: &Outcome, output: Option<&OsString>) -> Result<bool> {
    if let Some(path) = output {
        let bytes = serde_json::to_vec_pretty(&outcome.output).map_err(|_| Error::Storage)?;
        std::fs::write(path, bytes).map_err(|_| Error::Storage)?;
    }
    print(&json!({"kind":"flow_result","id":outcome.id,"status":outcome.status}))?;
    Ok(!matches!(
        outcome.status,
        FlowStatus::Failed | FlowStatus::Cancelled
    ))
}
async fn execute(args: &Args, create: bool) -> Result<bool> {
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    if args.options.contains_key("--agent-vm-profiles") {
        return Err(Error::Configuration);
    }
    let loaded = if create {
        let loaded = LoadedDefinition::load(Path::new(&args.positional[0]))?;
        let input = json_file(args.path("--input")?)?;
        loaded.validate_input(&input)?;
        Some((loaded, input))
    } else {
        None
    };
    let store = Store::open(args.path("--db")?)?;
    let ids = if create {
        vec![args.text("--id")?.to_string()]
    } else if let Some(id) = args.optional_text("--id")? {
        vec![id.to_string()]
    } else {
        acpflow::recovery::scan(&store)?
            .into_iter()
            .map(|(id, _)| {
                Ok(if store.fan_out_parent(&id)?.is_none() {
                    Some(id)
                } else {
                    None
                })
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .collect()
    };
    if !create && args.options.contains_key("--output") && !args.options.contains_key("--id") {
        return Err(usage());
    }
    let policy = if create {
        let permission_policy = match args
            .optional_text("--permission-policy")?
            .unwrap_or("human")
        {
            "auto" => acpflow::permission::PermissionPolicy::Auto,
            "human" => acpflow::permission::PermissionPolicy::Human,
            "host" => acpflow::permission::PermissionPolicy::Host,
            _ => return Err(usage()),
        };
        if args.options.contains_key("--simulate-host")
            && permission_policy != acpflow::permission::PermissionPolicy::Host
        {
            return Err(usage());
        }
        let simulated_host = match args.optional_text("--simulate-host")?.unwrap_or("pending") {
            "approve" => acpflow::permission::HostDecision::Approve,
            "reject" => acpflow::permission::HostDecision::Reject,
            "pending" => acpflow::permission::HostDecision::Pending,
            _ => return Err(usage()),
        };
        acpflow::permission::ExecutionPolicy {
            permission_policy,
            simulated_host,
        }
    } else {
        acpflow::permission::ExecutionPolicy::default()
    };
    let needs_vault = if let Some((definition, _)) = &loaded {
        definition.definition.nodes.iter().any(|node| match node {
            acpflow::definition::Node::Code(code) => !code.secrets.is_empty(),
            acpflow::definition::Node::Agent(agent) => !agent.secrets.is_empty(),
            _ => false,
        })
    } else {
        ids.iter()
            .map(|id| {
                store
                    .flow(id)
                    .map(|flow| flow.definition.secret_bindings.is_some())
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .any(|value| value)
    };
    let capability = if needs_vault {
        args.options
            .get("--key-file")
            .map(|key| cli_secrets::LazyVault::new(args.path("--db")?, Path::new(key)))
            .transpose()?
    } else {
        None
    };
    let mut engine =
        Engine::new(store, observer(args.options.get("--events"))?).with_policy(policy);
    if let Some(vault) = capability {
        engine = engine.with_vault_resolver(Arc::new(vault))?;
    }
    if let Some(root) = args.options.get("--agent-cgroup-root") {
        engine = engine.with_agent_cgroup_root(Path::new(root));
    }
    if let Some(path) = args.options.get("--agent-vm-profiles") {
        engine = engine.with_agent_vm_profiles(Path::new(path))?;
    }
    let engine = Arc::new(engine);
    if let Some((definition, input)) = loaded {
        engine.create(&ids[0], &definition, &input, args.path("--workspace")?)?;
    }
    let signal_engine = engine.clone();
    let signal_ids = ids.clone();
    let signal = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            for id in signal_ids {
                let _ = signal_engine.cancel(&id);
            }
        }
    });
    let execution = async {
        let mut success = true;
        for id in ids {
            let outcome = engine.drive(&id).await?;
            success &= result(&outcome, args.options.get("--output"))?;
        }
        Ok(success)
    }
    .await;
    signal.abort();
    let _ = signal.await;
    engine.shutdown().await;
    execution
}
async fn run() -> Result<bool> {
    let mut values = std::env::args_os().skip(1);
    let command = values.next().ok_or_else(usage)?;
    let args = Args::parse(values)?;
    match command.to_str().ok_or_else(usage)? {
        "vm-check" => {
            args.allow(&["--agent-vm-profiles", "--runtime", "--out"], 0)?;
            let candidate = args.path("--agent-vm-profiles")?;
            let runtime = args.text("--runtime")?;
            let out = args.path("--out")?;
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                let asset =
                    acpflow::agent_process::macos_check_run::run(candidate, runtime, out).await?;
                print(&asset)?;
                Ok(true)
            }
            #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
            {
                let _ = (candidate, runtime, out);
                Err(Error::Configuration)
            }
        }

        "secrets" => cli_secrets::manage(&args),
        "approvals" => {
            args.allow(&["--db", "--id", "--request", "--details"], 0)?;
            let store = Store::open(args.path("--db")?)?;
            if args.options.contains_key("--details") {
                if args.options.contains_key("--id") {
                    return Err(usage());
                }
                print(&store.approval_details(args.text("--request")?)?)?;
            } else {
                if args.options.contains_key("--request") {
                    return Err(usage());
                }
                for request in store.pending_approvals(args.optional_text("--id")?)? {
                    print(&request)?;
                }
            }
            Ok(true)
        }
        "decide" => {
            args.allow(
                &[
                    "--db",
                    "--node",
                    "--request",
                    "--approve",
                    "--reject",
                    "--comment",
                ],
                0,
            )?;
            let approved = args.options.contains_key("--approve");
            if approved == args.options.contains_key("--reject") {
                return Err(usage());
            }
            let mut store = Store::open(args.path("--db")?)?;
            let result = store.decide(
                args.text("--node")?,
                args.optional_text("--request")?,
                approved,
                args.optional_text("--comment")?.unwrap_or(""),
            )?;
            print(&json!({"accepted":true,"inserted":result.inserted,"resume_required":true}))?;
            Ok(true)
        }
        "outbox" => {
            args.allow(
                &[
                    "--db",
                    "--consumer",
                    "--limit",
                    "--event",
                    "--receipt",
                    "--cycle",
                ],
                1,
            )?;
            let mut store = Store::open(args.path("--db")?)?;
            let consumer = args.text("--consumer")?;
            match args.positional[0].to_str().ok_or_else(usage)? {
                "pull" => {
                    args.allow(&["--db", "--consumer", "--limit"], 1)?;
                    let limit = args
                        .optional_text("--limit")?
                        .map(|n| n.parse::<usize>().map_err(|_| usage()))
                        .transpose()?
                        .unwrap_or(1);
                    for delivery in store.outbox_claim(consumer, limit)? {
                        print(&delivery)?;
                    }
                }
                "ack" | "nack" => {
                    args.allow(&["--db", "--consumer", "--event", "--receipt"], 1)?;
                    if args.positional[0] == "ack" {
                        store.outbox_ack(
                            consumer,
                            args.text("--event")?,
                            args.text("--receipt")?,
                        )?;
                    } else {
                        store.outbox_nack(
                            consumer,
                            args.text("--event")?,
                            args.text("--receipt")?,
                        )?;
                    }
                    print(&json!({"accepted":true}))?;
                }
                "dead" => {
                    args.allow(&["--db", "--consumer"], 1)?;
                    for entry in store.outbox_dead(consumer)? {
                        print(&entry)?;
                    }
                }
                "retry" => {
                    args.allow(&["--db", "--consumer", "--event", "--cycle"], 1)?;
                    store.outbox_retry(
                        consumer,
                        args.text("--event")?,
                        args.text("--cycle")?.parse().map_err(|_| usage())?,
                    )?;
                    print(&json!({"accepted":true}))?;
                }
                _ => return Err(usage()),
            }
            Ok(true)
        }
        "validate" => {
            args.allow(&["--input"], 1)?;
            let loaded = LoadedDefinition::load(Path::new(&args.positional[0]))?;
            if let Some(path) = args.options.get("--input") {
                loaded.validate_input(&json_file(Path::new(path))?)?;
            }
            println!("valid: def_version={}", loaded.def_version);
            Ok(true)
        }
        "run" => {
            args.allow(
                &[
                    "--input",
                    "--db",
                    "--id",
                    "--workspace",
                    "--events",
                    "--output",
                    "--permission-policy",
                    "--simulate-host",
                    "--key-file",
                    "--agent-cgroup-root",
                    "--agent-vm-profiles",
                ],
                1,
            )?;
            args.required("--input")?;
            args.required("--db")?;
            args.required("--id")?;
            args.required("--workspace")?;
            execute(&args, true).await
        }
        "resume" => {
            args.allow(
                &[
                    "--db",
                    "--id",
                    "--events",
                    "--output",
                    "--key-file",
                    "--agent-cgroup-root",
                    "--agent-vm-profiles",
                ],
                0,
            )?;
            execute(&args, false).await
        }
        "events" => {
            args.allow(&["--db", "--id", "--after"], 0)?;
            let store = Store::open_read_only(args.path("--db")?)?;
            let after = args
                .optional_text("--after")?
                .map(|s| s.parse::<i64>().map_err(|_| usage()))
                .transpose()?
                .unwrap_or(0);
            if after < 0 {
                return Err(usage());
            }
            let id = args.optional_text("--id")?;
            if let Some(id) = id {
                store.flow(id)?;
            }
            for event in store.events_after(after)? {
                if id.is_none_or(|id| event.flow_instance_id == id) {
                    print(&event)?;
                }
            }
            Ok(true)
        }
        "status" => {
            args.allow(&["--db", "--id"], 0)?;
            let store = Store::open_read_only(args.path("--db")?)?;
            acpflow::recovery::scan(&store)?;
            let flows = if let Some(id) = args.optional_text("--id")? {
                vec![store.flow(id)?]
            } else {
                store.flows()?
            };
            for flow in flows {
                let nodes=store.nodes(&flow.id)?.iter().map(|n|json!({"id":n.node_id,"attempt":n.attempt,"status":n.status,"usage":n.output_envelope.as_ref().map(|e|&e.usage)})).collect::<Vec<_>>();
                print(
                    &json!({"id":flow.id,"status":flow.status,"def_version":flow.def_version,"nodes":nodes}),
                )?;
            }
            Ok(true)
        }
        "cancel" => {
            args.allow(&["--db", "--id"], 0)?;
            let engine = Engine::new(Store::open(args.path("--db")?)?, observer(None)?);
            engine.cancel(args.text("--id")?)?;
            engine.shutdown().await;
            Ok(true)
        }
        _ => Err(usage()),
    }
}
#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
