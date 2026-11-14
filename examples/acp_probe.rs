//! Inspect normalized usage without exposing prompt or Agent text in logs.
use acpflow::{
    acp::{EventSink, Pool},
    definition::{Permission, Runtime},
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    runtimes: BTreeMap<String, Runtime>,
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: acp_probe <runtimes.yaml> <runtime-id> <workspace> <events.jsonl>".into(),
        );
    }
    let registry: Registry =
        serde_yaml::from_slice(&std::fs::read(&args[0])?).map_err(|_| "invalid registry")?;
    let runtime = registry
        .runtimes
        .get(args[1].to_str().ok_or("invalid runtime id")?)
        .ok_or("unknown runtime")?;
    let workspace = PathBuf::from(&args[2]);
    std::fs::create_dir_all(&workspace)?;
    let log = Arc::new(Mutex::new(std::fs::File::create(&args[3])?));
    let sink: EventSink = Arc::new(move |kind, payload| {
        let payload = acpflow::event::redact(&payload, &[]);
        writeln!(
            log.lock().unwrap(),
            "{}",
            serde_json::json!({"kind":kind,"payload":payload})
        )
        .map_err(|_| acpflow::Error::Storage)
    });
    let pool = Pool::new(1);
    let result = async {
        let session = pool
            .get_or_spawn(
                ("probe", "probe"),
                runtime,
                &workspace,
                &[],
                &Permission::Inherit,
                sink.clone(),
            )
            .await?;
        session
            .open(None, sink.clone(), Arc::new(|_| Ok(())))
            .await?;
        let turn = session
            .prompt(
                "Reply with exactly the word READY. Do not use any tools.",
                sink,
                CancellationToken::new(),
                Duration::from_secs(180),
            )
            .await?;
        println!(
            "{}",
            serde_json::json!({"usage":turn.usage,"stop_reason":turn.stop_reason})
        );
        Ok::<(), acpflow::Error>(())
    }
    .await;
    pool.shutdown().await;
    result?;
    Ok(())
}
