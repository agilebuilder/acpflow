//! Trusted local embedding using the same caller-scoped facade as transports.
//! Credentials stay in memory. This is not a sidecar or a recovery example.
use acpflow::{
    definition::LoadedDefinition,
    integration::{
        facade::Integration,
        request::{Command, Decision, Request},
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::json;
use std::{path::Path, sync::Arc};

type ExampleResult<T> = Result<T, &'static str>;

#[tokio::main]
async fn main() {
    if let Err(message) = run().await {
        eprintln!("Embedding example failed: {message}");
        std::process::exit(1);
    }
}

async fn run() -> ExampleResult<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [directory, worker, decision] = args.as_slice() else {
        return Err("usage: integration_embed NEW_DIRECTORY CODE_WORKER approve|reject");
    };
    let decision = match decision.to_str() {
        Some("approve") => Decision::Approve,
        Some("reject") => Decision::Reject,
        _ => return Err("decision must be approve or reject"),
    };
    let worker = Path::new(worker)
        .canonicalize()
        .map_err(|_| "Code worker is unavailable")?;
    if !worker.is_file() {
        return Err("Code worker must be a file");
    }
    let directory = Path::new(directory);
    // A fresh directory prevents accidental replacement of an existing database.
    // Select a user-private parent directory; Windows files inherit its ACL.
    let builder = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            builder
        }
        #[cfg(not(unix))]
        std::fs::DirBuilder::new()
    };
    builder
        .create(directory)
        .map_err(|_| "choose a new directory inside a user-private parent")?;
    let directory = directory
        .canonicalize()
        .map_err(|_| "example directory is unavailable")?;
    let definition_file = directory.join("flow.json");
    let workflow = json!({
        "acpflow_version": "1",
        "flow": {
            "id": "embedding-example", "contract_version": "1",
            "input_schema": {"type":"object", "additionalProperties":false},
            "outputs": [
                {"name":"approved", "from":"nodes.answer.output.structured.approved"},
                {"name":"value", "from":"nodes.answer.output.structured.value"}
            ]
        },
        "runtimes": {},
        "nodes": [
            {"id":"review", "type":"approval", "title":"Example business decision",
             "input":{"template":"Approve the example calculation?"},
             "approve_edge":"yes", "reject_edge":"no"},
            {"id":"answer", "type":"code", "input":{"source":"nodes.review.output"},
             "code":"return {approved: input.structured.approved === true, value: input.structured.approved ? 42 : 0};",
             "limits":{"timeout_ms":5000}}
        ],
        "edges": [
            {"id":"begin", "from":"start", "to":"review"},
            {"id":"yes", "from":"review", "to":"answer"},
            {"id":"no", "from":"review", "to":"answer"},
            {"id":"end", "from":"answer", "to":"end"}
        ]
    });
    std::fs::write(
        &definition_file,
        serde_json::to_vec_pretty(&workflow).map_err(|_| "workflow encoding failed")?,
    )
    .map_err(|_| "workflow file could not be written")?;
    let definition = LoadedDefinition::load(&definition_file)
        .map_err(|_| "example workflow could not be loaded")?;
    let store = Store::open(&directory.join("state.db"))
        .map_err(|_| "example database could not be opened")?;
    let mut api = Integration::setup(store).map_err(|_| "integration setup failed")?;
    let revision = api
        .register_approval_workflow("embedding-example", &definition, &directory)
        .map_err(|_| "workflow registration failed")?;
    // Trusted operator setup. Never send these owner APIs to an untrusted client.
    let (principal, credential) = api
        .create_principal()
        .map_err(|_| "principal setup failed")?;
    api.allow_workflow(&principal, "embedding-example", &revision)
        .map_err(|_| "workflow allowlist setup failed")?;
    let caller = api
        .authenticate(&principal, &credential)
        .map_err(|_| "caller authentication failed")?;
    let start = Request::try_from(Command::Start {
        v: 1,
        workflow: "embedding-example".into(),
        revision,
        input: json!({}),
        idempotency_key: "example-first-run".into(),
    })
    .map_err(|_| "start request validation failed")?;
    let receipt = api.start(&caller, &start).map_err(|_| "admission failed")?;
    let operation_id = receipt.view.operation_id;
    let epoch = receipt.view.controller_epoch;
    let mut live = receipt
        .controller
        .ok_or("a new admission must return its controller")?
        .into_live(&caller, Arc::new(|_| Ok(())), Some(&worker))
        .map_err(|_| "controller setup failed")?;
    if live
        .drive_initial()
        .await
        .map_err(|_| "initial Engine drive failed")?
        .status
        != FlowStatus::WaitingHuman
    {
        return Err("expected an actual Engine approval wait");
    }
    let pending = api
        .approvals(&caller, &operation_id)
        .map_err(|_| "pending approval lookup failed")?;
    let [pending] = pending.as_slice() else {
        return Err("expected exactly one pending approval");
    };
    let decide = Request::try_from(Command::Decide {
        v: 1,
        operation_id: operation_id.clone(),
        controller_epoch: epoch,
        request_id: pending.request_id.clone(),
        generation: pending.generation,
        decision,
        comment: None,
    })
    .map_err(|_| "decision request validation failed")?;
    let control = live.control();
    let decision_receipt = control
        .decide(&caller, &decide)
        .map_err(|_| "decision failed")?;
    // HumanInput makes the logical state Running. The driver is still paused
    // until the explicit continue below; Running alone does not prove execution.
    if !decision_receipt.continuation_required
        || api
            .inspect(&caller, &operation_id)
            .map_err(|_| "operation inspection failed")?
            .status
            != FlowStatus::Running
    {
        return Err("decision must leave explicit continuation pending");
    }
    let resume = Request::try_from(Command::Continue {
        v: 1,
        operation_id: operation_id.clone(),
        controller_epoch: epoch,
    })
    .map_err(|_| "continue request validation failed")?;
    if live
        .continue_operation(&caller, &resume)
        .await
        .map_err(|_| "continued Engine drive failed")?
        .status
        != FlowStatus::Succeeded
    {
        return Err("example did not reach its committed success result");
    }
    let repeated = api
        .start(&caller, &start)
        .map_err(|_| "idempotent receipt lookup failed")?;
    if repeated.view.operation_id != operation_id || repeated.controller.is_some() {
        return Err("idempotent lookup must not create another driver");
    }
    let snapshot = api
        .snapshot(&caller, &operation_id)
        .map_err(|_| "public snapshot lookup failed")?;
    let expected = decision == Decision::Approve;
    if snapshot.output.as_ref().map(|out| &out.structured)
        != Some(&json!({"approved":expected, "value":if expected {42} else {0}}))
    {
        return Err("committed public output differs from the chosen branch");
    }
    println!(
        "{}",
        serde_json::to_string(&json!({
            "snapshot":snapshot,
            "waitObserved":true,
            "explicitContinuation":true,
            "idempotentReplay":true
        }))
        .map_err(|_| "public result encoding failed")?
    );
    // Keep the new directory for inspection. No cleanup of user paths is done.
    Ok(())
}
