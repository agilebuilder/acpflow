//! Independent Linux terminal-reader dependency ONLY; no drive/runtime launch.
//! Mount as mcp_observation child. Public setup; no positive SQL/native proof.
#![cfg(all(test, target_os = "linux", feature = "integration"))]
use crate::{
    Error,
    definition::LoadedDefinition,
    event,
    integration::{
        facade::{Caller, ControllerPhase, Integration},
        plain_local::{LinuxPlainSession, LinuxPlainStart},
        profile::{LaunchProfile, LinuxPlainLaunchProfile, Registration},
        question::QuestionPolicy,
        request::Request,
        upgrade,
    },
    state::FlowStatus,
    store::Store,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
type Check<T> = Result<T, String>;
const CONSUMER: &str = "linux_mcp_observation_pending";
const WORKFLOW: &str = "linux_mcp_observation_only";
const PEER_SHA: &str = "f714b7e163f490e97f8bebd74ad2036b9a5d7899f7799e07fc5bd803c5c64849";
const SPAN: Duration = Duration::from_secs(180);
fn need(ok: bool, label: &str) -> Check<()> {
    if ok { Ok(()) } else { Err(label.into()) }
}
fn get<T, E>(v: Result<T, E>, label: &str) -> Check<T> {
    v.map_err(|_| label.into())
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn setting(name: &str) -> Check<PathBuf> {
    let path = PathBuf::from(std::env::var_os(name).ok_or("missing reviewed input")?);
    need(path.is_absolute(), "absolute named input")?;
    get(path.canonicalize(), "canonical named input")
}
fn write_new(path: &Path, bytes: &[u8]) -> Check<()> {
    let mut f = get(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path),
        "fresh own evidence",
    )?;
    get(
        f.write_all(bytes).and_then(|_| f.sync_all()),
        "own evidence write/sync",
    )
}
fn request(v: Value) -> Check<Request> {
    get(
        Request::parse(&get(serde_json::to_vec(&v), "encode public request")?),
        "parse public request",
    )
}
struct Fixture {
    root: PathBuf,
    database: PathBuf,
    profile: PathBuf,
    declaration: PathBuf,
    definition: PathBuf,
    workspace: PathBuf,
    revision: String,
    peer: PathBuf,
}
fn setup() -> Check<Fixture> {
    need(
        unsafe {
            libc::getuid() == 1000
                && libc::geteuid() == 1000
                && libc::getgid() == 1000
                && libc::getegid() == 1000
                && libc::getgroups(0, std::ptr::null_mut()) == 0
        },
        "ordinary1000 empty groups",
    )?;
    unsafe {
        libc::umask(0o077);
    }
    let parent = setting("M3_LINUX_MCP_OBSERVATION_PARENT")?;
    let m = get(parent.symlink_metadata(), "protected parent")?;
    need(
        m.is_dir() && m.uid() == 1000 && m.mode() & 0o077 == 0,
        "private parent owner/mode",
    )?;
    let root = parent.join(format!("reader-{}", uuid::Uuid::new_v4().simple()));
    get(LaunchProfile::create_directory(&root), "public own root")?;
    eprintln!("LINUX_MCP_OBSERVATION_INDEPENDENT_ROOT={}", root.display());
    let workspace = root.join("workspace");
    let protected = root.join("protected");
    for p in [&workspace, &protected] {
        get(
            LaunchProfile::create_directory(p),
            "public private directory",
        )?;
    }
    let peer = setting("M3_LINUX_MCP_OBSERVATION_PEER")?;
    need(
        digest(&get(fs::read(&peer), "read named inert runtime")?) == PEER_SHA,
        "frozen public runtime bytes",
    )?;
    let definition = root.join("flow.json");
    write_new(
        &definition,
        &get(
            serde_json::to_vec(&json!({
                "acpflow_version":"1","flow":{"id":WORKFLOW,"contract_version":"1","outputs":[{"name":"answer","from":"nodes.worker.output.text"}]},
                "runtimes":{"actual":{"command":peer,"args":[],"idle_ttl":"5m"}},
                "nodes":[{"id":"worker","type":"agent","runtime":"actual","permission":"require_approval",
                    "input":{"template":"MCP_READER_MUST_NOT_RUN"},"output_contract":{"structured":"none"},"limits":{"timeout":"20s"}},
                    {"id":"review","type":"approval","title":"Never driven","input":{"template":"No dispatch"},"approve_edge":"approved","reject_edge":"rejected"}],
                "edges":[{"id":"begin","from":"start","to":"worker"},{"id":"review","from":"worker","to":"review"},
                    {"id":"approved","from":"review","to":"end"},{"id":"rejected","from":"review","to":"end"}]
            })),
            "definition bytes",
        )?,
    )?;
    let loaded = get(LoadedDefinition::load(&definition), "real definition")?;
    let database = root.join("actual.db");
    let mut store = get(Store::open(&database), "public new DB")?;
    get(store.enable_integration(), "public integration")?;
    get(store.enable_integration_questions(), "public schema11")?;
    get(
        store.register_consumer(CONSUMER, 1),
        "public pending consumer",
    )?;
    drop(store);
    need(
        get(
            upgrade::guard2(&database, &protected.join("before-guard2.db")),
            "public guard2",
        )? == 2,
        "guard2 version",
    )?;
    let declaration = protected.join("host.json");
    get(
        LinuxPlainLaunchProfile::create_declaration(
            &declaration,
            &database,
            "worker",
            &setting("M3_LINUX_MCP_OBSERVATION_LAUNCHER")?,
            &setting("M3_LINUX_MCP_OBSERVATION_CGROUP_ROOT")?,
        ),
        "real strict declaration",
    )?;
    let profile = protected.join("profile.json");
    let policy = get(
        QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#),
        "public empty policy",
    )?;
    let catalog = get(
        LinuxPlainLaunchProfile::provision(
            &profile,
            &database,
            &[Registration {
                id: WORKFLOW,
                definition: &loaded,
                workspace: &workspace,
            }],
            &policy,
            &declaration,
        ),
        "public strict profile",
    )?;
    need(catalog.len() == 1, "one actual catalog revision")?;
    Ok(Fixture {
        root,
        database,
        profile,
        declaration,
        definition,
        workspace,
        revision: catalog[0].revision.clone(),
        peer,
    })
}
// Read-only authenticated workflow state: no token/profile content or SQL writes.
fn state(f: &Fixture, flow: &str) -> Check<Value> {
    get(
        Store::with_read_only_snapshot(&f.database, |store| {
            let events = store.events(None)?;
            let frozen: String = crate::store::sql(store.connection.query_row(
                "SELECT definition_snapshot FROM flow_instances WHERE id=?1",
                [flow],
                |r| r.get(0),
            ))?;
            let bundle: String = crate::store::sql(store.connection.query_row(
                "SELECT bundle FROM integration_catalog WHERE workflow_id=?1 AND revision=?2",
                rusqlite::params![WORKFLOW, f.revision],
                |r| r.get(0),
            ))?;
            let mut q=crate::store::sql(store.connection.prepare(
            "SELECT event_id,seq,status,cycle,retries,attempts_total,lease_token,lease_until,next_attempt_at,delivered_at,dead_lettered_at FROM outbox WHERE consumer_id=?1 ORDER BY seq,event_id"))?;
            let rows=crate::store::sql(q.query_map([CONSUMER],|r|Ok(json!({
            "event_id":r.get::<_,String>(0)?,"seq":r.get::<_,i64>(1)?,"status":r.get::<_,String>(2)?,
            "cycle":r.get::<_,i64>(3)?,"retries":r.get::<_,i64>(4)?,"attempts":r.get::<_,i64>(5)?,
            "lease":r.get::<_,Option<String>>(6)?,"lease_until":r.get::<_,Option<i64>>(7)?,
            "next":r.get::<_,i64>(8)?,"delivered":r.get::<_,Option<i64>>(9)?,"dead":r.get::<_,Option<i64>>(10)?}))))?
            .collect::<rusqlite::Result<Vec<_>>>().map_err(|_|Error::Storage)?;
            for row in &rows {
                if row["status"] != "pending"
                    || row["cycle"] != 1
                    || row["retries"] != 0
                    || row["attempts"] != 0
                    || row["next"] != 0
                    || !row["lease"].is_null()
                    || !row["lease_until"].is_null()
                    || !row["delivered"].is_null()
                    || !row["dead"].is_null()
                {
                    return Err(Error::Corrupt);
                }
            }
            let event_pairs = events
                .iter()
                .filter(|e| !matches!(e.kind.as_str(), "OutboxDeadLettered" | "OutboxRetried"))
                .map(|e| json!([e.event_id, e.seq]))
                .collect::<Vec<_>>();
            let row_pairs = rows
                .iter()
                .map(|r| json!([r["event_id"], r["seq"]]))
                .collect::<Vec<_>>();
            if event_pairs != row_pairs {
                return Err(Error::Corrupt);
            }
            Ok(
                json!({"history":events,"frozen_definition":frozen,"catalog_bundle":bundle,
            "usage":store.flow_metering(flow)?,"outbox":rows,"launches":store.agent_launches(flow)?.len()}),
            )
        }),
        "authenticated read-only state",
    )
}
fn failure_result(value: &Value, operation: &str) -> Check<()> {
    need(
        value.as_object().is_some_and(|o| o.len() == 2) && value["isError"] == true,
        "closed MCP failure schema",
    )?;
    let content = value["content"].as_array().ok_or("MCP failure content")?;
    need(
        content.len() == 1
            && content[0].as_object().is_some_and(|o| o.len() == 2)
            && content[0]["type"] == "text",
        "one MCP error text",
    )?;
    let body: Value = get(
        serde_json::from_str(content[0]["text"].as_str().ok_or("MCP error text type")?),
        "MCP error JSON",
    )?;
    need(
        body == json!({"version":1,"code":"operation_failed","operationId":operation}),
        "Cancelled stays failure, never successful result",
    )
}
async fn case(
    session: &mut LinuxPlainSession,
    f: &Fixture,
    api: &Integration,
    caller: &Caller,
    wrong: &Caller,
    operator: &mut Integration,
) -> Check<()> {
    let input = request(
        json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":f.revision,
        "input":{},"idempotencyKey":"reader-one-no-drive"}),
    )?;
    let (view, controller) = match get(session.start(&input), "actual no-drive public Start")? {
        LinuxPlainStart::Accepted { view, controller } => (view, controller),
        LinuxPlainStart::Replay(_) => return Err("fresh no-drive Start replayed".into()),
    };
    let op = &view.operation_id;
    let flow = &view.flow_id;
    need(
        view.controller_epoch == 1
            && view.controller_phase == ControllerPhase::Active
            && !controller.released(),
        "real retained active original",
    )?;
    let frozen_before = (
        get(fs::read(&f.definition), "own definition before")?,
        get(fs::read(&f.declaration), "own declaration before")?,
    );
    let active = state(f, flow)?;
    need(
        active["usage"]["turns"] == 0 && active["launches"] == 0,
        "no dispatched turn/native origin",
    )?;
    need(
        matches!(Store::maintenance_lock(&f.database, op), Err(Error::Busy)),
        "actual active original operation lock held",
    )?;
    need(
        get(super::completed(api, caller, op), "active terminal read")?.is_none(),
        "active unreleased is not completed",
    )?;
    need(
        get(
            super::completed_snapshot(api, caller, op),
            "active snapshot read",
        )?
        .is_none(),
        "active snapshot withheld",
    )?;
    need(
        matches!(
            super::completed(api, wrong, op),
            Err(Error::PermissionDenied)
        ),
        "ungranted foreign caller denied before registry information",
    )?;
    need(
        state(f, flow)? == active && !controller.released(),
        "active reads changed no workflow history/usage/outbox/frozen state",
    )?;
    let cancel = request(json!({"v":1,"action":"cancel","operationId":op,"controllerEpoch":1}))?;
    need(
        get(controller.cancel(&cancel), "public explicit cancel")?.status == FlowStatus::Cancelled,
        "actual cancelled operation",
    )?;
    get(controller.close().await, "same original controller close")?;
    get(session.close().await, "same original public session close")?;
    need(
        controller.released(),
        "actual original release before historical reader",
    )?;
    let final_state = state(f, flow)?;
    let value = get(
        super::completed(api, caller, op),
        "confirmed historical terminal reader",
    )?
    .ok_or("missing historical result")?;
    failure_result(&value, op)?;
    let snapshot = get(
        super::completed_snapshot(api, caller, op),
        "confirmed historical snapshot",
    )?
    .ok_or("missing confirmed snapshot")?;
    need(
        snapshot.operation.status == FlowStatus::Cancelled
            && snapshot.operation.controller_phase == ControllerPhase::Detached
            && snapshot.operation.controller_epoch == 1
            && snapshot.output.is_none()
            && snapshot.usage.turns == 0,
        "same authentic Cancelled/Detached1 no output/usage",
    )?;
    let lock = get(
        Store::maintenance_lock(&f.database, op),
        "own actual historical exclusion",
    )?;
    need(
        get(super::completed(api, caller, op), "held-lock reader")?.is_none(),
        "real held maintenance lock suppresses exported result",
    )?;
    need(
        matches!(
            super::completed(api, wrong, op),
            Err(Error::PermissionDenied)
        ),
        "wrong caller denied before held-lock None",
    )?;
    let in_snapshot = get(
        api.store
            .consistent_read(|store| super::completed_in_snapshot(api, caller, op, store)),
        "fresh held-exclusion same-API backend snapshot",
    )?;
    need(
        in_snapshot.is_some_and(|s| {
            s.operation.status == FlowStatus::Cancelled && s.operation.controller_epoch == 1
        }),
        "pure backend uses real fresh historical snapshot",
    )?;
    need(
        state(f, flow)? == final_state,
        "held-lock/backend reads changed state",
    )?;
    drop(lock);
    need(
        get(
            super::completed(api, caller, op),
            "historical reread after real lock drop",
        )?
        .as_ref()
            == Some(&value),
        "same historical result after real exclusion release",
    )?;
    let lock = get(
        Store::maintenance_lock(&f.database, op),
        "real exclusion for revoked-caller precedence",
    )?;
    get(
        operator.revoke_principal(&caller.principal),
        "legitimate public operator revocation",
    )?;
    need(
        matches!(
            super::completed(api, caller, op),
            Err(Error::PermissionDenied)
        ),
        "revoked actual caller denied before lock state",
    )?;
    need(
        state(f, flow)? == final_state,
        "terminal/revoked read changed workflow history/outbox/frozen usage",
    )?;
    drop(lock);
    need(
        get(fs::read(&f.definition), "own definition after")? == frozen_before.0
            && get(fs::read(&f.declaration), "own declaration after")? == frozen_before.1,
        "own frozen definition/declaration bytes unchanged",
    )?;
    need(
        digest(&get(fs::read(&f.peer), "named inert peer after")?) == PEER_SHA,
        "runtime byte pin unchanged",
    )?;
    need(
        !f.workspace.join("order").exists()
            && final_state["launches"] == 0
            && final_state["usage"]["turns"] == 0,
        "reader never dispatches runtime/native work",
    )?;
    get(
        controller.close().await,
        "duplicate original cleanup after revoked observer",
    )?;
    get(
        session.close().await,
        "duplicate session cleanup after revoked observer",
    )?;
    need(
        state(f, flow)? == final_state,
        "final duplicate cleanup/read tail stable",
    )?;
    write_new(
        &f.root.join("authenticated-observation-state.json"),
        &get(serde_json::to_vec(&final_state), "state evidence")?,
    )?;
    Ok(())
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "one fresh real public Linux declaration/cgroup; no drive/native runtime; exact source/artifact/command gates first"]
async fn independent_linux_mcp_terminal_reader_original_lifetime_and_authority() {
    let started = Instant::now();
    let f = setup().expect("public fresh reader fixture");
    let metadata = LaunchProfile::open(&f.profile).expect("public metadata-only profile");
    let (api, caller) = metadata.connect().expect("actual authorized observer");
    let mut operator = Integration::open(&f.database).expect("public operator setup");
    let (principal, credential) = operator
        .create_principal()
        .expect("public ungranted principal");
    let wrong = operator
        .authenticate(&principal, &credential)
        .expect("actual ungranted Caller");
    drop(credential);
    let profile = LinuxPlainLaunchProfile::open(&f.profile, &f.declaration)
        .expect("public strict Linux profile");
    let mut session = profile.connect().expect("actual opaque public session");
    let outcome = case(&mut session, &f, &api, &caller, &wrong, &mut operator).await;
    let mut cleanup_error = false;
    loop {
        match session.close().await {
            Ok(()) => break,
            Err(_) => {
                cleanup_error = true;
                eprintln!("LINUX_MCP_OBSERVATION_SAME_SESSION_CLEANUP_ONLY_NO_RETRY");
                tokio::task::yield_now().await;
            }
        }
    }
    assert!(
        outcome.is_ok(),
        "independent reader dependency failed; original cleanup confirmed, preserve RED"
    );
    assert!(
        !cleanup_error,
        "cleanup error latched despite later original confirmation"
    );
    assert!(
        started.elapsed() <= SPAN,
        "original180s normal bound checked after safe cleanup"
    );
    write_new(&f.root.join("independent-reader-result.json"),&serde_json::to_vec(&json!({
        "scope":"Linux-terminal-observation-dependency-only","actual_no_drive_accepted":1,
        "actual_cancelled_detached":true,"actual_lock_contention":true,"auth_denied_before_lock":true,
        "history_outbox_frozen_usage_stable":true,"native_runtime_launches":0,"whole_mcp_enabled":false})).unwrap()).unwrap();
}
