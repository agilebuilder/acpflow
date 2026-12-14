//! Independent B2 factory fixture, intended child of integration::marked_owner.
//! Source authoring only. Old-binary/offline exclusion gates precede admission.
#![cfg(all(target_os = "linux", feature = "integration", feature = "test-hooks"))]
use super::*;
use crate::{
    agent_process::plain_model::{Asset, Deployment},
    code::integration_worker::{IntegrationWorker, LINUX_FAMILY_MODE},
    definition::LoadedDefinition,
    event::{self, Event},
    integration::{
        facade::Integration,
        native::{PlainAgentSelection, SecretAgentHost},
        question::QuestionPolicy,
        request::Request,
        upgrade,
    },
    state::{FlowStatus, NodeStatus},
    vault::Vault,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    sync::{Weak, atomic::AtomicUsize},
};

type Check<T> = std::result::Result<T, &'static str>;
const WORKFLOW: &str = "own_b2_unadmitted";
const CONSUMER: &str = "own_b2_pending";
const CANARY: &str = "B2_SECRET_NEVER_DISPATCHED_71D5E4";
fn get<T, E>(r: std::result::Result<T, E>, label: &'static str) -> Check<T> {
    r.map_err(|_| label)
}
fn require(ok: bool, label: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(label) }
}
fn input(name: &str) -> Check<PathBuf> {
    let p = PathBuf::from(std::env::var_os(name).ok_or("missing named fixture input")?);
    require(p.is_absolute(), "absolute fixture input")?;
    get(p.canonicalize(), "canonical named fixture input")
}
fn asset(path: &Path) -> Check<Asset> {
    let bytes = get(fs::read(path), "read declared executable bytes")?;
    require(bytes.starts_with(b"\x7fELF"), "real ELF asset required")?;
    Ok(Asset {
        path: path.to_str().ok_or("UTF8 asset")?.into(),
        sha256: event::digest(&bytes),
        bytes: bytes.len() as u64,
    })
}
fn request(v: Value) -> Check<Request> {
    get(
        Request::parse(&get(serde_json::to_vec(&v), "request encoding")?),
        "strict request",
    )
}
fn count(e: &[Event], k: &str) -> usize {
    e.iter().filter(|e| e.kind == k).count()
}
fn seq(e: &[Event], k: &str) -> Check<i64> {
    let found = e.iter().filter(|e| e.kind == k).collect::<Vec<_>>();
    require(found.len() == 1, "one exact control event")?;
    Ok(found[0].seq)
}
struct Case {
    root: PathBuf,
    database: PathBuf,
    worker: PathBuf,
    revision: String,
    api: Arc<Mutex<Integration>>,
    caller: Arc<Caller>,
    owner: Option<Arc<Owner>>,
    flow: String,
    operation: String,
    baseline: Option<Value>,
    image: Option<Weak<crate::code::linux_worker_image::PinnedWorkerImage>>,
    copied_worker_hash: String,
    original_secret: crate::vault::SecretReference,
}
impl Case {
    fn setup(label: &str) -> Check<Self> {
        // No environment flag reconstructs the prerequisite qualification.
        let root = input("M3_FAMILY_B2_FIXTURE_ROOT")?
            .join(format!("{label}-{}", uuid::Uuid::new_v4().simple()));
        get(fs::create_dir(&root), "fresh case directory")?;
        get(
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)),
            "private case directory",
        )?;
        let workspace = root.join("workspace");
        get(fs::create_dir(&workspace), "fresh workspace")?;
        let database = root.join("flow.db");
        drop(get(
            Integration::setup(get(Store::open(&database), "public Store setup")?),
            "public Integration setup",
        )?);
        let mut store = get(Store::open(&database), "public schema setup")?;
        get(
            store.enable_integration_questions(),
            "public schema11 opt-in",
        )?;
        get(store.register_consumer(CONSUMER, 1), "public outbox setup")?;
        drop(store);
        require(
            get(
                upgrade::guard2(&database, &root.join("guard1-backup.db")),
                "public guard2 upgrade",
            )? == 2,
            "guard2",
        )?;
        let vault = get(
            Vault::new(&database, &root.join("vault.key")),
            "public Vault selection",
        )?;
        let password = b"B2 fixture-only key password";
        get(vault.initialize(password), "public Vault initialize")?;
        let original_secret = get(
            vault.register("B2_SECRET", CANARY, password),
            "public Vault register",
        )?;
        let unlocked = Arc::new(get(vault.unlock(password), "public Vault unlock")?);
        let launcher = input("M3_FAMILY_LAUNCHER")?;
        let cgroup = input("M3_FAMILY_CGROUP")?;
        let peer = input("M3_FAMILY_PEER")?;
        asset(&peer)?;
        let source = input("M3_FAMILY_WORKER")?;
        let worker = root.join("worker.elf");
        require(!worker.exists(), "fresh worker copy")?;
        get(fs::copy(&source, &worker), "copy actual worker")?;
        get(
            fs::set_permissions(&worker, fs::Permissions::from_mode(0o700)),
            "private executable worker copy",
        )?;
        let worker_asset = asset(&worker)?;
        let original = asset(&source)?;
        require(
            worker_asset.sha256 == original.sha256 && worker_asset.bytes == original.bytes,
            "copied worker bytes",
        )?;
        let copied_worker_hash = worker_asset.sha256.clone();
        let spec = IntegrationWorker {
            version: 1,
            mode: LINUX_FAMILY_MODE.into(),
            executor: crate::code::EXECUTOR_VERSION.into(),
            asset: worker_asset,
        };
        let selection = get(
            PlainAgentSelection::new(BTreeMap::from([(
                "P".into(),
                Deployment::LinuxCgroup {
                    launcher: asset(&launcher)?,
                    cgroup_root: cgroup.to_str().ok_or("UTF8 cgroup")?.into(),
                },
            )])),
            "public Plain selection",
        )?;
        let host = get(
            SecretAgentHost::linux(unlocked, &launcher, &cgroup),
            "actual Linux Secret host",
        )?;
        let mut api = get(
            get(Integration::open(&database), "public reopen")?
                .with_same_process_family_host(selection, host, spec),
            "actual family host",
        )?;
        let doc = json!({"acpflow_version":"1","flow":{"id":WORKFLOW,"contract_version":"1"},
            "runtimes":{"peer":{"command":peer,"args":[],"secret_env_allowlist":["B2_SECRET"]}},
            "nodes":[{"id":"review","type":"approval","input":{"template":"Public unadmitted review"},"approve_edge":"accept","reject_edge":"reject"},
                {"id":"P","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"Public P {{item}}"},"output_contract":{"structured":"none"},
                    "fan_out":{"items":"flow.input.items","max_items":2,"concurrency":2,"failure_policy":"collect"}},
                {"id":"S","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"Public S"},"secrets":["B2_SECRET"],"output_contract":{"structured":"none"}},
                {"id":"C","type":"code","input":{"source":"nodes.S.output"},"code":"return {ok:true};","limits":{"timeout_ms":3000}}],
            "edges":[{"id":"begin","from":"start","to":"review"},{"id":"accept","from":"review","to":"P"},
                {"id":"reject","from":"review","to":"P"},{"id":"p_done","from":"P","to":"S"},
                {"id":"s_done","from":"S","to":"C"},{"id":"done","from":"C","to":"end"}]});
        let file = root.join("workflow.json");
        get(
            fs::write(&file, get(serde_json::to_vec(&doc), "workflow encoding")?),
            "own workflow source",
        )?;
        let loaded = get(LoadedDefinition::load(&file), "public workflow load")?;
        let policy = get(
            QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#),
            "strict empty Question policy",
        )?;
        let revision = get(
            api.register_interactive_workflow(WORKFLOW, &loaded, &workspace, &policy),
            "public family registration",
        )?;
        let (principal, credential) = get(api.create_principal(), "public principal")?;
        get(
            api.allow_workflow(&principal, WORKFLOW, &revision),
            "public workflow scope",
        )?;
        let caller = Arc::new(get(
            api.authenticate(&principal, &credential),
            "public authenticate",
        )?);
        drop(credential);
        Ok(Self {
            root,
            database,
            worker,
            revision,
            api: Arc::new(Mutex::new(api)),
            caller,
            owner: None,
            flow: String::new(),
            operation: String::new(),
            baseline: None,
            image: None,
            copied_worker_hash,
            original_secret,
        })
    }
    fn start_request(&self, key: &str) -> Check<Request> {
        request(
            json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":self.revision,
            "input":{"items":["one","two"]},"idempotencyKey":key}),
        )
    }
    async fn admit(&mut self) -> Check<()> {
        let r = self.start_request("owned")?;
        let (view, owner) = get(
            get(self.api.lock(), "original API mutex")?.start_local_owned(
                &self.caller,
                &r,
                &self.api,
            ),
            "production owning admission",
        )?;
        require(
            view.controller_epoch == 1
                && view.controller_phase == crate::integration::facade::ControllerPhase::Active,
            "fresh actual epoch1 Active controller",
        )?;
        self.flow = view.flow_id;
        self.operation = view.operation_id;
        self.owner = Some(owner.ok_or("fresh original Owner missing")?);
        let owner = self.owner.as_ref().ok_or("original Owner")?;
        require(
            Arc::ptr_eq(&owner.caller, &self.caller),
            "same actual authenticated Caller Arc",
        )?;
        let body = owner.body.lock().await;
        require(
            body.task.is_none()
                && body.joined.is_none()
                && body.engine.is_none()
                && body.held.is_some()
                && body.initial_family.is_some(),
            "actual never-admitted original resources",
        )?;
        get(
            body.held
                .as_ref()
                .ok_or("actual held Controller")?
                .assert_never_driven_prefix(),
            "actual Ready never-driven prefix",
        )?;
        let image = body.worker_pin.as_ref().ok_or("actual worker pin")?.image();
        self.image = Some(Arc::downgrade(&image));
        drop(image);
        drop(body);
        require(
            owner.worker.lock().await.is_none(),
            "no actual cleanup task admitted",
        )?;
        self.baseline = Some(self.business()?);
        self.check_data()
    }
    fn events(&self) -> Check<Vec<Event>> {
        get(
            Store::with_read_only_snapshot(&self.database, |store| {
                store.verify_chain()?;
                store.events(Some(&self.flow))
            }),
            "authenticated read-only history",
        )
    }
    fn business(&self) -> Check<Value> {
        get(
            Store::with_read_only_snapshot(&self.database, |store| {
                store.verify_chain()?;
                Ok(
                    json!({"flow":store.flow(&self.flow)?,"nodes":store.nodes(&self.flow)?,
                "metering":store.flow_metering(&self.flow)?,
                "catalog":crate::integration::facade::Bundle::read_historical(&store.connection,WORKFLOW,&self.revision)?}),
                )
            }),
            "immutable business snapshot",
        )
    }
    fn check_data(&self) -> Check<()> {
        require(
            Some(&self.business()?) == self.baseline.as_ref(),
            "business/refs/catalog/output/usage changed",
        )?;
        get(
            Store::with_read_only_snapshot(&self.database, |store| {
                let flow = store.flow(&self.flow)?;
                if flow.status != FlowStatus::Running
                    || store.flows()?.len() != 1
                    || !store.completed_outputs(&self.flow)?.is_empty()
                    || !store.agent_launches(&self.flow)?.is_empty()
                    || store.flow_metering(&self.flow)?.turns != 0
                {
                    return Err(Error::Corrupt);
                }
                let nodes = store.nodes(&self.flow)?;
                if nodes.len() != 1
                    || nodes[0].node_id != "review"
                    || nodes[0].status != NodeStatus::Pending
                    || nodes[0].attempt != 1
                    || nodes[0].output_envelope.is_some()
                {
                    return Err(Error::Corrupt);
                }
                // These are creation-time liabilities, not dispatched work.
                // Derive exact expected metadata from the original public
                // Vault registration, never from a later mutable name alias.
                let reference = &self.original_secret;
                let expected = crate::vault::bindings::BindingSet {
                    version: 1,
                    vault_uuid: reference.vault_uuid.clone(),
                    nodes: BTreeMap::from([(
                        "S".into(),
                        BTreeMap::from([("B2_SECRET".into(), reference.revision.clone())]),
                    )]),
                };
                if reference.name != "B2_SECRET"
                    || flow.definition.secret_bindings.as_ref() != Some(&expected)
                {
                    return Err(Error::Corrupt);
                }
                let mut statement = crate::store::sql(store.connection.prepare(
                    "SELECT flow_instance_id,node_id,name,vault_uuid,revision FROM secret_bindings ORDER BY flow_instance_id,node_id,name,vault_uuid,revision",
                ))?;
                let rows = crate::store::sql(statement.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                }))?;
                let rows = crate::store::sql(rows.collect::<rusqlite::Result<Vec<_>>>())?;
                if rows
                    != vec![(
                        self.flow.clone(),
                        "S".into(),
                        "B2_SECRET".into(),
                        reference.vault_uuid.clone(),
                        reference.revision.clone(),
                    )]
                {
                    return Err(Error::Corrupt);
                }
                let mut statement = crate::store::sql(store.connection.prepare(
                    "SELECT flow_instance_id,revision,released FROM secret_pins ORDER BY flow_instance_id,revision,released",
                ))?;
                let pins = crate::store::sql(statement.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                }))?;
                let pins = crate::store::sql(pins.collect::<rusqlite::Result<Vec<_>>>())?;
                if pins != vec![(self.flow.clone(), reference.revision.clone(), 0_i64)] {
                    return Err(Error::Corrupt);
                }
                for query in [
                    "SELECT COUNT(*) FROM code_runs",
                    "SELECT COUNT(*) FROM fan_out_children",
                    "SELECT COUNT(*) FROM flow_results",
                ] {
                    let n: i64 =
                        crate::store::sql(store.connection.query_row(query, [], |row| row.get(0)))?;
                    if n != 0 {
                        return Err(Error::Corrupt);
                    }
                }
                let bad:bool=crate::store::sql(store.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE consumer_id=?1 AND (status!='pending' OR cycle!=1 OR retries!=0 OR attempts_total!=0 OR lease_token IS NOT NULL OR lease_until IS NOT NULL OR next_attempt_at!=0 OR delivered_at IS NOT NULL OR dead_lettered_at IS NOT NULL))",[CONSUMER],|row|row.get(0)))?;
                let missing:bool=crate::store::sql(store.connection.query_row(
                "SELECT EXISTS(SELECT 1 FROM event_log e LEFT JOIN outbox o ON o.event_id=e.event_id AND o.seq=e.seq AND o.consumer_id=?1 WHERE o.event_id IS NULL)",[CONSUMER],|row|row.get(0)))?;
                if bad || missing {
                    return Err(Error::Corrupt);
                }
                Ok(())
            }),
            "zero work and untouched pending outbox",
        )?;
        require(
            !get(event::encode(&self.events()?), "privacy history encoding")?.contains(CANARY),
            "secret plaintext in history",
        )?;
        require(
            asset(&self.worker)?.sha256 == self.copied_worker_hash,
            "worker copy altered",
        )
    }
    async fn retained(&self) -> Check<()> {
        let owner = self.owner.as_ref().ok_or("original Owner")?;
        require(
            !owner.released() && self.image.as_ref().ok_or("image Weak")?.upgrade().is_some(),
            "unknown lost original image",
        )?;
        require(
            get(
                unreleased(&self.database, &self.operation),
                "registry query",
            )?,
            "original registered Owner missing",
        )?;
        require(
            matches!(
                Store::maintenance_lock(&self.database, &self.operation),
                Err(Error::Busy)
            ),
            "original operation lock lost",
        )?;
        let api = get(self.api.lock(), "API mutex")?;
        require(
            get(
                crate::integration::mcp_observation::completed(&api, &self.caller, &self.operation),
                "active reader",
            )?
            .is_none(),
            "unknown published terminal output",
        )?;
        drop(api);
        self.check_data()
    }
    async fn released(&self, unadmitted: bool) -> Check<()> {
        let owner = self.owner.as_ref().ok_or("original Owner")?;
        require(owner.released(), "Owner not released")?;
        require(
            self.image.as_ref().ok_or("image Weak")?.upgrade().is_none(),
            "released handle retains executable image",
        )?;
        let body = owner.body.lock().await;
        require(
            body.held.is_none()
                && body.engine.is_none()
                && body.worker_pin.is_none()
                && body.initial_family.is_none()
                && body.family_origin.is_none()
                && body.family_cleanup.is_none(),
            "released Owner retains original resources",
        )?;
        drop(body);
        let lock = get(
            Store::maintenance_lock(&self.database, &self.operation),
            "known-D released operation lock",
        )?;
        let root_lock = get(
            Store::maintenance_lock(&self.database, &self.flow),
            "known-D released root read exclusion",
        )?;
        let api = get(self.api.lock(), "API mutex")?;
        let before = self.events()?;
        if unadmitted {
            let cutoff = get(
                api.store.consistent_read(|store| {
                    crate::integration::family_unadmitted_history::at_d(
                        &store.connection,
                        &self.flow,
                    )
                    .map(|p| p.cutoff())
                }),
                "historical admission-only D",
            )?;
            require(
                cutoff == seq(&before, "IntegrationDriverDetached")?,
                "historical cutoff is original D",
            )?;
            let observed = get(
                api.store.consistent_read(|store| {
                    crate::integration::mcp_observation::plain_cleanup_in_snapshot(
                        &api,
                        &self.caller,
                        &self.operation,
                        store,
                    )
                }),
                "cleanup-only historical observation",
            )?
            .ok_or("historical snapshot missing")?;
            require(
                observed.operation.status == FlowStatus::Running
                    && observed.output.is_none()
                    && observed.usage.turns == 0,
                "historical observation synthesized business completion",
            )?;
        }
        drop(api);
        drop(root_lock);
        drop(lock);
        let after = self.events()?;
        require(
            get(event::encode(&before), "before history")?
                == get(event::encode(&after), "after history")?,
            "historical read wrote history",
        )?;
        let mut expected = vec![
            "Start",
            "SecretBindingsFrozen",
            "IntegrationOperationBound",
            "IntegrationProjectionFrozen",
            "IntegrationDriverQuiescing",
        ];
        if unadmitted {
            expected.push("IntegrationDriverUnadmittedFamily");
        }
        expected.push("IntegrationDriverDetached");
        require(
            after.iter().map(|e| e.kind.as_str()).eq(expected),
            "unexpected admission/cleanup event stream",
        )?;
        let q = seq(&after, "IntegrationDriverQuiescing")?;
        let d = seq(&after, "IntegrationDriverDetached")?;
        require(q < d, "original Q before D")?;
        if unadmitted {
            require(
                seq(&after, "IntegrationDriverUnadmittedFamily")?.checked_add(1) == Some(d),
                "marker immediately before D",
            )?;
            let marker = after
                .iter()
                .find(|e| e.kind == "IntegrationDriverUnadmittedFamily")
                .ok_or("marker")?;
            let bound = after
                .iter()
                .find(|e| e.kind == "IntegrationOperationBound")
                .ok_or("original admission")?;
            let q_event = after
                .iter()
                .find(|e| e.kind == "IntegrationDriverQuiescing")
                .ok_or("original Q")?;
            let origin = marker.payload["origin_id"].as_str().ok_or("origin ID")?;
            require(
                origin.len() == 64
                    && origin
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "closed origin ID syntax",
            )?;
            let binding = get(
                Store::with_read_only_snapshot(&self.database, |store| {
                    let flow = store.flow(&self.flow)?;
                    event::canonical_encode(&(
                        "linux-family-worker-binding/v1",
                        flow.definition
                            .integration_worker
                            .as_ref()
                            .ok_or(Error::Corrupt)?,
                    ))
                }),
                "independent worker metadata hash domain",
            )?;
            require(
                marker.event_id == format!("{}:unadmitted-family:1", self.flow)
                    && marker.payload
                        == json!({
                "version":1,"domain":"linux-family-unadmitted/v1","origin_id":origin,
                "installation_id":self.caller.installation,"operation_id":self.operation,"flow_id":self.flow,
                "workflow_id":WORKFLOW,"revision":self.revision,"principal_id":self.caller.principal,"session_id":self.caller.session,
                "controller_epoch":1,"admission_event_id":bound.event_id,"admission_seq":bound.seq,"admission_hash":bound.hash,
                "q_event_id":q_event.event_id,"q_seq":q_event.seq,"q_hash":q_event.hash,
                "worker_binding_sha256":event::digest(binding.as_bytes())}),
                "exact original marker fields/references/privacy",
            )?;
            let mut origins = get(
                ORIGINS.get_or_init(Mutex::default).lock(),
                "origin uniqueness metadata",
            )?;
            if let Some(flow) = origins.get(origin) {
                require(
                    flow == &self.flow,
                    "origin ID reused across real admissions",
                )?;
            } else {
                origins.insert(origin.into(), self.flow.clone());
            }
        }
        require(
            after.iter().all(|e| e.node_instance_id.is_none()),
            "unexpected dispatched node event",
        )?;
        self.check_data()?;
        get(
            fs::write(
                self.root.join("result.json"),
                get(
                    serde_json::to_vec(&json!({"v":1,"scope":"original-family-b2-no-native",
            "operation":self.operation,"flow":self.flow,"q":q,"d":d,"unadmitted_marker":unadmitted,
            "released":true,"business_status":"Running","native_dispatches":0,"usage_turns":0})),
                    "result encoding",
                )?,
            ),
            "own finite result",
        )
    }
}

// Keep THIS original process on uncertainty. No stderr publication can panic
// before retention. Future outer command must retain its original keeper too.
async fn keep_if_incurred(case: &Case) {
    if incurred(&case.caller).iter().any(|owner| !owner.released())
        || !crate::integration::unconfirmed_start::incurred(&case.caller).is_empty()
    {
        std::future::pending::<()>().await;
    }
}
static BATCH_START: OnceLock<std::time::Instant> = OnceLock::new();
static BATCH_FAILED: AtomicBool = AtomicBool::new(false);
static ORIGINS: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();
struct BatchAttempt {
    armed: bool,
}
impl BatchAttempt {
    fn arm() -> Self {
        assert!(
            !BATCH_FAILED.load(Ordering::SeqCst),
            "B2 batch already RED; refusing every later case before setup"
        );
        Self { armed: true }
    }
    fn latch_failure(&self) {
        BATCH_FAILED.store(true, Ordering::SeqCst);
    }
    fn disarm_after_success(&mut self) {
        assert!(
            !BATCH_FAILED.load(Ordering::SeqCst),
            "B2 batch failure stays latched"
        );
        self.armed = false;
    }
}
impl Drop for BatchAttempt {
    fn drop(&mut self) {
        if self.armed {
            self.latch_failure();
        }
    }
}
fn batch_deadline() -> std::time::Instant {
    *BATCH_START.get_or_init(std::time::Instant::now) + std::time::Duration::from_secs(180)
}
async fn close_original(owner: &Arc<Owner>) -> crate::Result<()> {
    let end = batch_deadline().min(std::time::Instant::now() + std::time::Duration::from_secs(30));
    tokio::time::timeout_at(tokio::time::Instant::from_std(end), owner.close_once())
        .await
        .map_err(|_| Error::Busy)?
}
fn run<F>(label: &str, f: F)
where
    F: for<'a> FnOnce(&'a mut Case) -> std::pin::Pin<Box<dyn Future<Output = Check<()>> + 'a>>,
{
    run_inner(label, true, f)
}
fn run_without_admit<F>(label: &str, f: F)
where
    F: for<'a> FnOnce(&'a mut Case) -> std::pin::Pin<Box<dyn Future<Output = Check<()>> + 'a>>,
{
    run_inner(label, false, f)
}
fn run_inner<F>(label: &str, admit: bool, f: F)
where
    F: for<'a> FnOnce(&'a mut Case) -> std::pin::Pin<Box<dyn Future<Output = Check<()>> + 'a>>,
{
    // Armed before runtime construction and ANY setup, admission or fresh case.
    // Drop latches unwinds; only a fully successful original deadline disarms.
    let mut batch_attempt = BatchAttempt::arm();
    let deadline = batch_deadline();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("own current-thread runtime");
    runtime.block_on(async {
        let mut case = Case::setup(label).expect("public fixture setup before admission");
        let result =
            match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), async {
                if std::time::Instant::now() >= deadline {
                    return Err("original batch deadline before admission");
                }
                if admit {
                    case.admit().await?;
                }
                f(&mut case).await
            })
            .await
            {
                Ok(result) => result,
                Err(_) => Err("original batch deadline"),
            };
        if result.is_err() {
            batch_attempt.latch_failure();
            keep_if_incurred(&case).await;
        }
        assert!(
            std::time::Instant::now() <= deadline,
            "original 180-second batch budget exceeded"
        );
        assert!(result.is_ok(), "independent finite B2 oracle failed");
    });
    batch_attempt.disarm_after_success();
}

#[test]
fn independent_b2_original_close_and_raw_acquisition_refusals() {
    run("original", |case| {
        Box::pin(async move {
            let before = case.events()?;
            let r = case.start_request("raw-refused")?;
            require(
                matches!(
                    get(case.api.lock(), "API mutex")?.start(&case.caller, &r),
                    Err(Error::PermissionDenied)
                ),
                "raw family Start accepted",
            )?;
            let launcher = input("M3_FAMILY_LAUNCHER")?;
            let cgroup = input("M3_FAMILY_CGROUP")?;
            let selection = get(
                PlainAgentSelection::new(BTreeMap::from([(
                    "P".into(),
                    Deployment::LinuxCgroup {
                        launcher: asset(&launcher)?,
                        cgroup_root: cgroup.to_str().ok_or("UTF8 cgroup")?.into(),
                    },
                )])),
                "metadata-only Plain selection",
            )?;
            let vault = get(
                Vault::new(&case.database, &case.root.join("vault.key")),
                "same actual Vault",
            )?;
            let unlocked = Arc::new(get(
                vault.unlock(b"B2 fixture-only key password"),
                "public operator unlock for setup-only selection",
            )?);
            let secrets = get(
                SecretAgentHost::linux(unlocked, &launcher, &cgroup),
                "actual setup-only Secret host",
            )?;
            let spec = IntegrationWorker {
                version: 1,
                mode: LINUX_FAMILY_MODE.into(),
                executor: crate::code::EXECUTOR_VERSION.into(),
                asset: asset(&case.worker)?,
            };
            let setup = get(
                get(
                    Integration::open(&case.database),
                    "setup-only public reopen",
                )?
                .with_same_process_family_setup(selection, secrets, spec),
                "public metadata-only family setup",
            )?;
            let setup = Arc::new(Mutex::new(setup));
            let denied = case.start_request("setup-only-refused")?;
            require(
                matches!(
                    get(setup.lock(), "setup-only original API mutex")?.start_local_owned(
                        &case.caller,
                        &denied,
                        &setup
                    ),
                    Err(Error::PermissionDenied)
                ),
                "metadata-only setup admitted actual family",
            )?;
            require(
                get(event::encode(&before), "before")?
                    == get(event::encode(&case.events()?), "after")?,
                "raw refusal wrote events",
            )?;
            let owner = case.owner.as_ref().ok_or("Owner")?;
            get(close_original(owner).await, "original no-producer close")?;
            case.released(true).await?;
            let attach = request(
                json!({"v":1,"action":"attach","operationId":case.operation,"controllerEpoch":1}),
            )?;
            require(
                matches!(
                    get(case.api.lock(), "API mutex")?
                        .begin_detached_acquisition(&case.caller, &attach),
                    Err(Error::PermissionDenied)
                ),
                "Agent family acquired new authority",
            )?;
            case.released(true).await
        })
    });
}

struct NeverRequested(Arc<AtomicUsize>);
impl crate::permission::PermissionHost for NeverRequested {
    fn request(&self, _: crate::permission::HostRequest) -> crate::permission::HostFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(Error::PermissionDenied) })
    }
}
#[test]
fn independent_b2_pure_preparation_and_actual_engine_retirement() {
    run("prepare", |case| {
        Box::pin(async move {
            let owner = case.owner.as_ref().ok_or("Owner")?;
            let invoked = Arc::new(AtomicUsize::new(0));
            let calls = invoked.clone();
            let wrong = case.root.join("not-declared-worker.elf");
            require(
                owner
                    .start_producer(Arc::new(|_| Ok(())), Some(&wrong), move |_live, _path| {
                        calls.fetch_add(1, Ordering::SeqCst);
                        async { Err(Error::Transition) }
                    })
                    .await
                    .is_err(),
                "invalid preparation accepted",
            )?;
            require(
                invoked.load(Ordering::SeqCst) == 0,
                "producer invoked on pure refusal",
            )?;
            require(
                owner.body.lock().await.engine.is_none(),
                "wrong-path refusal unexpectedly constructed Engine",
            )?;
            case.retained().await?;
            // Component-level REAL pure factory, not a claimed naturally occurring
            // failure after Engine construction. Original admission locks are held.
            let worker_lock = owner.worker.lock().await;
            let mut body = owner.body.lock().await;
            let permission_calls = Arc::new(AtomicUsize::new(0));
            let Body { held, engine, .. } = &mut *body;
            let actual = get(
                held.as_mut()
                    .ok_or("original held Controller")?
                    .make_engine_with_host(
                        Arc::new(|_| Ok(())),
                        Some(&case.worker),
                        Some(Arc::new(NeverRequested(permission_calls.clone()))),
                        Some(engine),
                    ),
                "actual retained pure Engine factory",
            )?;
            let engine_weak = Arc::downgrade(&actual);
            drop(actual);
            drop(body);
            drop(worker_lock);
            require(
                engine_weak.upgrade().is_some(),
                "actual strong Engine missing before close",
            )?;
            require(
                permission_calls.load(Ordering::SeqCst) == 0,
                "pure construction requested permissions",
            )?;
            get(
                close_original(owner).await,
                "close original prepared Engine",
            )?;
            require(
                engine_weak.upgrade().is_none(),
                "known D retains actual Engine",
            )?;
            require(
                permission_calls.load(Ordering::SeqCst) == 0,
                "prepared Engine cleanup dispatched permission request",
            )?;
            case.released(true).await
        })
    });
}

#[test]
fn independent_b2_q_unknown_original_confirmation() {
    run("q-unknown", |case| {
        Box::pin(async move {
            let owner = case.owner.as_ref().ok_or("Owner")?;
            crate::integration::cleanup::authorized_detach::quiescing_fault_for(
                &case.operation,
                crate::integration::cleanup::authorized_detach::QuiescingFault::BlockConfirmation,
            );
            require(
                matches!(close_original(owner).await, Err(Error::Busy)),
                "Q unknown did not remain unknown",
            )?;
            case.retained().await?;
            let before = case.events()?;
            require(
                count(&before, "IntegrationDriverQuiescing") == 1
                    && count(&before, "IntegrationDriverDetached") == 0,
                "Q unknown durable prefix",
            )?;
            let origin = Arc::downgrade(
                owner
                    .body
                    .lock()
                    .await
                    .family_origin
                    .as_ref()
                    .ok_or("original scope")?,
            );
            require(origin.upgrade().is_some(), "actual original scope missing")?;
            let original_id = owner
                .body
                .lock()
                .await
                .family_origin
                .as_ref()
                .ok_or("original scope")?
                .origin_id()
                .to_owned();
            get(close_original(owner).await, "explicit Q confirmation")?;
            require(origin.upgrade().is_none(), "known D retains original scope")?;
            require(
                case.events()?
                    .iter()
                    .find(|e| e.kind == "IntegrationDriverUnadmittedFamily")
                    .ok_or("marker")?
                    .payload["origin_id"]
                    == original_id,
                "D rebound original live scope",
            )?;
            case.released(true).await
        })
    });
}

#[test]
fn independent_b2_d_unknown_does_not_publish_original() {
    run("d-unknown", |case| {
        Box::pin(async move {
            let owner = case.owner.as_ref().ok_or("Owner")?;
            crate::integration::cleanup::detach_commit_fault_for(
                &case.operation,
                crate::integration::cleanup::DetachCommitFault::BlockConfirmation,
            );
            require(
                matches!(close_original(owner).await, Err(Error::Busy)),
                "D unknown did not remain unknown",
            )?;
            case.retained().await?;
            let before = case.events()?;
            require(
                count(&before, "IntegrationDriverDetached") == 1,
                "unknown actual D commit absent",
            )?;
            let origin = Arc::downgrade(
                owner
                    .body
                    .lock()
                    .await
                    .family_origin
                    .as_ref()
                    .ok_or("original scope")?,
            );
            require(
                before
                    .iter()
                    .find(|e| e.kind == "IntegrationDriverUnadmittedFamily")
                    .ok_or("unknown marker")?
                    .payload["origin_id"]
                    == owner
                        .body
                        .lock()
                        .await
                        .family_origin
                        .as_ref()
                        .ok_or("original scope")?
                        .origin_id(),
                "unknown marker not bound to actual retained scope",
            )?;
            get(
                close_original(owner).await,
                "explicit original D confirmation",
            )?;
            require(
                origin.upgrade().is_none(),
                "original scope survives known D",
            )?;
            require(
                get(event::encode(&before), "unknown bytes")?
                    == get(event::encode(&case.events()?), "confirmed bytes")?,
                "D confirmation replanned history",
            )?;
            case.released(true).await
        })
    });
}

#[test]
fn independent_b2_q_and_d_rollback_separate_explicit_triggers() {
    for q in [true, false] {
        run(if q { "q-rollback" } else { "d-rollback" }, move |case| {
            Box::pin(async move {
                let owner = case.owner.as_ref().ok_or("Owner")?;
                if q {
                    crate::integration::cleanup::authorized_detach::quiescing_fault_for(&case.operation,
            crate::integration::cleanup::authorized_detach::QuiescingFault::AbortBeforeCommit);
                } else {
                    crate::integration::cleanup::detach_commit_fault_for(
                        &case.operation,
                        crate::integration::cleanup::DetachCommitFault::AbortBeforeCommit,
                    );
                }
                require(
                    matches!(close_original(owner).await, Err(Error::Storage)),
                    "rollback trigger not observed",
                )?;
                case.retained().await?;
                let before = case.events()?;
                require(
                    count(&before, "IntegrationDriverQuiescing") == usize::from(!q)
                        && count(&before, "IntegrationDriverDetached") == 0,
                    "rollback durable prefix",
                )?;
                let origin = owner
                    .body
                    .lock()
                    .await
                    .family_origin
                    .as_ref()
                    .ok_or("original scope")?
                    .clone();
                let source_identity = {
                    let body = owner.body.lock().await;
                    std::ptr::from_ref(body.family_cleanup.as_ref().ok_or("original Source")?)
                        as usize
                };
                require(
                    matches!(close_original(owner).await, Err(Error::Busy)),
                    "rollback confirmation retried mutation",
                )?;
                require(
                    Arc::ptr_eq(
                        &origin,
                        owner
                            .body
                            .lock()
                            .await
                            .family_origin
                            .as_ref()
                            .ok_or("retained scope")?,
                    ),
                    "replaced original scope",
                )?;
                require(
                    source_identity == {
                        let body = owner.body.lock().await;
                        std::ptr::from_ref(body.family_cleanup.as_ref().ok_or("retained Source")?)
                            as usize
                    },
                    "replaced original Source container",
                )?;
                require(
                    get(event::encode(&before), "before rollback confirmation")?
                        == get(
                            event::encode(&case.events()?),
                            "after rollback confirmation",
                        )?,
                    "unchanged confirmation wrote history",
                )?;
                drop(origin);
                case.retained().await?;
                get(close_original(owner).await, "new explicit rollback replan")?;
                case.released(true).await
            })
        });
    }
}

#[test]
fn independent_b2_actual_scope_blocks_empty_row_inference() {
    run("scope", |case| {
        Box::pin(async move {
            let owner = case.owner.as_ref().ok_or("Owner")?;
            let scope = get(
                crate::acp::callback_scope::Scope::new(format!(
                    "b2-own-{}",
                    uuid::Uuid::new_v4().simple()
                )),
                "actual callback Scope",
            )?;
            get(
                scope.bind_native_owner(owner.control.authority.clone()),
                "actual Scope original Authority binding",
            )?;
            let before = case.events()?;
            require(
                close_original(owner).await.is_err(),
                "unexpected actual Scope ignored",
            )?;
            require(
                get(event::encode(&before), "scope before")?
                    == get(event::encode(&case.events()?), "scope after")?,
                "scope refusal wrote cleanup",
            )?;
            case.retained().await?;
            get(scope.discard_unbound(), "retire actual unbound Scope")?;
            drop(scope);
            get(
                close_original(owner).await,
                "explicit close after actual Scope retirement",
            )?;
            case.released(true).await
        })
    });
}

#[test]
fn independent_b2_actual_consumed_producer_uses_joined_not_unadmitted_d() {
    run("consumed", |case| {
        Box::pin(async move {
            let owner = case.owner.as_ref().ok_or("Owner")?;
            let (entered, receive) = tokio::sync::oneshot::channel();
            let invoked = Arc::new(AtomicUsize::new(0));
            let calls = invoked.clone();
            get(
                owner
                    .start_producer(
                        Arc::new(|_| Ok(())),
                        Some(&case.worker),
                        move |live, _path| {
                            // Real factory consumed its original witness BEFORE invoking us.
                            calls.fetch_add(1, Ordering::SeqCst);
                            let weak = Arc::downgrade(&live.retained_engine());
                            async move {
                                let _ = entered.send(weak);
                                // Own the actual LiveController until this actual task is
                                // aborted+joined by original normal cleanup; never drive it.
                                std::future::pending::<()>().await;
                                drop(live);
                                Err(Error::Transition)
                            }
                        },
                    )
                    .await,
                "actual producer admission",
            )?;
            let engine_weak = get(receive.await, "actual producer entered barrier")?;
            require(
                invoked.load(Ordering::SeqCst) == 1 && engine_weak.upgrade().is_some(),
                "actual admitted Engine custody",
            )?;
            let again = invoked.clone();
            require(
                matches!(
                    owner
                        .start_producer(
                            Arc::new(|_| Ok(())),
                            Some(&case.worker),
                            move |_live, _path| {
                                again.fetch_add(1, Ordering::SeqCst);
                                async { Err(Error::Transition) }
                            }
                        )
                        .await,
                    Err(Error::Busy)
                ),
                "second producer admitted",
            )?;
            require(
                invoked.load(Ordering::SeqCst) == 1,
                "duplicate producer invoked",
            )?;
            case.retained().await?;
            get(
                close_original(owner).await,
                "abort and join original admitted producer",
            )?;
            require(
                engine_weak.upgrade().is_none(),
                "known joined D retains actual Engine",
            )?;
            require(
                count(&case.events()?, "IntegrationDriverUnadmittedFamily") == 0,
                "consumed witness issued unadmitted marker",
            )?;
            case.released(false).await
        })
    });
}

#[test]
fn independent_b2_failed_create_rolls_back_only_to_not_started() {
    // Existing Store hook installs ONLY negative TEMP DDL in the actual create
    // transaction after append. No manual schema/control/business row exists.
    run_without_admit("create-rollback", |case| {
        Box::pin(async move {
            let before = get(
                Store::with_read_only_snapshot(&case.database, |store| {
                    store.verify_chain()?;
                    store.events(None)
                }),
                "pre-create history",
            )?;
            let hook_ran = Arc::new(AtomicUsize::new(0));
            let installed = hook_ran.clone();
            get(case.api.lock(),"original API mutex")?.store.before_projection(move|tx|{
            // Avoid panic/ROLLBACK/autocommit: on a negative-DDL failure the
            // status is latched and the finite oracle rejects, retaining any
            // actual admission. The transaction alone owns this TEMP trigger.
            let result=tx.execute_batch("CREATE TEMP TRIGGER own_b2_refuse_create BEFORE INSERT ON main.flow_instances BEGIN SELECT RAISE(ABORT,'own_b2_negative_create'); END;");
            installed.store(if result.is_ok(){1}else{2},Ordering::SeqCst);
        });
            let r = case.start_request("create-negative")?;
            let outcome = get(case.api.lock(), "original API mutex")?.start_local_owned(
                &case.caller,
                &r,
                &case.api,
            );
            // Preserve genuine unexpected admitted objects instead of discarding a
            // receipt if the negative hook did not have its intended effect.
            if let Ok((view, owner)) = outcome {
                case.flow = view.flow_id;
                case.operation = view.operation_id;
                case.owner = owner;
                return Err("negative CREATE unexpectedly admitted");
            }
            require(
                hook_ran.load(Ordering::SeqCst) == 1,
                "negative TEMP trigger not installed",
            )?;
            require(
                incurred(&case.caller).is_empty()
                    && crate::integration::unconfirmed_start::incurred(&case.caller).is_empty(),
                "known whole-absence prefix retained or reconstructed Owner",
            )?;
            get(
                Store::with_read_only_snapshot(&case.database, |store| {
                    store.verify_chain()?;
                    if !store.flows()?.is_empty() {
                        return Err(Error::Corrupt);
                    }
                    let n: i64 = crate::store::sql(store.connection.query_row(
                        "SELECT COUNT(*) FROM integration_operations",
                        [],
                        |row| row.get(0),
                    ))?;
                    if n != 0 {
                        return Err(Error::Corrupt);
                    }
                    Ok(())
                }),
                "authenticated whole rollback absence",
            )?;
            let after = get(
                Store::with_read_only_snapshot(&case.database, |store| store.events(None)),
                "post-create history",
            )?;
            require(
                get(event::encode(&before), "before create")?
                    == get(event::encode(&after), "after create")?,
                "failed create left appended event/control history",
            )?;
            // Same actual API/Caller can now admit: transactional TEMP trigger and
            // original failed-prefix locks did not leak into the later trigger.
            case.admit().await?;
            get(
                close_original(case.owner.as_ref().ok_or("Owner")?).await,
                "later genuine original close",
            )?;
            case.released(true).await
        })
    });
}
