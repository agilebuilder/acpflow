//! Own mixed-family source candidate; proposed child of integration::marked_owner.
//! NOT executable until B2/old-binary/exclusion and mixed-source/artifact gates.
#![cfg(all(test, target_os = "linux", feature = "integration"))]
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
    vault::{SecretReference, Vault},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    sync::Weak,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::oneshot,
};
type Check<T> = std::result::Result<T, &'static str>;
const WORKFLOW: &str = "own_linux_mixed";
const CONSUMER: &str = "own_linux_mixed_pending";
const ALPHA: &str = "MIXED_ORIGINAL_ALPHA_56C1";
const BETA: &str = "MIXED_REPLACEMENT_BETA_93D2";
const PASSWORD: &[u8] = b"Own mixed fixture key password";
const PEER: &[u8] = include_bytes!("m3_linux_family_mixed_peer.py");
const CODE: &str = "if(input.node_id!=='S'||input.attempt!==1||input.text!=='S_PUBLIC_V1'||input.stop_reason!=='end_turn')throw Error();return {from:input.node_id,attempt:input.attempt,text:input.text,transformed:true};";
fn get<T, E>(r: std::result::Result<T, E>, label: &'static str) -> Check<T> {
    r.map_err(|_| label)
}
fn need(ok: bool, label: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(label) }
}
fn setting(n: &str) -> Check<PathBuf> {
    let p = PathBuf::from(std::env::var_os(n).ok_or("named fixture input missing")?);
    need(p.is_absolute(), "absolute named input")?;
    get(p.canonicalize(), "canonical named input")
}
fn asset(p: &Path) -> Check<Asset> {
    let b = get(fs::read(p), "read own named ELF")?;
    need(b.starts_with(b"\x7fELF"), "actual native ELF input")?;
    Ok(Asset {
        path: p.to_str().ok_or("UTF8 path")?.into(),
        sha256: event::digest(&b),
        bytes: b.len() as u64,
    })
}
fn request(v: Value) -> Check<Request> {
    get(
        Request::parse(&get(serde_json::to_vec(&v), "request encoding")?),
        "strict public command",
    )
}
fn initialize(db: &Path, backup: &Path) -> Check<()> {
    drop(get(
        Integration::setup(get(Store::open(db), "public fresh Store")?),
        "public integration setup",
    )?);
    let mut s = get(Store::open(db), "public reopen")?;
    get(s.enable_integration_questions(), "public schema11 opt-in")?;
    get(s.register_consumer(CONSUMER, 1), "public outbox setup")?;
    drop(s);
    need(
        get(upgrade::guard2(db, backup), "public guard2")? == 2,
        "guard2",
    )
}
fn selection(launcher: &Path, cgroup: &Path, role: &str) -> Check<PlainAgentSelection> {
    get(
        PlainAgentSelection::new(BTreeMap::from([(
            role.into(),
            Deployment::LinuxCgroup {
                launcher: asset(launcher)?,
                cgroup_root: cgroup.to_str().ok_or("UTF8 cgroup")?.into(),
            },
        )])),
        "public local Plain selection",
    )
}
struct Seed {
    root: PathBuf,
    db: PathBuf,
    worker: PathBuf,
    revision: String,
    api: Arc<Mutex<Integration>>,
    caller: Arc<Caller>,
    vault: Vault,
    reference: SecretReference,
    owner: Option<Arc<Owner>>,
    flow: String,
    op: String,
    listener: UnixListener,
    image: Option<Weak<crate::code::linux_worker_image::PinnedWorkerImage>>,
    frozen: Option<Value>,
}
impl Seed {
    fn new(label: &str) -> Check<Self> {
        let root = setting("M3_MIXED_FIXTURE_ROOT")?
            .join(format!("{label}-{}", uuid::Uuid::new_v4().simple()));
        get(fs::create_dir(&root), "exclusive new story directory")?;
        get(
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)),
            "private story directory",
        )?;
        let workspace = root.join("workspace");
        get(fs::create_dir(&workspace), "own workspace")?;
        let db = root.join("flow.db");
        initialize(&db, &root.join("guard1.db"))?;
        let vault = get(Vault::new(&db, &root.join("vault.key")), "public Vault")?;
        get(vault.initialize(PASSWORD), "public Vault initialize")?;
        let reference = get(
            vault.register("MIXED_SECRET", ALPHA, PASSWORD),
            "public original Secret revision",
        )?;
        let unlocked = Arc::new(get(
            vault.unlock(PASSWORD),
            "public explicit operator unlock",
        )?);
        let launcher = setting("M3_MIXED_LAUNCHER")?;
        let cgroup = setting("M3_MIXED_CGROUP")?;
        let source = setting("M3_MIXED_WORKER")?;
        let worker = root.join("worker.elf");
        get(fs::copy(&source, &worker), "own worker copy")?;
        get(
            fs::set_permissions(&worker, fs::Permissions::from_mode(0o700)),
            "own worker executable mode",
        )?;
        let actual = asset(&worker)?;
        let original = asset(&source)?;
        need(
            actual.sha256 == original.sha256 && actual.bytes == original.bytes,
            "copied worker exact bytes",
        )?;
        let spec = IntegrationWorker {
            version: 1,
            mode: LINUX_FAMILY_MODE.into(),
            executor: crate::code::EXECUTOR_VERSION.into(),
            asset: actual,
        };
        let python = setting("M3_MIXED_PYTHON")?;
        asset(&python)?;
        let peer = root.join("peer.py");
        get(fs::write(&peer, PEER), "own public peer bytes")?;
        let socket = root.join("ipc.sock");
        need(
            socket.to_str().ok_or("UTF8 private socket")?.len() <= 100,
            "bounded private Unix socket path",
        )?;
        let listener = get(UnixListener::bind(&socket), "own deterministic peer IPC")?;
        let doc = json!({"acpflow_version":"1","flow":{"id":WORKFLOW,"contract_version":"1"},
            "runtimes":{"peer":{"command":python,"args":["-I","-S","-B",peer,socket],"secret_env_allowlist":["MIXED_SECRET"]}},
            "nodes":[{"id":"P","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"P|{{item}}"},"output_contract":{"structured":"none"},
                "fan_out":{"items":"flow.input.items","max_items":2,"concurrency":2,"failure_policy":"collect"}},
                {"id":"S","type":"agent","runtime":"peer","permission":"require_approval","input":{"template":"S|frozen"},"secrets":["MIXED_SECRET"],"output_contract":{"structured":"none"}},
                {"id":"C","type":"code","input":{"source":"nodes.S.output"},"code":CODE,"limits":{"timeout_ms":3000}}],
            "edges":[{"id":"begin","from":"start","to":"P"},{"id":"ps","from":"P","to":"S"},{"id":"sc","from":"S","to":"C"},{"id":"done","from":"C","to":"end"}]});
        let file = root.join("workflow.json");
        get(
            fs::write(&file, get(serde_json::to_vec(&doc), "workflow encoding")?),
            "own definition file",
        )?;
        let loaded = get(LoadedDefinition::load(&file), "public definition load")?;
        let policy = get(
            QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#),
            "strict empty declared Question policy",
        )?;
        // Fold bounded metadata refusals before ANY durable family Start.
        let wrong_db = root.join("wrong.db");
        initialize(&wrong_db, &root.join("wrong-guard1.db"))?;
        let wrong = get(Integration::open(&wrong_db), "wrong DB public API")?
            .with_same_process_family_host(
                selection(&launcher, &cgroup, "P")?,
                get(
                    SecretAgentHost::linux(unlocked.clone(), &launcher, &cgroup),
                    "actual Secret host",
                )?,
                spec.clone(),
            );
        need(wrong.is_err(), "wrong-DB Vault/host accepted")?;
        let mut wrong_mode = spec.clone();
        wrong_mode.mode = crate::code::integration_worker::FAMILY_MODE.into();
        need(
            get(Integration::open(&db), "mode metadata API")?
                .with_same_process_family_setup(
                    selection(&launcher, &cgroup, "P")?,
                    get(
                        SecretAgentHost::linux(unlocked.clone(), &launcher, &cgroup),
                        "actual Secret host",
                    )?,
                    wrong_mode,
                )
                .is_err(),
            "cross-OS family mode accepted",
        )?;
        let mut wrong_role = get(
            get(Integration::open(&db), "role metadata API")?.with_same_process_family_setup(
                selection(&launcher, &cgroup, "S")?,
                get(
                    SecretAgentHost::linux(unlocked.clone(), &launcher, &cgroup),
                    "actual Secret host",
                )?,
                spec.clone(),
            ),
            "role setup shape",
        )?;
        need(
            wrong_role
                .register_interactive_workflow("own_wrong_role", &loaded, &workspace, &policy)
                .is_err(),
            "secret role accepted as Plain",
        )?;
        drop(wrong_role);
        let mut setup = get(
            get(Integration::open(&db), "metadata registration API")?
                .with_same_process_family_setup(
                    selection(&launcher, &cgroup, "P")?,
                    get(
                        SecretAgentHost::linux(unlocked.clone(), &launcher, &cgroup),
                        "actual Secret host",
                    )?,
                    spec.clone(),
                ),
            "public metadata family setup",
        )?;
        let revision = get(
            setup.register_interactive_workflow(WORKFLOW, &loaded, &workspace, &policy),
            "public frozen catalog registration",
        )?;
        let (principal, credential) = get(setup.create_principal(), "public principal")?;
        get(
            setup.allow_workflow(&principal, WORKFLOW, &revision),
            "public allow scope",
        )?;
        let caller = Arc::new(get(
            setup.authenticate(&principal, &credential),
            "public authenticate",
        )?);
        drop(credential);
        drop(setup);
        let api = get(
            get(Integration::open(&db), "actual execution API")?.with_same_process_family_host(
                selection(&launcher, &cgroup, "P")?,
                get(
                    SecretAgentHost::linux(unlocked, &launcher, &cgroup),
                    "actual Secret host",
                )?,
                spec,
            ),
            "actual owning family selection",
        )?;
        Ok(Self {
            root,
            db,
            worker,
            revision,
            api: Arc::new(Mutex::new(api)),
            caller,
            vault,
            reference,
            owner: None,
            flow: String::new(),
            op: String::new(),
            listener,
            image: None,
            frozen: None,
        })
    }
    async fn start(&mut self) -> Check<()> {
        let r = request(
            json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":self.revision,"input":{"items":["one","two"]},"idempotencyKey":"own-family"}),
        )?;
        let (v, owner) = get(
            get(self.api.lock(), "original API mutex")?.start_local_owned(
                &self.caller,
                &r,
                &self.api,
            ),
            "production original owning admission",
        )?;
        self.flow = v.flow_id;
        self.op = v.operation_id;
        self.owner = Some(owner.ok_or("fresh original Owner")?);
        let owner = self.owner.as_ref().ok_or("original Owner")?;
        need(
            Arc::ptr_eq(&owner.caller, &self.caller),
            "actual same Caller Arc",
        )?;
        let body = owner.body.lock().await;
        let image = body
            .worker_pin
            .as_ref()
            .ok_or("actual retained worker")?
            .image();
        self.image = Some(Arc::downgrade(&image));
        drop(image);
        drop(body);
        self.frozen = Some(self.read(|s| {
            Ok(serde_json::to_value(s.flow(&self.flow)?.definition).map_err(|_| Error::Corrupt)?)
        })?);
        self.bindings(false)?;
        Ok(())
    }
    fn read<T>(&self, f: impl FnOnce(&Store) -> crate::Result<T>) -> Check<T> {
        get(
            Store::with_read_only_snapshot(&self.db, |s| {
                s.verify_chain()?;
                f(s)
            }),
            "own authenticated immutable snapshot",
        )
    }
    fn events(&self) -> Check<Vec<Event>> {
        self.read(|s| s.events(None))
    }
    fn bindings(&self, released: bool) -> Check<()> {
        self.read(|s|{
            let flow=s.flow(&self.flow)?;
            if self.frozen.as_ref()!=Some(&serde_json::to_value(&flow.definition).map_err(|_|Error::Corrupt)?){return Err(Error::Corrupt)}
            let expected=crate::vault::bindings::BindingSet{version:1,vault_uuid:self.reference.vault_uuid.clone(),nodes:BTreeMap::from([("S".into(),BTreeMap::from([("MIXED_SECRET".into(),self.reference.revision.clone())]))])};
            if flow.definition.secret_bindings.as_ref()!=Some(&expected){return Err(Error::Corrupt)}
            let mut q=crate::store::sql(s.connection.prepare("SELECT node_id,name,vault_uuid,revision FROM secret_bindings WHERE flow_instance_id=?1 ORDER BY node_id,name"))?;
            let rows=crate::store::sql(q.query_map([&self.flow],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))))?;
            if crate::store::sql(rows.collect::<rusqlite::Result<Vec<_>>>())?!=vec![("S".into(),"MIXED_SECRET".into(),self.reference.vault_uuid.clone(),self.reference.revision.clone())]{return Err(Error::Corrupt)}
            let mut q=crate::store::sql(s.connection.prepare("SELECT revision,released FROM secret_pins WHERE flow_instance_id=?1 ORDER BY revision"))?;
            let rows=crate::store::sql(q.query_map([&self.flow],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))))?;
            if crate::store::sql(rows.collect::<rusqlite::Result<Vec<_>>>())?!=vec![(self.reference.revision.clone(),i64::from(released))]{return Err(Error::Corrupt)}Ok(())
        })
    }
    fn children(&self, terminal: Option<FlowStatus>) -> Check<Vec<String>> {
        self.read(|s|{
            let p=s.nodes(&self.flow)?.into_iter().find(|n|n.node_id=="P").ok_or(Error::Corrupt)?;
            let ids=s.fan_out_children(&p.id,1)?;if ids.len()!=2||s.flows()?.len()!=3{return Err(Error::Corrupt)}
            for(index,id)in ids.iter().enumerate(){
                let flow=s.flow(id)?;let member=crate::integration::family_snapshot::member(&s.connection,&self.flow,id)?;
                if member.index!=index||member.parent_attempt!=1||member.root!=self.flow||member.flow!=*id
                    ||flow.definition.integration_worker.is_some()||flow.definition.code_executor.is_some()
                    ||flow.definition.secret_bindings.is_some()||flow.definition.definition.nodes.len()!=1
                    ||flow.input!=json!({"prompt":if index==0{"P|one"}else{"P|two"},"context":{"items":["one","two"]}})
                    ||terminal.is_some_and(|v|flow.status!=v){return Err(Error::Corrupt)}
                let nodes=s.nodes(id)?;
                if nodes.len()!=1||nodes[0].node_id!="P"||nodes[0].attempt!=1||s.agent_launches(id)?.len()!=1{return Err(Error::Corrupt)}
            }Ok(ids)
        })
    }
    async fn peer(&self) -> Check<(String, String, UnixStream)> {
        let (mut stream, _) = get(self.listener.accept().await, "own peer IPC accept")?;
        let mut line = Vec::new();
        for _ in 0..513 {
            let b = get(stream.read_u8().await, "bounded own peer byte")?;
            line.push(b);
            if b == b'\n' {
                break;
            }
        }
        need(
            !line.is_empty() && line.len() <= 512 && line.last() == Some(&b'\n'),
            "fixed bounded peer barrier",
        )?;
        let v: Value = get(serde_json::from_slice(&line), "closed peer barrier JSON")?;
        need(
            v.as_object().is_some_and(|o| o.len() == 3) && v["v"] == 1,
            "closed peer IPC keys",
        )?;
        let role = v["role"].as_str().ok_or("fixed peer role")?.to_owned();
        let session = v["session"].as_str().ok_or("peer session")?.to_owned();
        need(
            ["one", "two", "S"].contains(&role.as_str())
                && session.starts_with("own-mixed-")
                && session.len() == 42,
            "fixed peer role/session grammar",
        )?;
        Ok((role, session, stream))
    }
    async fn check_final(&self, success: bool) -> Check<Value> {
        let owner = self.owner.as_ref().ok_or("original Owner")?;
        need(owner.released(), "original Owner release required")?;
        need(
            self.image
                .as_ref()
                .ok_or("actual image Weak")?
                .upgrade()
                .is_none(),
            "known D still retains worker image",
        )?;
        let expected = if success {
            FlowStatus::Succeeded
        } else {
            FlowStatus::Cancelled
        };
        let children = self.children(Some(expected))?;
        self.bindings(true)?;
        let all = self.events()?;
        let encoded = get(event::encode(&all), "history privacy encoding")?;
        need(
            !encoded.contains(ALPHA) && !encoded.contains(BETA),
            "secret value leaked to history",
        )?;
        let root = all
            .iter()
            .filter(|e| e.flow_instance_id == self.flow)
            .collect::<Vec<_>>();
        let one = |kind: &str| -> Check<i64> {
            let found = root.iter().filter(|e| e.kind == kind).collect::<Vec<_>>();
            need(found.len() == 1, "one root control event")?;
            Ok(found[0].seq)
        };
        let q = one("IntegrationDriverQuiescing")?;
        let d = one("IntegrationDriverDetached")?;
        need(q < d, "original Q before D")?;
        need(
            !all.iter()
                .any(|e| e.kind == "IntegrationDriverUnadmittedFamily"),
            "mixed work relabelled unadmitted",
        )?;
        let mut nonces = BTreeSet::new();
        let mut count = 0;
        for id in std::iter::once(&self.flow).chain(children.iter()) {
            let records = self.read(|s| s.agent_launches(id))?;
            need(
                records.len()
                    == if id == &self.flow {
                        usize::from(success)
                    } else {
                        1
                    },
                "exact physical Agent origins",
            )?;
            for record in records {
                count += 1;
                need(
                    nonces.insert(record.nonce.clone())
                        && record.closed
                        && record.authorized
                        && record.birth_attempt == 1,
                    "exact once authorized native closure",
                )?;
                let owned = all
                    .iter()
                    .find(|e| e.event_id == format!("agent:{}:AgentLaunchOwned", record.nonce))
                    .ok_or("actual native Owned")?;
                let authorized = all
                    .iter()
                    .find(|e| e.event_id == format!("agent:{}:AgentLaunchAuthorized", record.nonce))
                    .ok_or("actual native authorization")?;
                let closed = all
                    .iter()
                    .filter(|e| e.event_id == format!("agent:{}:AgentLaunchClosed", record.nonce))
                    .collect::<Vec<_>>();
                need(
                    closed.len() == 1
                        && owned.seq < authorized.seq
                        && authorized.seq < closed[0].seq
                        && closed[0].seq < d,
                    "actual native close before original D",
                )?;
                let ready = if id == &self.flow {
                    need(
                        record.purpose.is_none(),
                        "Secret origin confused with Plain",
                    )?;
                    let r = get(record.legacy_ready(), "actual Secret Ready")?
                        .ok_or("Secret Ready absent")?;
                    need(
                        r.protocol == crate::agent_process::LINUX_PROTOCOL,
                        "actual Secret Linux protocol",
                    )?;
                    r
                } else {
                    let purpose = record.purpose.as_ref().ok_or("actual child purpose")?;
                    need(
                        purpose.operation_id == self.op
                            && purpose.root_flow_id == self.flow
                            && purpose.birth_flow_id == *id
                            && purpose.physical_node_id == record.birth_node_id
                            && purpose.controller_epoch == 1
                            && purpose.attempt == 1,
                        "same original purpose/physical child",
                    )?;
                    let request = self.read(|s| {
                        crate::integration::plain_history::request(
                            &s.connection,
                            purpose,
                            &record.nonce,
                        )
                    })?;
                    need(
                        request.request_hash == record.request_hash && request.origin == *purpose,
                        "actual frozen Plain request binding",
                    )?;
                    let r = get(
                        record.ready.as_ref().ok_or("Plain Ready absent")?.plain(),
                        "actual Plain Ready",
                    )?;
                    need(
                        r.protocol == crate::agent_process::plain_protocol::LINUX_PROTOCOL
                            && r.purpose == *purpose,
                        "actual Plain Linux protocol/purpose",
                    )?;
                    &r.native
                };
                need(
                    ready.nonce == record.nonce && ready.pid > 0,
                    "actual recorded Ready nonce",
                )?;
                // Decode only the actual journal's empty credential pathname.
                // No Origin/proof construction, live-process query or value read.
                let metadata = get(serde_json::to_value(&record), "actual journal metadata")?;
                let path = metadata["origin"]["linux"]["credential_path"]
                    .as_str()
                    .ok_or("actual Linux credential path")?;
                let vacancy = get(
                    crate::agent_process::test_plain_credential_vacancy(
                        Path::new(path),
                        &ready.credential,
                    ),
                    "actual original native credential vacancy",
                )?;
                drop(vacancy);
            }
        }
        need(
            count == if success { 3 } else { 2 },
            "no collector/Code/extra Agent turn",
        )?;
        need(
            all.iter().filter(|e| e.kind == "prompt_dispatch").count()
                == if success { 3 } else { 2 },
            "exact once physical prompt dispatches",
        )?;
        self.read(|s| {
            let usage = s.flow_metering(&self.flow)?;
            if usage.turns != if success { 3 } else { 2 }
                || usage.input_tokens.known_sum != if success { 15 } else { 4 }
                || usage.output_tokens.known_sum != if success { 21 } else { 6 }
                || !usage.input_tokens.complete
                || !usage.output_tokens.complete
            {
                return Err(Error::Corrupt);
            }
            let flow = s.flow(&self.flow)?;
            if flow.status != expected {
                return Err(Error::Corrupt);
            }
            let nodes = s.nodes(&self.flow)?;
            let code = nodes.iter().find(|n| n.node_id == "C");
            crate::code::journal::verify(s, &self.flow, &s.events(Some(&self.flow))?)?;
            if !crate::code::journal::cleanup_complete(&s.events(Some(&self.flow))?, d)? {
                return Err(Error::Corrupt);
            }
            if success {
                let code = code.ok_or(Error::Corrupt)?;
                let secret = nodes
                    .iter()
                    .find(|n| n.node_id == "S")
                    .ok_or(Error::Corrupt)?;
                if code.status != NodeStatus::Succeeded
                    || secret.status != NodeStatus::Succeeded
                    || code.attempt != 1
                    || secret.attempt != 1
                {
                    return Err(Error::Corrupt);
                }
                let frozen: crate::code::frozen::FrozenInputs =
                    event::decode(code.input_snapshot.as_deref().ok_or(Error::Corrupt)?)?;
                if frozen.input
                    != secret
                        .output_envelope
                        .as_ref()
                        .ok_or(Error::Corrupt)?
                        .as_value()?
                    || !frozen.secret_refs.is_empty()
                {
                    return Err(Error::Corrupt);
                }
                let output = code.output_envelope.as_ref().ok_or(Error::Corrupt)?;
                if output.structured
                    != json!({"from":"S","attempt":1,"text":"S_PUBLIC_V1","transformed":true})
                {
                    return Err(Error::Corrupt);
                }
                let ledger = s.code_ledger(&code.id)?.ok_or(Error::Corrupt)?;
                if ledger.limit_ms != 3000
                    || ledger.spent_ms > ledger.limit_ms
                    || !ledger.reserved.is_empty()
                    || ledger.owner.is_some()
                    || ledger.episode.is_some()
                    || ledger.episode_count != 1
                    || !ledger.sealed
                {
                    return Err(Error::Corrupt);
                }
            } else {
                if nodes.iter().any(|n| n.node_id == "S")
                    || code.is_some()
                    || s.events(Some(&self.flow))?
                        .iter()
                        .any(|e| e.kind.starts_with("Code"))
                {
                    return Err(Error::Corrupt);
                }
                let n: i64 = crate::store::sql(s.connection.query_row(
                    "SELECT COUNT(*) FROM code_runs",
                    [],
                    |r| r.get(0),
                ))?;
                if n != 0 {
                    return Err(Error::Corrupt);
                }
            }
            Ok(())
        })?;
        let operation_lock = get(
            Store::maintenance_lock(&self.db, &self.op),
            "original operation lock released",
        )?;
        let mut locks = Vec::new();
        for id in std::iter::once(&self.flow).chain(children.iter()) {
            locks.push(get(
                Store::maintenance_lock(&self.db, id),
                "all physical family locks released",
            )?);
        }
        drop(locks);
        drop(operation_lock);
        // Mandatory future product seam: current B2 source deliberately refuses
        // Linux family Terminal before family policy. Never bypass that gate.
        let observed = get(
            crate::integration::mcp_observation::completed(
                &*get(self.api.lock(), "same API mutex")?,
                &self.caller,
                &self.op,
            ),
            "real family terminal observation",
        )?
        .ok_or("family terminal result missing")?;
        let projected = if success {
            let v = json!({"version":1,"operationId":self.op,"flowId":self.flow,"status":"succeeded",
                "outputs":{"from":"S","attempt":1,"text":"S_PUBLIC_V1","transformed":true}});
            json!({"structuredContent":v,"content":[{"type":"text","text":get(serde_json::to_string(&v),"fixed success text")?}]})
        } else {
            let v = json!({"version":1,"code":"operation_failed","operationId":self.op});
            json!({"isError":true,"content":[{"type":"text","text":get(serde_json::to_string(&v),"fixed cancellation text")?}]})
        };
        need(observed == projected, "exact sealed terminal projection")?;
        need(
            get(event::encode(&all), "before historical read")?
                == get(event::encode(&self.events()?), "after historical read")?,
            "terminal observation wrote history",
        )?;
        self.outbox()?;
        Ok(
            json!({"v":1,"success_story":success,"flow":self.flow,"operation":self.op,"q":q,"d":d,"native_origins":count,
            "owner_released":true,"image_weak_expired":true,"frozen_secret_revision":self.reference.revision}),
        )
    }
    fn outbox(&self) -> Check<()> {
        self.read(|s|{
        let bad:bool=crate::store::sql(s.connection.query_row("SELECT EXISTS(SELECT 1 FROM outbox WHERE consumer_id=?1 AND (status!='pending' OR cycle!=1 OR retries!=0 OR attempts_total!=0 OR lease_token IS NOT NULL OR lease_until IS NOT NULL OR next_attempt_at!=0 OR delivered_at IS NOT NULL OR dead_lettered_at IS NOT NULL))",[CONSUMER],|r|r.get(0)))?;
        let missing:bool=crate::store::sql(s.connection.query_row("SELECT EXISTS(SELECT 1 FROM event_log e LEFT JOIN outbox o ON o.consumer_id=?1 AND o.event_id=e.event_id AND o.seq=e.seq WHERE o.event_id IS NULL)",[CONSUMER],|r|r.get(0)))?;
        if bad||missing{return Err(Error::Corrupt)}Ok(())})
    }
}

static BEGAN: OnceLock<Instant> = OnceLock::new();
static FAILED: AtomicBool = AtomicBool::new(false);
struct Attempt {
    armed: bool,
}
impl Attempt {
    fn arm() -> Self {
        assert!(
            !FAILED.load(Ordering::SeqCst),
            "mixed batch already RED; refusing before setup"
        );
        Self { armed: true }
    }
    fn fail(&self) {
        FAILED.store(true, Ordering::SeqCst);
    }
    fn pass(&mut self) {
        assert!(
            !FAILED.load(Ordering::SeqCst),
            "mixed first RED remains latched"
        );
        self.armed = false;
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if self.armed {
            self.fail();
        }
    }
}
fn deadline() -> Instant {
    *BEGAN.get_or_init(Instant::now) + Duration::from_secs(180)
}
async fn command(stream: &mut UnixStream, send: bool, expected: u8) -> Check<()> {
    if send {
        get(stream.write_all(b"g\n").await, "release exact peer prompt")?;
    }
    let mut ack = [0; 2];
    get(
        stream.read_exact(&mut ack).await,
        "actual peer reply acknowledgement",
    )?;
    need(
        ack == [expected, b'\n'],
        "fixed peer completion acknowledgement",
    )
}
async fn story(seed: &mut Seed, success: bool) -> Check<Value> {
    seed.start().await?;
    let owner = seed.owner.as_ref().ok_or("original Owner")?.clone();
    let (engine_tx, engine_rx) = oneshot::channel();
    let (finished_tx, finished_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    get(owner.start_producer(Arc::new(|_|Ok(())),Some(&seed.worker),move|mut live,_path|{
        let engine=Arc::downgrade(&live.retained_engine());
        async move{
            let _=engine_tx.send(engine);
            let outcome=live.drive_initial().await?;
            let value=json!({"flow":outcome.id,"status":outcome.status,"output":outcome.output});
            let _=finished_tx.send(value.clone());
            release_rx.await.map_err(|_|Error::Busy)?;
            drop(live);Ok(value)
        }
    }).await,"production actual family producer")?;
    let engine = get(engine_rx.await, "actual strong Engine barrier")?;
    let (a, session_a, mut peer_a) = seed.peer().await?;
    let (b, session_b, mut peer_b) = seed.peer().await?;
    need(
        BTreeSet::from([a, b]) == BTreeSet::from(["one".into(), "two".into()])
            && session_a != session_b,
        "two real distinct Plain child sessions",
    )?;
    seed.children(None)?;
    seed.bindings(false)?;
    need(
        engine.upgrade().is_some() && seed.image.as_ref().ok_or("image Weak")?.upgrade().is_some(),
        "actual pre-dispatch worker/Engine retained",
    )?;
    seed.read(|s| {
        if s.nodes(&seed.flow)?
            .iter()
            .any(|n| n.node_id == "S" || n.node_id == "C")
            || !s.agent_launches(&seed.flow)?.is_empty()
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    })?;
    // Unlink ONLY our previously hashed private worker copy, after both actual
    // Plain prompts. Successful later C must use the captured execution image.
    get(fs::remove_file(&seed.worker), "unlink only own worker copy")?;
    need(
        !seed.worker.exists() && seed.image.as_ref().ok_or("image Weak")?.upgrade().is_some(),
        "unlink released original native image",
    )?;
    if success {
        let replacement = get(
            seed.vault.register("MIXED_SECRET", BETA, PASSWORD),
            "public new current alias revision",
        )?;
        need(
            replacement.revision != seed.reference.revision,
            "real alias revision did not change",
        )?;
        seed.bindings(false)?;
        // Release both first, then await replies: do not serialize the two
        // physical executions or accidentally replace the concurrency barrier.
        get(peer_a.write_all(b"g\n").await, "release first P")?;
        get(peer_b.write_all(b"g\n").await, "release second P")?;
        command(&mut peer_a, false, b'd').await?;
        command(&mut peer_b, false, b'd').await?;
        let (role, session_s, mut secret) = seed.peer().await?;
        need(
            role == "S" && session_s != session_a && session_s != session_b,
            "actual independent Secret session",
        )?;
        seed.children(Some(FlowStatus::Succeeded))?;
        seed.bindings(false)?;
        command(&mut secret, true, b'd').await?;
    } else {
        let cancel =
            request(json!({"v":1,"action":"cancel","operationId":seed.op,"controllerEpoch":1}))?;
        let view = get(
            owner.control().cancel(&seed.caller, &cancel),
            "actual same Caller durable cancellation",
        )?;
        need(
            view.status == FlowStatus::Cancelled,
            "cancellation was not committed",
        )?;
        command(&mut peer_a, false, b'c').await?;
        command(&mut peer_b, false, b'c').await?;
    }
    let finished = get(finished_rx.await, "actual Engine terminal producer barrier")?;
    need(
        finished["flow"] == seed.flow
            && finished["status"] == if success { "succeeded" } else { "cancelled" },
        "actual expected Engine outcome",
    )?;
    need(
        !owner.released()
            && engine.upgrade().is_some()
            && seed.image.as_ref().ok_or("image Weak")?.upgrade().is_some(),
        "producer wait lost original resources",
    )?;
    // Real terminal Engine work may already close native origins and release
    // terminal Secret pins. It still cannot release the original Owner/image
    // or publish a final family result while this producer has not joined.
    seed.bindings(true)?;
    need(
        get(
            crate::integration::mcp_observation::completed(
                &*get(seed.api.lock(), "same API mutex")?,
                &seed.caller,
                &seed.op,
            ),
            "before-join real completed observation",
        )?
        .is_none(),
        "published before original producer join/D",
    )?;
    get(release_tx.send(()), "release actual terminal producer")?;
    get(owner.wait().await, "join original cleanup worker")?;
    need(
        engine.upgrade().is_none(),
        "actual Engine not retired after complete D/join",
    )?;
    // Explicit idempotent close is bounded by the existing ceiling and the
    // original whole deadline. It does not launch a new producer or replan D.
    let before = seed.events()?;
    let end = deadline().min(Instant::now() + Duration::from_secs(30));
    get(
        get(
            tokio::time::timeout_at(tokio::time::Instant::from_std(end), owner.close_once()).await,
            "original close ceiling",
        )?,
        "idempotent original close",
    )?;
    need(
        get(event::encode(&before), "before duplicate close")?
            == get(event::encode(&seed.events()?), "after duplicate close")?,
        "duplicate close rewrote history",
    )?;
    seed.check_final(success).await
}
fn run(success: bool) {
    let mut attempt = Attempt::arm();
    let end = deadline();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("own serial runtime");
    runtime.block_on(async {
        let mut seed =
            Seed::new(if success { "positive" } else { "cancel" }).expect("public metadata setup");
        let result = if Instant::now() >= end {
            Err("original whole deadline before admission")
        } else {
            match tokio::time::timeout_at(
                tokio::time::Instant::from_std(end),
                story(&mut seed, success),
            )
            .await
            {
                Ok(v) => v,
                Err(_) => Err("original whole deadline"),
            }
        };
        if result.is_err() {
            attempt.fail();
            if incurred(&seed.caller).iter().any(|o| !o.released())
                || !crate::integration::unconfirmed_start::incurred(&seed.caller).is_empty()
            {
                std::future::pending::<()>().await;
            }
        }
        assert!(
            Instant::now() <= end,
            "original shared 180 seconds exceeded"
        );
        assert!(result.is_ok(), "own mixed-family genuine oracle RED");
        let value = result.expect("checked result");
        fs::write(
            seed.root.join("result.json"),
            serde_json::to_vec(&value).expect("own result encoding"),
        )
        .expect("own result preservation");
        assert!(
            Instant::now() <= end,
            "original shared deadline includes result preservation"
        );
    });
    attempt.pass();
}
#[test]
fn independent_linux_mixed_family_positive() {
    run(true)
}
#[test]
fn independent_linux_mixed_family_cancel() {
    run(false)
}
