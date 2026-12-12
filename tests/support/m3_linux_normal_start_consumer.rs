//! Independent external ordinary-build representative; SOURCE ONLY.
//! Public operator setup + opaque local Start. No qualification/test producer.
#[cfg(test)]
compile_error!("build/run this external binary ordinarily, never as libtest");
#[cfg(not(target_os = "linux"))]
compile_error!("this finite representative requires Linux");

use acpflow::{
    definition::LoadedDefinition, event::{self, Event},
    integration::{
        facade::{Caller, ControllerPhase, Integration},
        mcp_stdio, plain_local::{LinuxPlainSession, LinuxPlainStart},
        profile::{LaunchProfile, LinuxPlainLaunchProfile, Registration},
        question::QuestionPolicy, request::Request, upgrade,
    },
    metering::TokenTotals, state::{FlowStatus, NodeStatus}, store::{self, Store},
};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs::{self, OpenOptions}, io::Write, os::unix::fs::{MetadataExt, OpenOptionsExt},
          path::{Path, PathBuf}, time::{Duration, Instant}};

type Check<T> = Result<T, String>;
const WORKFLOW: &str = "linux_normal_start_independent";
const CONSUMER: &str = "linux_normal_start_pending";
const INPUT: &str = "NORMAL_LINUX_START_PUBLIC_ONCE";
const PEER_SHA: &str = "f714b7e163f490e97f8bebd74ad2036b9a5d7899f7799e07fc5bd803c5c64849";
const SPAN: Duration = Duration::from_secs(180);

fn check(ok: bool, label: &str) -> Check<()> { if ok { Ok(()) } else { Err(label.into()) } }
fn get<T,E>(value: Result<T,E>, label: &str) -> Check<T> { value.map_err(|_|label.into()) }
fn setting(name: &str) -> Check<PathBuf> {
    let value=std::env::var_os(name).ok_or_else(||format!("missing {name}"))?;
    let path=PathBuf::from(value);check(path.is_absolute(),"absolute fixture input required")?;
    get(path.canonicalize(),"fixture input canonicalization")
}
fn hash(bytes:&[u8])->String { format!("{:x}",Sha256::digest(bytes)) }
fn parse(value:Value)->Check<Request> {
    get(Request::parse(&get(serde_json::to_vec(&value),"request encoding")?),"public request parse")
}
fn command(action:&str,operation:&str,epoch:u64)->Check<Request> {
    parse(json!({"v":1,"action":action,"operationId":operation,"controllerEpoch":epoch}))
}
fn new_file(path:&Path,bytes:&[u8])->Check<()> {
    let mut file=get(OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path),"fresh result/source file")?;
    get(file.write_all(bytes).and_then(|_|file.sync_all()),"file write/sync")
}
fn events(database:&Path,flow:Option<&str>)->Check<Vec<Event>> {
    get(Store::with_read_only_snapshot(database,|store|{store.verify_chain()?;store.events(flow)}),"read-only authenticated history")
}
fn encoded(entries:&[Event])->Check<Vec<String>> {
    get(entries.iter().map(event::encode).collect::<acpflow::Result<Vec<_>>>(),"history encoding")
}
fn flow_count(database:&Path)->Check<usize> {
    get(Store::with_read_only_snapshot(database,|store|Ok(store.flows()?.len())),"read flow count")
}
fn count(entries:&[Event],kind:&str)->usize { entries.iter().filter(|e|e.kind==kind).count() }
fn epoch_event(entries:&[Event],kind:&str)->Check<i64> {
    let found=entries.iter().filter(|e|e.kind==kind&&e.payload["controller_epoch"]==1).collect::<Vec<_>>();
    check(found.len()==1,"one exact epoch1 cleanup event")?;Ok(found[0].seq)
}

#[derive(Debug,Serialize,PartialEq,Eq)]
struct Pending {
    event_id:String,seq:i64,status:String,cycle:i64,retries:i64,attempts_total:i64,
    lease_token:Option<String>,lease_until:Option<i64>,next_attempt_at:i64,
    delivered_at:Option<i64>,dead_lettered_at:Option<i64>,
}
fn pending(database:&Path)->Check<Vec<Pending>> {
    // Observations only: OS-read-only connection, fixed SELECTs, no fixtures,
    // claim/ack/tick, credential extraction or connection-private guard writes.
    let connection=get(Connection::open_with_flags(database,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW),"read-only outbox connection")?;
    check(get(connection.is_readonly("main"),"readonly metadata")?,"outbox connection readonly")?;
    get(connection.busy_timeout(Duration::from_secs(5)),"outbox read bound")?;
    get(connection.execute_batch("BEGIN"),"outbox read transaction")?;
    let mut statement=get(connection.prepare("SELECT event_id,seq,status,cycle,retries,attempts_total,lease_token,lease_until,next_attempt_at,delivered_at,dead_lettered_at FROM outbox WHERE consumer_id=?1 ORDER BY seq,event_id"),"outbox query")?;
    let rows=get(statement.query_map([CONSUMER],|r|Ok(Pending{
        event_id:r.get(0)?,seq:r.get(1)?,status:r.get(2)?,cycle:r.get(3)?,retries:r.get(4)?,attempts_total:r.get(5)?,
        lease_token:r.get(6)?,lease_until:r.get(7)?,next_attempt_at:r.get(8)?,delivered_at:r.get(9)?,dead_lettered_at:r.get(10)?,
    })),"outbox read")?;
    let rows=get(rows.collect::<rusqlite::Result<Vec<_>>>(),"outbox rows")?;
    for row in &rows {
        check(row.status=="pending"&&row.cycle==1&&row.retries==0&&row.attempts_total==0
            &&row.lease_token.is_none()&&row.lease_until.is_none()&&row.next_attempt_at==0
            &&row.delivered_at.is_none()&&row.dead_lettered_at.is_none(),"outbox delivery metadata changed")?;
    }
    let mut source=get(connection.prepare("SELECT event_id,seq FROM event_log WHERE kind NOT IN ('OutboxDeadLettered','OutboxRetried') ORDER BY seq,event_id"),"source events read")?;
    let expected=get(source.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))),"source event rows")?;
    let expected=get(expected.collect::<rusqlite::Result<Vec<_>>>(),"source event pairs")?;
    check(rows.iter().map(|r|(r.event_id.clone(),r.seq)).collect::<Vec<_>>()==expected,"exact untouched outbox-to-event correspondence")?;
    Ok(rows)
}
fn unchanged_prefix(before:&[Pending],after:&[Pending])->Check<()> {
    check(after.len()>=before.len() && &after[..before.len()]==before,"old outbox prefix changed")
}
fn usage_exact(usage:&TokenTotals)->Check<Value> {
    check(usage.turns==1,"exact one metered Agent turn")?;
    for (actual,expected) in [(&usage.input_tokens,3),(&usage.output_tokens,5),(&usage.cache_read_tokens,7),(&usage.cache_write_tokens,3)] {
        check(actual.known_sum==expected&&actual.complete&&actual.unknown_turns==0,"exact complete public peer usage")?;
    }
    get(serde_json::to_value(usage),"usage encoding")
}
fn stable(session:&LinuxPlainSession,fixture:&Fixture,operation:&str,flow:&str,expected:&Value)->Check<()> {
    let snapshot=get(session.snapshot(operation),"local public snapshot")?;
    check(get(serde_json::to_value(snapshot.usage),"stable usage")?==*expected,"usage replay/change")?;
    let (entries,node)=get(Store::with_read_only_snapshot(&fixture.database,|store|Ok((store.events(Some(flow))?,store.node(&store::node_instance_id(flow,"worker"))?))),"stable actual Agent read")?;
    for kind in ["AgentLaunchStarted","AgentLaunchOwned","AgentLaunchAuthorized","prompt_dispatch"] {check(count(&entries,kind)==1,"Agent launch/dispatch replay")?;}
    check(count(&entries,"usage_update")==2,"usage event replay")?;
    check(node.status==NodeStatus::Succeeded&&node.attempt==1,"Agent attempt/output replay")?;
    check(get(fs::read_to_string(fixture.workspace.join("order")),"public peer order")?==format!("start:{INPUT}\nend:{INPUT}\n"),"once-only actual peer order")
}

struct Fixture {root:PathBuf,database:PathBuf,workspace:PathBuf,profile:PathBuf,declaration:PathBuf,revision:String}
fn setup()->Check<Fixture> {
    check(unsafe{libc::getuid()==1000&&libc::geteuid()==1000&&libc::getgid()==1000&&libc::getegid()==1000&&libc::getgroups(0,std::ptr::null_mut())==0},"ordinary UID/GID1000, empty groups")?;
    unsafe{libc::umask(0o077);}
    let parent=setting("M3_LINUX_NORMAL_START_PARENT")?;
    let metadata=get(parent.symlink_metadata(),"private parent")?;
    check(metadata.is_dir()&&metadata.uid()==1000&&metadata.mode()&0o077==0,"protected task parent")?;
    let root=parent.join(format!("normal-start-{}",uuid::Uuid::new_v4().simple()));
    get(LaunchProfile::create_directory(&root),"public private-root creation")?;
    eprintln!("LINUX_NORMAL_START_INDEPENDENT_ROOT={}",root.display());
    let workspace=root.join("workspace");let private=root.join("protected");let programs=root.join("programs");
    for path in [&workspace,&private,&programs] {get(LaunchProfile::create_directory(path),"public private child creation")?;}
    let peer=setting("M3_LINUX_NORMAL_START_PEER")?;let peer_bytes=get(fs::read(&peer),"named public peer bytes")?;
    check(hash(&peer_bytes)==PEER_SHA,"exact previously accepted finite public ACP ELF")?;
    let runtime=programs.join("finite-acp-peer");get(fs::copy(&peer,&runtime),"own runtime copy")?;
    check(get(runtime.metadata(),"runtime mode")?.mode()&0o111!=0,"runtime executable")?;
    let source=root.join("flow.json");
    new_file(&source,&get(serde_json::to_vec(&json!({
        "acpflow_version":"1","flow":{"id":WORKFLOW,"contract_version":"1","outputs":[{"name":"answer","from":"nodes.worker.output.text"}]},
        "runtimes":{"actual":{"command":runtime,"args":[],"idle_ttl":"5m"}},
        "nodes":[{"id":"worker","type":"agent","runtime":"actual","permission":"require_approval",
            "input":{"template":INPUT},"output_contract":{"structured":"none"},"limits":{"timeout":"20s"}},
            {"id":"review","type":"approval","title":"Independent local review","input":{"template":"Review the public result"},"approve_edge":"approved","reject_edge":"rejected"}],
        "edges":[{"id":"begin","from":"start","to":"worker"},{"id":"review","from":"worker","to":"review"},
            {"id":"approved","from":"review","to":"end"},{"id":"rejected","from":"review","to":"end"}]
    })),"definition encoding")?)?;
    let definition=get(LoadedDefinition::load(&source),"real workflow definition")?;
    let database=root.join("actual.db");
    let mut store=get(Store::open(&database),"public fresh DB")?;
    get(store.enable_integration(),"public integration setup")?;
    get(store.enable_integration_questions(),"public schema11 setup")?;
    get(store.register_consumer(CONSUMER,1),"public outbox registration")?;drop(store);
    check(get(upgrade::guard2(&database,&private.join("before-guard2.db")),"public guard2 upgrade")?==2,"actual guard2")?;
    let declaration=private.join("host.json");
    get(LinuxPlainLaunchProfile::create_declaration(&declaration,&database,"worker",
        &setting("M3_LINUX_NORMAL_START_LAUNCHER")?,&setting("M3_LINUX_NORMAL_START_CGROUP_ROOT")?),"public strict Linux declaration")?;
    let profile=private.join("profile.json");
    let questions=get(QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#),"empty declared question policy")?;
    let catalog=get(LinuxPlainLaunchProfile::provision(&profile,&database,
        &[Registration{id:WORKFLOW,definition:&definition,workspace:&workspace}],&questions,&declaration),"public protected Linux profile provision")?;
    check(catalog.len()==1&&catalog[0].workflow==WORKFLOW,"one actual public catalog entry")?;
    Ok(Fixture{root,database,workspace,profile,declaration,revision:catalog[0].revision.clone()})
}
fn start_request(fixture:&Fixture)->Check<Request> {
    parse(json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":fixture.revision,"input":{},"idempotencyKey":"independent-normal-start-once"}))
}
async fn unsupported(fixture:&Fixture)->Check<(Integration,Caller)> {
    let profile=get(LaunchProfile::open(&fixture.profile),"public metadata-only profile open")?;
    let (mut api,caller)=get(profile.connect(),"public metadata-only profile connect")?;
    let before=encoded(&events(&fixture.database,None)?)?;let outbox=pending(&fixture.database)?;
    check(flow_count(&fixture.database)?==0,"fresh no-operation fixture")?;
    // The actual existing whole-transport public connector remains closed
    // for this new Linux declaration before it can serve/admit any Start.
    check(mcp_stdio::run_with_plain_host(&fixture.profile,&fixture.declaration,
        tokio::io::empty(),tokio::io::sink()).await.is_err(),"shared MCP host carrier must reject Linux before Start")?;
    check(api.start(&caller,&start_request(fixture)?).is_err(),"bare metadata-only Integration may not incur marked Start")?;
    check(flow_count(&fixture.database)?==0&&encoded(&events(&fixture.database,None)?)?==before,"pre-Start rejection changed durable operation/history")?;
    check(pending(&fixture.database)?==outbox,"pre-Start rejection changed outbox")?;
    Ok((api,caller))
}
fn replay(session:&mut LinuxPlainSession,request:&Request,operation:&str,flow:&str)->Check<()> {
    match get(session.start(request),"public idempotent Start replay")? {
        LinuxPlainStart::Replay(view)=>check(view.operation_id==operation&&view.flow_id==flow&&view.controller_epoch==1,"replay original identity/epoch"),
        LinuxPlainStart::Accepted{..}=>Err("replay minted another executing Controller".into()),
    }
}
async fn scenario(session:&mut LinuxPlainSession,viewer:&Integration,caller:&Caller,fixture:&Fixture)->Check<Value> {
    let request=start_request(fixture)?;
    let (view,controller)=match get(session.start(&request),"public retained local Start")? {
        LinuxPlainStart::Accepted{view,controller}=>(view,controller),
        LinuxPlainStart::Replay(_)=>return Err("fresh Start was not Accepted".into()),
    };
    let operation=&view.operation_id;let flow=&view.flow_id;
    check(view.controller_epoch==1&&controller.epoch()==1&&controller.operation()==operation&&!controller.released(),"fresh retained epoch1 lifetime")?;
    let fresh=encoded(&events(&fixture.database,Some(flow))?)?;
    check(count(&events(&fixture.database,Some(flow))?,"AgentLaunchStarted")==0,"Start/inspection may not drive initial")?;
    let _snapshot=get(session.snapshot(operation),"snapshot before initial")?;
    replay(session,&request,operation,flow)?;
    check(encoded(&events(&fixture.database,Some(flow))?)?==fresh,"metadata/replay drove work")?;
    let first=get(controller.drive_initial().await,"one explicit public initial drive")?;
    check(first.status==FlowStatus::WaitingHuman&&!controller.released(),"actual Agent success then retained Approval")?;
    let snapshot=get(session.snapshot(operation),"human snapshot")?;
    check(snapshot.operation.controller_phase==ControllerPhase::Active&&snapshot.operation.controller_epoch==1,"held original epoch1 owner")?;
    let expected=usage_exact(&snapshot.usage)?;stable(session,fixture,operation,flow,&expected)?;
    let at_wait=encoded(&events(&fixture.database,Some(flow))?)?;let waiting_outbox=pending(&fixture.database)?;
    check(controller.drive_initial().await.is_err(),"second initial drive must refuse")?;
    replay(session,&request,operation,flow)?;
    let approvals=get(viewer.approvals(caller,operation),"authorized public approval view")?;
    check(approvals.len()==1&&approvals[0].controller_epoch==1,"one real declared approval")?;
    check(get(viewer.questions(caller,operation),"authorized question observation")?.is_empty(),"no question/default-answer fixture")?;
    check(encoded(&events(&fixture.database,Some(flow))?)?==at_wait&&pending(&fixture.database)?==waiting_outbox,"duplicate initial/replay/read changed history/outbox")?;
    let approval=&approvals[0];
    let decision=parse(json!({"v":1,"action":"decide","operationId":operation,"controllerEpoch":1,
        "requestId":approval.request_id,"generation":approval.generation,"decision":"approve"}))?;
    check(get(controller.decide(&decision),"public decision")?.continuation_required,"decision requires explicit Continue")?;
    check(!controller.released()&&get(session.snapshot(operation),"after decision snapshot")?.operation.status==FlowStatus::Running,"decision alone may not complete/retire")?;
    stable(session,fixture,operation,flow,&expected)?;
    let decided=encoded(&events(&fixture.database,Some(flow))?)?;let decision_outbox=pending(&fixture.database)?;
    unchanged_prefix(&waiting_outbox,&decision_outbox)?;
    let _snapshot=get(session.snapshot(operation),"read after decision")?;
    let _replay=get(viewer.events(caller,operation,None,128),"public read-only replay")?;
    check(encoded(&events(&fixture.database,Some(flow))?)?==decided&&pending(&fixture.database)?==decision_outbox,"read/decision implicitly drove")?;
    let outcome=get(controller.continue_operation(&command("continue",operation,1)?).await,"one explicit public Continue")?;
    check(outcome.status==FlowStatus::Succeeded,"declared terminal success")?;
    check(outcome.output.as_ref().is_some_and(|o|o.structured==json!({"answer":"hello world"})),"exact actual output")?;
    check(controller.released(),"terminal response must wait actual original Owner release")?;
    let final_snapshot=get(session.snapshot(operation),"terminal public snapshot")?;
    check(final_snapshot.operation.status==FlowStatus::Succeeded&&final_snapshot.operation.controller_epoch==1&&final_snapshot.operation.controller_phase==ControllerPhase::Detached,"terminal Detached same epoch")?;
    check(final_snapshot.output.is_some_and(|o|o.structured==json!({"answer":"hello world"})),"terminal snapshot exact output")?;
    stable(session,fixture,operation,flow,&expected)?;
    let (terminal,launches)=get(Store::with_read_only_snapshot(&fixture.database,|store|Ok((store.events(Some(flow))?,store.agent_launches(flow)?))),"actual native journal read")?;
    check(launches.len()==1&&launches[0].authorized&&launches[0].closed,"one actually closed authorized native origin")?;
    let launch=&launches[0];let purpose=launch.purpose.as_ref().ok_or("actual Plain purpose missing")?;
    get(purpose.validate(),"actual immutable purpose")?;
    check(purpose.operation_id==*operation&&purpose.root_flow_id==*flow&&purpose.birth_flow_id==*flow
        &&purpose.physical_node_id==store::node_instance_id(flow,"worker")&&purpose.attempt==1&&purpose.controller_epoch==1,"original purpose/attempt/epoch preserved")?;
    let ready=get(launch.ready.as_ref().ok_or("real Ready missing")?.plain(),"typed real Plain Ready")?;
    get(ready.validate(),"actual Ready binding validation")?;
    check(ready.protocol==acpflow::agent_process::plain_protocol::LINUX_PROTOCOL&&ready.purpose==*purpose,"Linux original ready purpose")?;
    let closed=terminal.iter().filter(|e|e.kind=="AgentLaunchClosed").collect::<Vec<_>>();
    check(closed.len()==1,"one native Close")?;
    check(closed[0].payload["agent_control"]["nonce"]==launch.nonce
        &&closed[0].payload["agent_control"]["ready_hash"]==get(ready.close_hash(),"ready close hash")?,"actual native Close commits original Ready")?;
    let q=epoch_event(&terminal,"IntegrationDriverQuiescing")?;let d=epoch_event(&terminal,"IntegrationDriverDetached")?;
    check(q<d&&closed[0].seq<d,"original Q and original native Close both before D")?;
    check(flow_count(&fixture.database)?==1,"no rejected/replayed extra operation")?;
    let final_outbox=pending(&fixture.database)?;unchanged_prefix(&decision_outbox,&final_outbox)?;
    let final_history=encoded(&terminal)?;
    get(controller.close().await,"duplicate public controller close")?;
    get(session.close().await,"public session incurred cleanup")?;
    check(controller.released()&&encoded(&events(&fixture.database,Some(flow))?)?==final_history
        &&pending(&fixture.database)?==final_outbox,"duplicate cleanup changed confirmed tail")?;
    new_file(&fixture.root.join("events.json"),&get(serde_json::to_vec(&terminal),"event evidence encoding")?)?;
    new_file(&fixture.root.join("outbox.json"),&get(serde_json::to_vec(&final_outbox),"outbox evidence encoding")?)?;
    Ok(json!({"scope":"one-external-ordinary-local-start","operation":operation,"flow":flow,"epoch":1,
        "status":"succeeded","output":{"answer":"hello world"},"usage":expected,
        "q":q,"native_closed":closed[0].seq,"d":d,"public_controller_released":controller.released(),
        "agent_launches":1,"prompt_dispatches":1,"outbox_rows":final_outbox.len(),"production_m3_complete":false}))
}

async fn run()->Check<()> {
    let started=Instant::now();let fixture=setup()?;
    let (viewer,caller)=unsupported(&fixture).await?;
    let profile=get(LinuxPlainLaunchProfile::open(&fixture.profile,&fixture.declaration),"ordinary explicit Linux profile open")?;
    check(profile.catalog().len()==1&&profile.catalog()[0].revision==fixture.revision,"opened public catalog unchanged")?;
    let mut session=get(profile.connect(),"opaque actual authenticated local session")?;
    // All fallible assertions after Start return here; the same public session
    // confirms incurred cleanup on both success and error before process exit.
    let result=scenario(&mut session,&viewer,&caller,&fixture).await;
    let mut cleanup_error=false;
    loop {match session.close().await {Ok(())=>break,Err(_)=>{cleanup_error=true;
        eprintln!("LINUX_NORMAL_START_RETAINED_CLEANUP_ONLY_NO_RETRY");tokio::task::yield_now().await;}}}
    let mut summary=match result {Ok(value)=>value,Err(label)=>{
        new_file(&fixture.root.join("result.json"),&get(serde_json::to_vec(&json!({"classification":"RED","stage":label,"incurred_cleanup_confirmed":true,"business_retry":false})),"failure encoding")?)?;
        return Err("representative failed; original fixture preserved after public cleanup".into());
    }};
    check(!cleanup_error,"unexpected cleanup error retained despite later confirmation")?;
    check(started.elapsed()<=SPAN,"original180s normal-case bound exceeded after safe cleanup")?;
    summary["elapsed_seconds"]=json!(started.elapsed().as_secs_f64());
    new_file(&fixture.root.join("result.json"),&get(serde_json::to_vec(&summary),"result encoding")?)?;
    println!("PASS one ordinary public Linux Start/Approval/explicit Continue/teardown representative");
    Ok(())
}
#[tokio::main(flavor="current_thread")]
async fn main() {
    if let Err(label)=run().await {eprintln!("RED: {label}");std::process::exit(1);}
}
