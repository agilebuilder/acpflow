//! Independent external ordinary-build REAL ACP stdio source candidate.
//! Child calls public whole transport; coordinator uses real OS stdio pipes.
#[cfg(test)]
compile_error!("build/run this external binary ordinarily, never as libtest");
#[cfg(not(target_os = "linux"))]
compile_error!("this finite representative requires Linux");

use acpflow::{
    definition::LoadedDefinition, event::{self, Event},
    integration::{
        facade::{Caller, ControllerPhase, Integration},
        acp, wire::Disconnect,
        profile::{LaunchProfile, LinuxPlainLaunchProfile, Registration},
        question::QuestionPolicy, upgrade,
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
const WORKFLOW: &str = "linux_acp_service_independent";
const CONSUMER: &str = "linux_acp_service_pending";
const INPUT: &str = "ACP_SERVICE_REAL_PEER_ONCE";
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
struct Fixture {root:PathBuf,database:PathBuf,workspace:PathBuf,profile:PathBuf,declaration:PathBuf,revision:String}
fn setup()->Check<Fixture> {
    check(unsafe{libc::getuid()==1000&&libc::geteuid()==1000&&libc::getgid()==1000&&libc::getegid()==1000&&libc::getgroups(0,std::ptr::null_mut())==0},"ordinary UID/GID1000, empty groups")?;
    unsafe{libc::umask(0o077);}
    let parent=setting("M3_LINUX_ACP_SERVICE_PARENT")?;
    let metadata=get(parent.symlink_metadata(),"private parent")?;
    check(metadata.is_dir()&&metadata.uid()==1000&&metadata.mode()&0o077==0,"protected task parent")?;
    let root=parent.join(format!("service-{}",uuid::Uuid::new_v4().simple()));
    get(LaunchProfile::create_directory(&root),"public private-root creation")?;
    eprintln!("LINUX_ACP_SERVICE_INDEPENDENT_ROOT={}",root.display());
    let workspace=root.join("workspace");let private=root.join("protected");let programs=root.join("programs");
    for path in [&workspace,&private,&programs] {get(LaunchProfile::create_directory(path),"public private child creation")?;}
    let peer=setting("M3_LINUX_ACP_SERVICE_PEER")?;let peer_bytes=get(fs::read(&peer),"named public peer bytes")?;
    check(hash(&peer_bytes)==PEER_SHA,"exact previously accepted finite public ACP ELF")?;
    let runtime=programs.join("finite-acp-peer");get(fs::copy(&peer,&runtime),"own runtime copy")?;
    check(hash(&get(fs::read(&runtime),"copied runtime bytes")?)==PEER_SHA,"copied runtime exact pin")?;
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
        &setting("M3_LINUX_ACP_SERVICE_LAUNCHER")?,&setting("M3_LINUX_ACP_SERVICE_CGROUP_ROOT")?),"public strict Linux declaration")?;
    let profile=private.join("profile.json");
    let questions=get(QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#),"empty declared question policy")?;
    let catalog=get(LinuxPlainLaunchProfile::provision(&profile,&database,
        &[Registration{id:WORKFLOW,definition:&definition,workspace:&workspace}],&questions,&declaration),"public protected Linux profile provision")?;
    check(catalog.len()==1&&catalog[0].workflow==WORKFLOW,"one actual public catalog entry")?;
    Ok(Fixture{root,database,workspace,profile,declaration,revision:catalog[0].revision.clone()})
}

use std::process::Stdio;
use tokio::{io::{AsyncReadExt,AsyncWriteExt,BufReader},process::{Child,ChildStdin,ChildStdout,Command}};

const FRAME:usize=1024*1024;
struct Server {child:Child,input:Option<ChildStdin>,output:Option<BufReader<ChildStdout>>,
    transcript:std::fs::File,root:PathBuf,label:String,done:Option<std::process::ExitStatus>,cleanup_error:bool}
impl Server {
    fn start(f:&Fixture,label:&str)->Check<Self> {
        let stderr=get(OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(f.root.join(format!("{label}.stderr"))),"own server stderr")?;
        let transcript=get(OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(f.root.join(format!("{label}.jsonl"))),"own wire transcript")?;
        let executable=get(std::env::current_exe(),"own ordinary executable")?;
        let mut child=get(Command::new(executable).arg("--serve").arg(&f.profile).arg(&f.declaration)
            .current_dir(&f.root).env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C.UTF-8")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::from(stderr))
            .kill_on_drop(false).spawn(),"one own ordinary server process")?;
        // No fallible operation after spawn can discard this original handle.
        let input=child.stdin.take();let output=child.stdout.take().map(BufReader::new);
        Ok(Self{child,input,output,transcript,root:f.root.clone(),label:label.into(),done:None,cleanup_error:false})
    }
    fn record(&mut self,direction:&str,value:&Value)->Check<()> {
        let mut bytes=get(serde_json::to_vec(&json!({"direction":direction,"message":value})),"wire evidence encoding")?;
        bytes.push(b'\n');get(self.transcript.write_all(&bytes).and_then(|_|self.transcript.sync_all()),"wire evidence sync")
    }
    async fn send(&mut self,value:Value)->Check<()> {
        self.record("send",&value)?;
        let mut bytes=get(serde_json::to_vec(&value),"wire request encoding")?;
        check(bytes.len()<=FRAME,"bounded wire request")?;bytes.push(b'\n');
        let input=self.input.as_mut().ok_or("original server input missing")?;
        get(input.write_all(&bytes).await,"original pipe write")?;get(input.flush().await,"original pipe flush")
    }
    async fn next(&mut self,deadline:Instant)->Check<Option<Value>> {
        let output=self.output.as_mut().ok_or("original server output missing")?;
        let read=async {
            let mut bytes=Vec::new();
            loop {
                let mut byte=[0u8;1];let n=get(output.read(&mut byte).await,"own protocol read")?;
                if n==0 {return if bytes.is_empty(){Ok(None)}else{Err("partial protocol EOF".into())};}
                if byte[0]==b'\n' {return get(serde_json::from_slice::<Value>(&bytes),"bounded protocol JSON").map(Some);}
                check(bytes.len()<FRAME,"wire frame cap")?;bytes.push(byte[0]);
            }
        };
        let value=get(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),read).await,"original client normal deadline")??;
        if let Some(v)=&value {self.record("receive",v)?;}Ok(value)
    }
    // Always EOF + drain/wait SAME process. No kill/replacement/deadline drop.
    async fn finish(&mut self)->Check<i32> {
        self.input.take();
        if self.done.is_none() {
            let mut tail=Vec::new();
            if let Some(mut output)=self.output.take() {
                let mut chunk=[0u8;4096];
                loop {match output.read(&mut chunk).await {
                    Ok(0)=>break,Ok(n)=>{if tail.len()+n<=FRAME {tail.extend_from_slice(&chunk[..n]);}else{self.cleanup_error=true;}},
                    Err(_)=>{self.cleanup_error=true;break;}
                }}
            }
            loop {match self.child.wait().await {Ok(status)=>{self.done=Some(status);break;},Err(_)=>{
                self.cleanup_error=true;eprintln!("ACP_SERVICE_SAME_CHILD_CLEANUP_ONLY_NO_RETRY");tokio::task::yield_now().await;
            }}}
            if !tail.is_empty() {
                if new_file(&self.root.join(format!("{}.closing-tail",self.label)),&tail).is_err(){self.cleanup_error=true;}
            }
        }
        check(!self.cleanup_error,"original server drain/wait error latched")?;
        Ok(self.done.as_ref().and_then(|s|s.code()).unwrap_or(-1))
    }
}
fn readonly_principal(f:&Fixture,operation:&str)->Check<String> {
    let c=get(Connection::open_with_flags(&f.database,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW),"own metadata-only operator read")?;
    get(c.busy_timeout(Duration::from_secs(5)),"metadata read bound")?;
    get(c.query_row("SELECT principal_id FROM integration_operations WHERE operation_id=?1",[operation],|r|r.get(0)),"actual operation principal metadata")
}
fn projection(f:&Fixture,operation:&str)->Check<(i64,String)> {
    let c=get(Connection::open_with_flags(&f.database,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW),"own read-only controller projection")?;
    get(c.busy_timeout(Duration::from_secs(5)),"projection read bound")?;
    get(c.query_row("SELECT epoch,phase FROM integration_controllers WHERE operation_id=?1",[operation],|r|Ok((r.get(0)?,r.get(1)?))),"actual epoch/phase metadata")
}
fn native_and_once(f:&Fixture,operation:&str,flow:&str,success:bool,request_id:&str,generation:u32)->Check<Value> {
    let (entries,launches,status,usage,node)=get(Store::with_read_only_snapshot(&f.database,|store|Ok((
        store.events(Some(flow))?,store.agent_launches(flow)?,store.flow(flow)?.status,
        store.flow_metering(flow)?,store.node(&store::node_instance_id(flow,"worker"))?))),"authenticated actual native/business history")?;
    let totals=usage_exact(&usage)?;
    for kind in ["AgentLaunchStarted","AgentLaunchOwned","AgentLaunchAuthorized","AgentLaunchClosed","prompt_dispatch","HumanRequested"] {
        check(count(&entries,kind)==1,"one original native/dispatch/human origin")?;
    }
    check(count(&entries,"usage_update")==2&&node.status==NodeStatus::Succeeded&&node.attempt==1,"one actual worker turn/attempt")?;
    check(get(fs::read_to_string(f.workspace.join("order")),"actual peer order")?==format!("start:{INPUT}\nend:{INPUT}\n"),"actual once-only peer order")?;
    check(launches.len()==1&&launches[0].authorized&&launches[0].closed,"one actual authorized closed native origin")?;
    let launch=&launches[0];let purpose=launch.purpose.as_ref().ok_or("actual purpose missing")?;
    get(purpose.validate(),"actual purpose validation")?;
    check(purpose.operation_id==operation&&purpose.root_flow_id==flow&&purpose.birth_flow_id==flow
        &&purpose.physical_node_id==store::node_instance_id(flow,"worker")&&purpose.attempt==1&&purpose.controller_epoch==1,"same native purpose/birth/attempt/epoch")?;
    let ready=get(launch.ready.as_ref().ok_or("actual Ready missing")?.plain(),"actual typed Linux Ready")?;
    get(ready.validate(),"actual Ready validation")?;
    check(ready.protocol==acpflow::agent_process::plain_protocol::LINUX_PROTOCOL&&ready.purpose==*purpose,"actual Ready protocol/purpose")?;
    let close=entries.iter().find(|e|e.kind=="AgentLaunchClosed").ok_or("actual Close missing")?;
    check(close.payload["agent_control"]["nonce"]==launch.nonce
        &&close.payload["agent_control"]["ready_hash"]==get(ready.close_hash(),"original Ready Close binding")?,"original nonce/fullReady-bound Close")?;
    let q=epoch_event(&entries,"IntegrationDriverQuiescing")?;let d=epoch_event(&entries,"IntegrationDriverDetached")?;
    check(q<d&&close.seq<d,"actual original Q and native Close both before D")?;
    check(projection(f,operation)?==(1,"detached".into())&&flow_count(&f.database)?==1,"one original Detached1 operation")?;
    let human=entries.iter().find(|e|e.kind=="HumanRequested").ok_or("actual human request")?;
    check(human.payload["request_id"]==request_id&&human.payload["generation"]==generation,"original form request/generation")?;
    if success {
        check(status==FlowStatus::Succeeded&&count(&entries,"HumanInput")==1&&count(&entries,"HumanResumed")==1
            &&count(&entries,"FlowOutputsEvaluated")==1,"real decision then explicit broker continuation to terminal")?;
        let input=entries.iter().find(|e|e.kind=="HumanInput").ok_or("actual approved decision")?;
        let resumed=entries.iter().find(|e|e.kind=="HumanResumed").ok_or("actual explicit continuation")?;
        check(input.payload["request_id"]==request_id&&input.payload["approved"]==true&&human.seq<input.seq&&input.seq<resumed.seq,"genuine bound decision before explicit Continue")?;
    } else {
        check(status==FlowStatus::WaitingHuman&&count(&entries,"HumanInput")==0&&count(&entries,"HumanResumed")==0
            &&count(&entries,"CancelRequested")==0&&count(&entries,"FlowOutputsEvaluated")==0,"revocation/EOF is not business decision/cancel/Continue/success")?;
    }
    let outbox=pending(&f.database)?;
    new_file(&f.root.join("events.json"),&get(serde_json::to_vec(&entries),"event evidence")?)?;
    new_file(&f.root.join("outbox.json"),&get(serde_json::to_vec(&outbox),"outbox evidence")?)?;
    Ok(json!({"operation":operation,"flow":flow,"usage":totals,"q":q,"closed":close.seq,"d":d,
        "native_launches":1,"prompt_dispatches":1,"outbox_rows":outbox.len(),"epoch":1}))
}
const META:&str="acpflow/integration";
fn rpc(id:i64,method:&str,params:Value)->Value {json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})}
fn notify(frame:&Value)->Check<()> {
    check(frame.as_object().is_some_and(|o|o.len()==3&&o.keys().all(|k|matches!(k.as_str(),"jsonrpc"|"method"|"params")))
        &&frame["jsonrpc"]=="2.0"&&frame.get("id").is_none()
        &&frame["method"].as_str().is_some_and(|m|matches!(m,"session/update"|"_acpflow/view"))
        &&frame["params"]["sessionId"].is_string(),"only existing typed ACP notifications")
}
async fn response(server:&mut Server,id:i64,notices:&mut Vec<Value>,deadline:Instant)->Check<Value> {
    loop {
        let value=server.next(deadline).await?.ok_or("unexpected ACP EOF")?;
        if value.get("id").is_some() {
            check(value["jsonrpc"]=="2.0"&&value["id"]==id&&value.get("method").is_none(),"matching actual ACP reply, no unexpected responder")?;
            return Ok(value);
        }
        notify(&value)?;check(notices.len()<256,"bounded ACP notification ledger")?;notices.push(value);
    }
}
fn closed_success(value:&Value,id:i64)->Check<&Value> {
    check(value.as_object().is_some_and(|o|o.len()==3&&o.keys().all(|k|matches!(k.as_str(),"jsonrpc"|"id"|"result")))
        &&value["jsonrpc"]=="2.0"&&value["id"]==id,"exact successful ACP RPC envelope")?;
    Ok(&value["result"])
}
fn command_start(f:&Fixture,key:&str)->Value {
    json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":f.revision,"input":{},"idempotencyKey":key})
}
fn prompt(id:i64,sid:&str,command:Value)->Check<Value> {
    Ok(rpc(id,"session/prompt",json!({"sessionId":sid,"prompt":[{"type":"text",
        "text":get(serde_json::to_string(&command),"strict shared command text")?}]})))
}
async fn initialize(server:&mut Server,notices:&mut Vec<Value>,deadline:Instant)->Check<()> {
    server.send(rpc(1,"initialize",json!({"protocolVersion":1,
        "clientCapabilities":{"elicitation":{"form":{}}},
        "clientInfo":{"name":"independent-ordinary-ACP","version":"1"},
        "_meta":{META:{"v":1,"workflowApproval":true,"explicitContinue":true,
            "toolPermissions":true,"interactions":true}}}))).await?;
    let value=response(server,1,notices,deadline).await?;let result=closed_success(&value,1)?;
    check(result["protocolVersion"]==1&&result["_meta"][META]["workflowApproval"]==true
        &&result["_meta"][META]["explicitContinue"]==true&&result["_meta"][META]["conversationVersion"]==1
        &&result["_meta"][META]["activeRecovery"]==false&&result["_meta"][META]["interactions"]==false
        &&result["_meta"][META]["load"]==false&&result["agentCapabilities"]["loadSession"]==false,"negotiated original ACP1 approval/Continue, Question/native load/recovery remain closed")
}
async fn new_session(server:&mut Server,f:&Fixture,id:i64,notices:&mut Vec<Value>,deadline:Instant)->Check<String> {
    server.send(rpc(id,"session/new",json!({"cwd":f.workspace,"mcpServers":[]}))).await?;
    let value=response(server,id,notices,deadline).await?;
    let sid=closed_success(&value,id)?["sessionId"].as_str().ok_or("actual new Conversation")?.to_owned();
    check(sid.starts_with("acp_")&&sid.len()==36&&sid[4..].bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"actual opaque ACP Conversation id")?;Ok(sid)
}
fn prompt_result(value:&Value,id:i64,operation:Option<&str>,status:&str,pending:bool)->Check<String> {
    let result=closed_success(value,id)?;
    check(result["stopReason"]=="end_turn"&&result["_meta"][META]["v"]==1
        &&result["_meta"][META]["pending"]==pending,"actual prompt status and native pending classification")?;
    let view=&result["_meta"][META]["operation"];
    let op=view["operationId"].as_str().ok_or("actual prompt operation id")?.to_owned();
    check(view["status"]==status&&view["controllerEpoch"]==1,"original prompt operation status/epoch")?;
    if let Some(expected)=operation {check(op==expected,"same original operation response")?;}
    Ok(op)
}
async fn operation(server:&mut Server,sid:&str,op:&str,id:i64,notices:&mut Vec<Value>,deadline:Instant)->Check<Value> {
    server.send(rpc(id,"_acpflow/operation",json!({"v":1,"sessionId":sid,"operationId":op}))).await?;
    let value=response(server,id,notices,deadline).await?;Ok(closed_success(&value,id)?.clone())
}
struct Wait {operation:String,flow:String,request_id:String,generation:u32,usage:Value}
async fn start_wait(server:&mut Server,f:&Fixture,api:&Integration,caller:&Caller,sid:&str,key:&str,
    notices:&mut Vec<Value>,deadline:Instant)->Check<Wait> {
    server.send(prompt(3,sid,command_start(f,key))?).await?;
    let initial=response(server,3,notices,deadline).await?;
    let op=prompt_result(&initial,3,None,"waiting_human",true)?;
    let value=operation(server,sid,&op,4,notices,deadline).await?;
    check(value==get(api.approval_snapshot(caller,&op),"public independently observed approval snapshot")?,"wire actual operation/approval projection")?;
    check(value["operation"]["controllerPhase"]=="active"&&value["approvals"].as_array().is_some_and(|a|a.len()==1),"one real active Approval")?;
    let snapshot=get(api.snapshot(caller,&op),"actual waiting public snapshot")?;
    check(snapshot.operation.status==FlowStatus::WaitingHuman&&snapshot.operation.controller_phase==ControllerPhase::Active
        &&snapshot.operation.controller_epoch==1,"real original retained human controller")?;
    let usage=usage_exact(&snapshot.usage)?;let flow=snapshot.operation.flow_id;
    let approvals=get(api.approvals(caller,&op),"genuine public approval request/generation")?;
    check(approvals.len()==1&&approvals[0].status=="pending"&&approvals[0].kind=="approval"&&approvals[0].controller_epoch==1,"one pending declared approval")?;
    let origins=get(Store::with_read_only_snapshot(&f.database,|store|store.agent_launches(&flow)),"actual native at human barrier")?;
    check(origins.len()==1&&origins[0].authorized&&origins[0].ready.is_some()&&!origins[0].closed,"actual Ready-bearing native responsibility remains at wait")?;
    let context=get(api.load_conversation(caller,sid),"public actual Conversation read handle")?;
    let members=get(api.conversation_operations(caller,&context),"actual immutable membership")?;
    check(members.len()==1&&members[0].operation_id==op,"Start genuinely belongs to actual new Conversation")?;
    let entries=events(&f.database,None)?;
    let bound=entries.iter().filter(|e|e.kind=="IntegrationConversationBound").collect::<Vec<_>>();
    check(bound.len()==1,"one actual atomic Conversation binding")?;
    let marker=&bound[0];let caller_session=format!("ses_{}",&sid[4..]);
    let first_native=entries.iter().find(|e|e.kind=="AgentLaunchStarted").ok_or("actual first native origin")?;
    check(marker.payload["conversation_id"]==sid&&marker.payload["operation_id"]==op
        &&marker.payload["caller_session"]==caller_session&&marker.payload["origin_session"]==caller_session
        &&marker.seq<first_native.seq,"actual same Caller/Conversation bound before native dispatch")?;
    Ok(Wait{operation:op,flow,request_id:approvals[0].request_id.clone(),generation:approvals[0].generation,usage})
}
fn stable_usage(api:&Integration,caller:&Caller,wait:&Wait)->Check<()> {
    let snapshot=get(api.snapshot(caller,&wait.operation),"stable actual public usage")?;
    check(get(serde_json::to_value(snapshot.usage),"usage evidence encoding")?==wait.usage,"no Agent/usage replay")
}
fn canonical_notifications(notices:&[Value],sid:&str)->Vec<Value> {
    notices.iter().filter(|n|n["method"]=="session/update"&&n["params"]["sessionId"]==sid
        &&n["params"]["update"]["_meta"][META]["conversationVersion"]==1)
        .map(|n|n["params"].clone()).collect()
}
fn files_before(f:&Fixture)->Check<(Vec<u8>,Vec<u8>)> {
    Ok((get(fs::read(f.root.join("flow.json")),"own definition freeze")?,get(fs::read(&f.declaration),"own host freeze")?))
}
fn files_unchanged(f:&Fixture,before:&(Vec<u8>,Vec<u8>))->Check<()> {
    check(files_before(f)?==*before,"frozen definition/declaration bytes unchanged")?;
    check(hash(&get(fs::read(f.root.join("programs/finite-acp-peer")),"own copied peer after")?)==PEER_SHA,"own copied peer unchanged")
}
async fn positive_inner(server:&mut Server,f:&Fixture,api:&Integration,caller:&Caller,notices:&mut Vec<Value>,deadline:Instant)->Check<Value> {
    initialize(server,notices,deadline).await?;
    let sid=new_session(server,f,2,notices,deadline).await?;
    let wait=start_wait(server,f,api,caller,&sid,"one-ACP-positive",notices,deadline).await?;
    let at_wait=pending(&f.database)?;
    let decision=json!({"v":1,"action":"decide","operationId":wait.operation,"controllerEpoch":1,
        "requestId":wait.request_id,"generation":wait.generation,"decision":"approve"});
    server.send(rpc(5,"_acpflow/decision",json!({"sessionId":sid,"request":decision}))).await?;
    let reply=response(server,5,notices,deadline).await?;let receipt=closed_success(&reply,5)?;
    check(receipt["continuationRequired"]==true&&receipt["operation"]["status"]=="running"
        &&receipt["receipt"]["requestId"]==wait.request_id&&receipt["receipt"]["generation"]==wait.generation,"real immutable bound decision requires separate Continue")?;
    let after_decision=events(&f.database,None)?;
    check(count(&after_decision,"HumanInput")==1&&count(&after_decision,"HumanResumed")==0
        &&count(&after_decision,"IntegrationContinueAccepted")==0&&count(&after_decision,"FlowOutputsEvaluated")==0,"decision alone never drives/continues/completes")?;
    stable_usage(api,caller,&wait)?;
    let decided=encoded(&after_decision)?;let decision_outbox=pending(&f.database)?;unchanged_prefix(&at_wait,&decision_outbox)?;
    let observed=operation(server,&sid,&wait.operation,6,notices,deadline).await?;
    check(observed["operation"]["status"]=="running"&&observed["operation"]["controllerPhase"]=="active"
        &&encoded(&events(&f.database,None)?)?==decided&&pending(&f.database)?==decision_outbox,"observation after decision remains read-only and held")?;
    server.send(prompt(7,&sid,json!({"v":1,"action":"continue","operationId":wait.operation,"controllerEpoch":1}))?).await?;
    let completed=response(server,7,notices,deadline).await?;
    prompt_result(&completed,7,Some(&wait.operation),"succeeded",false)?;
    let snapshot=get(api.snapshot(caller,&wait.operation),"actual full terminal snapshot")?;
    check(snapshot.operation.controller_phase==ControllerPhase::Detached&&snapshot.operation.controller_epoch==1
        &&snapshot.output.is_some_and(|o|o.structured==json!({"answer":"hello world"})),"terminal reply waits authentic same-epoch native/Owner release and exact output")?;
    stable_usage(api,caller,&wait)?;
    let context=get(api.load_conversation(caller,&sid),"original public Conversation history")?;
    let history=get(api.conversation_history(caller,&context),"full canonical original history")?;
    get(history.require_complete(),"complete canonical history required")?;
    let expected=history.items.iter().map(|i|i.notification.clone()).collect::<Vec<_>>();
    check(canonical_notifications(notices,&sid)==expected,"actual canonical wire history delivered once in source order before final reply")?;
    let mut terminal=0;
    for value in &expected {
        if value["update"]["sessionUpdate"]=="agent_message_chunk" {
            if let Some(text)=value["update"]["content"]["text"].as_str() {
                let body:Value=get(serde_json::from_str(text),"canonical typed public text")?;
                if body["status"]=="succeeded" {check(body["operationId"]==wait.operation&&body["output"]["structured"]==json!({"answer":"hello world"}),"actual terminal wire output")?;terminal+=1;}
            }
        }
    }
    check(terminal==1,"one authoritative terminal canonical message")?;
    let before_replay=encoded(&events(&f.database,None)?)?;let old_outbox=pending(&f.database)?;
    let original_history=get(serde_json::to_value(&history),"canonical history evidence")?;
    server.send(rpc(8,"_acpflow/events",json!({"v":1,"sessionId":sid,"operationId":wait.operation,"limit":128}))).await?;
    let page=response(server,8,notices,deadline).await?;
    check(closed_success(&page,8)?==&get(serde_json::to_value(get(api.events(caller,&wait.operation,None,128),"public authenticated event page")?),"event page evidence")?,"wire replay page matches actual authorized source page")?;
    let other=new_session(server,f,9,notices,deadline).await?;check(other!=sid,"distinct actual second Conversation")?;
    server.send(prompt(10,&other,command_start(f,"one-ACP-positive"))?).await?;
    let replay=response(server,10,notices,deadline).await?;prompt_result(&replay,10,Some(&wait.operation),"succeeded",false)?;
    let second=get(api.load_conversation(caller,&other),"actual second public Conversation")?;
    check(get(api.conversation_operations(caller,&second),"new Conversation membership")?.is_empty(),"matching replay cannot bind original operation into new Conversation")?;
    let original_members=get(api.conversation_operations(caller,&context),"original immutable membership after replay")?;
    check(original_members.len()==1&&original_members[0].operation_id==wait.operation
        &&get(serde_json::to_value(get(api.conversation_history(caller,&context),"history after non-rebinding replay")?),"history after replay encoding")?==original_history,"original complete Conversation remains immutable")?;
    check(notices.iter().any(|n|n["method"]=="_acpflow/view"&&n["params"]["sessionId"]==other
        &&n["params"]["_meta"][META]["kind"]=="inspection"&&n["params"]["_meta"][META]["readOnly"]==true
        &&n["params"]["_meta"][META]["conversationId"]==sid),"replay is read-only inspection of ORIGINAL Conversation")?;
    check(encoded(&events(&f.database,None)?)?==before_replay&&pending(&f.database)?==old_outbox,"history/page/new Conversation/replay add no workflow/usage/outbox mutations")?;
    let entries=events(&f.database,None)?;
    check(count(&entries,"IntegrationConversationBound")==1&&count(&entries,"IntegrationContinueAccepted")==1,"one atomic membership and one explicit accepted Continue")?;
    let mut summary=native_and_once(f,&wait.operation,&wait.flow,true,&wait.request_id,wait.generation)?;
    new_file(&f.root.join("conversation-history.json"),&get(serde_json::to_vec(&history),"canonical history archive")?)?;
    summary["scope"]=json!("ordinary-real-ACP-positive-separate-decision-Continue");
    summary["conversation"]=json!(sid);summary["read_only_replay_conversation"]=json!(other);Ok(summary)
}
async fn positive(deadline:Instant)->Check<Value> {
    let f=setup()?;let frozen=files_before(&f)?;
    let metadata=get(LaunchProfile::open(&f.profile),"public ACP metadata observer profile")?;
    let (api,caller)=get(metadata.connect(),"public authenticated ACP observer")?;
    let mut server=Server::start(&f,"positive")?;let mut notices=Vec::new();
    let outcome=positive_inner(&mut server,&f,&api,&caller,&mut notices,deadline).await;
    // Save errors as values until SAME original child EOF/drain/wait completes.
    let before_eof=events(&f.database,None).and_then(|rows|encoded(&rows));let old_outbox=pending(&f.database);
    let retired=server.finish().await;
    let mut summary=outcome?;check(retired?==0,"positive original ACP EOF and joined cleanup")?;
    check(encoded(&events(&f.database,None)?)?==before_eof?&&pending(&f.database)?==old_outbox?,"EOF cannot mutate confirmed terminal Conversation/history/outbox")?;
    files_unchanged(&f,&frozen)?;
    new_file(&f.root.join("received-notifications.json"),&get(serde_json::to_vec(&notices),"notification archive")?)?;
    summary["original_stdio_eof_joined"]=json!(true);
    new_file(&f.root.join("result.json"),&get(serde_json::to_vec(&summary),"positive ACP result archive")?)?;Ok(summary)
}
fn revoked_error(value:&Value,id:i64)->Check<()> {
    check(value.as_object().is_some_and(|o|o.len()==3&&o.keys().all(|k|matches!(k.as_str(),"jsonrpc"|"id"|"error")))
        &&value["jsonrpc"]=="2.0"&&value["id"]==id,"post-revoke exact RPC error envelope, no business/operation extra")?;
    let e=&value["error"];let d=&e["data"];
    check(e.as_object().is_some_and(|o|o.len()==3&&o.keys().all(|k|matches!(k.as_str(),"code"|"message"|"data")))
        &&matches!((e["code"].as_i64(),e["message"].as_str()),(Some(-32014),Some("permission_denied"))|(Some(-32015),Some("operation_unavailable"))),"finite actual ACP refusal pair only")?;
    check(d.as_object().is_some_and(|o|o.len()==4&&o.keys().all(|k|matches!(k.as_str(),"v"|"code"|"correlationId"|"retryable")))
        &&d["v"]==1&&d["code"]==e["message"]&&d["retryable"]==false
        &&d["correlationId"].as_str().is_some_and(|s|s.len()==32&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))),"only original closed fixed ACP error metadata")
}
async fn revoked_inner(server:&mut Server,f:&Fixture,api:&Integration,caller:&Caller,notices:&mut Vec<Value>,deadline:Instant)->Check<(Wait,String)> {
    initialize(server,notices,deadline).await?;
    let sid=new_session(server,f,2,notices,deadline).await?;
    let wait=start_wait(server,f,api,caller,&sid,"one-ACP-revoked-EOF",notices,deadline).await?;
    let principal=readonly_principal(f,&wait.operation)?;
    let mut operator=get(Integration::open(&f.database),"public ACP revocation operator")?;
    get(operator.revoke_principal(&principal),"public revoke actual ACP profile principal")?;
    check(matches!(api.snapshot(caller,&wait.operation),Err(acpflow::Error::PermissionDenied)),"same actual observer really revoked")?;
    if let Err(label)=server.send(rpc(5,"_acpflow/operation",json!({"v":1,"sessionId":sid,"operationId":wait.operation}))).await {
        check(matches!(label.as_str(),"original pipe write"|"original pipe flush"),"logging/encoding failure is not a valid authorization refusal")?;
    }
    loop {
        let Some(frame)=server.next(deadline).await? else {break;};
        if frame.get("id").is_some() {revoked_error(&frame,5)?;break;}
        // Already-queued notifications may precede effective revocation. Do not
        // infer a new publication permission merely from client arrival order.
        notify(&frame)?;check(notices.len()<256,"bounded old notification ledger")?;notices.push(frame);
    }
    server.output.take();server.input.take();Ok((wait,sid))
}
async fn revoked_eof(deadline:Instant)->Check<Value> {
    let f=setup()?;let frozen=files_before(&f)?;
    let metadata=get(LaunchProfile::open(&f.profile),"loss public metadata observer")?;
    let (api,caller)=get(metadata.connect(),"actual pre-revoke authorized observer")?;
    let mut server=Server::start(&f,"revoked-EOF")?;let mut notices=Vec::new();
    let outcome=revoked_inner(&mut server,&f,&api,&caller,&mut notices,deadline).await;
    let retired=server.finish().await;
    let (wait,sid)=outcome?;let code=retired?;
    check(code==0||code==3,"only EOF or fixed public disconnect/refusal after same-owner cleanup")?;
    let mut summary=native_and_once(&f,&wait.operation,&wait.flow,false,&wait.request_id,wait.generation)?;
    let entries=events(&f.database,None)?;
    check(count(&entries,"IntegrationConversationBound")==1&&count(&entries,"IntegrationContinueAccepted")==0,"original Conversation only, no implicit Continue")?;
    check(matches!(api.snapshot(&caller,&wait.operation),Err(acpflow::Error::PermissionDenied)),"revocation persists after original cleanup")?;
    files_unchanged(&f,&frozen)?;
    new_file(&f.root.join("received-notifications.json"),&get(serde_json::to_vec(&notices),"loss notification evidence")?)?;
    summary["scope"]=json!("one-real-ACP-revocation-and-original-EOF");summary["conversation"]=json!(sid);
    summary["server_exit"]=json!(code);summary["publication_timing_attribution"]=json!("no timing subtype or queued-notification freshness inferred");
    new_file(&f.root.join("result.json"),&get(serde_json::to_vec(&summary),"revoked ACP result evidence")?)?;Ok(summary)
}
async fn coordinator()->Check<()> {
    let started=Instant::now();let deadline=started+SPAN;
    let positive=positive(deadline).await?;let revoked=revoked_eof(deadline).await?;
    check(started.elapsed()<=SPAN,"original180s full ACP budget checked after all original cleanup joins")?;
    println!("{}",get(serde_json::to_string(&json!({"scope":"external-ordinary-real-Linux-ACP-finite",
        "positive":positive,"revoked_original_EOF":revoked,"elapsed_seconds":started.elapsed().as_secs_f64(),
        "models_called":false,"whole_M3_complete":false})),"joint ACP result")?);Ok(())
}
#[tokio::main(flavor="current_thread")]
async fn main() {
    let args=std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|v|v=="--serve") {
        if args.len()!=3 {std::process::exit(97);}
        let profile=PathBuf::from(&args[1]);let declaration=PathBuf::from(&args[2]);
        if !profile.is_absolute()||!declaration.is_absolute(){std::process::exit(97);}
        let result=acp::serve_with_plain_host(&profile,&declaration,tokio::io::stdin(),tokio::io::stdout()).await;
        if !matches!(result,Ok(Disconnect::Eof)) {
            eprintln!("ACP_SERVICE_PUBLIC_ENTRY_RETURNED_FIXED_DISCONNECT_AFTER_CLEANUP");std::process::exit(3);
        }
    } else {
        if !args.is_empty(){std::process::exit(97);}
        if let Err(label)=coordinator().await {eprintln!("RED: {label}");std::process::exit(1);}
    }
}
