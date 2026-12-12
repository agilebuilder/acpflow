//! Independent external ordinary-build REAL MCP stdio source candidate.
//! Child calls public whole transport; coordinator uses real OS stdio pipes.
#[cfg(test)]
compile_error!("build/run this external binary ordinarily, never as libtest");
#[cfg(not(target_os = "linux"))]
compile_error!("this finite representative requires Linux");

use acpflow::{
    definition::LoadedDefinition, event::{self, Event},
    integration::{
        facade::{Caller, ControllerPhase, Integration},
        mcp_stdio,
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
const WORKFLOW: &str = "linux_mcp_service_independent";
const CONSUMER: &str = "linux_mcp_service_pending";
const INPUT: &str = "MCP_SERVICE_REAL_PEER_ONCE";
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
    let parent=setting("M3_LINUX_MCP_SERVICE_PARENT")?;
    let metadata=get(parent.symlink_metadata(),"private parent")?;
    check(metadata.is_dir()&&metadata.uid()==1000&&metadata.mode()&0o077==0,"protected task parent")?;
    let root=parent.join(format!("service-{}",uuid::Uuid::new_v4().simple()));
    get(LaunchProfile::create_directory(&root),"public private-root creation")?;
    eprintln!("LINUX_MCP_SERVICE_INDEPENDENT_ROOT={}",root.display());
    let workspace=root.join("workspace");let private=root.join("protected");let programs=root.join("programs");
    for path in [&workspace,&private,&programs] {get(LaunchProfile::create_directory(path),"public private child creation")?;}
    let peer=setting("M3_LINUX_MCP_SERVICE_PEER")?;let peer_bytes=get(fs::read(&peer),"named public peer bytes")?;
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
        &setting("M3_LINUX_MCP_SERVICE_LAUNCHER")?,&setting("M3_LINUX_MCP_SERVICE_CGROUP_ROOT")?),"public strict Linux declaration")?;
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
                self.cleanup_error=true;eprintln!("MCP_SERVICE_SAME_CHILD_CLEANUP_ONLY_NO_RETRY");tokio::task::yield_now().await;
            }}}
            if !tail.is_empty() {
                self.cleanup_error=true;
                if new_file(&self.root.join(format!("{}.unexpected-tail",self.label)),&tail).is_err(){self.cleanup_error=true;}
            }
        }
        check(!self.cleanup_error,"original server drain/wait error latched")?;
        Ok(self.done.as_ref().and_then(|s|s.code()).unwrap_or(-1))
    }
}
fn rpc(id:i64,method:&str,params:Value)->Value {json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})}
async fn response(server:&mut Server,id:i64,deadline:Instant)->Check<Value> {
    let value=server.next(deadline).await?.ok_or("unexpected server EOF")?;
    check(value["jsonrpc"]=="2.0"&&value["id"]==id&&value.get("method").is_none(),"matching original RPC response")?;Ok(value)
}
async fn initialize(server:&mut Server,forms:bool,deadline:Instant)->Check<Vec<Value>> {
    server.send(rpc(1,"initialize",json!({"protocolVersion":"2025-11-25",
        "clientInfo":{"name":"independent-real-stdio","version":"1"},
        "capabilities":if forms {json!({"elicitation":{"form":{}}})}else{json!({})}}))).await?;
    let initialized=response(server,1,deadline).await?;
    check(initialized["result"]["protocolVersion"]=="2025-11-25"&&initialized.get("error").is_none(),"actual pinned initialize")?;
    server.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await?;
    server.send(rpc(2,"tools/list",json!({}))).await?;
    response(server,2,deadline).await?["result"]["tools"].as_array().cloned().ok_or("actual tools list missing".into())
}
fn tool(tools:&[Value])->Check<String> {
    check(tools.len()==1&&tools[0]["title"]==WORKFLOW&&tools[0]["execution"]["taskSupport"]=="forbidden","exact configured tool export")?;
    tools[0]["name"].as_str().filter(|s|!s.is_empty()).map(str::to_owned).ok_or("opaque actual tool name".into())
}
fn arguments(key:&str)->Value {json!({"input":{},"idempotencyKey":key})}
fn call(name:&str,key:&str,id:i64)->Value {rpc(id,"tools/call",json!({"name":name,"arguments":arguments(key)}))}
fn pending_result(v:&Value,operation:&str)->Check<()> {
    check(v["result"]["isError"]==true,"pending is not success")?;
    let text=v["result"]["content"][0]["text"].as_str().ok_or("pending text")?;
    let body:Value=get(serde_json::from_str(text),"pending JSON")?;
    check(body==json!({"version":1,"code":"operation_pending","operationId":operation}),"same original pending operation only")
}
fn success_result(v:&Value,operation:&str,flow:&str)->Check<()> {
    check(v.get("error").is_none()&&v["result"].as_object().is_some_and(|o|o.len()==2),"terminal result exact wrapper")?;
    let expected=json!({"version":1,"operationId":operation,"flowId":flow,"status":"succeeded","outputs":{"answer":"hello world"}});
    check(v["result"]["structuredContent"]==expected,"committed actual output wrapper")?;
    let content=v["result"]["content"].as_array().ok_or("terminal text wrapper")?;
    check(content.len()==1&&content[0]["type"]=="text","one terminal text mirror")?;
    let mirror:Value=get(serde_json::from_str(content[0]["text"].as_str().ok_or("terminal text type")?),"terminal text JSON")?;
    check(mirror==expected,"text and structured result identical")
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
struct Form {id:Value,operation:String,flow:String,request_id:String,generation:u32}
async fn waiting(server:&mut Server,f:&Fixture,api:&Integration,caller:&Caller,deadline:Instant)->Check<Form> {
    let frame=server.next(deadline).await?.ok_or("missing real elicitation")?;
    check(frame["jsonrpc"]=="2.0"&&frame["method"]=="elicitation/create"&&frame["id"].is_string()
        &&frame["params"]["mode"]=="form","actual server-originated form")?;
    let schema=&frame["params"]["requestedSchema"];
    check(schema["type"]=="object"&&schema["additionalProperties"]==false&&schema["required"]==json!(["decision"])
        &&schema["properties"]["decision"]["enum"]==json!(["approve","reject"]),"closed declared decision form")?;
    let message:Value=get(serde_json::from_str(frame["params"]["message"].as_str().ok_or("form message text")?),"actual form business view")?;
    let operation=message["operationId"].as_str().ok_or("actual form operation")?.to_owned();
    let snapshot=get(api.snapshot(caller,&operation),"public actual human snapshot")?;
    check(snapshot.operation.status==FlowStatus::WaitingHuman&&snapshot.operation.controller_phase==ControllerPhase::Active
        &&snapshot.operation.controller_epoch==1,"actual original active human controller")?;
    usage_exact(&snapshot.usage)?;
    let views=get(api.approvals(caller,&operation),"real public approval view")?;
    check(views.len()==1&&views[0].status=="pending"&&views[0].kind=="approval"&&views[0].controller_epoch==1
        &&message["nodeId"]==views[0].node_id&&message["attempt"]==views[0].attempt,"form corresponds to actual current approval")?;
    check(get(api.questions(caller,&operation),"public question read")?.is_empty(),"no Question matrix")?;
    let flow=snapshot.operation.flow_id;
    let launches=get(Store::with_read_only_snapshot(&f.database,|store|store.agent_launches(&flow)),"real waiting native origin")?;
    check(launches.len()==1&&launches[0].authorized&&launches[0].ready.is_some()&&!launches[0].closed,"actual original native responsibility still open at form barrier")?;
    Ok(Form{id:frame["id"].clone(),operation,flow,request_id:views[0].request_id.clone(),generation:views[0].generation})
}
async fn no_forms_inner(server:&mut Server,f:&Fixture,name:&str,deadline:Instant)->Check<()> {
    let before=encoded(&events(&f.database,None)?)?;let old_outbox=pending(&f.database)?;
    check(flow_count(&f.database)?==0,"no-forms begins before real Start")?;
    check(initialize(server,false,deadline).await?.is_empty(),"no forms means no marked tool export")?;
    server.send(call(name,"no-forms-refused",3)).await?;
    let denied=response(server,3,deadline).await?;
    check(denied["error"]["code"]==-32602&&denied.get("result").is_none(),"well-formed same actual tool refused without forms")?;
    check(flow_count(&f.database)?==0&&encoded(&events(&f.database,None)?)?==before&&pending(&f.database)?==old_outbox,"no-forms refusal has no durable admission/history/outbox")
}
async fn no_forms(f:&Fixture,name:&str,deadline:Instant)->Check<()> {
    let mut server=Server::start(f,"no-forms")?;
    let outcome=no_forms_inner(&mut server,f,name,deadline).await;
    let retired=server.finish().await;outcome?;check(retired?==0,"no-forms original EOF cleanup")?;
    check(flow_count(&f.database)?==0&&events(&f.database,None)?.is_empty()&&pending(&f.database)?.is_empty(),"no-forms EOF creates no phantom history/flow")
}
async fn positive_inner(server:&mut Server,f:&Fixture,api:&Integration,caller:&Caller,deadline:Instant)->Check<Value> {
    let name=tool(&initialize(server,true,deadline).await?)?;
    // The no-forms negative uses an OBSERVED opaque tool name, not a guess.
    no_forms(f,&name,deadline).await?;
    server.send(call(&name,"one-service-positive",3)).await?;
    let form=waiting(server,f,api,caller,deadline).await?;
    let at_wait=encoded(&events(&f.database,None)?)?;let waiting_outbox=pending(&f.database)?;
    server.send(call(&name,"one-service-positive",4)).await?;
    pending_result(&response(server,4,deadline).await?,&form.operation)?;
    check(encoded(&events(&f.database,None)?)?==at_wait&&pending(&f.database)?==waiting_outbox,"same-key observation cannot decide/drive or mutate outbox")?;
    server.send(json!({"jsonrpc":"2.0","id":form.id,"result":{"action":"accept","content":{"decision":"approve"}}})).await?;
    let result=response(server,3,deadline).await?;
    success_result(&result,&form.operation,&form.flow)?;
    let final_snapshot=get(api.snapshot(caller,&form.operation),"terminal public snapshot after real wire result")?;
    check(final_snapshot.operation.status==FlowStatus::Succeeded&&final_snapshot.operation.controller_phase==ControllerPhase::Detached
        &&final_snapshot.operation.controller_epoch==1&&final_snapshot.output.is_some_and(|o|o.structured==json!({"answer":"hello world"})),"wire success only after authentic terminal Detached1/output")?;
    usage_exact(&final_snapshot.usage)?;
    let history=encoded(&events(&f.database,None)?)?;let old_outbox=pending(&f.database)?;
    unchanged_prefix(&waiting_outbox,&old_outbox)?;
    server.send(call(&name,"one-service-positive",5)).await?;
    success_result(&response(server,5,deadline).await?,&form.operation,&form.flow)?;
    check(encoded(&events(&f.database,None)?)?==history&&pending(&f.database)?==old_outbox,"terminal replay is same historical result with no dispatch/mutation")?;
    let mut summary=native_and_once(f,&form.operation,&form.flow,true,&form.request_id,form.generation)?;
    summary["scope"]=json!("one-ordinary-public-MCP-success-and-no-forms");
    summary["wire_success_after_completed_reader"]=json!(true);Ok(summary)
}
fn files_before(f:&Fixture)->Check<(Vec<u8>,Vec<u8>)> {
    Ok((get(fs::read(f.root.join("flow.json")),"own definition freeze")?,get(fs::read(&f.declaration),"own host freeze")?))
}
fn files_unchanged(f:&Fixture,before:&(Vec<u8>,Vec<u8>))->Check<()> {
    check(files_before(f)?==*before,"frozen definition/declaration bytes unchanged")?;
    check(hash(&get(fs::read(f.root.join("programs/finite-acp-peer")),"own copied runtime after")?)==PEER_SHA,"copied peer unchanged")
}
async fn positive(deadline:Instant)->Check<Value> {
    let f=setup()?;let frozen=files_before(&f)?;
    let metadata=get(LaunchProfile::open(&f.profile),"public metadata observer profile")?;
    let (api,caller)=get(metadata.connect(),"public authorized observer")?;
    let mut server=Server::start(&f,"positive")?;
    let outcome=positive_inner(&mut server,&f,&api,&caller,deadline).await;
    // This finally-equivalent runs even after a protocol/assertion error.
    let before_eof=events(&f.database,None).and_then(|rows|encoded(&rows));let outbox_before=pending(&f.database);
    let retired=server.finish().await;
    let mut summary=outcome?;check(retired?==0,"positive original server completed EOF and actual cleanup")?;
    check(encoded(&events(&f.database,None)?)?==before_eof?&&pending(&f.database)?==outbox_before?,"EOF cannot mutate confirmed result/history/outbox")?;
    files_unchanged(&f,&frozen)?;
    summary["original_stdio_eof_joined"]=json!(true);
    new_file(&f.root.join("result.json"),&get(serde_json::to_vec(&summary),"positive result evidence")?)?;Ok(summary)
}
async fn revoked_loss_inner(server:&mut Server,f:&Fixture,api:&Integration,caller:&Caller,deadline:Instant)->Check<Form> {
    let name=tool(&initialize(server,true,deadline).await?)?;
    server.send(call(&name,"one-revoked-loss",3)).await?;
    let form=waiting(server,f,api,caller,deadline).await?;
    // Public operator revokes the ACTUAL observed operation principal. This
    // fixed read-only metadata query reads no credential/profile token.
    let principal=readonly_principal(f,&form.operation)?;
    let mut operator=get(Integration::open(&f.database),"public revoke operator")?;
    get(operator.revoke_principal(&principal),"public revoke original profile principal")?;
    check(matches!(api.snapshot(caller,&form.operation),Err(acpflow::Error::PermissionDenied)),"same originally valid observer is actually revoked")?;
    // Authorization tick may close first; no sleep chooses which branch wins.
    if let Err(label)=server.send(call(&name,"one-revoked-loss",4)).await {
        check(matches!(label.as_str(),"original pipe write"|"original pipe flush"),"evidence/encoding failure cannot become allowed transport refusal")?;
    }
    if let Some(refusal)=server.next(deadline).await? {
        check(refusal.as_object().is_some_and(|o|o.len()==3&&o.keys().all(|k|matches!(k.as_str(),"jsonrpc"|"id"|"error")))
            &&refusal["jsonrpc"]=="2.0"&&refusal["id"]==4&&refusal["error"].is_object(),"revocation response has only exact RPC identity/error keys, no operation/business")?;
        check(refusal["error"].as_object().is_some_and(|o|o.len()==2&&o.keys().all(|k|matches!(k.as_str(),"code"|"message")))
            &&matches!((refusal["error"]["code"].as_i64(),refusal["error"]["message"].as_str()),
                (Some(-32602),Some("tool_call_refused"))|(Some(-32000),Some("busy"))),"refusal contains only exact finite tools/call code/message pairs")?;
    }
    // Deliberate loss: never reply to the outstanding real approval form.
    // Discard only client pipes; the SAME server keeper is retained and joined.
    server.output.take();server.input.take();Ok(form)
}
async fn revoked_loss(deadline:Instant)->Check<Value> {
    let f=setup()?;let frozen=files_before(&f)?;
    let metadata=get(LaunchProfile::open(&f.profile),"loss public metadata observer")?;
    let (api,caller)=get(metadata.connect(),"loss actual authorized observer")?;
    let mut server=Server::start(&f,"revoked-loss")?;
    let outcome=revoked_loss_inner(&mut server,&f,&api,&caller,deadline).await;
    let retired=server.finish().await;
    let form=outcome?;let code=retired?;
    check(code==0||code==3,"only public EOF or returned authorization refusal, never panic/kill")?;
    let mut summary=native_and_once(&f,&form.operation,&form.flow,false,&form.request_id,form.generation)?;
    check(matches!(api.snapshot(&caller,&form.operation),Err(acpflow::Error::PermissionDenied)),"revocation persists after same original cleanup")?;
    files_unchanged(&f,&frozen)?;
    summary["scope"]=json!("one-real-form-revocation-and-original-stdio-loss");
    summary["server_exit"]=json!(code);summary["no_business_reply_after_revocation"]=json!(true);
    summary["auth_race_attribution"]=json!("periodic or fresh publication check may win; no subtype claim");
    new_file(&f.root.join("result.json"),&get(serde_json::to_vec(&summary),"loss result evidence")?)?;Ok(summary)
}
async fn coordinator()->Check<()> {
    let started=Instant::now();let deadline=started+SPAN;
    let positive=positive(deadline).await?;
    let loss=revoked_loss(deadline).await?;
    check(started.elapsed()<=SPAN,"original180s entire normal budget after all original EOF/cleanup joins")?;
    println!("{}",get(serde_json::to_string(&json!({"scope":"external-ordinary-real-Linux-MCP-finite",
        "positive":positive,"revoked_original_loss":loss,"no_forms_before_Start":true,
        "elapsed_seconds":started.elapsed().as_secs_f64(),"models_called":false,"whole_M3_complete":false})),"joint result")?);
    Ok(())
}
#[tokio::main(flavor="current_thread")]
async fn main() {
    let args=std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|v|v=="--serve") {
        if args.len()!=3 {std::process::exit(97);}
        let profile=PathBuf::from(&args[1]);let declaration=PathBuf::from(&args[2]);
        if !profile.is_absolute()||!declaration.is_absolute(){std::process::exit(97);}
        // Public whole transport owns its SAME original session on every tail;
        // a retained/unknown public call must not return or be timed out here.
        let result=mcp_stdio::run_with_plain_host(&profile,&declaration,tokio::io::stdin(),tokio::io::stdout()).await;
        if result.is_err(){eprintln!("MCP_SERVICE_PUBLIC_ENTRY_RETURNED_REFUSAL_AFTER_CLEANUP");std::process::exit(3);}
    } else {
        if !args.is_empty(){std::process::exit(97);}
        if let Err(label)=coordinator().await {eprintln!("RED: {label}");std::process::exit(1);}
    }
}
