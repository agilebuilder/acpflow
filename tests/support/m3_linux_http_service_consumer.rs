//! Independent external ordinary-build REAL paired HTTP source candidate.
//! Child calls public whole HTTP service; coordinator uses actual loopback TCP.
#[cfg(test)]
compile_error!("build/run this external binary ordinarily, never as libtest");
#[cfg(not(target_os = "linux"))]
compile_error!("this finite representative requires Linux");

use acpflow::{
    definition::LoadedDefinition, event::{self, Event},
    integration::{
        facade::Integration,
        sidecar,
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
const WORKFLOW: &str = "linux_http_service_independent";
const CONSUMER: &str = "linux_http_service_pending";
const INPUT: &str = "HTTP_SERVICE_REAL_PEER_ONCE";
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
    let parent=setting("M3_LINUX_HTTP_SERVICE_PARENT")?;
    let metadata=get(parent.symlink_metadata(),"private parent")?;
    check(metadata.is_dir()&&metadata.uid()==1000&&metadata.mode()&0o077==0,"protected task parent")?;
    let root=parent.join(format!("service-{}",uuid::Uuid::new_v4().simple()));
    get(LaunchProfile::create_directory(&root),"public private-root creation")?;
    eprintln!("LINUX_HTTP_SERVICE_INDEPENDENT_ROOT={}",root.display());
    let workspace=root.join("workspace");let private=root.join("protected");let programs=root.join("programs");
    for path in [&workspace,&private,&programs] {get(LaunchProfile::create_directory(path),"public private child creation")?;}
    let peer=setting("M3_LINUX_HTTP_SERVICE_PEER")?;let peer_bytes=get(fs::read(&peer),"named public peer bytes")?;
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
        &setting("M3_LINUX_HTTP_SERVICE_LAUNCHER")?,&setting("M3_LINUX_HTTP_SERVICE_CGROUP_ROOT")?),"public strict Linux declaration")?;
    let profile=private.join("profile.json");
    let questions=get(QuestionPolicy::parse(br#"{"v":1,"nodes":{}}"#),"empty declared question policy")?;
    let catalog=get(LinuxPlainLaunchProfile::provision(&profile,&database,
        &[Registration{id:WORKFLOW,definition:&definition,workspace:&workspace}],&questions,&declaration),"public protected Linux profile provision")?;
    check(catalog.len()==1&&catalog[0].workflow==WORKFLOW,"one actual public catalog entry")?;
    Ok(Fixture{root,database,workspace,profile,declaration,revision:catalog[0].revision.clone()})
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
fn files_before(f:&Fixture)->Check<(Vec<u8>,Vec<u8>)> {
    Ok((get(fs::read(f.root.join("flow.json")),"own definition freeze")?,get(fs::read(&f.declaration),"own host freeze")?))
}
fn files_unchanged(f:&Fixture,before:&(Vec<u8>,Vec<u8>))->Check<()> {
    check(files_before(f)?==*before,"frozen definition/declaration bytes unchanged")?;
    check(hash(&get(fs::read(f.root.join("programs/finite-acp-peer")),"own copied peer after")?)==PEER_SHA,"own copied peer unchanged")
}

use std::process::Stdio;
use serde::Deserialize;
use zeroize::{Zeroize,Zeroizing};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::TcpStream,process::{Child,ChildStdin,ChildStdout,Command}};
const MAX:usize=1_048_576;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {v:u8,origin:String,principal:String,token:String}
impl Drop for Credential {fn drop(&mut self){self.token.zeroize();}}
fn credential(path:&Path,address:std::net::SocketAddr)->Check<Credential> {
    // Existing protected-file reader anchors original parent/file identities.
    let file=get(acpflow::vault::private_file::PrivateFile::new(path),"protected paired credential selection")?;
    let bytes=Zeroizing::new(get(file.read(),"protected paired credential read")?);
    let c:Credential=get(serde_json::from_slice(&bytes),"closed paired material schema")?;
    check(c.v==1&&c.origin==format!("http://{address}")&&c.principal.len()==35&&c.principal.starts_with("pr_")
        &&c.principal[3..].bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
        &&c.token.len()==64&&c.token.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"exact paired material namespace")?;
    Ok(c)
}
struct Server {child:Child,input:Option<ChildStdin>,output:Option<ChildStdout>,address:Option<std::net::SocketAddr>,
    transcript:std::fs::File,root:PathBuf,done:Option<std::process::ExitStatus>,go:bool,stop_sent:bool,cleanup_error:bool}
impl Server {
    fn start(f:&Fixture)->Check<Self> {
        let stderr=get(OpenOptions::new().write(true).create_new(true).mode(0o600).open(f.root.join("server.stderr")),"fresh HTTP stderr")?;
        let transcript=get(OpenOptions::new().write(true).create_new(true).mode(0o600).open(f.root.join("http.jsonl")),"fresh redacted HTTP transcript")?;
        let executable=get(std::env::current_exe(),"own ordinary executable")?;
        let mut child=get(Command::new(executable).arg("--serve").arg(&f.database).arg(&f.declaration)
            .current_dir(&f.root).env_clear().env("PATH","/usr/bin:/bin").env("LC_ALL","C.UTF-8")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::from(stderr)).kill_on_drop(false).spawn(),"own same-ELF HTTP service")?;
        // All subsequent errors flow through finish with this ORIGINAL Child.
        let input=child.stdin.take();let output=child.stdout.take();
        Ok(Self{child,input,output,address:None,transcript,root:f.root.clone(),done:None,go:false,stop_sent:false,cleanup_error:false})
    }
    async fn pair_and_go(&mut self,f:&Fixture,deadline:Instant)->Check<Credential> {
        let output=self.output.as_mut().ok_or("original address pipe missing")?;
        let read=async {let mut bytes=Vec::new();loop {
            let b=get(output.read_u8().await,"public bound-address read")?;
            if b==b'\n'{break;}check(bytes.len()<96,"bound address line cap")?;bytes.push(b);
        }let line=get(String::from_utf8(bytes),"public bound-address UTF8")?;
        get(line.strip_prefix("BOUND ").ok_or("bound address grammar")?.parse::<std::net::SocketAddr>(),"bound address parse")};
        let address=get(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),read).await,"original address deadline")??;
        check(address.ip().is_loopback()&&address.port()!=0,"actual numeric loopback listener")?;self.address=Some(address);
        let file=f.root.join("protected/http-credential.json");
        let args=vec!["pair".into(),"--db".into(),f.database.clone().into_os_string(),"--file".into(),file.clone().into_os_string(),
            "--origin".into(),format!("http://{address}").into(),"--workflow".into(),WORKFLOW.into(),"--revision".into(),f.revision.clone().into()];
        get(sidecar::command(args).await,"PUBLIC programmatic paired identity")?;
        let material=credential(&file,address)?;
        let input=self.input.as_mut().ok_or("original GO pipe missing")?;
        get(input.write_all(b"G").await,"anonymous service GO")?;get(input.flush().await,"anonymous service GO flush")?;
        self.go=true;Ok(material)
    }
    fn record(&mut self,value:&Value)->Check<()> {
        // NEVER record Authorization, material, header bytes or credential paths.
        let mut bytes=get(serde_json::to_vec(value),"redacted HTTP record")?;bytes.push(b'\n');
        get(self.transcript.write_all(&bytes).and_then(|_|self.transcript.sync_all()),"redacted HTTP evidence sync")
    }
    async fn request(&mut self,c:&Credential,method:&str,path:&str,body:Option<Value>,lose_body:bool,deadline:Instant)->Check<(u16,Option<Value>)> {
        check(matches!(method,"POST"|"GET")&&path.starts_with("/v1/operations")&&!path.contains(['\r','\n']),"fixed HTTP request grammar")?;
        self.record(&json!({"direction":"request","method":method,"path":path,"body":body,"lose_body_after_202_header":lose_body}))?;
        let address=self.address.ok_or("actual address missing")?;
        let exchange=async {
            let encoded=match &body{Some(v)=>get(serde_json::to_vec(v),"HTTP request body")?,None=>Vec::new()};check(encoded.len()<=MAX,"HTTP request cap")?;
            let mut header=Zeroizing::new(format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}:{}\r\nConnection: close\r\nContent-Length: {}\r\n{}\r\n",c.principal,c.token,encoded.len(),if body.is_some(){"Content-Type: application/json\r\n"}else{""}).into_bytes());
            let mut stream=get(TcpStream::connect(address).await,"own loopback TCP connect")?;
            get(stream.write_all(&header).await,"actual HTTP headers write")?;header.zeroize();
            get(stream.write_all(&encoded).await,"actual HTTP body write")?;get(stream.flush().await,"actual HTTP flush")?;
            // Byte-wise header read prevents accidentally consuming lost202 body.
            let mut bytes=Vec::new();while !bytes.ends_with(b"\r\n\r\n") {
                check(bytes.len()<16384,"HTTP response header cap")?;bytes.push(get(stream.read_u8().await,"HTTP response header")?);
            }
            let text=get(std::str::from_utf8(&bytes),"HTTP header UTF8")?;let mut lines=text.split("\r\n");
            let statusline=lines.next().ok_or("HTTP status missing")?;let parts=statusline.splitn(3,' ').collect::<Vec<_>>();
            check(parts.len()==3&&matches!(parts[0],"HTTP/1.1"|"HTTP/1.0"),"HTTP status grammar")?;
            let status=get(parts[1].parse::<u16>(),"HTTP status integer")?;
            let mut headers=std::collections::BTreeMap::new();for line in lines.filter(|s|!s.is_empty()) {
                let (name,value)=line.split_once(':').ok_or("HTTP response field")?;
                check(headers.insert(name.to_ascii_lowercase(),value.trim().to_owned()).is_none(),"duplicate HTTP response field")?;
            }
            check(headers.get("content-type").is_some_and(|s|s=="application/json")&&headers.get("cache-control").is_some_and(|s|s=="no-store")
                &&headers.get("x-content-type-options").is_some_and(|s|s=="nosniff")&&!headers.contains_key("transfer-encoding"),"closed JSON response headers")?;
            if lose_body {check(status==202,"original observer admitted202 header")?;drop(stream);return Ok((status,None));}
            let len=get(headers.get("content-length").ok_or("HTTP content length missing")?.parse::<usize>(),"HTTP body length")?;
            check(len<=MAX,"HTTP response cap")?;let mut bytes=vec![0u8;len];get(stream.read_exact(&mut bytes).await,"HTTP complete response body")?;
            let mut end=[0u8;1];check(get(stream.read(&mut end).await,"HTTP close tail")?==0,"HTTP observer closes exactly after body")?;
            Ok((status,Some(get(serde_json::from_slice(&bytes),"HTTP closed JSON response")?)))
        };
        let answer:Check<(u16,Option<Value>)>=get(tokio::time::timeout_at(tokio::time::Instant::from_std(deadline),exchange).await,"original HTTP normal deadline")?;
        let (status,value)=answer?;self.record(&json!({"direction":"response","status":status,"body":value,"lost_body":lose_body}))?;Ok((status,value))
    }
    async fn json(&mut self,c:&Credential,method:&str,path:&str,body:Option<Value>,expected:u16,deadline:Instant)->Check<Value> {
        let (status,value)=self.request(c,method,path,body,false,deadline).await?;
        check(status==expected,"exact HTTP route status")?;value.ok_or("HTTP response body missing".into())
    }
    async fn finish(&mut self)->Check<i32> {
        self.input.take();
        if self.done.is_none() {
            if self.go&&!self.stop_sent {
                // SIGINT is the service's NORMAL graceful-shutdown interface,
                // not deadline enforcement. PID comes only from this Child.
                match self.child.try_wait(){Ok(Some(status))=>self.done=Some(status),Ok(None)=>{
                    if let Some(pid)=self.child.id(){if unsafe{libc::kill(pid as i32,libc::SIGINT)}!=0 {self.cleanup_error=true;}}
                    else{self.cleanup_error=true;}self.stop_sent=true;
                },Err(_)=>self.cleanup_error=true}
            }
            let mut tail=Vec::new();if let Some(mut output)=self.output.take(){let mut bytes=[0u8;4096];loop{match output.read(&mut bytes).await{
                Ok(0)=>break,Ok(n)=>{if tail.len()+n<=MAX{tail.extend_from_slice(&bytes[..n]);}else{self.cleanup_error=true;}},Err(_)=>{self.cleanup_error=true;break;}
            }}}
            while self.done.is_none(){match self.child.wait().await{Ok(status)=>self.done=Some(status),Err(_)=>{
                self.cleanup_error=true;eprintln!("HTTP_SERVICE_SAME_ORIGINAL_CHILD_CLEANUP_ONLY");tokio::task::yield_now().await;
            }}}
            if !tail.is_empty(){self.cleanup_error=true;if new_file(&self.root.join("unexpected-server-tail"),&tail).is_err(){self.cleanup_error=true;}}
        }
        check(!self.cleanup_error,"same original service cleanup error latched")?;
        Ok(self.done.as_ref().and_then(|s|s.code()).unwrap_or(-1))
    }
}
struct Wait {operation:String,flow:String,request_id:String,generation:u32,usage:Value,caller_session:String}
fn start(f:&Fixture,key:&str)->Value{json!({"v":1,"action":"start","workflow":WORKFLOW,"revision":f.revision,"input":{},"idempotencyKey":key})}
fn session(f:&Fixture,operation:&str)->Check<String> {
    let c=get(Connection::open_with_flags(&f.database,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NOFOLLOW),"fixed original Caller metadata")?;
    get(c.busy_timeout(Duration::from_secs(5)),"Caller read bound")?;
    get(c.query_row("SELECT session_id FROM integration_operations WHERE operation_id=?1",[operation],|r|r.get(0)),"original service Caller session")
}
async fn waiting(server:&mut Server,f:&Fixture,c:&Credential,key:&str,deadline:Instant)->Check<Wait> {
    server.request(c,"POST","/v1/operations",Some(start(f,key)),true,deadline).await?;
    let receipt=server.json(c,"POST","/v1/operations",Some(start(f,key)),202,deadline).await?;
    let op=receipt["operation"]["operationId"].as_str().ok_or("real202 operation missing")?.to_owned();
    check(op.len()==35&&op.starts_with("op_"),"real operation ID")?;
    let path=format!("/v1/operations/{op}");
    let value=loop {
        check(Instant::now()<deadline,"waiting original180s deadline")?;
        let value=server.json(c,"GET",&path,None,200,deadline).await?;
        if value["operation"]["status"]=="waiting_human"{break value;}
        check(matches!(value["operation"]["status"].as_str(),Some("pending"|"running")),"only genuine in-progress before Approval")?;
        // A real request/response is each causal observation; no sleep guesses.
        tokio::task::yield_now().await;
    };
    let view=&value["operation"];let flow=view["flowId"].as_str().ok_or("real flow missing")?.to_owned();
    check(view["operationId"]==op&&view["controllerEpoch"]==1&&view["controllerPhase"]=="active","original active epoch1 despite lost202 observer")?;
    let approvals=value["approvals"].as_array().ok_or("real approvals missing")?;
    check(approvals.len()==1&&approvals[0]["status"]=="pending"&&approvals[0]["kind"]=="approval","exact actual pending Approval")?;
    let request_id=approvals[0]["requestId"].as_str().ok_or("real requestId")?.to_owned();
    let generation=get(u32::try_from(approvals[0]["generation"].as_u64().ok_or("real generation")?),"generation range")?;
    let (usage,origins)=get(Store::with_read_only_snapshot(&f.database,|store|Ok((store.flow_metering(&flow)?,store.agent_launches(&flow)?))),"genuine waiting usage/native origin")?;
    let usage=usage_exact(&usage)?;check(value["usage"]==usage,"actual HTTP usage")?;
    check(origins.len()==1&&origins[0].authorized&&origins[0].ready.is_some()&&!origins[0].closed,"actual original Ready native held at Approval")?;
    check(flow_count(&f.database)?==1&&readonly_principal(f,&op)?==c.principal,"one real paired-principal flow, no profile Caller substitution")?;
    let caller_session=session(f,&op)?;let before=encoded(&events(&f.database,None)?)?;let outbox=pending(&f.database)?;
    let replay=server.json(c,"POST","/v1/operations",Some(start(f,key)),202,deadline).await?;
    check(replay["operation"]["operationId"]==op&&session(f,&op)?==caller_session,"same-key same cached Caller original operation")?;
    check(encoded(&events(&f.database,None)?)?==before&&pending(&f.database)?==outbox,"reconnect/replay adds no Start/native/history/outbox")?;
    Ok(Wait{operation:op,flow,request_id,generation,usage,caller_session})
}
fn stable(f:&Fixture,w:&Wait)->Check<()> {
    let usage=get(Store::with_read_only_snapshot(&f.database,|s|s.flow_metering(&w.flow)),"genuine stable usage")?;
    check(usage_exact(&usage)?==w.usage&&session(f,&w.operation)?==w.caller_session,"no Agent usage or Caller rebinding")
}
async fn positive_inner(server:&mut Server,f:&Fixture,c:&Credential,deadline:Instant)->Check<Wait> {
    let w=waiting(server,f,c,"one-HTTP-positive",deadline).await?;let baseline=pending(&f.database)?;
    let path=format!("/v1/operations/{}",w.operation);
    let decision=json!({"v":1,"action":"decide","operationId":w.operation,"controllerEpoch":1,"requestId":w.request_id,"generation":w.generation,"decision":"approve"});
    let receipt=server.json(c,"POST",&format!("{path}/decisions"),Some(decision),200,deadline).await?;
    check(receipt["continuationRequired"]==true&&receipt["operation"]["status"]=="running","decision alone requires explicit Continue")?;
    let entries=events(&f.database,None)?;check(count(&entries,"HumanInput")==1&&count(&entries,"HumanResumed")==0&&count(&entries,"IntegrationContinueAccepted")==0
        &&count(&entries,"FlowOutputsEvaluated")==0,"decision must not drive")?;
    stable(f,&w)?;unchanged_prefix(&baseline,&pending(&f.database)?)?;
    let before=encoded(&entries)?;let outbox=pending(&f.database)?;
    let inspected=server.json(c,"GET",&path,None,200,deadline).await?;
    check(inspected["operation"]["status"]=="running"&&inspected["operation"]["controllerPhase"]=="active"&&inspected["output"].is_null(),"HTTP reader cannot continue/reveal final output")?;
    check(encoded(&events(&f.database,None)?)?==before&&pending(&f.database)?==outbox,"intervening HTTP GET leaves all history/outbox unchanged")?;stable(f,&w)?;
    let continued=server.json(c,"POST",&format!("{path}/continue"),Some(json!({"v":1,"action":"continue","operationId":w.operation,"controllerEpoch":1})),200,deadline).await?;
    let operation=&continued["operation"];let phase=operation["controllerPhase"].as_str().ok_or("Continue response actual phase")?;
    check(continued["v"]==1&&operation["operationId"]==w.operation&&operation["flowId"]==w.flow
        &&operation["workflow"]==WORKFLOW&&operation["revision"]==f.revision&&operation["controllerEpoch"]==1
        &&matches!(operation["status"].as_str(),Some("running"|"succeeded"))
        &&matches!(phase,"active"|"fenced"|"quiescing"|"detached")&&continued["usage"]==w.usage
        &&continued.as_object().is_some_and(|v|v.contains_key("output")),"Continue actual original operation/epoch/status/phase/usage snapshot")?;
    if phase!="detached" {
        check(continued["output"].is_null(),"Continue reply before native release must mask output")?;
    } else {
        check(operation["status"]=="succeeded"&&continued["output"]==json!({"text":"","structured":{"answer":"hello world"},"stopReason":"end_turn","errorClass":null}),"Continue released terminal sealed output")?;
        // Validate the release CLAIM in this response now, not by a later GET.
        // These are the same existing original native read-only primitives.
        let entries=events(&f.database,None)?;
        let q=epoch_event(&entries,"IntegrationDriverQuiescing")?;let d=epoch_event(&entries,"IntegrationDriverDetached")?;
        let closes=entries.iter().filter(|e|e.kind=="AgentLaunchClosed").collect::<Vec<_>>();
        check(closes.len()==1&&q<d&&closes[0].seq<d&&projection(f,&w.operation)?==(1,"detached".into()),"Continue released claim has actual original Close/Q/D")?;
        let originals=get(Store::with_read_only_snapshot(&f.database,|s|s.agent_launches(&w.flow)),"Continue actual original native origin")?;
        check(originals.len()==1&&originals[0].authorized&&originals[0].closed,"Continue released claim has original authorized native Closed")?;
        let original=&originals[0];let purpose=original.purpose.as_ref().ok_or("Continue original purpose missing")?;
        get(purpose.validate(),"Continue original purpose validation")?;
        check(purpose.operation_id==w.operation&&purpose.root_flow_id==w.flow&&purpose.birth_flow_id==w.flow
            &&purpose.physical_node_id==store::node_instance_id(&w.flow,"worker")&&purpose.attempt==1&&purpose.controller_epoch==1,"Continue same original native purpose")?;
        let ready=get(original.ready.as_ref().ok_or("Continue original Ready missing")?.plain(),"Continue actual original typed Ready")?;
        get(ready.validate(),"Continue original Ready validation")?;
        check(ready.protocol==acpflow::agent_process::plain_protocol::LINUX_PROTOCOL&&ready.purpose==*purpose
            &&closes[0].payload["agent_control"]["nonce"]==original.nonce
            &&closes[0].payload["agent_control"]["ready_hash"]==get(ready.close_hash(),"Continue original Ready Close hash")?,"Continue release original nonce/Ready/Close binding")?;
    }
    let final_snapshot=loop {
        check(Instant::now()<deadline,"terminal original180s deadline")?;
        let value=server.json(c,"GET",&path,None,200,deadline).await?;
        if value["operation"]["controllerPhase"]=="detached"{break value;}
        check(value["output"].is_null(),"unreleased native output masked")?;tokio::task::yield_now().await;
    };
    check(final_snapshot["operation"]["status"]=="succeeded"&&final_snapshot["operation"]["controllerEpoch"]==1
        &&final_snapshot["output"]["structured"]==json!({"answer":"hello world"})&&final_snapshot["usage"]==w.usage,"actual released HTTP final output/usage")?;
    let entries=events(&f.database,None)?;
    check(count(&entries,"IntegrationConversationBound")==0&&count(&entries,"IntegrationContinueAccepted")==0
        &&count(&entries,"HumanInput")==1&&count(&entries,"HumanResumed")==1,"unbound ordinary HTTP has real once-only decision/resume without Conversation acceptance")?;
    let traffic=get(fs::read_to_string(f.root.join("http.jsonl")),"own redacted HTTP request evidence")?;
    let traffic=get(traffic.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>,_>>(),"own redacted request records")?;
    check(traffic.iter().filter(|v|v["direction"]=="request"&&v["method"]=="POST"&&v["path"]==format!("{path}/continue")).count()==1,"exactly one real HTTP Continue request")?;
    let page=server.json(c,"GET",&format!("{path}/events"),None,200,deadline).await?;
    check(page["projectionVersion"]==1&&page["caughtUp"]==true,"real caught-up canonical events page")?;
    for key in ["v","operation","output","usage"]{check(page["snapshot"][key]==final_snapshot[key],"events-page canonical Snapshot agrees with approval Snapshot common schema")?;}
    let projected=entries.iter().filter(|e|matches!(e.kind.as_str(),"NodeStart"|"NodeComplete")&&e.payload["_engine_audit_only"]!=true).collect::<Vec<_>>();
    let items=page["items"].as_array().ok_or("actual event page items")?;
    check(items.len()==4&&items.len()==projected.len(),"all four actual node transitions appear once in page")?;
    let mut seq=0i64;for (item,e) in items.iter().zip(projected) {
        let item_seq=get(item["seq"].as_str().ok_or("event decimal seq")?.parse::<i64>(),"event seq range")?;
        check(item["eventId"].as_str()==Some(e.event_id.as_str())&&item_seq==e.seq&&item_seq>seq&&item["flowId"]==w.flow&&item["nodeId"]==json!(e.node_instance_id)
            &&item["attempt"]==1&&item["status"]==if e.kind=="NodeStart"{"in_progress"}else{"completed"},"source-ordered genuine page event")?;seq=item_seq;
    }
    new_file(&f.root.join("event-page.json"),&get(serde_json::to_vec(&page),"page evidence")?)?;
    new_file(&f.root.join("final-snapshot.json"),&get(serde_json::to_vec(&final_snapshot),"snapshot evidence")?)?;
    let before=encoded(&entries)?;let outbox=pending(&f.database)?;
    let replay=server.json(c,"POST","/v1/operations",Some(start(f,"one-HTTP-positive")),202,deadline).await?;
    check(replay["operation"]["operationId"]==w.operation&&encoded(&events(&f.database,None)?)?==before&&pending(&f.database)?==outbox,"terminal same-key replay metadata only no second Start")?;
    stable(f,&w)?;Ok(w)
}
fn closed_refusal(status:u16,value:&Value)->Check<()> {
    check(value.as_object().is_some_and(|v|v.len()==4&&["v","code","correlationId","retryable"].iter().all(|k|v.contains_key(*k))),"closed HTTP refusal fields")?;
    check(matches!((status,value["code"].as_str()),(401,Some("invalid_credential"))|(404,Some("not_found")))
        &&value["v"]==1&&value["retryable"]==false,"exact finite current HTTP denial")?;
    let id=value["correlationId"].as_str().ok_or("closed refusal correlation")?;
    check(id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"closed refusal correlation namespace")
}
async fn revoked_inner(server:&mut Server,f:&Fixture,c:&Credential,deadline:Instant)->Check<Wait> {
    let w=waiting(server,f,c,"one-HTTP-revocation",deadline).await?;stable(f,&w)?;
    let mut operator=get(Integration::open(&f.database),"public local operator")?;
    get(operator.revoke_principal(&c.principal),"PUBLIC revoke actual paired principal")?;
    let (status,body)=server.request(c,"GET",&format!("/v1/operations/{}",w.operation),None,false,deadline).await?;
    closed_refusal(status,&body.ok_or("actual revoked body")?)?;Ok(w)
}
async fn story(success:bool,deadline:Instant)->Check<Value> {
    let f=setup()?;let before=files_before(&f)?;let mut server=Server::start(&f)?;
    let body=async {
        let material=server.pair_and_go(&f,deadline).await?;
        if success {positive_inner(&mut server,&f,&material,deadline).await}
        else {revoked_inner(&mut server,&f,&material,deadline).await}
    }.await;
    // No `?` may bypass SAME original service graceful shutdown/join.
    let joined=server.finish().await;
    let w=body?;check(joined?==0,"same original HTTP SIGINT graceful return0")?;
    check(Instant::now()<=deadline,"normal clock checked after original cleanup")?;
    files_unchanged(&f,&before)?;stable(&f,&w)?;
    let mut summary=native_and_once(&f,&w.operation,&w.flow,success,&w.request_id,w.generation)?;
    let entries=events(&f.database,None)?;
    check(count(&entries,"Start")==1&&count(&entries,"IntegrationOperationBound")==1,"one actual admitted operation")?;
    if success{check(count(&entries,"IntegrationConversationBound")==0&&count(&entries,"IntegrationContinueAccepted")==0
        &&count(&entries,"HumanResumed")==1,"ordinary HTTP remains unbound with one actual resume and no Conversation-only acceptance")?;}
    else{check(count(&entries,"IntegrationContinueAccepted")==0,"revocation/shutdown no Continue")?;}
    summary["scope"]=json!(if success{"ordinary-real-paired-HTTP-positive"}else{"one-real-paired-HTTP-revocation-shutdown"});
    summary["caller_session"]=json!(w.caller_session);summary["original_service_SIGINT_joined"]=json!(true);
    summary["observer_loss"]=json!("original202 header consumed; body deliberately abandoned; same-identity new TCP replay");
    summary["revocation_attribution"]=json!("final public revoke/refusal and original shutdown only; no winning internal path/timing inference");
    new_file(&f.root.join("result.json"),&get(serde_json::to_vec(&summary),"HTTP story evidence")?)?;Ok(summary)
}
async fn coordinator()->Check<()> {
    let started=Instant::now();let deadline=started+SPAN;
    let positive=story(true,deadline).await?;let revoked=story(false,deadline).await?;
    check(started.elapsed()<=SPAN,"original180s two HTTP stories including normal cleanup")?;
    println!("{}",get(serde_json::to_string(&json!({"scope":"external-ordinary-real-Linux-paired-HTTP-finite","positive":positive,
        "revoked_original_shutdown":revoked,"elapsed_seconds":started.elapsed().as_secs_f64(),"models_called":false,"whole_M3_complete":false})),"joint HTTP result")?);Ok(())
}
async fn serve_child(database:PathBuf,declaration:PathBuf)->Check<()> {
    check(database.is_absolute()&&declaration.is_absolute(),"public entry absolute own paths")?;
    let listener=get(tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).await,"own actual loopback listener")?;
    let address=get(listener.local_addr(),"actual listener address")?;
    {let mut stdout=std::io::stdout().lock();get(writeln!(stdout,"BOUND {address}").and_then(|_|stdout.flush()),"public bound address pipe")?;}
    check(get(tokio::io::stdin().read_u8().await,"anonymous GO before service")?==b'G',"one anonymous GO")?;
    // Root confirmed this exact ordinary public signature, 2026-12-13.
    get(sidecar::serve_with_plain_host(database,listener,declaration).await,"public whole Linux paired HTTP service")
}
#[tokio::main(flavor="current_thread")]
async fn main() {
    let args=std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.first().is_some_and(|v|v=="--serve") {
        if args.len()!=3{std::process::exit(97);}
        if serve_child(PathBuf::from(&args[1]),PathBuf::from(&args[2])).await.is_err(){eprintln!("HTTP_SERVICE_PUBLIC_ENTRY_FIXED_ERROR_AFTER_CLEANUP");std::process::exit(3);}
    }else{
        if !args.is_empty(){std::process::exit(97);}
        if let Err(label)=coordinator().await{eprintln!("RED: {label}");std::process::exit(1);}
    }
}
