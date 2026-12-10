//! Real TCP/Axum/Engine paired recovery, independently authored finite cases.
use super::*;
use crate::{definition::LoadedDefinition, integration::facade::Integration, store::Store};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Server {
    service: Arc<super::super::Service>,
    address: std::net::SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}
impl Server {
    async fn open(path: &Path) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = Arc::new(super::super::Service {
            database: path.to_owned(),
            worker: None,
            authority: address.to_string(),
            clients: Mutex::new(BTreeMap::new()),
            drivers: Mutex::new(BTreeMap::new()),
            connections: Mutex::new(BTreeMap::new()),
        });
        let (stop, done) = oneshot::channel();
        let actual = service.clone();
        let task = tokio::spawn(async move {
            super::super::serve_until(actual, listener, async {
                let _ = done.await;
            })
            .await
        });
        Self {
            service,
            address,
            stop: Some(stop),
            task: Some(task),
        }
    }
    async fn close(&mut self) {
        self.stop.take().unwrap().send(()).unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(35),
            self.task.take().unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    }
    fn driver(&self, operation: &str) -> Arc<Driver> {
        self.service
            .drivers
            .lock()
            .unwrap()
            .get(operation)
            .unwrap()
            .clone()
    }
    async fn connect(
        &self,
        auth: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> tokio::net::TcpStream {
        let bytes = body
            .map(|b| serde_json::to_vec(&b).unwrap())
            .unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {auth}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            self.address,
            bytes.len()
        );
        let mut tcp = tokio::net::TcpStream::connect(self.address).await.unwrap();
        tcp.write_all(request.as_bytes()).await.unwrap();
        tcp.write_all(&bytes).await.unwrap();
        tcp.flush().await.unwrap();
        tcp
    }
    async fn http(
        &self,
        auth: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        tokio::time::timeout(std::time::Duration::from_secs(35), async {
            let tcp = self.connect(auth, method, path, body).await;
            let mut bytes = Vec::new();
            tcp.take(1024 * 1024).read_to_end(&mut bytes).await.unwrap();
            let end = bytes.windows(4).position(|s| s == b"\r\n\r\n").unwrap();
            let headers = std::str::from_utf8(&bytes[..end]).unwrap();
            let status = headers
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let value = serde_json::from_slice(&bytes[end + 4..]).unwrap();
            (status, value)
        })
        .await
        .unwrap()
    }
    async fn action(&self, auth: &str, operation: &str, epoch: u64, action: &str) -> (u16, Value) {
        self.http(
            auth,
            "POST",
            &format!("/v1/operations/{operation}/{action}"),
            Some(json!({"v":1,"action":action,"operationId":operation,"controllerEpoch":epoch})),
        )
        .await
    }
    async fn inspect(&self, auth: &str, operation: &str) -> Value {
        let (status, value) = self
            .http(auth, "GET", &format!("/v1/operations/{operation}"), None)
            .await;
        assert_eq!(status, 200);
        value
    }
}
struct Lab {
    api: Integration,
    server: Server,
    path: PathBuf,
    revision: String,
    auth: String,
}
fn authorization(principal: &str, credential: &crate::integration::facade::Credential) -> String {
    let token: String = credential
        .expose_for_protected_storage()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("Bearer {principal}:{token}")
}
async fn fixture() -> Lab {
    let directory = tempfile::Builder::new()
        .prefix("acpflow-http-recovery-independent-")
        .tempdir()
        .unwrap();
    let root = dunce::canonicalize(directory.path()).unwrap();
    let _retained = directory.keep();
    eprintln!("HTTP_RECOVERY_TASK_ROOT={}", root.display());
    let path = root.join("engine.db");
    drop(Integration::setup(Store::open(&path).unwrap()).unwrap());
    let backup = root.join("backup");
    crate::vault::private_file::PrivateFile::create_directory(&backup).unwrap();
    crate::integration::upgrade::guard2(&path, &backup.join("old.db")).unwrap();
    let file = root.join("definition.json");
    std::fs::write(&file,serde_json::to_vec(&json!({"acpflow_version":"1",
        "flow":{"id":"http-independent","contract_version":"1"},"runtimes":{},
        "nodes":[{"id":"human","type":"approval","input":{"template":"Independent HTTP approval"},"approve_edge":"yes","reject_edge":"no"}],
        "edges":[{"id":"in","from":"start","to":"human"},{"id":"yes","from":"human","to":"end"},{"id":"no","from":"human","to":"end"}]})).unwrap()).unwrap();
    let mut api = Integration::open(&path).unwrap();
    let revision = api
        .register_approval_workflow(
            "http-independent",
            &LoadedDefinition::load(&file).unwrap(),
            &root,
        )
        .unwrap();
    let (principal, credential) = api.create_principal().unwrap();
    api.allow_workflow(&principal, "http-independent", &revision)
        .unwrap();
    let auth = authorization(&principal, &credential);
    let path = api.store.database_path().to_owned();
    let server = Server::open(&path).await;
    Lab {
        api,
        server,
        path,
        revision,
        auth,
    }
}
impl Lab {
    async fn start(&self, key: &str) -> String {
        let (status,value)=self.server.http(&self.auth,"POST","/v1/operations",Some(json!({"v":1,"action":"start",
            "workflow":"http-independent","revision":self.revision,"input":{},"idempotencyKey":key}))).await;
        assert_eq!(status, 202);
        let op = value["operation"]["operationId"]
            .as_str()
            .unwrap()
            .to_owned();
        let driver = self.server.driver(&op);
        tokio::time::timeout(std::time::Duration::from_secs(30), driver.wait_ready())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            self.server.inspect(&self.auth, &op).await["operation"]["status"],
            "waiting_human"
        );
        op
    }
    fn history(&self, driver: &Arc<Driver>) -> Vec<u8> {
        serde_json::to_vec(
            &self
                .api
                .store
                .events(Some(&driver.control.authority.flow))
                .unwrap(),
        )
        .unwrap()
    }
    fn count(&self, driver: &Arc<Driver>, kind: &str) -> usize {
        self.api
            .store
            .events(Some(&driver.control.authority.flow))
            .unwrap()
            .iter()
            .filter(|e| e.kind == kind)
            .count()
    }
    async fn detached(&self, driver: &Arc<Driver>, epoch: u64) {
        tokio::time::timeout(std::time::Duration::from_secs(30), driver.wait_stopped())
            .await
            .unwrap();
        assert!(driver.result.lock().unwrap().as_ref().unwrap().is_ok());
        assert!(driver.released());
        assert!(
            !registry()
                .lock()
                .unwrap()
                .values()
                .flatten()
                .any(|d| Arc::ptr_eq(d, driver))
        );
        let body = driver.body.lock().await;
        assert!(
            body.task.is_none()
                && body.joined.is_some()
                && body.engine.is_none()
                && body.joined_owner.is_none()
        );
        drop(body);
        assert!(driver.control.authority.lock.lock().unwrap().is_none());
        assert_eq!(
            self.count(driver, "IntegrationDriverDetached"),
            epoch as usize
        );
        drop(Store::maintenance_lock(&self.path, &driver.control.authority.operation).unwrap());
        drop(Store::maintenance_lock(&self.path, &driver.control.authority.flow).unwrap());
        self.api.store.verify_chain().unwrap();
    }
    async fn decide(&self, operation: &str, epoch: u64) {
        let value = self.server.inspect(&self.auth, operation).await;
        let human = &value["approvals"][0];
        let (status,_)=self.server.http(&self.auth,"POST",&format!("/v1/operations/{operation}/decisions"),
            Some(json!({"v":1,"action":"decide","operationId":operation,"controllerEpoch":epoch,
                "requestId":human["requestId"],"generation":human["generation"],"decision":"approve"}))).await;
        assert_eq!(status, 200);
    }
    async fn complete(&self, operation: &str, epoch: u64) {
        self.decide(operation, epoch).await;
        let driver = self.server.driver(operation);
        assert!(
            self.api
                .store
                .flow_output(&driver.control.authority.flow)
                .unwrap()
                .is_none()
        );
        let (status, value) = self
            .server
            .action(&self.auth, operation, epoch, "continue")
            .await;
        assert_eq!(status, 200);
        assert_eq!(value["operation"]["status"], "succeeded");
        self.detached(&driver, epoch).await;
        assert_eq!(self.count(&driver, "CancelRequested"), 0);
        assert_eq!(self.count(&driver, "FlowFailed"), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn independent_http_recovery_same_paired_session_detach_attach_paused_and_unrelated_owner() {
    let mut lab = fixture().await;
    let op = lab.start("main").await;
    let other = lab.start("unrelated").await;
    let old = lab.server.driver(&op);
    let untouched = lab.server.driver(&other);
    let session = old.caller.session.clone();
    let before = lab.history(&untouched);
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "detach").await.0, 200);
    lab.detached(&old, 1).await;
    let frozen = lab.history(&old);
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "detach").await.0, 200);
    assert_eq!(lab.history(&old), frozen);
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "attach").await.0, 202);
    let next = lab.server.driver(&op);
    assert_eq!(next.control.authority.epoch, 2);
    assert_eq!(next.caller.session, session);
    assert!(!Arc::ptr_eq(&old, &next));
    assert!(!old.control.authority.live.load(Ordering::Acquire));
    assert_eq!(lab.count(&next, "IntegrationDriverAttached"), 1);
    assert_eq!(lab.count(&next, "NodeStart"), 1);
    assert!(
        lab.api
            .store
            .flow_output(&next.control.authority.flow)
            .unwrap()
            .is_none()
    );
    assert_eq!(lab.history(&untouched), before);
    assert_eq!(untouched.caller.session, session);
    assert!(untouched.control.authority.live.load(Ordering::Acquire));
    assert!(!untouched.released());
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &untouched.control.authority.operation),
        Err(Error::Busy)
    ));
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "attach").await.0, 409);
    assert_eq!(
        lab.server.inspect(&lab.auth, &op).await["operation"]["controllerEpoch"],
        2
    );
    lab.complete(&op, 2).await;
    lab.complete(&other, 1).await;
    lab.server.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_http_recovery_restarted_real_service_authenticates_new_session() {
    let mut lab = fixture().await;
    let op = lab.start("restart").await;
    let old = lab.server.driver(&op);
    let old_session = old.caller.session.clone();
    lab.server.close().await;
    lab.detached(&old, 1).await;
    lab.server = Server::open(&lab.path).await;
    assert_eq!(
        lab.server.inspect(&lab.auth, &op).await["operation"]["controllerPhase"],
        "detached"
    );
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "attach").await.0, 202);
    let next = lab.server.driver(&op);
    assert_ne!(next.caller.session, old_session);
    assert_eq!(next.control.authority.epoch, 2);
    assert_eq!(lab.count(&next, "NodeStart"), 1);
    lab.complete(&op, 2).await;
    lab.server.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_http_recovery_unknown_q_and_d_need_explicit_same_attempt_not_get() {
    use crate::integration::cleanup::{DetachCommitFault, authorized_detach::QuiescingFault};
    for mode in ["q", "d"] {
        let mut lab = fixture().await;
        let op = lab.start(mode).await;
        let driver = lab.server.driver(&op);
        if mode == "q" {
            driver.faults.lock().unwrap().q = Some(QuiescingFault::BlockConfirmation);
        } else {
            driver.faults.lock().unwrap().d = Some(DetachCommitFault::BlockConfirmation);
        }
        assert_eq!(lab.server.action(&lab.auth, &op, 1, "detach").await.0, 409);
        assert!(!driver.released());
        assert!(matches!(
            Store::maintenance_lock(&lab.path, &op),
            Err(Error::Busy)
        ));
        let original = {
            let body = driver.body.lock().await;
            assert!(body.engine.is_some());
            body.detach.original_store().unwrap() as *const Store
        };
        let attempts = driver.transitions.lock().unwrap().completed;
        let frozen = lab.history(&driver);
        let observed = lab.server.inspect(&lab.auth, &op).await;
        assert_eq!(
            observed["operation"]["controllerPhase"],
            if mode == "d" { "detached" } else { "quiescing" }
        );
        assert_eq!(lab.history(&driver), frozen);
        assert_eq!(driver.transitions.lock().unwrap().completed, attempts);
        assert!(!driver.released());
        assert_eq!(
            {
                let body = driver.body.lock().await;
                body.detach.original_store().unwrap() as *const Store
            },
            original
        );
        assert_eq!(lab.server.action(&lab.auth, &op, 1, "detach").await.0, 200);
        lab.detached(&driver, 1).await;
        assert_eq!(lab.count(&driver, "IntegrationDriverQuiescing"), 1);
        assert_eq!(lab.count(&driver, "IntegrationDriverDetached"), 1);
        lab.server.close().await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn independent_http_recovery_unknown_acquisition_resumes_old_epoch_without_second_cas() {
    let mut lab = fixture().await;
    let op = lab.start("unknown-cas").await;
    let old = lab.server.driver(&op);
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "detach").await.0, 200);
    lab.detached(&old, 1).await;
    crate::integration::cleanup::acquisition::set_test_fault(
        crate::integration::cleanup::acquisition::TestFault::BlockConfirmation,
    );
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "attach").await.0, 409);
    let view = lab.server.inspect(&lab.auth, &op).await;
    assert_eq!(view["operation"]["controllerEpoch"], 2);
    assert_eq!(view["operation"]["controllerPhase"], "active");
    assert_eq!(lab.count(&old, "IntegrationDriverAttached"), 1);
    assert_eq!(lab.count(&old, "NodeStart"), 1);
    assert!(matches!(
        Store::maintenance_lock(&lab.path, &op),
        Err(Error::Busy)
    ));
    let frozen = lab.history(&old);
    let _ = lab.server.inspect(&lab.auth, &op).await;
    assert_eq!(lab.history(&old), frozen);
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "attach").await.0, 202);
    let next = lab.server.driver(&op);
    assert_eq!(next.control.authority.epoch, 2);
    assert_eq!(lab.count(&next, "IntegrationDriverAttached"), 1);
    lab.complete(&op, 2).await;
    lab.server.close().await;
}

#[tokio::test(flavor = "current_thread")]
async fn independent_http_recovery_foreign_stale_and_lost_reply_do_not_own_cleanup() {
    let mut lab = fixture().await;
    let op = lab.start("loss").await;
    let driver = lab.server.driver(&op);
    let (foreign, credential) = lab.api.create_principal().unwrap();
    let bad_auth = authorization(&foreign, &credential);
    let frozen = lab.history(&driver);
    assert_eq!(lab.server.action(&bad_auth, &op, 1, "detach").await.0, 404);
    assert_eq!(lab.server.action(&lab.auth, &op, 2, "detach").await.0, 409);
    assert_eq!(lab.history(&driver), frozen);
    assert!(driver.control.authority.live.load(Ordering::Acquire));
    assert!(!driver.released());
    let mut socket = lab
        .server
        .connect(
            &lab.auth,
            "POST",
            &format!("/v1/operations/{op}/detach"),
            Some(json!({"v":1,"action":"detach","operationId":op,"controllerEpoch":1})),
        )
        .await;
    // Keep the TCP stream alive but read no response. Observe the existing
    // accepted memory fence before losing this requester, avoiding a race where
    // a fully closed socket is rejected before the handler accepts its body.
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while driver.control.authority.live.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    socket.shutdown().await.unwrap();
    drop(socket); // Accepted request; deliberately receive no response bytes.
    lab.detached(&driver, 1).await;
    let done = lab.history(&driver);
    assert_eq!(lab.server.action(&lab.auth, &op, 1, "detach").await.0, 200);
    assert_eq!(lab.history(&driver), done);
    assert_eq!(lab.count(&driver, "CancelRequested"), 0);
    assert_eq!(lab.count(&driver, "FlowFailed"), 0);
    assert_eq!(lab.count(&driver, "IntegrationDriverQuiescing"), 1);
    lab.server.close().await;
}
