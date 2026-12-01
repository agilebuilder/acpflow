//! Separate qualification journal. It stores public responsibility metadata,
//! never fake values, production pins, execution permits or business events.
use super::{
    Container, Ready,
    macos_check_launch::CheckVm,
    macos_credential::DirectoryCap,
    macos_model::{self, MacOrigin, Mode, ProfileCore},
    macos_wire::{Exchange, Message},
};
use crate::{Error, Result};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const APPLICATION: u32 = 0x41435043;
const VERSION: u32 = 65536; // Deliberately outside the Engine Store schema range.

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    origin: MacOrigin,
    ready: Option<Ready>,
    authorized: bool,
    revoked: bool,
    closed: bool,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Pending,
    Owned,
    Authorized,
    Revoked,
    Closed,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    kind: Kind,
    snapshot: Snapshot,
}

pub struct CheckJournal {
    inner: Arc<Inner>,
}
struct Inner {
    connection: Mutex<Connection>,
    directory: macos_model::Directory,
    path: PathBuf,
    file: File,
    object: macos_model::Object,
    origin: MacOrigin,
    core_sha256: String,
    cancel: CancellationToken,
    scope: Arc<crate::acp::callback_scope::Scope>,
    exchange: Mutex<Exchange>,
    gate: tokio::sync::Mutex<()>,
}
/// Not Clone/Debug/Serialize. Issued only by a confirmed check Authorized
/// commit, and deliberately unrelated to the production LaunchPermit type.
pub struct CheckPermit {
    inner: Arc<Inner>,
    armed: bool,
}
pub struct CheckLease {
    _lease: crate::acp::callback_scope::Lease,
}
/// Native vacancy is kept locked until this receipt is dropped. This is not a
/// production Closed receipt, a qualification result or a Vault-pin release.
pub struct CheckClosed {
    guard: super::macos_credential::EmptyGuard,
    origin: MacOrigin,
    core_sha256: String,
}
impl CheckClosed {
    pub(super) fn matches(&self, origin: &MacOrigin, core_sha256: &str) -> Result<()> {
        if self.origin != *origin
            || self.core_sha256 != core_sha256
            || self.guard.identity() != origin.credential
        {
            return Err(Error::Corrupt);
        }
        self.guard
            .verify(&DirectoryCap::recover(&origin.directory)?)
    }
}

fn storage<T>(result: rusqlite::Result<T>) -> Result<T> {
    result.map_err(|_| Error::Storage)
}
fn credential(object: macos_model::Object) -> super::Credential {
    super::Credential::Macos {
        device: object.device,
        inode: object.inode,
    }
}
fn ready_matches(origin: &MacOrigin, ready: &Ready) -> Result<()> {
    let Container::MacosHvf {
        profile_sha256,
        witness,
        credential: object,
    } = &ready.container
    else {
        return Err(Error::Corrupt);
    };
    witness.validate().map_err(|_| Error::Corrupt)?;
    if ready.protocol != macos_model::EXECUTOR
        || ready.nonce != origin.request.nonce
        || ready.pid != witness.pid
        || ready.creation != witness.creation()
        || ready.credential != credential(origin.credential)
        || *object != origin.credential
        || profile_sha256 != &origin.request.profile_sha256
        || witness.boot != origin.boot
        || witness.pid == origin.controller.pid
        || witness.audit[1..5] != origin.controller.audit[1..5]
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
fn transition(previous: Option<&Snapshot>, entry: &Entry) -> Result<()> {
    let next = &entry.snapshot;
    next.origin
        .validate(Mode::Qualification)
        .map_err(|_| Error::Corrupt)?;
    if next.authorized && next.ready.is_none() || next.closed && !next.revoked {
        return Err(Error::Corrupt);
    }
    if let Some(ready) = &next.ready {
        ready_matches(&next.origin, ready)?;
    }
    let valid = match (previous, entry.kind) {
        (None, Kind::Pending) => {
            next.ready.is_none() && !next.authorized && !next.revoked && !next.closed
        }
        (Some(old), kind) => {
            let mut expected = old.clone();
            let allowed = match kind {
                Kind::Owned => {
                    expected.ready = next.ready.clone();
                    old.ready.is_none() && next.ready.is_some() && !old.authorized && !old.closed
                }
                Kind::Authorized => {
                    expected.authorized = true;
                    old.ready.is_some() && !old.authorized && !old.revoked && !old.closed
                }
                Kind::Revoked => {
                    expected.revoked = true;
                    !old.revoked && !old.closed
                }
                Kind::Closed => {
                    expected.closed = true;
                    old.revoked && !old.closed
                }
                Kind::Pending => false,
            };
            allowed && expected == *next
        }
        _ => false,
    };
    if valid { Ok(()) } else { Err(Error::Corrupt) }
}
fn digest(seq: u64, previous: &str, body: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"acpflow.mac-check-journal/v1\0");
    h.update(seq.to_be_bytes());
    h.update(previous.as_bytes());
    h.update([0]);
    h.update(body);
    format!("{:x}", h.finalize())
}
fn replay(c: &Connection) -> Result<(u64, String, Option<Snapshot>)> {
    if storage(c.pragma_query_value::<u32, _>(None, "application_id", |r| r.get(0)))? != APPLICATION
        || storage(c.pragma_query_value::<u32, _>(None, "user_version", |r| r.get(0)))? != VERSION
    {
        return Err(Error::Corrupt);
    }
    let mut stmt = storage(c.prepare("SELECT seq,body,digest FROM check_events ORDER BY seq"))?;
    let mut rows = storage(stmt.query([]))?;
    let mut seq = 0;
    let mut last = String::new();
    let mut state = None;
    while let Some(row) = storage(rows.next())? {
        let n = u64::try_from(storage(row.get::<_, i64>(0))?).map_err(|_| Error::Corrupt)?;
        let body: Vec<u8> = storage(row.get(1))?;
        let hash: String = storage(row.get(2))?;
        if n != seq + 1 || n > 5 || digest(n, &last, &body) != hash {
            return Err(Error::Corrupt);
        }
        let entry: Entry =
            macos_model::parse_integer_json(&body, super::macos_wire::MAX_FRAME_BYTES)
                .map_err(|_| Error::Corrupt)?;
        if crate::event::canonical_encode(&entry)?.as_bytes() != body {
            return Err(Error::Corrupt);
        }
        transition(state.as_ref(), &entry)?;
        state = Some(entry.snapshot);
        seq = n;
        last = hash;
    }
    Ok((seq, last, state))
}
impl Inner {
    fn verify_file(&self) -> Result<()> {
        DirectoryCap::recover(&self.directory)?;
        let current = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&self.path)
            .map_err(|_| Error::Storage)?;
        for file in [&self.file, &current] {
            let m = file.metadata().map_err(|_| Error::Storage)?;
            if !m.is_file()
                || m.uid() != unsafe { libc::geteuid() }
                || m.mode() & 0o7777 != 0o600
                || m.nlink() != 1
                || m.dev() != self.object.device
                || m.ino() != self.object.inode
            {
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    }
    fn mutate(&self, kind: Kind, change: impl FnOnce(&mut Snapshot) -> Result<bool>) -> Result<()> {
        self.verify_file()?;
        let mut c = self.connection.lock().map_err(|_| Error::Storage)?;
        let tx = storage(c.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let (seq, last, state) = replay(&tx)?;
        let old = state.ok_or(Error::Corrupt)?;
        if old.origin != self.origin {
            return Err(Error::Corrupt);
        }
        let mut next = old.clone();
        if change(&mut next)? {
            let entry = Entry {
                kind,
                snapshot: next,
            };
            transition(Some(&old), &entry)?;
            let body = crate::event::canonical_encode(&entry)?.into_bytes();
            storage(tx.execute(
                "INSERT INTO check_events(seq,body,digest) VALUES(?1,?2,?3)",
                params![
                    i64::try_from(seq + 1).map_err(|_| Error::Corrupt)?,
                    body,
                    digest(seq + 1, &last, &body)
                ],
            ))?;
        }
        storage(tx.commit())?;
        self.verify_file()
    }
    fn snapshot(&self) -> Result<Snapshot> {
        self.verify_file()?;
        let c = self.connection.lock().map_err(|_| Error::Storage)?;
        let state = replay(&c)?.2.ok_or(Error::Corrupt)?;
        if state.origin != self.origin {
            return Err(Error::Corrupt);
        }
        Ok(state)
    }
}
impl CheckJournal {
    /// Fresh journal only. No existing file is adopted, overwritten or upgraded.
    pub fn create(origin: &MacOrigin, core: &ProfileCore) -> Result<Self> {
        origin.validate(Mode::Qualification)?;
        core.validate()?;
        if origin.request.profile_sha256 != core.check_fingerprint()?
            || origin.request.guest_runtime.command != core.guest.command
            || origin.request.guest_runtime.args != core.guest.args
            || origin.request.guest_runtime.secret_env_allowlist != core.guest.allowed_env
            || !origin
                .request
                .references
                .keys()
                .eq(core.guest.allowed_env.iter())
            || origin.controller != super::macos_native::Native::open()?.own()?.birth
        {
            return Err(Error::Corrupt);
        }
        let directory = DirectoryCap::recover(&origin.directory)?;
        let path = std::path::Path::new(&origin.directory.path).join("check-journal.sqlite3");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|_| Error::Storage)?;
        let meta = file.metadata().map_err(|_| Error::Storage)?;
        let mut c = storage(Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        ))?;
        storage(c.busy_timeout(Duration::from_secs(5)))?;
        storage(c.pragma_update(None, "synchronous", "FULL"))?;
        let tx = storage(c.transaction_with_behavior(TransactionBehavior::Immediate))?;
        storage(tx.pragma_update(None, "application_id", APPLICATION))?;
        storage(tx.pragma_update(None, "user_version", VERSION))?;
        storage(tx.execute_batch("CREATE TABLE check_events(seq INTEGER PRIMARY KEY,body BLOB NOT NULL,digest TEXT NOT NULL);"))?;
        let entry = Entry {
            kind: Kind::Pending,
            snapshot: Snapshot {
                origin: origin.clone(),
                ready: None,
                authorized: false,
                revoked: false,
                closed: false,
            },
        };
        transition(None, &entry)?;
        let body = crate::event::canonical_encode(&entry)?.into_bytes();
        storage(tx.execute(
            "INSERT INTO check_events(seq,body,digest) VALUES(1,?1,?2)",
            params![body, digest(1, "", &body)],
        ))?;
        storage(tx.commit())?;
        file.sync_all().map_err(|_| Error::Storage)?;
        let parent = File::open(&origin.directory.path).map_err(|_| Error::Storage)?;
        parent.sync_all().map_err(|_| Error::Storage)?;
        let cancel = CancellationToken::new();
        let scope = crate::acp::callback_scope::Scope::new_mac(
            origin.request.nonce.clone(),
            cancel.clone(),
        )?;
        let exchange = Exchange::new(
            origin.request.clone(),
            core.guest.manifest_sha256.clone(),
            core.guest.bootstrap_sha256.clone(),
            core.network,
        )?;
        let inner = Arc::new(Inner {
            connection: Mutex::new(c),
            directory: directory.identity().clone(),
            path,
            file,
            object: macos_model::Object {
                device: meta.dev(),
                inode: meta.ino(),
            },
            origin: origin.clone(),
            core_sha256: core.fingerprint()?,
            cancel,
            scope,
            exchange: Mutex::new(exchange),
            gate: tokio::sync::Mutex::new(()),
        });
        inner.snapshot()?;
        Ok(Self { inner })
    }
    pub fn start(&self, origin: &MacOrigin) -> Result<()> {
        if origin != &self.inner.origin || self.inner.cancel.is_cancelled() {
            return Err(Error::AgentCancelled);
        }
        let state = self.inner.snapshot()?;
        if state.ready.is_some() || state.authorized || state.revoked || state.closed {
            return Err(Error::Transition);
        }
        Ok(())
    }
    pub fn own(&self, ready: &Ready) -> Result<()> {
        ready_matches(&self.inner.origin, ready)?;
        self.inner.mutate(Kind::Owned, |state| {
            if state.closed {
                return Err(Error::Transition);
            }
            if let Some(old) = &state.ready {
                if old == ready {
                    return Ok(false);
                }
                return Err(Error::Corrupt);
            }
            state.ready = Some(ready.clone());
            Ok(true)
        })?;
        if self.inner.cancel.is_cancelled() || self.inner.snapshot()?.revoked {
            Err(Error::AgentCancelled)
        } else {
            Ok(())
        }
    }
    /// Single-use startup receive under this journal's actual Owned record and
    /// cancellation Scope. SQLite/gate locks never span channel I/O.
    pub async fn receive_ready(
        &self,
        vm: &mut CheckVm,
        intermediary: &super::macos_files::SystemExec,
        reader: &mut tokio::net::UnixStream,
    ) -> Result<Message> {
        let result = async {
            let _lease = self.inner.scope.enter()?;
            if vm.origin() != &self.inner.origin {
                return Err(Error::Corrupt);
            }
            let state = self.inner.snapshot()?;
            if state.ready.as_ref() != Some(vm.ready())
                || state.authorized
                || state.revoked
                || state.closed
            {
                return Err(Error::Transition);
            }
            let ready = vm
                .receive_ready(intermediary, reader, &self.inner.cancel)
                .await?;
            let state = self.inner.snapshot()?;
            if state.ready.as_ref() != Some(vm.ready())
                || state.authorized
                || state.revoked
                || state.closed
            {
                return Err(Error::Transition);
            }
            // Revocation seals this Scope first. Keep SQLite outside its short
            // lock; authorize still rechecks the actual ledger independently.
            self.inner.scope.while_open(|| Ok(()))?;
            if let Message::Failed { code, .. } = &ready {
                // Classify only after exact protocol/nonce/profile/phase binding.
                // This is a terminal control failure, never an execution permit.
                self.inner
                    .exchange
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .observe_guest(&ready)?;
                return Err(Error::GuestControl(*code));
            }
            Ok(ready)
        }
        .await;
        if result.is_err() {
            let _ = self.inner.scope.seal();
        }
        result
    }
    pub fn authorize(&self, vm: &CheckVm, ready: &Message) -> Result<CheckPermit> {
        let result = (|| {
            if vm.origin() != &self.inner.origin
                || self.inner.cancel.is_cancelled()
                || !matches!(ready, Message::Ready { .. })
            {
                return Err(Error::Corrupt);
            }
            vm.reauthenticate_profile()?;
            vm.verify_vm()?;
            self.inner
                .exchange
                .lock()
                .map_err(|_| Error::Storage)?
                .observe_guest(ready)?;
            self.inner.mutate(Kind::Authorized, |state| {
                if state.ready.as_ref() != Some(vm.ready())
                    || state.authorized
                    || state.revoked
                    || state.closed
                {
                    return Err(Error::Transition);
                }
                state.authorized = true;
                Ok(true)
            })?;
            Ok(CheckPermit {
                inner: self.inner.clone(),
                armed: true,
            })
        })();
        if result.is_err() {
            let _ = self.inner.scope.seal();
        }
        result
    }
    /// Cancel/seal precedes waiting for an in-flight write, and the SQLite
    /// transaction never spans private-channel I/O or a callback wait.
    pub(super) fn seal(&self) -> Result<()> {
        self.inner.scope.seal()
    }
    pub async fn revoke(&self) -> Result<()> {
        self.inner.scope.seal()?;
        let _gate = self.inner.gate.lock().await;
        self.inner.mutate(Kind::Revoked, |state| {
            if state.revoked {
                return Ok(false);
            }
            if state.closed {
                return Err(Error::Transition);
            }
            state.revoked = true;
            Ok(true)
        })
    }
    pub fn enter(&self) -> Result<CheckLease> {
        Ok(CheckLease {
            _lease: self.inner.scope.enter()?,
        })
    }
    pub fn accept_granted(&self, message: &Message) -> Result<()> {
        let result = (|| {
            if !matches!(message, Message::Granted { accepted: true, .. }) {
                return Err(Error::Corrupt);
            }
            let state = self.inner.snapshot()?;
            if !state.authorized || state.revoked || state.closed {
                return Err(Error::Transition);
            }
            self.inner.scope.while_open(|| {
                self.inner
                    .exchange
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .observe_guest(message)
            })
        })();
        if result.is_err() {
            let _ = self.inner.scope.seal();
        }
        result
    }
    /// Existing post-Granted failure protocol only. A fixed code seals new
    /// callbacks, but is never native exit, Closed or a successful qualification.
    pub(super) fn runtime_failed(
        &self,
        message: &Message,
    ) -> Result<super::macos_wire::FailureCode> {
        let result = (|| {
            let Message::Failed { seq: 2, code, .. } = message else {
                return Err(Error::Corrupt);
            };
            let state = self.inner.snapshot()?;
            if !state.authorized || state.revoked || state.closed {
                return Err(Error::Transition);
            }
            self.inner.scope.while_open(|| {
                self.inner
                    .exchange
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .observe_guest(message)
            })?;
            Ok(*code)
        })();
        let sealed = self.inner.scope.seal();
        match result {
            Ok(code) => {
                sealed?;
                Ok(code)
            }
            Err(error) => Err(error),
        }
    }
    /// The caller must already have committed Revoked. Draining waits for real
    /// entered callbacks/factories, not a timer. Neither Store nor gate is held
    /// across that wait; cancellation/unknown never manufactures Closed.
    pub async fn close(
        &self,
        vm: &CheckVm,
        guard: super::macos_credential::EmptyGuard,
    ) -> Result<CheckClosed> {
        if vm.origin() != &self.inner.origin {
            return Err(Error::Corrupt);
        }
        if !self.inner.snapshot()?.revoked {
            return Err(Error::Transition);
        }
        self.inner.scope.drain().await?;
        let _gate = self.inner.gate.lock().await;
        vm.verify_retired(&guard)?;
        self.inner.mutate(Kind::Closed, |state| {
            if !state.revoked {
                return Err(Error::Transition);
            }
            if state.closed {
                return Ok(false);
            }
            if state.ready.as_ref() != Some(vm.ready()) {
                return Err(Error::Corrupt);
            }
            state.closed = true;
            Ok(true)
        })?;
        if !self.inner.snapshot()?.closed {
            return Err(Error::Storage);
        }
        vm.verify_retired(&guard)?;
        self.inner.scope.unregister()?;
        Ok(CheckClosed {
            guard,
            origin: self.inner.origin.clone(),
            core_sha256: self.inner.core_sha256.clone(),
        })
    }
}

impl CheckPermit {
    /// Internally generated public fake values only: no resolver, Vault handle
    /// or caller-supplied value can enter the qualification send path. A permit
    /// is consumed even on partial write/unknown ACK, and is never reconstructed.
    pub fn send<'a>(
        self,
        vm: &'a CheckVm,
        writer: tokio::net::UnixStream,
    ) -> impl std::future::Future<Output = Result<tokio::net::UnixStream>> + 'a {
        let mut writing = Writing {
            permit: self,
            writer: Some(writer),
        };
        async move {
            let result = {
                let Writing { permit, writer } = &mut writing;
                permit
                    .send_inner(vm, writer.as_mut().ok_or(Error::Transition)?)
                    .await
            };
            if let Err(error) = result {
                let journal = CheckJournal {
                    inner: writing.permit.inner.clone(),
                };
                let _ = journal.revoke().await;
                return Err(error);
            }
            writing.writer.take().ok_or(Error::Transition)
        }
    }
    pub(super) async fn send_borrowed(
        mut self,
        vm: &CheckVm,
        writer: &mut tokio::net::UnixStream,
    ) -> Result<()> {
        self.send_inner(vm, writer).await
    }
    async fn send_inner(
        &mut self,
        vm: &CheckVm,
        writer: &mut tokio::net::UnixStream,
    ) -> Result<()> {
        if vm.origin() != &self.inner.origin {
            return Err(Error::Corrupt);
        }
        vm.reauthenticate_profile()?;
        vm.verify_vm()?;
        let _lease = self.inner.scope.enter()?;
        let request = &self.inner.origin.request;
        let values = request
            .references
            .keys()
            .map(|name| {
                (
                    name.clone(),
                    super::macos_wire::SecretValue::new(format!(
                        "acpflow-public-qualification-{}",
                        request.nonce
                    )),
                )
            })
            .collect();
        let message = Message::Grant {
            protocol: macos_model::GUEST_PROTOCOL.into(),
            nonce: request.nonce.clone(),
            profile_sha256: request.profile_sha256.clone(),
            seq: 0,
            runtime_sha256: request.runtime_sha256.clone(),
            host_scope_sha256: request.host_scope_sha256.clone(),
            request_sha256: self.inner.origin.request_sha256.clone(),
            authorization: Box::new(super::macos_wire::GuestAuthorization {
                protocol: macos_model::EXECUTOR.into(),
                nonce: request.nonce.clone(),
                runtime: request.guest_runtime.clone(),
                workspace: "/workspace".into(),
                references: request.references.clone(),
                values,
            }),
        };
        let _gate = self.inner.gate.lock().await;
        // Order: gate -> short real SQLite transaction -> short Scope lock.
        // Dropping all three short guards precedes private-channel IO.
        self.inner.verify_file()?;
        {
            let mut connection = self.inner.connection.lock().map_err(|_| Error::Storage)?;
            let tx = storage(connection.transaction_with_behavior(TransactionBehavior::Immediate))?;
            let state = replay(&tx)?.2.ok_or(Error::Corrupt)?;
            if state.origin != self.inner.origin
                || !state.authorized
                || state.revoked
                || state.closed
                || state.ready.as_ref() != Some(vm.ready())
            {
                return Err(Error::Transition);
            }
            self.inner.scope.while_open(|| {
                self.inner
                    .exchange
                    .lock()
                    .map_err(|_| Error::Storage)?
                    .grant_attempt(&message)
            })?;
            storage(tx.commit())?;
        }
        self.inner.verify_file()?;
        tokio::select! {
            biased;
            _=self.inner.cancel.cancelled()=>Err(Error::AgentCancelled),
            result=super::macos_wire::write_frame_async(writer,&message)=>result,
        }?;
        self.armed = false;
        Ok(())
    }
}
struct Writing {
    permit: CheckPermit,
    writer: Option<tokio::net::UnixStream>,
}
impl Drop for Writing {
    fn drop(&mut self) {
        if self.permit.armed {
            let _ = self.permit.inner.scope.seal();
        }
    }
}
impl Drop for CheckPermit {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.inner.scope.seal();
        }
    }
}
impl Drop for CheckJournal {
    fn drop(&mut self) {
        let _ = self.inner.scope.seal();
        let _ = self.inner.scope.discard_unbound();
    }
}
