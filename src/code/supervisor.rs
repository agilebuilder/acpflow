//! Parent watchdog. Journal implementations must commit before returning;
//! production engines must also hold their flow lock and worker permit here.
#[cfg(test)]
#[path = "../../tests/support/independent_active_cancel_supervisor.rs"]
mod independent_active_cancel_supervisor;

use super::{
    CodeError, CodeLimits, CodeResult, EXECUTOR_VERSION, FRAME_BYTES, Payload, contains_secret,
    ledger::{Ledger, Slice, WorkerIdentity},
    platform,
    worker::{self, Command as Control, Response},
};
use crate::{Error, Result};
use serde_json::Value;
#[cfg(not(any(windows, target_os = "macos")))]
use std::process::{Command, Stdio};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
macro_rules! trace_point {
    ($point:ident,$a:expr,$b:expr) => {{
        #[cfg(feature = "test-hooks")]
        super::diagnostics::point(super::diagnostics::Point::$point, $a, $b);
    }};
}
fn poll_sleep() {
    trace_point!(PollSleep, 1, 0);
    thread::sleep(Duration::from_millis(1));
    trace_point!(PollWake, 0, 0);
}

/// No default in-memory implementation: workflow callers supply durable storage.
/// Recovery must clear previous reservations only after confirming worker death.
pub trait Journal {
    fn snapshot(&self) -> Result<Ledger>;
    fn reserve(&mut self, nonce: &str) -> Result<Slice>;
    fn own(&mut self, identity: WorkerIdentity) -> Result<()>;
    fn settle(&mut self, seq: u64, milliseconds: u64, reaped: bool) -> Result<()>;
    /// Workflow storage may commit these expired settlements and the next
    /// reservation atomically. No grant may be sent before this returns.
    /// Standalone journals retain their existing individual operation semantics.
    fn renew_window(
        &mut self,
        nonce: &str,
        expired: &[Slice],
    ) -> Result<CodeResult<Option<Slice>>> {
        for slice in expired {
            self.settle(slice.seq, slice.milliseconds, false)?;
        }
        if self.snapshot()?.available()? > 0 {
            Ok(Ok(Some(self.reserve(nonce)?)))
        } else {
            Ok(Ok(None))
        }
    }
    /// Workflow journals provide a stable path next to their protected DB.
    fn lifetime_path(&self, _nonce: &str) -> Result<Option<PathBuf>> {
        Ok(None)
    }
    #[cfg(feature = "test-hooks")]
    fn worker_created(&mut self) -> Result<()> {
        Ok(())
    }
    fn begin_with_lifetime(
        &mut self,
        nonce: &str,
        lifetime: Option<&super::lifetime::Identity>,
    ) -> Result<Vec<Slice>> {
        if lifetime.is_some() {
            return Err(Error::Transition);
        }
        self.begin(nonce)
    }
    /// Standalone journals may use this default. Workflow journals override it
    /// to persist episode count and the initial reservations atomically.
    fn begin(&mut self, nonce: &str) -> Result<Vec<Slice>> {
        let mut slices = Vec::new();
        for _ in 0..2 {
            if self.snapshot()?.available()? == 0 {
                break;
            }
            slices.push(self.reserve(nonce)?);
        }
        Ok(slices)
    }
    /// The process and its channels must already be reaped. Production journals
    /// override this to close credit and the node outcome in the same commit.
    fn finish(&mut self, finish: EpisodeFinish) -> Result<CodeResult<Value>> {
        let snapshot = self.snapshot()?;
        let pending: u64 = snapshot.reserved.iter().map(|s| s.milliseconds).sum();
        let mut position = finish
            .granted_ms
            .checked_sub(pending)
            .ok_or(Error::Corrupt)?;
        let used = position.max(finish.elapsed_ms.max(1).min(finish.granted_ms));
        for slice in snapshot.reserved {
            self.settle(
                slice.seq,
                used.saturating_sub(position).min(slice.milliseconds),
                true,
            )?;
            position += slice.milliseconds;
        }
        Ok(finish.result)
    }
    /// Optional host notification, after the committed grant was queued. It
    /// conveys no source/input/output and cannot authorize additional runtime.
    fn dispatched(&mut self) -> Result<()> {
        Ok(())
    }
    /// Diagnostic boundary only: child is reaped and all closing writes have
    /// returned, but cancellation/final deadline have not yet been checked.
    #[cfg(feature = "test-hooks")]
    fn after_reaped_settlement(&mut self) -> Result<()> {
        Ok(())
    }
}
pub struct EpisodeFinish {
    pub nonce: String,
    pub elapsed_ms: u64,
    pub granted_ms: u64,
    pub result: CodeResult<Value>,
}
/// Temporary invocation data, never an event or persisted snapshot. In
/// particular `secrets` must be discarded after the invocation is finished.
pub struct Request {
    pub source: String,
    pub input: Value,
    pub secrets: BTreeMap<String, String>,
    pub artifacts: BTreeMap<String, String>,
    pub limits: CodeLimits,
}
pub struct Supervisor {
    executable: PathBuf,
    #[cfg(all(target_os = "linux", feature = "integration"))]
    worker_image: Option<Arc<super::linux_worker_image::PinnedWorkerImage>>,
    active_cancel_poll: Option<ActiveCancelPoll>,
    #[cfg(feature = "test-hooks")]
    trace: Option<std::sync::Arc<super::diagnostics::Trace>>,
    #[cfg(all(windows, feature = "test-hooks"))]
    vm_progress: Option<Arc<super::vm_progress::Capture>>,
}
enum RunError {
    Machine(CodeError),
    // A decoded worker error or an identified protocol violation cannot be
    // overwritten by a subsequent expiry exit or failed grant publication.
    Permanent(CodeError),
    Storage(Error),
}
impl From<CodeError> for RunError {
    fn from(value: CodeError) -> Self {
        Self::Machine(value)
    }
}
impl From<Error> for RunError {
    fn from(value: Error) -> Self {
        Self::Storage(value)
    }
}
type RunResult<T> = std::result::Result<T, RunError>;
type ActiveCancelPoll = Arc<dyn Fn() -> Result<bool> + Send + Sync>;

impl Supervisor {
    pub fn new(executable: impl AsRef<Path>) -> Self {
        Self {
            executable: executable.as_ref().into(),
            #[cfg(all(target_os = "linux", feature = "integration"))]
            worker_image: None,
            active_cancel_poll: None,
            #[cfg(feature = "test-hooks")]
            trace: None,
            #[cfg(all(windows, feature = "test-hooks"))]
            vm_progress: None,
        }
    }
    /// The actual family Engine supplies its original retained image. This is
    /// not a public path/descriptor selection or a deserializable capability.
    #[cfg(all(target_os = "linux", feature = "integration"))]
    pub(crate) fn with_worker_image(
        mut self,
        image: Arc<super::linux_worker_image::PinnedWorkerImage>,
    ) -> Result<Self> {
        if self.executable != image.path() {
            return Err(Error::PermissionDenied);
        }
        self.worker_image = Some(image);
        Ok(self)
    }
    /// Engine-only advisory sampling after Begin is queued and dispatched has
    /// returned. Preparation and final decisions retain the original callback.
    pub(crate) fn with_active_cancel_poll(
        mut self,
        poll: impl Fn() -> Result<bool> + Send + Sync + 'static,
    ) -> Self {
        self.active_cancel_poll = Some(Arc::new(poll));
        self
    }
    fn poll_cancelled(
        &self,
        started: bool,
        original: &mut dyn FnMut() -> Result<bool>,
    ) -> Result<bool> {
        if started && let Some(poll) = &self.active_cancel_poll {
            return poll();
        }
        original()
    }
    #[cfg(feature = "test-hooks")]
    pub fn with_trace(mut self, trace: std::sync::Arc<super::diagnostics::Trace>) -> Self {
        self.trace = Some(trace);
        self
    }
    #[cfg(all(windows, feature = "test-hooks"))]
    pub fn with_vm_progress(mut self, capture: Arc<super::vm_progress::Capture>) -> Self {
        self.vm_progress = Some(capture);
        self
    }
    /// Synchronous by design: async engines run this in a blocking worker while
    /// retaining the permit until this function has killed/waited every child.
    pub fn execute(
        &self,
        request: Request,
        journal: &mut dyn Journal,
        cancelled: impl FnMut() -> Result<bool>,
    ) -> Result<CodeResult<Value>> {
        self.execute_with_schema(request, None, journal, cancelled)
    }
    /// Frozen output validation executes inside the same bounded worker, never
    /// after the execution ledger/permit has been closed in the parent.
    pub fn execute_with_schema(
        &self,
        request: Request,
        schema: Option<crate::schema::SchemaSnapshot>,
        journal: &mut dyn Journal,
        cancelled: impl FnMut() -> Result<bool>,
    ) -> Result<CodeResult<Value>> {
        // Preserve the standalone API's timeout presentation. Engine integration
        // uses the typed episode entry point to decide whether to recompute.
        self.execute_episode_with_schema(request, schema, journal, cancelled)
            .map(|result| {
                result.map_err(|e| {
                    if e == CodeError::LeaseLost {
                        CodeError::Timeout
                    } else {
                        e
                    }
                })
            })
    }
    pub fn execute_episode_with_schema(
        &self,
        request: Request,
        schema: Option<crate::schema::SchemaSnapshot>,
        journal: &mut dyn Journal,
        mut cancelled: impl FnMut() -> Result<bool>,
    ) -> Result<CodeResult<Value>> {
        #[cfg(feature = "test-hooks")]
        let span = self
            .trace
            .as_ref()
            .map(|trace| trace.span(super::diagnostics::Operation::Supervisor));
        #[cfg(feature = "test-hooks")]
        let _scope = span.as_ref().map(super::diagnostics::Span::scope);
        let result = match self.run(request, schema, journal, &mut cancelled) {
            Ok(value) => Ok(Ok(value)),
            Err(RunError::Machine(error) | RunError::Permanent(error)) => Ok(Err(error)),
            Err(RunError::Storage(error)) => Err(error),
        };
        #[cfg(feature = "test-hooks")]
        super::diagnostics::point(
            super::diagnostics::Point::End,
            match &result {
                Ok(Ok(_)) => 1,
                Ok(Err(_)) => 2,
                Err(_) => 3,
            },
            0,
        );
        result
    }
    fn run(
        &self,
        request: Request,
        schema: Option<crate::schema::SchemaSnapshot>,
        journal: &mut dyn Journal,
        cancelled: &mut dyn FnMut() -> Result<bool>,
    ) -> RunResult<Value> {
        let payload = Payload {
            executor: EXECUTOR_VERSION.into(),
            source: request.source,
            input: request.input,
            secrets: request.secrets,
            artifacts: request.artifacts,
            limits: request.limits,
            schema,
        };
        payload.validate()?;
        let before = journal.snapshot()?;
        before.validate()?;
        if before.owner.is_some()
            || !before.reserved.is_empty()
            || before.limit_ms != payload.limits.timeout_ms
        {
            return Err(Error::Corrupt.into());
        }
        let remaining = before.available()?;
        trace_point!(Budget, remaining, before.limit_ms);
        if remaining == 0 {
            trace_point!(Timeout, 6, 0);
            return Err(CodeError::Timeout.into());
        }
        if cancelled()? {
            return Err(CodeError::Cancelled.into());
        }
        let secrets = payload.secrets.values().cloned().collect::<BTreeSet<_>>();
        let output_limit = payload.limits.output_bytes;
        let limits = payload.limits.clone();
        // B separates bounded payload preparation from authorized execution.
        // No worker or reservation exists until this encoding has completed.
        let payload = super::encoded_json(&payload, FRAME_BYTES, CodeError::Worker)?;
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        // The parent already holds the kernel reference before the DB can claim
        // an active episode. Never create an evidence file during recovery.
        let lifetime = journal
            .lifetime_path(&nonce)?
            .map(|path| super::lifetime::create(&path))
            .transpose()?;
        let inherited_lifetime = lifetime
            .as_ref()
            .map(super::lifetime::Guard::inherited)
            .transpose()?;
        let mut outstanding = VecDeque::new();
        let mut authorized = 0;
        for slice in
            journal.begin_with_lifetime(&nonce, lifetime.as_ref().map(|guard| &guard.identity))?
        {
            authorized += slice.milliseconds;
            outstanding.push_back((slice, authorized));
        }
        if authorized == 0 {
            return Err(Error::Corrupt.into());
        }
        // Initial reservations must be durable before any worker exists. The
        // execution clock starts immediately before process creation, as the
        // contract specifies; DB preparation is not a running worker lease.
        // A crash still conservatively consumes both reserved slices.
        let begin = Instant::now();
        let mut reaped_elapsed = None;
        let result = (|| -> RunResult<Value> {
            // CreateProcess/spawn can itself block during image loading. Keep the
            // watchdog and integer journal advancing on this thread while a helper
            // performs process creation; never hand a payload to that helper.
            let (spawn_tx, spawn_rx) = mpsc::sync_channel(1);
            let (creator_life, creator_wait) = mpsc::channel::<()>();
            let executable = self.executable.clone();
            #[cfg(all(target_os = "linux", feature = "integration"))]
            let worker_image = self.worker_image.clone();
            let limits = limits.clone();
            #[cfg(all(windows, feature = "test-hooks"))]
            let vm_progress = self.vm_progress.clone();
            #[cfg(feature = "test-hooks")]
            let creation_span = self
                .trace
                .as_ref()
                .map(|trace| trace.span(super::diagnostics::Operation::Supervisor));
            let creator = match thread::Builder::new()
                .name("code-spawn".into())
                .spawn(move || {
                    #[cfg(feature = "test-hooks")]
                    let _scope = creation_span.as_ref().map(super::diagnostics::Span::scope);
                    trace_point!(SpawnEnter, 0, 0);
                    #[cfg(all(windows, feature = "test-hooks"))]
                    let process = Process::spawn(
                        &executable,
                        &limits,
                        payload,
                        begin,
                        inherited_lifetime,
                        vm_progress,
                    );
                    #[cfg(all(target_os = "linux", feature = "integration"))]
                    let process = Process::spawn(
                        &executable,
                        &limits,
                        payload,
                        begin,
                        inherited_lifetime,
                        worker_image,
                    );
                    #[cfg(not(any(
                        all(windows, feature = "test-hooks"),
                        all(target_os = "linux", feature = "integration")
                    )))]
                    let process =
                        Process::spawn(&executable, &limits, payload, begin, inherited_lifetime);
                    trace_point!(SpawnReturn, u64::from(process.is_ok()), 0);
                    let _ = spawn_tx.send(process);
                    drop(spawn_tx);
                    // Linux PDEATHSIG follows the creating thread, not merely the
                    // process. Keep that thread alive until the child is reaped.
                    let _ = creator_wait.recv();
                }) {
                Ok(thread) => thread,
                Err(_) => {
                    reaped_elapsed = Some(elapsed_ms(begin));
                    return Err(CodeError::Worker.into());
                }
            };
            let mut creation_reaped = false;
            let spawned = (|| -> RunResult<Process> {
                loop {
                    if cancelled()? {
                        return Err(CodeError::Cancelled.into());
                    }
                    renew(
                        journal,
                        &nonce,
                        begin,
                        remaining,
                        &mut authorized,
                        &mut outstanding,
                    )?;
                    match spawn_rx.try_recv() {
                        Ok(Ok(process)) => return Ok(process),
                        Ok(Err(failure)) => {
                            creation_reaped = failure.reaped;
                            return if failure.reaped {
                                Err(failure.error.into())
                            } else {
                                Err(RunError::Storage(Error::Code(CodeError::Worker)))
                            };
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            return Err(CodeError::Worker.into());
                        }
                        Err(mpsc::TryRecvError::Empty) => poll_sleep(),
                    }
                }
            })();
            let mut process = match spawned {
                Ok(mut process) => {
                    process.creator = Some(creator);
                    process.creator_life = Some(creator_life);
                    process
                }
                Err(error) => {
                    // Kernel process creation has no portable abort handle before
                    // it returns. Retain the permit, collect/reap any created child,
                    // and join the helper even when cancellation/deadline won.
                    if !creation_reaped {
                        creation_reaped = match spawn_rx.recv() {
                            Ok(Ok(mut process)) => process.stop().is_ok(),
                            Ok(Err(failure)) => failure.reaped,
                            Err(_) => false,
                        };
                    }
                    drop(creator_life);
                    let _ = creator.join();
                    if !creation_reaped {
                        return Err(RunError::Storage(Error::Code(CodeError::Worker)));
                    }
                    reaped_elapsed = Some(elapsed_ms(begin));
                    return Err(error);
                }
            };
            // All early errors drop Process, which kills/waits before unwinding to
            // the engine. Unknown journal reservations remain charged on recovery.
            #[cfg(feature = "test-hooks")]
            journal.worker_created()?;
            let identity = match platform::child_identity(&process.child, &nonce) {
                Ok(identity) => identity,
                Err(error) => {
                    // A worker can exit during limit setup before its identity is
                    // read. It has received no payload. Reap it before closing the
                    // startup reservations instead of leaving a failed attempt open.
                    process.stop()?;
                    reaped_elapsed = Some(elapsed_ms(begin));
                    if process.exit_code == Some(71) {
                        trace_point!(Timeout, 3, 0);
                    }
                    return Err(if process.exit_code == Some(71) {
                        if authorized < remaining {
                            CodeError::LeaseLost
                        } else {
                            CodeError::Timeout
                        }
                    } else {
                        error
                    }
                    .into());
                }
            };
            journal.own(identity)?;
            let mut started = false;
            let mut result = (|| -> RunResult<Value> {
                loop {
                    if self.poll_cancelled(started, cancelled)? {
                        return Err(CodeError::Cancelled.into());
                    }
                    match process.replies.try_recv() {
                        Ok(Received {
                            response: Ok(Response::Ready { executor }),
                            at,
                            ..
                        }) if !started && executor == EXECUTOR_VERSION => {
                            trace_point!(ReadyDequeue, elapsed_ms(begin), authorized);
                            // Freeze the upper bound when the reader receives Ready.
                            // Main-loop/DB queueing already consumes the parent
                            // deadline and must not be subtracted a second time.
                            let bootstrap = at
                                .checked_duration_since(begin)
                                .ok_or(Error::Corrupt)?
                                .as_micros()
                                .div_ceil(1000) as u64;
                            let seq = outstanding.back().ok_or(Error::Corrupt)?.0.seq;
                            process.send(Control::Begin {
                                nonce: nonce.clone(),
                                seq,
                                authorized_ms: authorized,
                                bootstrap_ms: bootstrap,
                                remaining_ms: remaining,
                            })?;
                            journal.dispatched()?;
                            started = true;
                        }
                        Ok(received)
                            if started
                                && matches!(&received.response, Ok(Response::Result { .. })) =>
                        {
                            let value = received.result(&nonce, begin);
                            if matches!(value, Err(RunError::Permanent(CodeError::Timeout))) {
                                trace_point!(Timeout, 5, 0);
                            }
                            return value;
                        }
                        Ok(Received {
                            response: Ok(Response::Ready { .. }),
                            ..
                        }) if !started => {
                            return Err(CodeError::IncompatibleExecutor.into());
                        }
                        Ok(received) => {
                            return Err(received.failure());
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            return Err(RunError::Permanent(CodeError::Worker));
                        }
                        Err(mpsc::TryRecvError::Empty) => {}
                    }
                    let grant = match renew(
                        journal,
                        &nonce,
                        begin,
                        remaining,
                        &mut authorized,
                        &mut outstanding,
                    ) {
                        Ok(grant) => grant,
                        Err(error) => {
                            if started
                                && matches!(
                                    error,
                                    RunError::Machine(CodeError::Timeout | CodeError::LeaseLost)
                                )
                                && let Some(result) = process.pending_result(&nonce, begin)
                            {
                                return result;
                            }
                            return Err(error);
                        }
                    };
                    if let Some((seq, cumulative)) = grant
                        && started
                    {
                        if let Err(error) = process.send(Control::Grant {
                            nonce: nonce.clone(),
                            seq,
                            authorized_ms: cumulative,
                        }) {
                            if let Some(result) = process.pending_result(&nonce, begin) {
                                return result;
                            }
                            return Err(error.into());
                        }
                        trace_point!(GrantQueued, seq, cumulative);
                    }
                    if process
                        .child
                        .try_wait()
                        .map_err(|_| CodeError::Worker)?
                        .is_some()
                    {
                        // Drain a final response if the child exited just after its
                        // last write, instead of losing a valid completed frame.
                        match process.replies.recv_timeout(Duration::from_millis(5)) {
                            Ok(received)
                                if started
                                    && matches!(
                                        &received.response,
                                        Ok(Response::Result { .. })
                                    ) =>
                            {
                                let value = received.result(&nonce, begin);
                                if matches!(value, Err(RunError::Permanent(CodeError::Timeout))) {
                                    trace_point!(Timeout, 5, 0);
                                }
                                return value;
                            }
                            Ok(received) => return Err(received.failure()),
                            _ => return Err(CodeError::Worker.into()),
                        }
                    }
                    poll_sleep();
                }
            })();
            process
                .stop()
                .map_err(|_| RunError::Storage(Error::Code(CodeError::Worker)))?;
            reaped_elapsed = Some(elapsed_ms(begin));
            // The reader continues through EOF after the single Result. A byte
            // beyond the two-frame protocol invalidates an otherwise valid result.
            let mut trailing = false;
            let mut ready_seen = started;
            let mut accept_pending = matches!(
                &result,
                Err(RunError::Machine(
                    CodeError::Worker | CodeError::Timeout | CodeError::LeaseLost
                ))
            );
            // Join has frozen the bounded reader queue. A frame whose receipt
            // preceded cleanup must still be classified before exit fallback;
            // an expiry code cannot erase a late-dequeued permanent error.
            while let Ok(received) = process.replies.try_recv() {
                if received.clean_eof {
                    continue;
                }
                match &received.response {
                    Ok(Response::Ready { executor })
                        if !ready_seen && executor == EXECUTOR_VERSION =>
                    {
                        ready_seen = true;
                    }
                    Ok(Response::Result { .. }) if accept_pending && started => {
                        result = received.result(&nonce, begin);
                        accept_pending = false;
                    }
                    _ => trailing = true,
                }
            }
            if trailing
                && !matches!(
                    &result,
                    Err(RunError::Storage(_))
                        | Err(RunError::Machine(CodeError::Cancelled))
                        | Err(RunError::Permanent(CodeError::Cancelled))
                )
            {
                result = Err(RunError::Permanent(CodeError::Worker));
            }
            let writer_state = process.writer_state.load(Ordering::Acquire);
            let result = if (process.exit_code == Some(71) || writer_state == 1)
                && matches!(result, Err(RunError::Machine(CodeError::Worker)))
            {
                trace_point!(Timeout, 3, 0);
                Err(RunError::Machine(if authorized < remaining {
                    CodeError::LeaseLost
                } else {
                    CodeError::Timeout
                }))
            } else {
                result
            };
            // Defense in depth before the caller can persist a successful envelope.
            (|| -> RunResult<Value> {
                let value = result?;
                if trailing
                    || writer_state == 2
                    || (process.exit_code == Some(72) && writer_state != 1)
                {
                    return Err(CodeError::Worker.into());
                }
                let refs = secrets.iter().map(String::as_str).collect();
                let encoded = super::encoded_json(&value, output_limit, CodeError::OutputLimit)?;
                let encoded =
                    std::str::from_utf8(&encoded).map_err(|_| CodeError::InvalidOutput)?;
                if contains_secret(&value, &refs) || secrets.iter().any(|s| encoded.contains(s)) {
                    return Err(CodeError::SecretOutput.into());
                }
                Ok(value)
            })()
        })();
        let result = match result {
            Err(RunError::Storage(error)) => return Err(RunError::Storage(error)),
            Err(RunError::Machine(error) | RunError::Permanent(error)) => Err(error),
            Ok(value) => Ok(value),
        };
        let elapsed = reaped_elapsed.ok_or(RunError::Storage(Error::Code(CodeError::Worker)))?;
        #[cfg(feature = "test-hooks")]
        journal.after_reaped_settlement()?;
        let result = if cancelled()? {
            Err(CodeError::Cancelled)
        } else {
            result
        };
        journal
            .finish(EpisodeFinish {
                nonce,
                elapsed_ms: elapsed,
                granted_ms: authorized,
                result,
            })?
            .map_err(RunError::Machine)
    }
}
fn elapsed_ms(begin: Instant) -> u64 {
    begin.elapsed().as_micros().div_ceil(1000) as u64
}
fn renew(
    journal: &mut dyn Journal,
    nonce: &str,
    begin: Instant,
    remaining: u64,
    authorized: &mut u64,
    outstanding: &mut VecDeque<(Slice, u64)>,
) -> RunResult<Option<(u64, u64)>> {
    let elapsed = elapsed_ms(begin);
    trace_point!(RenewEnter, elapsed, *authorized);
    trace_point!(Window, outstanding.len() as u64, remaining);
    if elapsed >= remaining || elapsed >= *authorized {
        trace_point!(Timeout, 1, elapsed);
        // Late observation/reclaim time does not consume ungranted credit.
        // Only exhaustion of the authorized total is a terminal timeout.
        return Err(if *authorized >= remaining {
            CodeError::Timeout
        } else {
            CodeError::LeaseLost
        }
        .into());
    }
    let expired: Vec<_> = outstanding
        .iter()
        .take_while(|(_, end)| *end <= elapsed)
        .map(|(slice, _)| slice.clone())
        .collect();
    if outstanding.len() - expired.len() >= 2 {
        trace_point!(RenewExit, elapsed_ms(begin), *authorized);
        return Ok(None);
    }
    let next = journal
        .renew_window(nonce, &expired)?
        .map_err(RunError::Machine)?;
    for _slice in &expired {
        outstanding.pop_front().ok_or(Error::Corrupt)?;
        trace_point!(SettleReturn, _slice.seq, _slice.milliseconds);
    }
    if let Some(slice) = next {
        let previous = *authorized;
        trace_point!(ReserveReturn, slice.seq, slice.milliseconds);
        *authorized += slice.milliseconds;
        let seq = slice.seq;
        outstanding.push_back((slice, *authorized));
        if elapsed_ms(begin) >= previous {
            trace_point!(Timeout, 2, elapsed_ms(begin));
            return Err(CodeError::LeaseLost.into());
        }
        trace_point!(RenewExit, elapsed_ms(begin), *authorized);
        return Ok(Some((seq, *authorized)));
    }
    trace_point!(RenewExit, elapsed_ms(begin), *authorized);
    Ok(None)
}
/// Parent-local receipt metadata, never serialized or accepted from the worker.
struct Received {
    response: CodeResult<Response>,
    at: Instant,
    issued: Issued,
    clean_eof: bool,
}
/// Preserve the distinction between no frame at an expired worker's EOF and
/// a malformed/truncated frame. No payload bytes are retained by this wrapper.
struct FrameRead<'a, R> {
    reader: &'a mut R,
    bytes: usize,
    eof: bool,
}
impl<R: Read> Read for FrameRead<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self.reader.read(bytes) {
            Ok(length) => {
                self.bytes = self.bytes.saturating_add(length);
                self.eof |= length == 0;
                Ok(length)
            }
            Err(error) => {
                self.eof |= error.kind() == io::ErrorKind::UnexpectedEof;
                Err(error)
            }
        }
    }
}
struct SpawnFailure {
    error: CodeError,
    reaped: bool,
}
impl From<CodeError> for SpawnFailure {
    fn from(error: CodeError) -> Self {
        // Used only before child creation; post-creation setup is contained in
        // the explicit cleanup scope below.
        Self {
            error,
            reaped: true,
        }
    }
}
impl Received {
    fn failure(self) -> RunError {
        if self.clean_eof {
            RunError::Machine(CodeError::Worker)
        } else {
            RunError::Permanent(CodeError::Worker)
        }
    }
    fn result(self, expected_nonce: &str, begin: Instant) -> RunResult<Value> {
        let Response::Result {
            nonce,
            accepted_seq,
            value,
        } = self.response.map_err(RunError::Permanent)?
        else {
            return Err(RunError::Permanent(CodeError::Worker));
        };
        if nonce != expected_nonce || self.issued.nonce.as_deref() != Some(expected_nonce) {
            return Err(RunError::Permanent(CodeError::Worker));
        }
        let authorized = self
            .issued
            .records
            .get(&accepted_seq)
            .ok_or(RunError::Permanent(CodeError::Worker))?;
        // Permanent machine errors never become retryable due to late reading.
        if matches!(value, Err(CodeError::LeaseLost)) {
            return Err(RunError::Permanent(CodeError::Worker));
        }
        let value = value.map_err(RunError::Permanent)?;
        let elapsed = self
            .at
            .checked_duration_since(begin)
            .ok_or(RunError::Permanent(CodeError::Worker))?;
        if elapsed >= Duration::from_millis(*authorized) {
            return Err(CodeError::LeaseLost.into());
        }
        Ok(value)
    }
}
#[derive(Clone, Default)]
struct Issued {
    nonce: Option<String>,
    records: BTreeMap<u64, u64>,
}
impl Issued {
    fn publish(&mut self, command: &Control, begin: Instant) -> CodeResult<()> {
        let (nonce, seq, authorized_ms, initial) = match command {
            Control::Begin {
                nonce,
                seq,
                authorized_ms,
                ..
            } => (nonce, *seq, *authorized_ms, true),
            Control::Grant {
                nonce,
                seq,
                authorized_ms,
            } => (nonce, *seq, *authorized_ms, false),
            _ => return Ok(()),
        };
        if initial {
            if self.nonce.is_some()
                || seq == 0
                || authorized_ms == 0
                || begin.elapsed() >= Duration::from_millis(authorized_ms)
            {
                return Err(CodeError::Timeout);
            }
            self.nonce = Some(nonce.clone());
        } else {
            let (&previous_seq, &previous_ms) =
                self.records.last_key_value().ok_or(CodeError::Worker)?;
            if self.nonce.as_ref() != Some(nonce)
                || previous_seq.checked_add(1) != Some(seq)
                || authorized_ms <= previous_ms
                || authorized_ms - previous_ms > 25
            {
                return Err(CodeError::Worker);
            }
            if begin.elapsed() >= Duration::from_millis(previous_ms) {
                return Err(CodeError::Timeout);
            }
        }
        if self.records.insert(seq, authorized_ms).is_some() {
            return Err(CodeError::Worker);
        }
        Ok(())
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn spawn_unpinned(
    executable: &Path,
    limits: &CodeLimits,
    lifetime: Option<&std::fs::File>,
) -> CodeResult<std::process::Child> {
    let mut command = Command::new(executable);
    command
        .args([
            limits.memory_mb.to_string(),
            limits.stack_kb.to_string(),
            limits.timeout_ms.to_string(),
        ])
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    if let Some(lifetime) = &lifetime {
        use std::os::{fd::AsRawFd, unix::process::CommandExt};
        let descriptor = lifetime.as_raw_fd();
        // Preserve this existing private fd, not a fixed fd3. Parent retains
        // CLOEXEC. Only async-signal-safe fcntl calls run after fork.
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(descriptor, libc::F_GETFD);
                if flags < 0
                    || libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    command.spawn().map_err(|_| CodeError::Worker)
}

struct Process {
    child: platform::Child,
    #[cfg(all(target_os = "linux", feature = "integration"))]
    _worker_image: Option<Arc<super::linux_worker_image::PinnedWorkerImage>>,
    commands: Option<mpsc::SyncSender<Control>>,
    replies: mpsc::Receiver<Received>,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
    creator: Option<JoinHandle<()>>,
    creator_life: Option<mpsc::Sender<()>>,
    reaped: bool,
    exit_code: Option<i32>,
    writer_state: Arc<AtomicU8>,
    #[cfg(windows)]
    _job: platform::Job,
    #[cfg(all(windows, feature = "test-hooks"))]
    vm_page: Option<Arc<super::vm_progress::Page>>,
}
impl Process {
    fn spawn(
        executable: &Path,
        limits: &CodeLimits,
        payload: Vec<u8>,
        begin: Instant,
        lifetime: Option<std::fs::File>,
        #[cfg(all(target_os = "linux", feature = "integration"))] worker_image: Option<
            Arc<super::linux_worker_image::PinnedWorkerImage>,
        >,
        #[cfg(all(windows, feature = "test-hooks"))] vm_progress: Option<
            Arc<super::vm_progress::Capture>,
        >,
    ) -> std::result::Result<Self, SpawnFailure> {
        #[cfg(windows)]
        let job = platform::Job::new(limits)?;
        #[cfg(all(windows, feature = "test-hooks"))]
        let vm_page = vm_progress.as_ref().and_then(|capture| capture.reserve());
        #[cfg(all(windows, feature = "test-hooks"))]
        let child = {
            use std::os::windows::io::AsRawHandle;
            if let Some(page) = &vm_page {
                super::windows_process::spawn_with_progress(
                    executable,
                    limits,
                    &job,
                    lifetime.as_ref(),
                    page.as_raw_handle(),
                )
            } else {
                super::windows_process::spawn(executable, limits, &job, lifetime.as_ref())
            }
        }
        .map_err(|_| CodeError::Worker)?;
        #[cfg(all(windows, not(feature = "test-hooks")))]
        let child = super::windows_process::spawn(executable, limits, &job, lifetime.as_ref())
            .map_err(|_| CodeError::Worker)?;
        #[cfg(target_os = "macos")]
        let child = super::macos_process::spawn(executable, limits, lifetime.as_ref())
            .map_err(|_| CodeError::Worker)?;
        #[cfg(all(target_os = "linux", feature = "integration"))]
        let child = if let Some(image) = &worker_image {
            image
                .spawn(limits, lifetime.as_ref())
                .map_err(|_| CodeError::Worker)?
        } else {
            spawn_unpinned(executable, limits, lifetime.as_ref())?
        };
        #[cfg(all(
            not(any(windows, target_os = "macos")),
            not(all(target_os = "linux", feature = "integration"))
        ))]
        let child = spawn_unpinned(executable, limits, lifetime.as_ref())?;
        let (reply_tx, replies) = mpsc::sync_channel(2);
        let (command_tx, command_rx) = mpsc::sync_channel(2);
        let writer_state = Arc::new(AtomicU8::new(0));
        let writer_status = writer_state.clone();
        let issued = Arc::new(Mutex::new(Issued::default()));
        let published = Arc::new(AtomicU64::new(0));
        let reader_issued = issued.clone();
        let reader_published = published.clone();
        let mut process = Self {
            child,
            #[cfg(all(target_os = "linux", feature = "integration"))]
            _worker_image: worker_image,
            commands: Some(command_tx),
            replies,
            reader: None,
            writer: None,
            creator: None,
            creator_life: None,
            reaped: false,
            exit_code: None,
            writer_state,
            #[cfg(windows)]
            _job: job,
            #[cfg(all(windows, feature = "test-hooks"))]
            vm_page,
        };
        let configured = (|| -> CodeResult<()> {
            let mut output = process.child.stdout.take().ok_or(CodeError::Worker)?;
            let output_limit = limits.output_bytes + 1024;
            #[cfg(feature = "test-hooks")]
            let reader_span = super::diagnostics::current_span();
            process.reader = Some(
                thread::Builder::new()
                    .name("code-result".into())
                    .spawn(move || {
                        #[cfg(feature = "test-hooks")]
                        let _scope = reader_span.as_ref().map(super::diagnostics::Span::scope);
                        // Exactly one Ready and one Result; additional frames are invalid.
                        for cap in [1024, output_limit] {
                            let mut frame = FrameRead {
                                reader: &mut output,
                                bytes: 0,
                                eof: false,
                            };
                            let bytes = worker::read_frame_bytes(&mut frame, cap);
                            // A later publisher must not enter this frame's causal
                            // snapshot while this reader is waiting for the lock.
                            let fence = reader_published.load(Ordering::Acquire);
                            let at = Instant::now();
                            let clean_eof = bytes.is_err() && frame.bytes == 0 && frame.eof;
                            let mut issued = reader_issued.lock().unwrap().clone();
                            issued.records.retain(|seq, _| *seq <= fence);
                            let response = bytes.and_then(|bytes| {
                                serde_json::from_slice(&bytes).map_err(|_| CodeError::Worker)
                            });
                            if matches!(response, Ok(Response::Ready { .. })) {
                                trace_point!(ReadyRead, 0, 0);
                                trace_point!(
                                    ReadyReceipt,
                                    at.saturating_duration_since(begin).as_micros() as u64,
                                    fence
                                );
                            }
                            #[cfg(feature = "test-hooks")]
                            if let Ok(Response::Result { accepted_seq, .. }) = &response {
                                trace_point!(
                                    ResultReceipt,
                                    at.saturating_duration_since(begin).as_micros() as u64,
                                    *accepted_seq
                                );
                            }
                            let terminal = response.is_err();
                            if reply_tx
                                .send(Received {
                                    response,
                                    at,
                                    issued,
                                    clean_eof,
                                })
                                .is_err()
                                || terminal
                            {
                                return;
                            }
                        }
                        let mut extra = [0u8; 1];
                        if output.read(&mut extra).unwrap_or(1) != 0 {
                            // Never block joining a cancelled process whose first
                            // two replies have not been consumed by the caller.
                            let _ = reply_tx.try_send(Received {
                                response: Err(CodeError::Worker),
                                at: Instant::now(),
                                issued: Issued::default(),
                                clean_eof: false,
                            });
                        }
                    })
                    .map_err(|_| CodeError::Worker)?,
            );
            let mut input = process.child.stdin.take().ok_or(CodeError::Worker)?;
            #[cfg(feature = "test-hooks")]
            let writer_span = super::diagnostics::current_span();
            process.writer = Some(
                thread::Builder::new()
                    .name("code-dispatch".into())
                    .spawn(move || {
                        #[cfg(feature = "test-hooks")]
                        let _scope = writer_span.as_ref().map(super::diagnostics::Span::scope);
                        let transfer = |input: &mut platform::Stdin| -> CodeResult<()> {
                            let send = |input: &mut platform::Stdin, command: &Control| {
                                {
                                    let mut issued =
                                        issued.lock().map_err(|_| CodeError::Worker)?;
                                    if let Err(error) = issued.publish(command, begin) {
                                        writer_status.store(
                                            if error == CodeError::Timeout { 1 } else { 2 },
                                            Ordering::Release,
                                        );
                                        return Err(error);
                                    }
                                    if let Some((&seq, _)) = issued.records.last_key_value() {
                                        published.store(seq, Ordering::Release);
                                    }
                                }
                                #[cfg(feature = "test-hooks")]
                                if let Control::Grant { seq, .. } = command {
                                    trace_point!(
                                        GrantWriteStart,
                                        begin.elapsed().as_micros() as u64,
                                        *seq
                                    );
                                }
                                let result =
                                    worker::write_frame(input, command, worker::CONTROL_BYTES);
                                #[cfg(feature = "test-hooks")]
                                if let Control::Grant { seq, .. } = command {
                                    trace_point!(
                                        GrantWriteEnd,
                                        begin.elapsed().as_micros() as u64,
                                        *seq
                                    );
                                }
                                result
                            };
                            while let Ok(command) = command_rx.recv() {
                                let nonce = match &command {
                                    Control::Begin { nonce, .. } => Some(nonce.clone()),
                                    _ => None,
                                };
                                send(input, &command)?;
                                if let Some(nonce) = nonce {
                                    for (index, bytes) in
                                        payload.chunks(worker::DATA_BYTES).enumerate()
                                    {
                                        // Grants must not queue behind serialization/
                                        // decoding of a multi-megabyte payload.
                                        while let Ok(grant) = command_rx.try_recv() {
                                            if !matches!(grant, Control::Grant { .. }) {
                                                return Err(CodeError::Worker);
                                            }
                                            send(input, &grant)?;
                                        }
                                        worker::write_frame(
                                            input,
                                            &Control::Data {
                                                nonce: nonce.clone(),
                                                index: index as u64,
                                                bytes: bytes.to_vec(),
                                            },
                                            worker::CONTROL_BYTES,
                                        )?;
                                    }
                                    worker::write_frame(
                                        input,
                                        &Control::Commit { nonce },
                                        worker::CONTROL_BYTES,
                                    )?;
                                }
                            }
                            Ok(())
                        };
                        let _ = transfer(&mut input);
                        let _ = input.flush();
                    })
                    .map_err(|_| CodeError::Worker)?,
            );
            Ok(())
        })();
        if let Err(error) = configured {
            let reaped = process.stop().is_ok();
            return Err(SpawnFailure { error, reaped });
        }
        #[cfg(all(windows, feature = "test-hooks"))]
        if let (Some(capture), Some(page)) = (&vm_progress, &process.vm_page) {
            match platform::child_identity(&process.child, "00000000000000000000000000000000") {
                Ok(identity) => capture.register(page.clone(), identity.pid, identity.creation),
                Err(_) => capture.unobserved(),
            }
        }
        Ok(process)
    }
    fn pending_result(&mut self, nonce: &str, begin: Instant) -> Option<RunResult<Value>> {
        match self.replies.try_recv() {
            Ok(received) if matches!(&received.response, Ok(Response::Result { .. })) => {
                Some(received.result(nonce, begin))
            }
            Ok(received) => Some(Err(received.failure())),
            Err(_) => None,
        }
    }
    fn send(&mut self, command: Control) -> CodeResult<()> {
        self.commands
            .as_ref()
            .ok_or(CodeError::Worker)?
            .try_send(command)
            .map_err(|_| CodeError::Worker)
    }
    fn stop(&mut self) -> CodeResult<()> {
        if !self.reaped {
            let _ = self.child.kill();
            self.exit_code = self.child.wait().map_err(|_| CodeError::Worker)?.code();
            self.reaped = true;
        }
        self.commands.take();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        self.creator_life.take();
        if let Some(creator) = self.creator.take() {
            let _ = creator.join();
        }
        Ok(())
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.stop();
        #[cfg(all(windows, feature = "test-hooks"))]
        if !self.reaped
            && let Some(page) = self.vm_page.take()
        {
            // Keep the observation slot conservatively occupied if child/view
            // death is unknown. Never claim a freed page while a writer may live.
            std::mem::forget(page);
        }
    }
}
