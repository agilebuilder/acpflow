//! Opt-in, parent-process numeric diagnostics. Never serialize business data.
//! Allocate before starting work; snapshot after all measured workers stop.
use crate::{Error, Result};
use serde::Serialize;
use std::{
    cell::RefCell,
    marker::PhantomData,
    mem::ManuallyDrop,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

#[derive(Clone, Copy)]
#[repr(u16)]
pub enum Operation {
    Snapshot = 1,
    Reserve = 2,
    Own = 3,
    Settle = 4,
    CancelStatus = 5,
    Supervisor = 6,
}
#[derive(Clone, Copy)]
#[repr(u16)]
pub enum Point {
    Request = 1,
    Acquired = 2,
    LatestSequence = 3,
    OperationBegin = 4,
    OperationEnd = 5,
    EventsRead = 6,
    ObserverEnd = 7,
    Released = 8,
    BeginEnter = 9,
    BeginReturn = 10,
    CommitEnter = 11,
    CommitReturn = 12,
    SpawnEnter = 13,
    SpawnReturn = 14,
    ReadyRead = 15,
    ReadyDequeue = 16,
    PollSleep = 17,
    PollWake = 18,
    RenewEnter = 19,
    RenewExit = 20,
    GrantQueued = 21,
    Timeout = 22,
    SnapshotReturn = 23,
    SettleReturn = 24,
    ReserveReturn = 25,
    End = 26,
    Budget = 27,
    Window = 28,
    ReadyReceipt = 29,
    ResultReceipt = 30,
    GrantWriteStart = 31,
    GrantWriteEnd = 32,
    TryReadBusy = 33,
}

#[derive(Serialize)]
pub struct Record {
    pub index: usize,
    pub time_us: u64,
    pub op: u16,
    pub call: u64,
    pub point: u16,
    pub a: u64,
    pub b: u64,
}
#[derive(Serialize)]
pub struct Snapshot {
    pub capacity: usize,
    pub attempted: usize,
    pub dropped: u64,
    pub pending: usize,
    pub records: Vec<Record>,
}
#[derive(Default)]
struct Slot {
    published: AtomicBool,
    time: AtomicU64,
    op: AtomicU64,
    call: AtomicU64,
    point: AtomicU64,
    a: AtomicU64,
    b: AtomicU64,
}
pub struct Trace {
    origin: Instant,
    slots: Box<[Slot]>,
    next: AtomicUsize,
    calls: AtomicU64,
    dropped: AtomicU64,
}
impl Trace {
    pub fn new(capacity: usize) -> Result<Arc<Self>> {
        if !(1..=65_536).contains(&capacity) {
            return Err(Error::Configuration);
        }
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Configuration)?;
        slots.resize_with(capacity, Slot::default);
        let slots = slots.into_boxed_slice();
        Ok(Arc::new(Self {
            origin: Instant::now(),
            slots,
            next: AtomicUsize::new(0),
            calls: AtomicU64::new(1),
            dropped: AtomicU64::new(0),
        }))
    }
    pub fn span(self: &Arc<Self>, op: Operation) -> Span {
        let span = Span {
            trace: self.clone(),
            op,
            call: self.calls.fetch_add(1, Ordering::Relaxed),
        };
        let parent = CURRENT.with(|slot| {
            slot.borrow()
                .as_ref()
                .filter(|s| Arc::ptr_eq(&s.trace, self))
                .map_or(0, |s| s.call)
        });
        span.point(Point::Request, 0, parent);
        span
    }
    fn record(&self, op: Operation, call: u64, point: Point, a: u64, b: u64) {
        self.reserve(op, call, point, a, b).publish();
    }
    fn reserve(&self, op: Operation, call: u64, point: Point, a: u64, b: u64) -> PendingRecord<'_> {
        let index = self.next.fetch_add(1, Ordering::Relaxed);
        let Some(slot) = self.slots.get(index) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return PendingRecord { slot: None };
        };
        slot.time
            .store(self.origin.elapsed().as_micros() as u64, Ordering::Relaxed);
        slot.op.store(op as u64, Ordering::Relaxed);
        slot.call.store(call, Ordering::Relaxed);
        slot.point.store(point as u64, Ordering::Relaxed);
        slot.a.store(a, Ordering::Relaxed);
        slot.b.store(b, Ordering::Relaxed);
        PendingRecord { slot: Some(slot) }
    }
    /// Caller must stop/join measured work first. Pending/lost records never
    /// support a claim that no delay occurred. This is the allocating cold path.
    pub fn snapshot(&self) -> Snapshot {
        let attempted = self.next.load(Ordering::Acquire);
        let mut records = Vec::with_capacity(attempted.min(self.slots.len()));
        for (index, slot) in self.slots.iter().take(attempted).enumerate() {
            if !slot.published.load(Ordering::Acquire) {
                continue;
            }
            records.push(Record {
                index,
                time_us: slot.time.load(Ordering::Relaxed),
                op: slot.op.load(Ordering::Relaxed) as u16,
                call: slot.call.load(Ordering::Relaxed),
                point: slot.point.load(Ordering::Relaxed) as u16,
                a: slot.a.load(Ordering::Relaxed),
                b: slot.b.load(Ordering::Relaxed),
            });
        }
        Snapshot {
            capacity: self.slots.len(),
            attempted,
            dropped: self.dropped.load(Ordering::Acquire),
            pending: attempted.min(self.slots.len()) - records.len(),
            records,
        }
    }
}
#[derive(Clone)]
pub struct Span {
    trace: Arc<Trace>,
    op: Operation,
    call: u64,
}
impl Span {
    pub fn point(&self, point: Point, a: u64, b: u64) {
        self.trace.record(self.op, self.call, point, a, b);
    }
    /// Controlled publication for diagnostic tests. An abandoned token remains
    /// pending, not dropped; ordinary point() always publishes immediately.
    pub fn reserve_for_test(&self, point: Point, a: u64, b: u64) -> PendingRecord<'_> {
        self.trace.reserve(self.op, self.call, point, a, b)
    }
    /// Keep guards on this thread and drop nested guards in LIFO order.
    pub fn scope(&self) -> ContextGuard {
        ContextGuard {
            previous: CURRENT.with(|slot| {
                ManuallyDrop::into_inner(slot.replace(ManuallyDrop::new(Some(self.clone()))))
            }),
            _thread: PhantomData,
        }
    }
}
pub struct PendingRecord<'a> {
    slot: Option<&'a Slot>,
}
impl PendingRecord<'_> {
    pub fn publish(self) {
        if let Some(slot) = self.slot {
            slot.published.store(true, Ordering::Release);
        }
    }
}
// Scoped guards own cleanup, avoiding lazy TLS destructor registration on a
// measured thread. Forgotten guards can leak diagnostics, just like forgotten
// Arcs, but no borrowed/raw pointer can escape into another thread.
thread_local! { static CURRENT: RefCell<ManuallyDrop<Option<Span>>> = const { RefCell::new(ManuallyDrop::new(None)) }; }
pub struct ContextGuard {
    previous: Option<Span>,
    _thread: PhantomData<Rc<()>>,
}
impl Drop for ContextGuard {
    fn drop(&mut self) {
        let current = CURRENT.with(|slot| slot.replace(ManuallyDrop::new(self.previous.take())));
        drop(ManuallyDrop::into_inner(current));
    }
}
pub(crate) fn point(point: Point, a: u64, b: u64) {
    CURRENT.with(|slot| {
        if let Some(span) = slot.borrow().as_ref() {
            span.point(point, a, b);
        }
    });
}
pub(crate) fn current_span() -> Option<Span> {
    CURRENT.with(|slot| slot.borrow().as_ref().cloned())
}
pub(crate) fn transaction_point(point: Point, a: u64, b: u64) {
    CURRENT.with(|slot| {
        if let Some(span) = slot.borrow().as_ref()
            && matches!(
                span.op,
                Operation::Reserve | Operation::Own | Operation::Settle
            )
        {
            span.point(point, a, b);
        }
    });
}
