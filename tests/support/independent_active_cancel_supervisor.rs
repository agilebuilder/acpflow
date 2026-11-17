//! Independent routing/pre-dispatch tests. No real worker/VM is spawned.
use super::*;
use std::{
    cell::Cell,
    sync::atomic::{AtomicUsize, Ordering},
};

#[test]
fn default_callback_is_not_cached_or_replaced_after_dispatch() {
    let supervisor = Supervisor::new("unused-independent-worker");
    let calls = Cell::new(0);
    let mut original = || {
        calls.set(calls.get() + 1);
        match calls.get() {
            1 => Ok(false),
            2 => Ok(true),
            _ => Err(Error::Storage),
        }
    };
    assert!(!supervisor.poll_cancelled(false, &mut original).unwrap());
    assert!(supervisor.poll_cancelled(true, &mut original).unwrap());
    assert!(matches!(
        supervisor.poll_cancelled(true, &mut original),
        Err(Error::Storage)
    ));
    assert_eq!(calls.get(), 3);
}

#[test]
fn private_callback_routes_only_when_parent_started_is_true() {
    let active = Arc::new(AtomicUsize::new(0));
    let observed = active.clone();
    let supervisor =
        Supervisor::new("unused-independent-worker").with_active_cancel_poll(move || {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        });
    let originals = Cell::new(0);
    let mut original = || {
        originals.set(originals.get() + 1);
        Ok(true)
    };
    assert!(supervisor.poll_cancelled(false, &mut original).unwrap());
    assert_eq!(active.load(Ordering::SeqCst), 0);
    assert!(!supervisor.poll_cancelled(true, &mut original).unwrap());
    assert_eq!(originals.get(), 1);
    assert_eq!(active.load(Ordering::SeqCst), 1);
    // Pure routing test: this false does not model an actual reap boundary.
    assert!(supervisor.poll_cancelled(false, &mut original).unwrap());
    assert_eq!(originals.get(), 2);
}

#[test]
fn private_callback_errors_and_cancellation_are_not_false_or_fallback() {
    let supervisor = Supervisor::new("unused-independent-worker")
        .with_active_cancel_poll(|| Err(Error::Storage));
    let mut original = || panic!("active path unexpectedly used original callback");
    assert!(matches!(
        supervisor.poll_cancelled(true, &mut original),
        Err(Error::Storage)
    ));
    let supervisor =
        Supervisor::new("unused-independent-worker").with_active_cancel_poll(|| Ok(true));
    assert!(supervisor.poll_cancelled(true, &mut original).unwrap());
}

struct NoStartJournal;
impl Journal for NoStartJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(Ledger::new(100).unwrap())
    }
    fn reserve(&mut self, _: &str) -> Result<Slice> {
        panic!("pre-dispatch error reserved credit")
    }
    fn own(&mut self, _: WorkerIdentity) -> Result<()> {
        panic!("pre-dispatch error owned a worker")
    }
    fn settle(&mut self, _: u64, _: u64, _: bool) -> Result<()> {
        panic!("pre-dispatch error settled credit")
    }
}
#[test]
fn real_entrypoint_preserves_original_error_before_any_process_or_credit() {
    let active_calls = Arc::new(AtomicUsize::new(0));
    let observed = active_calls.clone();
    let supervisor =
        Supervisor::new("unused-independent-worker").with_active_cancel_poll(move || {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        });
    let original_calls = Cell::new(0);
    let result = supervisor.execute(
        Request {
            source: "return null;".into(),
            input: Value::Null,
            secrets: Default::default(),
            artifacts: Default::default(),
            limits: CodeLimits {
                timeout_ms: 100,
                ..Default::default()
            },
        },
        &mut NoStartJournal,
        || {
            original_calls.set(original_calls.get() + 1);
            Err(Error::Conflict)
        },
    );
    assert!(matches!(result, Err(Error::Conflict)));
    assert_eq!(original_calls.get(), 1);
    assert_eq!(active_calls.load(Ordering::SeqCst), 0);
}
