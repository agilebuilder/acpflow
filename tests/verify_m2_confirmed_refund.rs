//! Independent public accounting checks with synthetic confirmed-close inputs.
//! No process is started: native retirement remains the caller's precondition.
use acpflow::{
    Result,
    code::{
        CodeError,
        ledger::{Ledger, Slice, WorkerIdentity},
        supervisor::{EpisodeFinish, Journal},
    },
};

const NONCE: &str = "11223344556677889900aabbccddeeff";

struct AccountingJournal {
    ledger: Ledger,
    settlements: Vec<(u64, u64, bool)>,
}

impl AccountingJournal {
    fn prepared(limit: u64, already_settled: u64, pending_slices: usize) -> Self {
        let mut ledger = Ledger::new(limit).unwrap();
        ledger.spent_ms = already_settled;
        for _ in 0..pending_slices {
            ledger.reserve(NONCE).unwrap();
        }
        ledger.validate().unwrap();
        Self {
            ledger,
            settlements: Vec::new(),
        }
    }

    fn close(&mut self, elapsed: u64, granted: u64, error: CodeError) -> CodeError {
        // Exercise the public trait's real default implementation, without
        // replacing its calculation with a copy in this test journal.
        self.finish(EpisodeFinish {
            nonce: NONCE.into(),
            elapsed_ms: elapsed,
            granted_ms: granted,
            result: Err(error),
        })
        .unwrap()
        .unwrap_err()
    }

    fn assert_closed(&self, expected_spent: u64, expected_available: u64) {
        self.ledger.validate().unwrap();
        assert_eq!(self.ledger.spent_ms, expected_spent);
        assert_eq!(self.ledger.available().unwrap(), expected_available);
        assert_eq!(expected_spent + expected_available, self.ledger.limit_ms);
        assert!(self.ledger.reserved.is_empty());
        assert!(self.ledger.owner.is_none());
        assert!(self.settlements.iter().all(|(_, _, reaped)| *reaped));
    }
}

impl Journal for AccountingJournal {
    fn snapshot(&self) -> Result<Ledger> {
        Ok(self.ledger.clone())
    }

    fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.ledger.reserve(nonce)
    }

    fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        self.ledger.own(identity)
    }

    fn settle(&mut self, seq: u64, milliseconds: u64, reaped: bool) -> Result<()> {
        self.ledger.settle(seq, milliseconds, reaped)?;
        self.settlements.push((seq, milliseconds, reaped));
        Ok(())
    }
}

#[test]
fn confirmed_close_refunds_committed_credit_beyond_reap_time() {
    let mut journal = AccountingJournal::prepared(100, 25, 2);
    assert_eq!(
        journal.close(31, 75, CodeError::LeaseLost),
        CodeError::LeaseLost
    );
    journal.assert_closed(31, 69);
    assert_eq!(journal.settlements, vec![(1, 6, true), (2, 0, true)]);
}

#[test]
fn confirmed_close_never_refunds_already_settled_credit() {
    let mut journal = AccountingJournal::prepared(100, 25, 1);
    assert_eq!(
        journal.close(3, 50, CodeError::LeaseLost),
        CodeError::LeaseLost
    );
    journal.assert_closed(25, 75);
    assert_eq!(journal.settlements, vec![(1, 0, true)]);
}

#[test]
fn confirmed_close_charges_the_one_millisecond_floor() {
    let mut journal = AccountingJournal::prepared(100, 0, 2);
    assert_eq!(
        journal.close(0, 50, CodeError::LeaseLost),
        CodeError::LeaseLost
    );
    journal.assert_closed(1, 99);
    assert_eq!(journal.settlements, vec![(1, 1, true), (2, 0, true)]);
}

#[test]
fn confirmed_close_cannot_charge_past_committed_grants() {
    let mut journal = AccountingJournal::prepared(100, 0, 2);
    assert_eq!(
        journal.close(99, 50, CodeError::LeaseLost),
        CodeError::LeaseLost
    );
    journal.assert_closed(50, 50);
    assert_eq!(journal.settlements, vec![(1, 25, true), (2, 25, true)]);
}

#[test]
fn full_granted_and_charged_credit_does_not_retype_lease_loss() {
    let mut journal = AccountingJournal::prepared(3000, 2950, 2);
    assert_eq!(
        journal.close(3010, 3000, CodeError::LeaseLost),
        CodeError::LeaseLost
    );
    journal.assert_closed(3000, 0);
    assert_eq!(journal.settlements, vec![(1, 25, true), (2, 25, true)]);
}

#[test]
fn last_committed_slice_can_be_refunded_without_retyping_lease_loss() {
    let mut journal = AccountingJournal::prepared(3000, 2950, 2);
    assert_eq!(
        journal.close(2978, 3000, CodeError::LeaseLost),
        CodeError::LeaseLost
    );
    journal.assert_closed(2978, 22);
    assert_eq!(journal.settlements, vec![(1, 25, true), (2, 3, true)]);
}

#[test]
fn terminal_timeout_can_refund_five_ms_without_retyping_or_creating_credit() {
    // This standalone fixture checks the returned Timeout and debit only;
    // the Engine test separately proves sealing and terminal re-drive no-op.
    let mut journal = AccountingJournal::prepared(100, 50, 2);
    assert_eq!(
        journal.close(95, 100, CodeError::Timeout),
        CodeError::Timeout
    );
    journal.assert_closed(95, 5);
    assert_eq!(journal.settlements, vec![(1, 25, true), (2, 20, true)]);
}
