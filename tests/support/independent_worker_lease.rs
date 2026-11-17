//! Independent fixed-coordinate lease oracle; explicit Instants, no OS timing.
//! Included only in worker's cfg(test) private module. No VM or wire fixture.
use super::Lease;
use crate::code::CodeError;
use std::time::{Duration, Instant};

const ID: &str = "6082a790514e43fda687c13b29e50df4";

#[derive(Debug, PartialEq, Eq)]
struct Coordinates {
    epoch: Instant,
    deadline: Instant,
    ready: bool,
    nonce: Option<String>,
    seq: u64,
    authorized_ms: u64,
    bootstrap_ms: u64,
    remaining_ms: u64,
}
fn coordinates(lease: &Lease) -> Coordinates {
    Coordinates {
        epoch: lease.epoch,
        deadline: lease.deadline,
        ready: lease.ready,
        nonce: lease.nonce.clone(),
        seq: lease.seq,
        authorized_ms: lease.authorized_ms,
        bootstrap_ms: lease.bootstrap_ms,
        remaining_ms: lease.remaining_ms,
    }
}

fn first_window(at: Instant) -> Lease {
    let mut lease = Lease::new(at);
    lease.mark_ready(at).unwrap();
    lease
        .start(ID, 2, 50, 0, 1000, at + Duration::from_millis(1))
        .unwrap();
    assert_eq!(lease.epoch, at);
    assert_eq!(lease.deadline, at + Duration::from_millis(50));
    lease
}

#[test]
fn identical_control_at_forty_preserves_every_authorization_coordinate() {
    let at = Instant::now();
    let mut lease = first_window(at);
    let original = coordinates(&lease);
    assert_eq!(
        lease.grant(ID, 2, 50, at + Duration::from_millis(40)),
        Ok(())
    );
    assert_eq!(coordinates(&lease), original);
    assert_eq!(
        lease.accepted(at + Duration::from_millis(49)),
        Ok((ID.to_owned(), 2))
    );
    assert_eq!(coordinates(&lease), original);
}

#[test]
fn first_expiry_still_rejects_duplicate_and_confirmation_after_forty_control() {
    let at = Instant::now();
    let mut lease = first_window(at);
    let original = coordinates(&lease);
    lease
        .grant(ID, 2, 50, at + Duration::from_millis(40))
        .unwrap();
    for offset in [50, 51, 90] {
        let later = at + Duration::from_millis(offset);
        assert_eq!(lease.accepted(later), Err(CodeError::Timeout));
        assert_eq!(lease.grant(ID, 2, 50, later), Err(CodeError::Timeout));
        assert_eq!(coordinates(&lease), original);
    }
}
