//! Integer-only same-attempt resource accounting. Store transitions must persist
//! each returned change atomically with its corresponding control event.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slice {
    pub seq: u64,
    pub nonce: String,
    pub milliseconds: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerIdentity {
    pub nonce: String,
    pub pid: u32,
    pub creation: String,
}
/// A durable execution episode. Closing/reaping remains local until the ledger
/// and its outcome can be committed together by the workflow journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Episode {
    pub nonce: String,
    pub start_spent_ms: u64,
    pub granted_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime: Option<super::lifetime::Identity>,
}
fn zero(value: &u64) -> bool {
    *value == 0
}
fn no(value: &bool) -> bool {
    !value
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ledger {
    pub limit_ms: u64,
    pub spent_ms: u64,
    pub next_seq: u64,
    pub reserved: Vec<Slice>,
    pub owner: Option<WorkerIdentity>,
    #[serde(default, skip_serializing_if = "zero")]
    pub episode_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub episode: Option<Episode>,
    #[serde(default, skip_serializing_if = "no")]
    pub sealed: bool,
}
impl Ledger {
    pub fn new(limit_ms: u64) -> Result<Self> {
        if !(1..=60_000).contains(&limit_ms) {
            return Err(Error::Transition);
        }
        Ok(Self {
            limit_ms,
            spent_ms: 0,
            next_seq: 1,
            reserved: Vec::new(),
            owner: None,
            episode_count: 0,
            episode: None,
            sealed: false,
        })
    }
    pub fn validate(&self) -> Result<()> {
        if !(1..=60_000).contains(&self.limit_ms)
            || self.spent_ms > self.limit_ms
            || self.next_seq == 0
            || self.reserved.len() > 2
        {
            return Err(Error::Corrupt);
        }
        let mut total = self.spent_ms;
        let mut previous = 0;
        let nonce = self.reserved.first().map(|s| &s.nonce);
        for slice in &self.reserved {
            if slice.seq == 0
                || slice.seq <= previous
                || slice.seq >= self.next_seq
                || !(1..=25).contains(&slice.milliseconds)
                || !valid_nonce(&slice.nonce)
                || Some(&slice.nonce) != nonce
            {
                return Err(Error::Corrupt);
            }
            total = total
                .checked_add(slice.milliseconds)
                .ok_or(Error::Corrupt)?;
            previous = slice.seq;
        }
        if total > self.limit_ms {
            return Err(Error::Corrupt);
        }
        if self.episode_count > self.limit_ms || total < self.episode_count {
            return Err(Error::Corrupt);
        }
        if self.episode_count > 0
            && self.episode.is_none()
            && (self.owner.is_some() || !self.reserved.is_empty())
        {
            return Err(Error::Corrupt);
        }
        if self.sealed
            && (self.episode.is_some() || self.owner.is_some() || !self.reserved.is_empty())
        {
            return Err(Error::Corrupt);
        }
        if let Some(episode) = &self.episode {
            if let Some(lifetime) = &episode.lifetime {
                lifetime.validate()?;
            }
            let elapsed = self
                .spent_ms
                .checked_sub(episode.start_spent_ms)
                .ok_or(Error::Corrupt)?;
            if self.episode_count == 0
                || !valid_nonce(&episode.nonce)
                || episode.granted_ms == 0
                || elapsed.checked_add(total - self.spent_ms) != Some(episode.granted_ms)
                || self.reserved.iter().any(|s| s.nonce != episode.nonce)
                || self
                    .owner
                    .as_ref()
                    .is_some_and(|o| o.nonce != episode.nonce)
            {
                return Err(Error::Corrupt);
            }
        }
        if let Some(owner) = &self.owner
            && (!valid_nonce(&owner.nonce)
                || owner.pid == 0
                || owner.creation.is_empty()
                || owner.creation.len() > 256
                || nonce.is_some_and(|n| n != &owner.nonce))
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    pub fn available(&self) -> Result<u64> {
        self.validate()?;
        Ok(self.limit_ms
            - self.spent_ms
            - self.reserved.iter().map(|s| s.milliseconds).sum::<u64>())
    }
    pub fn reserve(&mut self, nonce: &str) -> Result<Slice> {
        self.validate()?;
        let remaining = self.available()?;
        if self.sealed
            || self.episode.as_ref().is_some_and(|e| e.nonce != nonce)
            || remaining == 0
            || self.reserved.len() == 2
            || !valid_nonce(nonce)
            || self.reserved.iter().any(|s| s.nonce != nonce)
            || self.owner.as_ref().is_some_and(|o| o.nonce != nonce)
        {
            return Err(Error::Transition);
        }
        let slice = Slice {
            seq: self.next_seq,
            nonce: nonce.into(),
            milliseconds: remaining.min(25),
        };
        self.next_seq = self.next_seq.checked_add(1).ok_or(Error::Corrupt)?;
        self.reserved.push(slice.clone());
        if let Some(episode) = &mut self.episode {
            episode.granted_ms = episode
                .granted_ms
                .checked_add(slice.milliseconds)
                .ok_or(Error::Corrupt)?;
        }
        self.validate()?;
        Ok(slice)
    }
    /// Atomically persist this entire change before any process can be started.
    pub fn start_episode(&mut self, nonce: &str) -> Result<Vec<Slice>> {
        self.start_episode_with_lifetime(nonce, None)
    }
    pub(crate) fn start_episode_with_lifetime(
        &mut self,
        nonce: &str,
        lifetime: Option<super::lifetime::Identity>,
    ) -> Result<Vec<Slice>> {
        self.validate()?;
        if self.sealed
            || self.episode.is_some()
            || self.owner.is_some()
            || !self.reserved.is_empty()
            || self.available()? == 0
            || self.episode_count >= self.limit_ms
            || !valid_nonce(nonce)
        {
            return Err(Error::Transition);
        }
        let mut next = self.clone();
        let start_spent_ms = next.spent_ms;
        let mut slices = Vec::new();
        let mut available = next.limit_ms - next.spent_ms;
        for _ in 0..2 {
            if available == 0 {
                break;
            }
            let slice = Slice {
                seq: next.next_seq,
                nonce: nonce.into(),
                milliseconds: available.min(25),
            };
            next.next_seq = next.next_seq.checked_add(1).ok_or(Error::Corrupt)?;
            available -= slice.milliseconds;
            next.reserved.push(slice.clone());
            slices.push(slice);
        }
        next.episode_count += 1;
        next.episode = Some(Episode {
            nonce: nonce.into(),
            start_spent_ms,
            granted_ms: slices.iter().map(|s| s.milliseconds).sum(),
            lifetime,
        });
        next.validate()?;
        *self = next;
        Ok(slices)
    }
    /// Requires confirmed process/thread reaping. The caller commits this with
    /// the result or retry decision in one transaction; never refund separately.
    pub fn close_episode(&mut self, nonce: &str, elapsed_ms: u64, terminal: bool) -> Result<u64> {
        self.validate()?;
        let episode = self.episode.as_ref().ok_or(Error::Transition)?;
        if episode.nonce != nonce {
            return Err(Error::Conflict);
        }
        let already = self.spent_ms - episode.start_spent_ms;
        let used = already.max(elapsed_ms.max(1).min(episode.granted_ms));
        self.spent_ms = episode
            .start_spent_ms
            .checked_add(used)
            .ok_or(Error::Corrupt)?;
        self.reserved.clear();
        self.owner = None;
        self.episode = None;
        self.sealed = terminal;
        self.validate()?;
        Ok(used)
    }
    pub fn own(&mut self, identity: WorkerIdentity) -> Result<()> {
        self.validate()?;
        if self
            .reserved
            .first()
            .is_none_or(|s| s.nonce != identity.nonce)
            || identity.pid == 0
            || identity.creation.is_empty()
            || identity.creation.len() > 256
            || self.owner.is_some()
        {
            return Err(Error::Transition);
        }
        self.owner = Some(identity);
        Ok(())
    }
    /// During execution only a full elapsed slice may close. A partial refund
    /// requires confirmed process reaping; no live lease may spend that refund.
    pub fn settle(&mut self, seq: u64, used: u64, reaped: bool) -> Result<()> {
        self.validate()?;
        let slice = self.reserved.first().ok_or(Error::Transition)?;
        if (reaped && self.episode.is_some())
            || slice.seq != seq
            || used > slice.milliseconds
            || (!reaped && used != slice.milliseconds)
        {
            return Err(Error::Transition);
        }
        self.spent_ms = self.spent_ms.checked_add(used).ok_or(Error::Corrupt)?;
        self.reserved.remove(0);
        if reaped && self.reserved.is_empty() {
            self.owner = None;
        }
        self.validate()
    }
    /// Caller must first prove the previous worker cannot still execute. All
    /// unknown reservations are consumed, including pre-dispatch reservations.
    pub fn recover(&mut self) -> Result<()> {
        self.validate()?;
        self.spent_ms += self.reserved.iter().map(|s| s.milliseconds).sum::<u64>();
        self.reserved.clear();
        self.owner = None;
        self.episode = None;
        self.validate()
    }
}
fn valid_nonce(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|v| v.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    #[test]
    fn episodes_close_once_with_positive_charge_and_no_free_limit() {
        for limit in [1, 25, 50, 51, 500, 60_000] {
            let mut ledger = Ledger::new(limit).unwrap();
            let first = ledger.start_episode(NONCE).unwrap();
            assert_eq!(
                first.iter().map(|s| s.milliseconds).sum::<u64>(),
                limit.min(50)
            );
            assert!(ledger.settle(first[0].seq, 0, true).is_err());
            assert_eq!(ledger.close_episode(NONCE, 0, false).unwrap(), 1);
            assert_eq!(ledger.spent_ms, 1);
            assert_eq!(ledger.episode_count, 1);
            assert!(ledger.close_episode(NONCE, 0, false).is_err());
            if limit > 1 {
                ledger.start_episode(NONCE).unwrap();
                ledger.recover().unwrap();
                assert_eq!(ledger.spent_ms, 1 + (limit - 1).min(50));
                assert_eq!(ledger.episode_count, 2);
            } else {
                assert!(ledger.start_episode(NONCE).is_err());
            }
        }
    }
    #[test]
    fn late_reap_consumes_only_granted_credit_and_terminal_cannot_restart() {
        let mut ledger = Ledger::new(500).unwrap();
        let slices = ledger.start_episode(NONCE).unwrap();
        ledger.settle(slices[0].seq, 25, false).unwrap();
        ledger.reserve(NONCE).unwrap();
        assert_eq!(ledger.close_episode(NONCE, 650, true).unwrap(), 75);
        assert_eq!(ledger.spent_ms, 75);
        assert_eq!(ledger.available().unwrap(), 425);
        assert!(ledger.start_episode(NONCE).is_err());
        assert!(ledger.reserve(NONCE).is_err());
        assert!(ledger.owner.is_none() && ledger.reserved.is_empty());
    }
    #[test]
    fn recovery_of_already_debited_active_episode_does_not_double_charge() {
        let mut ledger = Ledger::new(51).unwrap();
        let slices = ledger.start_episode(NONCE).unwrap();
        for slice in slices {
            ledger.settle(slice.seq, slice.milliseconds, false).unwrap();
        }
        assert!(ledger.episode.is_some());
        ledger.recover().unwrap();
        ledger.recover().unwrap();
        assert_eq!(ledger.spent_ms, 50);
        ledger.start_episode(NONCE).unwrap();
        ledger.recover().unwrap();
        assert_eq!(ledger.spent_ms, 51);
        assert_eq!(ledger.episode_count, 2);
    }
    #[test]
    fn crashes_consume_reservations_without_resetting_attempt() {
        let mut ledger = Ledger::new(120).unwrap();
        let a = ledger.reserve(NONCE).unwrap();
        ledger.reserve(NONCE).unwrap();
        assert!(ledger.reserve(NONCE).is_err());
        ledger.settle(a.seq, 25, false).unwrap();
        ledger.reserve(NONCE).unwrap();
        let bytes = serde_json::to_vec(&ledger).unwrap();
        let mut recovered: Ledger = serde_json::from_slice(&bytes).unwrap();
        recovered.recover().unwrap();
        assert_eq!(
            (recovered.spent_ms, recovered.available().unwrap()),
            (75, 45)
        );
        recovered.reserve(NONCE).unwrap();
        recovered.reserve(NONCE).unwrap();
        recovered.recover().unwrap();
        assert_eq!(recovered.available().unwrap(), 0);
        assert!(recovered.reserve(NONCE).is_err());
        recovered.recover().unwrap();
        assert_eq!(recovered.spent_ms, 120);
    }
    #[test]
    fn tail_refund_requires_reaping_and_corruption_is_rejected() {
        let mut ledger = Ledger::new(500).unwrap();
        let first = ledger.reserve(NONCE).unwrap();
        ledger.reserve(NONCE).unwrap();
        ledger
            .own(WorkerIdentity {
                nonce: NONCE.into(),
                pid: 1,
                creation: "creation".into(),
            })
            .unwrap();
        assert!(ledger.settle(first.seq, 3, false).is_err());
        assert!(ledger.settle(first.seq + 1, 25, true).is_err());
        ledger.settle(first.seq, 3, true).unwrap();
        let last = ledger.reserved[0].seq;
        ledger.settle(last, 0, true).unwrap();
        assert_eq!(ledger.available().unwrap(), 497);
        assert!(ledger.owner.is_none());
        assert!(ledger.settle(last, 0, true).is_err());
        ledger.spent_ms = 501;
        assert!(ledger.validate().is_err());
    }
}
