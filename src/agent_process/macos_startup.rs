//! Volatile pre-authorization exec handshake. No permit or durable identity.
use crate::{Error, Result};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sample {
    Initial,
    Intermediary,
    Final,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Progress {
    Preparing,
    Executed,
}

/// Narrow the already-read native samples: PID reuse or invalid samples are
/// never an exec transition. No syscall or foreign-process observation here.
pub(super) fn check_generation(first: (u64, u32), second: (u64, u32)) -> Result<()> {
    if first.0 == 0 || second.0 == 0 || first.1 == 0 || second.1 == 0 || first.0 != second.0 {
        Err(Error::Corrupt)
    } else if first.1 != second.1 {
        Err(Error::Busy)
    } else {
        Ok(())
    }
}

/// Implemented only by the native owner of the actual unreaped Child. Test
/// adapters are not execution credentials and are not exposed outside crate.
pub(super) trait Authority {
    fn guard(&mut self) -> Result<()>;
    fn sample(&mut self) -> Result<Sample>;
    fn verify_final(&mut self) -> Result<()>;
}
/// Created once after confirmed Owned, before X. Not Clone/Serialize/Debug.
pub(super) struct Startup {
    deadline: Instant,
}
impl Startup {
    pub(super) fn after_owned() -> Self {
        Self {
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }
    pub(super) fn deadline(&self) -> Instant {
        self.deadline
    }
    pub(super) fn poll(&self, authority: &mut impl Authority) -> Result<Progress> {
        self.poll_clock(authority, Instant::now)
    }
    fn poll_clock(
        &self,
        authority: &mut impl Authority,
        mut now: impl FnMut() -> Instant,
    ) -> Result<Progress> {
        if now() >= self.deadline {
            return Err(Error::AgentTimeout);
        }
        authority.guard()?;
        let progress = match authority.sample() {
            Ok(Sample::Initial | Sample::Intermediary) | Err(Error::Busy) => Progress::Preparing,
            Ok(Sample::Final) => match authority.verify_final() {
                Ok(()) => Progress::Executed,
                Err(Error::Busy) => Progress::Preparing,
                Err(error) => return Err(error),
            },
            Err(error) => return Err(error),
        };
        authority.guard()?;
        if now() >= self.deadline {
            return Err(Error::AgentTimeout);
        }
        Ok(progress)
    }
}

#[cfg(target_os = "macos")]
pub(super) async fn receive<R: tokio::io::AsyncRead + Unpin>(
    startup: Startup,
    authority: &mut impl Authority,
    reader: &mut R,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<super::macos_wire::Message> {
    let deadline = tokio::time::Instant::from_std(startup.deadline());
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(Error::AgentCancelled),
        result = tokio::time::timeout_at(deadline, async {
            loop {
                if cancel.is_cancelled() { return Err(Error::AgentCancelled); }
                if startup.poll(authority)? == Progress::Executed { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Codec retains its original single absolute 30s frame deadline.
            let ready = super::macos_wire::read_frame_async(reader).await?;
            if cancel.is_cancelled() { return Err(Error::AgentCancelled); }
            authority.guard()?;
            if Instant::now() >= startup.deadline() { return Err(Error::AgentTimeout); }
            if !matches!(ready, super::macos_wire::Message::Ready { .. } | super::macos_wire::Message::Failed { seq: 0, .. }) {
                return Err(Error::Corrupt);
            }
            Ok(ready)
        }) => result.map_err(|_| Error::AgentTimeout)?,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    struct Fake {
        sample: Option<Result<Sample>>,
        final_result: Option<Result<()>>,
        guards: VecDeque<Result<()>>,
        calls: Vec<&'static str>,
    }
    impl Authority for Fake {
        fn guard(&mut self) -> Result<()> {
            self.calls.push("guard");
            self.guards.pop_front().unwrap_or(Ok(()))
        }
        fn sample(&mut self) -> Result<Sample> {
            self.calls.push("sample");
            self.sample.take().unwrap()
        }
        fn verify_final(&mut self) -> Result<()> {
            self.calls.push("final");
            self.final_result.take().unwrap()
        }
    }
    fn fake(sample: Result<Sample>) -> Fake {
        Fake {
            sample: Some(sample),
            final_result: Some(Ok(())),
            guards: VecDeque::new(),
            calls: vec![],
        }
    }
    #[test]
    fn pid_reuse_and_invalid_native_samples_are_never_preparing() {
        assert!(check_generation((17, 2), (17, 2)).is_ok());
        assert!(matches!(
            check_generation((17, 2), (17, 3)),
            Err(Error::Busy)
        ));
        for (a, b) in [
            ((17, 2), (18, 3)),
            ((0, 2), (0, 3)),
            ((17, 0), (17, 3)),
            ((17, 2), (17, 0)),
        ] {
            assert!(matches!(check_generation(a, b), Err(Error::Corrupt)));
        }
    }
    #[test]
    fn generation_transition_never_becomes_executed() {
        let startup = Startup::after_owned();
        let deadline = startup.deadline();
        for sample in [
            Err(Error::Busy),
            Ok(Sample::Initial),
            Ok(Sample::Intermediary),
        ] {
            let mut input = fake(sample);
            assert_eq!(startup.poll(&mut input).unwrap(), Progress::Preparing);
            assert_eq!(input.calls, ["guard", "sample", "guard"]);
            assert_eq!(startup.deadline(), deadline);
        }
    }
    #[test]
    fn absence_unknown_and_scope_loss_do_not_wait() {
        let startup = Startup::after_owned();
        for error in [
            Error::Corrupt,
            Error::Storage,
            Error::AgentCancelled,
            Error::Transition,
        ] {
            let mut input = fake(Err(error));
            assert!(startup.poll(&mut input).is_err());
            assert_eq!(input.calls, ["guard", "sample"]);
        }
        let mut input = fake(Ok(Sample::Final));
        input.guards.push_back(Err(Error::AgentCancelled));
        assert!(matches!(
            startup.poll(&mut input),
            Err(Error::AgentCancelled)
        ));
        assert_eq!(input.calls, ["guard"]);
        let mut input = fake(Err(Error::Busy));
        input.guards.extend([Ok(()), Err(Error::Corrupt)]);
        assert!(matches!(startup.poll(&mut input), Err(Error::Corrupt)));
    }
    #[test]
    fn final_needs_physical_recheck_and_post_guard() {
        let startup = Startup::after_owned();
        let mut input = fake(Ok(Sample::Final));
        assert_eq!(startup.poll(&mut input).unwrap(), Progress::Executed);
        assert_eq!(input.calls, ["guard", "sample", "final", "guard"]);
        let mut input = fake(Ok(Sample::Final));
        input.final_result = Some(Err(Error::Busy));
        assert_eq!(startup.poll(&mut input).unwrap(), Progress::Preparing);
        let mut input = fake(Ok(Sample::Final));
        input.final_result = Some(Err(Error::Corrupt));
        assert!(matches!(startup.poll(&mut input), Err(Error::Corrupt)));
        let mut input = fake(Ok(Sample::Final));
        input.guards.extend([Ok(()), Err(Error::Transition)]);
        assert!(matches!(startup.poll(&mut input), Err(Error::Transition)));
    }
    #[test]
    fn one_deadline_applies_before_and_after_sampling_without_sleep() {
        let startup = Startup::after_owned();
        let deadline = startup.deadline();
        let mut input = fake(Ok(Sample::Final));
        assert!(matches!(
            startup.poll_clock(&mut input, || deadline),
            Err(Error::AgentTimeout)
        ));
        assert!(input.calls.is_empty());
        let mut input = fake(Ok(Sample::Final));
        let mut ticks = [deadline - Duration::from_nanos(1), deadline].into_iter();
        assert!(matches!(
            startup.poll_clock(&mut input, || ticks.next().unwrap()),
            Err(Error::AgentTimeout)
        ));
        assert_eq!(startup.deadline(), deadline);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod async_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio_util::sync::CancellationToken;
    struct Final {
        cancel: CancellationToken,
        samples: usize,
    }
    impl Authority for Final {
        fn guard(&mut self) -> Result<()> {
            if self.cancel.is_cancelled() {
                Err(Error::AgentCancelled)
            } else {
                Ok(())
            }
        }
        fn sample(&mut self) -> Result<Sample> {
            self.samples += 1;
            Ok(Sample::Final)
        }
        fn verify_final(&mut self) -> Result<()> {
            Ok(())
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn cancel_interrupts_a_partial_frame_without_sleep() {
        use std::{
            future::Future,
            task::{Context, Waker},
        };
        let cancel = CancellationToken::new();
        let mut authority = Final {
            cancel: cancel.clone(),
            samples: 0,
        };
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_all(&[7, 0, 0, 0, b'{']).await.unwrap();
        let mut receive = Box::pin(super::receive(
            Startup::after_owned(),
            &mut authority,
            &mut reader,
            &cancel,
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(receive.as_mut().poll(&mut context).is_pending());
        cancel.cancel();
        assert!(matches!(receive.await, Err(Error::AgentCancelled)));
        assert_eq!(authority.samples, 1);
        drop(writer);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn expired_original_deadline_does_not_sample_or_read() {
        let cancel = CancellationToken::new();
        let mut authority = Final {
            cancel: cancel.clone(),
            samples: 0,
        };
        let mut reader = &[1u8, 0, 0, 0, b'{'][..];
        let startup = Startup {
            deadline: Instant::now(),
        };
        assert!(matches!(
            super::receive(startup, &mut authority, &mut reader, &cancel).await,
            Err(Error::AgentTimeout)
        ));
        assert_eq!(authority.samples, 0);
        assert_eq!(reader.len(), 5);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn non_ready_control_frame_cannot_complete_startup() {
        let cancel = CancellationToken::new();
        let mut authority = Final {
            cancel: cancel.clone(),
            samples: 0,
        };
        let message = super::super::macos_wire::Message::Revoke {
            protocol: super::super::macos_model::GUEST_PROTOCOL.into(),
            nonce: "11111111-1111-4111-8111-111111111111".into(),
            profile_sha256: "a".repeat(64),
            seq: 1,
        };
        let mut bytes = Vec::new();
        super::super::macos_wire::write_frame(&mut bytes, &message).unwrap();
        let mut reader = bytes.as_slice();
        assert!(matches!(
            super::receive(Startup::after_owned(), &mut authority, &mut reader, &cancel).await,
            Err(Error::Corrupt)
        ));
        assert_eq!(authority.samples, 1);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn existing_seq_zero_failed_is_a_terminal_frame_after_live_guard() {
        let cancel = CancellationToken::new();
        let mut authority = Final {
            cancel: cancel.clone(),
            samples: 0,
        };
        let frame = super::super::macos_wire::Message::Failed {
            protocol: super::super::macos_model::GUEST_PROTOCOL.into(),
            nonce: "11111111-1111-4111-8111-111111111111".into(),
            profile_sha256: "a".repeat(64),
            seq: 0,
            code: super::super::macos_wire::FailureCode::Network,
        };
        let mut bytes = Vec::new();
        super::super::macos_wire::write_frame(&mut bytes, &frame).unwrap();
        let mut reader = bytes.as_slice();
        assert!(matches!(
            super::receive(Startup::after_owned(), &mut authority, &mut reader, &cancel).await,
            Ok(super::super::macos_wire::Message::Failed {
                seq: 0,
                code: super::super::macos_wire::FailureCode::Network,
                ..
            })
        ));
        assert_eq!(authority.samples, 1);
        assert!(reader.is_empty());
    }
    #[tokio::test(flavor = "current_thread")]
    async fn late_failure_frame_cannot_use_the_ready_phase() {
        let cancel = CancellationToken::new();
        let mut authority = Final {
            cancel: cancel.clone(),
            samples: 0,
        };
        let frame = super::super::macos_wire::Message::Failed {
            protocol: super::super::macos_model::GUEST_PROTOCOL.into(),
            nonce: "11111111-1111-4111-8111-111111111111".into(),
            profile_sha256: "a".repeat(64),
            seq: 1,
            code: super::super::macos_wire::FailureCode::Network,
        };
        let mut bytes = Vec::new();
        super::super::macos_wire::write_frame(&mut bytes, &frame).unwrap();
        let mut reader = bytes.as_slice();
        assert!(matches!(
            super::receive(Startup::after_owned(), &mut authority, &mut reader, &cancel).await,
            Err(Error::Corrupt)
        ));
    }
}
