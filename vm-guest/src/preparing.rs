//! Fixed pre-Ready work order. No values, execution permission or observations.
use crate::{Result, macos_wire::FailureCode};

pub trait Operations {
    fn verify_closure(&mut self) -> Result<()>;
    fn load_modules(&mut self) -> Result<()>;
    fn network(&mut self) -> Result<()>;
    fn workspace(&mut self) -> Result<()>;
}
/// A failure short-circuits. The caller may send only the existing fixed code;
/// completing this work alone does not authorize or start a Runtime.
pub fn run(operations: &mut impl Operations) -> std::result::Result<(), FailureCode> {
    operations
        .verify_closure()
        .map_err(|_| FailureCode::Closure)?;
    operations
        .load_modules()
        .map_err(|_| FailureCode::Closure)?;
    operations.network().map_err(|_| FailureCode::Network)?;
    operations.workspace().map_err(|_| FailureCode::Protocol)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Work {
        fail: Option<usize>,
        trace: Vec<usize>,
    }
    impl Work {
        fn step(&mut self, n: usize) -> Result<()> {
            self.trace.push(n);
            if self.fail == Some(n) {
                Err(crate::Error::Storage)
            } else {
                Ok(())
            }
        }
    }
    impl Operations for Work {
        fn verify_closure(&mut self) -> Result<()> {
            self.step(0)
        }
        fn load_modules(&mut self) -> Result<()> {
            self.step(1)
        }
        fn network(&mut self) -> Result<()> {
            self.step(2)
        }
        fn workspace(&mut self) -> Result<()> {
            self.step(3)
        }
    }
    #[test]
    fn preparation_errors_stop_before_later_capabilities() {
        for (at, code) in [
            FailureCode::Closure,
            FailureCode::Closure,
            FailureCode::Network,
            FailureCode::Protocol,
        ]
        .into_iter()
        .enumerate()
        {
            let mut work = Work {
                fail: Some(at),
                trace: vec![],
            };
            assert_eq!(run(&mut work), Err(code));
            assert_eq!(work.trace, (0..=at).collect::<Vec<_>>());
        }
    }
    #[test]
    fn successful_preparation_keeps_original_work_order() {
        let mut work = Work {
            fail: None,
            trace: vec![],
        };
        assert_eq!(run(&mut work), Ok(()));
        assert_eq!(work.trace, [0, 1, 2, 3]);
    }
}
