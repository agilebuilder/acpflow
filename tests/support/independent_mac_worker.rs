//! Mac OS setup borrowed from the actual private production factory.
//! Protocol, quota and output oracles stay in the independently authored tests.
#![allow(dead_code)] // Each raw target uses only part of the included factory API.
use acpflow::code::{CodeError, CodeLimits, CodeResult};
use std::{fs::File, io, path::Path};

#[path = "../../src/code/macos_process.rs"]
mod factory;
pub use factory::Child;
pub type Stdin = File;

pub fn spawn(executable: &Path, limits: CodeLimits, extra: &[String]) -> io::Result<Child> {
    if limits.memory_mb == 7 && limits.stack_kb == 256 && extra.is_empty() {
        // The original illegal-7 CLI probe must still reach an actual worker.
        // Give its native process the minimum legal 8MiB VM policy's OS cap;
        // the worker receives the unchanged invalid argv and must reject it.
        let mut kernel_limits = limits.clone();
        kernel_limits.memory_mb = 8;
        return factory::spawn_with_test_argv(
            executable,
            &kernel_limits,
            &[
                limits.memory_mb.to_string(),
                limits.stack_kb.to_string(),
                limits.timeout_ms.to_string(),
            ],
        );
    }
    if extra.is_empty() {
        factory::spawn(executable, &limits, None)
    } else if extra.iter().any(|arg| {
        arg.starts_with("--test-pre-ready-probe-ms=")
            || arg.starts_with("--test-pre-ready-spin-ms=")
    }) {
        factory::spawn_with_test_stderr(executable, &limits, extra)
    } else {
        // cfg(test) in the included source permits the default-build rejection
        // probe too; the actual feature-off worker still rejects its fourth arg.
        factory::spawn_with_test_arguments(executable, &limits, extra)
    }
}
