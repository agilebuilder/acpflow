//! macOS protocol-test setup uses the actual paired native creation backend.
//! Worker protocol assertions remain in the calling test; no quota/readback
//! bypass, marker or unsupervised SETEXEC shim is introduced for tests.
use acpflow::code::{CodeError, CodeLimits, CodeResult};
use std::{fs::File, path::Path};

#[path = "../../src/code/macos_process.rs"]
#[allow(dead_code)]
mod native;

pub use native::Child;
pub type Stdin = File;

pub fn spawn(executable: &Path, memory_mb: u32, stack_kb: u32, timeout_ms: u64) -> Child {
    let limits = CodeLimits {
        memory_mb,
        stack_kb,
        timeout_ms,
        ..CodeLimits::default()
    };
    native::spawn(executable, &limits, None).expect("native macOS worker with matched kernel cap")
}
