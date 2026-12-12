//! Official ACP SDK transport, pooled processes and session coordination.
pub(crate) mod callback_scope;
mod client;
pub(crate) mod diagnostic;
pub(crate) mod injected;
#[cfg(target_os = "macos")]
pub(crate) mod macos_injected;
#[cfg(any(target_os = "macos", test))]
pub mod macos_send;
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
pub(crate) mod native_retained;
#[cfg(all(any(windows, target_os = "linux"), feature = "integration"))]
pub(crate) mod plain_custody;
pub mod pool;
pub mod session;
pub mod usage;

pub use pool::Pool;
pub use session::{EventSink, Session, SessionReady, Turn};
