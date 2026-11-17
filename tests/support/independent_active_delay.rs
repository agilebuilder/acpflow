use std::time::{Duration, Instant};

/// Test-owned elapsed-time fixture. No OS sleep or deadline extension.
pub fn until(origin: Instant, target: Duration) -> (u128, u128, u128) {
    assert!(target <= Duration::from_millis(100));
    let entered = origin.elapsed().as_micros();
    while origin.elapsed() < target {
        std::hint::spin_loop();
    }
    let returned = origin.elapsed().as_micros();
    assert!(returned >= target.as_micros());
    (entered, target.as_micros(), returned)
}
