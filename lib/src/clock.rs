//! Global clock offset for adjusting timestamps.
//!
//! This module provides a global clock offset that can be used to adjust
//! timestamps when the device's system clock is incorrect. The offset is
//! stored in memory; the daemon persists it to the recording store so it
//! survives a reboot (these devices have no RTC).

use chrono::{DateTime, Local, TimeDelta};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

static CLOCK_OFFSET: RwLock<TimeDelta> = RwLock::new(TimeDelta::zero());

/// Whether a human has set the offset. False means timestamps come from the
/// device clock, which on these devices is set by the network — i.e. possibly
/// by the party the capture is meant to detect.
static MANUALLY_SET: AtomicBool = AtomicBool::new(false);

/// Get the current clock offset.
pub fn get_offset() -> TimeDelta {
    *CLOCK_OFFSET.read().unwrap()
}

/// Set the clock offset.
pub fn set_offset(offset: TimeDelta) {
    *CLOCK_OFFSET.write().unwrap() = offset;
    MANUALLY_SET.store(true, Ordering::Relaxed);
}

/// Returns whether the offset was set by a human rather than left at default.
pub fn is_manually_set() -> bool {
    MANUALLY_SET.load(Ordering::Relaxed)
}

/// Get the current adjusted time (system time + offset).
pub fn get_adjusted_now() -> DateTime<Local> {
    Local::now() + get_offset()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The clock is process-global state, so this is one test rather than
    // several racing ones.
    #[test]
    fn test_offset_starts_unset_and_records_manual_set() {
        assert!(
            !is_manually_set(),
            "a fresh process must report the clock as unverified",
        );
        assert_eq!(get_offset(), TimeDelta::zero());

        set_offset(TimeDelta::seconds(42));

        assert!(is_manually_set(), "set_offset must mark the clock manual");
        assert_eq!(get_offset(), TimeDelta::seconds(42));
    }
}
