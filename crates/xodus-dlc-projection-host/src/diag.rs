//! Minimal diagnostics for the helper.
//!
//! The helper runs as a child of the launcher backend, so its stderr is captured by the
//! launcher. Only anomalies are written unconditionally; per-request tracing is gated by
//! `NEXUS_DLC_PROJECTION_DEBUG=1` so a normal launch stays quiet.

use std::sync::OnceLock;

fn debug_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("NEXUS_DLC_PROJECTION_DEBUG")
            .map(|value| value != "0" && !value.is_empty())
            .unwrap_or(false)
    })
}

/// Record an anomalous but recoverable event.
pub(crate) fn note(message: impl AsRef<str>) {
    eprintln!("xodus-dlc-projection: {}", message.as_ref());
}

/// Record a lifecycle detail; only visible with `NEXUS_DLC_PROJECTION_DEBUG=1`.
pub(crate) fn debug(message: impl AsRef<str>) {
    if debug_enabled() {
        eprintln!("xodus-dlc-projection[debug]: {}", message.as_ref());
    }
}
