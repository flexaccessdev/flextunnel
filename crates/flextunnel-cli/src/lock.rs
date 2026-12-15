//! The per-user client single-instance lock: one `flextunnel client start` per
//! user. One client reaches any number of servers, each connected only while
//! in use, so a second one is never needed; `client start --quick` takes no
//! lock and runs alongside it. (The server lock, one per identity, is shared
//! with the desktop app and lives in
//! [`flextunnel_core::server::acquire_server_lock`].)
//!
//! The lock file lives under the user's own config dir
//! (`~/.config/flextunnel/`), so each user gets an independent lock. This
//! guards against the accidental misconfiguration of launching two clients.
//! The locking mechanics live in [`flextunnel_core::lock`]; this module only
//! picks the per-user path.
//!
//! The client lock is deliberately a dedicated file rather than the control
//! socket: a Unix socket file persists after a crash and offers no
//! kernel-enforced liveness (probe-then-unlink-then-bind is a TOCTOU race). An
//! advisory lock on a stable file has neither problem and is auto-released on
//! crash.

use anyhow::{Context, Result};
use flextunnel_core::lock::InstanceLock;
use std::path::PathBuf;

/// The per-user directory holding the client's lock and, on Unix, its control
/// socket (`~/.config/flextunnel`), matching the config-file convention in
/// [`flextunnel_core::config`]. Errors if the home dir is unknown — there is
/// deliberately no temp-dir fallback, which would let two clients each take a
/// lock of their own.
pub fn client_dir() -> Result<PathBuf> {
    let home = dirs::home_dir().context("Could not determine the home directory")?;
    Ok(home.join(".config").join("flextunnel"))
}

/// Acquire the user's client lock (`~/.config/flextunnel/client.lock`), held
/// for the process lifetime. Holding it is also what makes removing a stale
/// control socket before bind safe (see `ipc.rs`).
pub fn acquire_client() -> Result<InstanceLock> {
    let path = client_dir()
        .context("The client single-instance lock cannot be enforced")?
        .join("client.lock");
    InstanceLock::acquire(
        &path,
        "Another flextunnel client is already running for this user. One client \
         reaches every destination in its config; for a temporary second one, use \
         `flextunnel client start --quick`.",
    )
}
