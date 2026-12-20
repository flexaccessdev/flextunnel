//! The server session: the app's one server runs in-process, on its own OS
//! thread with its own Tokio runtime whose threads are named `server` — so
//! every log line it emits (core internals included) is attributed to it by
//! thread name (see `logging`), like the client sessions in [`crate::tunnel`].
//! Startup is the core's shared path ([`flextunnel_core::server`]), the same
//! one `flextunnel server start` runs, so the app's server validates and
//! behaves exactly like a CLI server with the same settings — and takes the
//! same per-user lock. Status is published as a snapshot the UI polls each
//! frame, including which authorized clients are connected (refreshed every
//! [`CLIENTS_POLL`] while running) — the tray badge and the client list's
//! dots come from it.

use crate::config::ServerConfig;
use anyhow::Context as _;
use flextunnel_core::server::{self, ServerOptions};
use flextunnel_core::transport::endpoint::PendingCloses;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// The server session's thread name, and so its log tag (`[server]`).
pub const THREAD_NAME: &str = "server";

/// How often a running server's connected clients are re-read into the
/// snapshot.
const CLIENTS_POLL: Duration = Duration::from_secs(1);

/// How long the server's close may take before the log says it is slow. An
/// ordinary close, a relay that does not answer included, is over in about a
/// second.
const SLOW_CLOSE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServerPhase {
    Stopped,
    /// Validating and binding the endpoint (up to ~10s: the relay
    /// online-wait).
    Starting,
    Running,
    /// Closing the endpoint; the identity (and its server lock) is
    /// still held until this finishes.
    Stopping,
    Failed,
}

#[derive(Clone)]
pub struct ServerSnapshot {
    pub phase: ServerPhase,
    pub running_since: Option<Instant>,
    /// The public key IDs of the clients connected right now (empty unless
    /// running).
    pub connected_clients: Vec<String>,
    pub last_error: Option<String>,
}

impl Default for ServerSnapshot {
    fn default() -> Self {
        Self {
            phase: ServerPhase::Stopped,
            running_since: None,
            connected_clients: Vec::new(),
            last_error: None,
        }
    }
}

pub(crate) enum ServerCmd {
    Stop,
    /// Stop, then leave the snapshot reset rather than Stopped/Failed: the
    /// server was deleted, so nothing of this session should outlive it.
    Remove,
    Shutdown,
}

pub(crate) type SharedServerSnapshot = Arc<Mutex<ServerSnapshot>>;

/// The shared snapshot, written by the session task.
#[derive(Clone)]
struct ServerSlot {
    shared: SharedServerSnapshot,
}

impl ServerSlot {
    fn update<F: FnOnce(&mut ServerSnapshot)>(&self, f: F) {
        let mut snapshot = match self.shared.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        f(&mut snapshot);
    }

    fn fail(&self, reason: String) {
        log::error!("{reason}");
        self.failed(reason);
    }

    /// [`Self::fail`] for a failure already logged.
    fn failed(&self, reason: String) {
        self.update(|s| {
            *s = ServerSnapshot {
                phase: ServerPhase::Failed,
                last_error: Some(reason),
                ..ServerSnapshot::default()
            };
        });
    }
}

pub(crate) struct ServerHandle {
    pub tx: mpsc::Sender<ServerCmd>,
    /// What the session was started with, which an apply compares against.
    pub config: ServerConfig,
    /// Resolves when the session's thread finishes. The session keeps its
    /// command receiver until then, so `tx.is_closed()` also means "done".
    pub done: tokio::sync::oneshot::Receiver<()>,
}

/// Build the core options from the server config — the in-memory equivalent
/// of what the CLI loads from `server.toml` and its key files.
fn options(server: &ServerConfig) -> anyhow::Result<ServerOptions> {
    let secret_key = flextunnel_core::secret::load_secret_from_string(server.secret.trim())?;
    let auth_key = flextunnel_core::auth::server_key_from_secret_str(&server.auth_secret)?;
    // The client's name rides along as its entry's comment, so the server's
    // own logs and status page name it too.
    let entries: Vec<String> = server
        .authorized_clients
        .iter()
        .map(|c| format!("{} {}", c.public_key_id, c.name))
        .collect();
    let clients = flextunnel_core::flexaccess_keys::parse_authorized_client_entries(
        &entries,
        "authorized clients",
    )?;
    let blocklist_file = flextunnel_core::blocklist::default_blocklist_path().ok_or_else(|| {
        anyhow::anyhow!(
            "Could not determine the home directory for the duplicate-id blocklist \
             (~/.config/flextunnel/blocklist.json)"
        )
    })?;
    Ok(ServerOptions {
        secret_key,
        auth_key,
        authorized_clients: flextunnel_core::auth::AuthorizedClients::List(clients),
        first_client: None,
        relay_urls: server.relay_urls.clone(),
        relay_auth_token: server.relay_auth_token.clone(),
        relay_quic_addr_discovery: crate::config::relay_quic_addr_discovery_setting(
            server.relay_quic_addr_discovery,
        ),
        direct_paths: server
            .direct_paths
            .resolve()
            .context("Invalid excluded networks")?,
        host_aliases: HashMap::new(),
        allow_implicit_loopback: server.allow_implicit_loopback,
        routed_domains: server.routed_domains.clone(),
        routed_cidrs: server.routed_cidrs.clone(),
        blocklist_file,
    })
}

/// Spawn the server session on its own OS thread with its own runtime, all
/// threads named [`THREAD_NAME`]. `None` when the thread could not be spawned
/// (the snapshot is set to Failed instead).
pub(crate) fn spawn_server(
    server: ServerConfig,
    shared: &SharedServerSnapshot,
) -> Option<ServerHandle> {
    let (tx, rx) = mpsc::channel(8);
    let (done_tx, done) = tokio::sync::oneshot::channel();
    let slot = ServerSlot {
        shared: shared.clone(),
    };
    let config = server.clone();
    let error_slot = slot.clone();
    let spawned = std::thread::Builder::new()
        .name(THREAD_NAME.into())
        .spawn(move || {
            // Unlike a client session the server accepts many connections, so it
            // gets the worker count the CLI server runs on.
            let runtime = flextunnel_core::app::runtime_builder()
                .thread_name(THREAD_NAME)
                .build();
            match runtime {
                Ok(rt) => rt.block_on(run_server(server, rx, slot)),
                Err(e) => slot.fail(format!("Failed to start: {e:#}")),
            }
            let _ = done_tx.send(());
        });
    match spawned {
        Ok(_) => Some(ServerHandle { tx, config, done }),
        Err(e) => {
            error_slot.fail(format!("Failed to start: {e:#}"));
            None
        }
    }
}

async fn run_server(server: ServerConfig, mut rx: mpsc::Receiver<ServerCmd>, slot: ServerSlot) {
    slot.update(|s| {
        *s = ServerSnapshot {
            phase: ServerPhase::Starting,
            ..ServerSnapshot::default()
        };
    });
    let opts = match options(&server) {
        Ok(opts) => opts,
        Err(e) => return slot.fail(format!("{e:#}")),
    };
    // One server per identity, shared with the CLI: held until the endpoint is
    // closed, so a stop-then-start can never run two endpoints with one
    // identity.
    let _lock = match server::acquire_server_lock(&opts.secret_key.public()) {
        Ok(lock) => lock,
        Err(e) => return slot.fail(format!("{e:#}")),
    };
    let prepared = match server::prepare(opts) {
        Ok(prepared) => prepared,
        Err(e) => return slot.fail(format!("{e:#}")),
    };

    // Binding can block for up to ~10s (the relay online-wait), so it races
    // the command channel — otherwise a Stop issued during it would not show
    // until it finished. It runs as a spawned task rather than a raced future
    // because cancelling it by drop could drop a bound endpoint without
    // `close()`, which is fatal under panic=abort. For the same reason a stop
    // waits the bind out instead of giving up on it: returning early would
    // drop this runtime, and the task with it. (On app quit the process exits
    // without waiting for this thread, which drops nothing.)
    //
    // A bind that fails leaves work behind as well (a relay probe, a slow
    // close of the endpoint that never came online), in `closes`: waited for
    // like the close of a server that ran, before this runtime goes.
    let closes = PendingCloses::new();
    let mut bind = tokio::spawn(prepared.bind(closes.clone()));
    let running = tokio::select! {
        bound = &mut bind => match bound.map_err(anyhow::Error::from) {
            Ok(Ok(running)) => running,
            Ok(Err(e)) | Err(e) => {
                // The reason shows at once, with the server as stopping for
                // as long as the wait takes.
                let reason = format!("{e:#}");
                log::error!("{reason}");
                slot.update(|s| {
                    s.phase = ServerPhase::Stopping;
                    s.last_error = Some(reason.clone());
                });
                closed(closes.finished()).await;
                return slot.failed(reason);
            }
        },
        cmd = rx.recv() => {
            if matches!(cmd, Some(ServerCmd::Stop | ServerCmd::Remove)) {
                log::info!("Stopping the server");
            }
            slot.update(|s| s.phase = ServerPhase::Stopping);
            match bind.await {
                Ok(Ok(running)) => closed(running.close()).await,
                _ => closed(closes.finished()).await,
            }
            return finish(&slot, cmd, Ok(()));
        }
    };
    log::info!(
        "Server running — clients connect to {}",
        running.endpoint().id()
    );
    slot.update(|s| {
        s.phase = ServerPhase::Running;
        s.running_since = Some(Instant::now());
    });

    let serve = running.serve();
    tokio::pin!(serve);
    let mut poll = tokio::time::interval(CLIENTS_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (cmd, result) = loop {
        tokio::select! {
            res = &mut serve => break (None, res),
            cmd = rx.recv() => {
                if matches!(cmd, Some(ServerCmd::Stop | ServerCmd::Remove)) {
                    log::info!("Stopping the server");
                }
                break (cmd, Ok(()));
            }
            _ = poll.tick() => {
                let clients = running.connected_client_keys();
                slot.update(|s| s.connected_clients = clients);
            }
        }
    };
    slot.update(|s| {
        s.phase = ServerPhase::Stopping;
        s.running_since = None;
        s.connected_clients.clear();
    });
    closed(running.close()).await;
    finish(&slot, cmd, result);
}

/// Wait for `close` before this session's runtime is dropped (an ungraceful
/// drop is fatal under panic=abort): the close of a server that ran, which is
/// its endpoint and the endpoints of a startup relay probe that close stopped
/// (see [`server::RunningServer::close`]), or what a bind that failed left
/// running.
///
/// Waited for to the end, however long it takes. Those closes run as tasks on
/// this runtime, which a wait given up on would not stop: returning would
/// report the server stopped, release its identity's lock and drop the runtime
/// with them unfinished. A close that is slow is logged once and waited for
/// all the same; the server shows as stopping meanwhile.
async fn closed(close: impl Future<Output = ()>) {
    tokio::pin!(close);
    if tokio::time::timeout(SLOW_CLOSE, &mut close).await.is_err() {
        log::warn!("The server is slow to close; still waiting for it");
        close.await;
    }
}

/// The session's final snapshot write, once the endpoint is closed: reset
/// after a [`ServerCmd::Remove`], else Stopped or Failed.
fn finish(slot: &ServerSlot, cmd: Option<ServerCmd>, result: anyhow::Result<()>) {
    match (cmd, result) {
        (Some(ServerCmd::Remove), _) => slot.update(|s| *s = ServerSnapshot::default()),
        (_, Ok(())) => slot.update(|s| s.phase = ServerPhase::Stopped),
        (_, Err(e)) => slot.fail(format!("{e:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthorizedClient;

    fn config() -> ServerConfig {
        let secret = flextunnel_core::iroh::SecretKey::generate();
        let client = flextunnel_core::auth::ClientKey::generate().unwrap();
        let auth_key = flextunnel_core::flexaccess_keys::PrivateKey::generate().unwrap();
        ServerConfig {
            endpoint_id: secret.public().to_string(),
            secret: base64_secret(&secret),
            fingerprint: auth_key.public_key().fingerprint().to_string(),
            auth_secret: auth_key.to_token(),
            authorized_clients: vec![AuthorizedClient {
                name: "laptop".into(),
                public_key_id: flextunnel_core::auth::public_key_id(&client.public_key()),
            }],
            allow_implicit_loopback: true,
            routed_domains: vec!["*".into()],
            routed_cidrs: Vec::new(),
            relay_urls: Vec::new(),
            relay_auth_token: None,
            relay_quic_addr_discovery: true,
            direct_paths: Default::default(),
            enabled: true,
        }
    }

    fn base64_secret(secret: &flextunnel_core::iroh::SecretKey) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(secret.to_bytes())
    }

    #[test]
    fn options_carry_the_server_settings() {
        let server = config();
        let opts = options(&server).unwrap();
        assert_eq!(opts.secret_key.public().to_string(), server.endpoint_id);
        assert_eq!(opts.auth_key.fingerprint().to_string(), server.fingerprint);
        let flextunnel_core::auth::AuthorizedClients::List(clients) = &opts.authorized_clients
        else {
            panic!("a desktop server admits its list of authorized clients");
        };
        let entries: Vec<String> = clients.iter().map(|client| client.to_string()).collect();
        assert_eq!(
            entries,
            [format!(
                "{} laptop",
                server.authorized_clients[0].public_key_id
            )]
        );
        assert_eq!(opts.routed_domains, server.routed_domains);
        // On is the core's default, so only off is passed on as a setting.
        assert_eq!(opts.relay_quic_addr_discovery, None);
        let mut discovery_off = server;
        discovery_off.relay_urls = vec!["https://relay.example".into()];
        discovery_off.relay_quic_addr_discovery = false;
        let opts = options(&discovery_off).unwrap();
        assert_eq!(opts.relay_quic_addr_discovery, Some(false));
        // The direct paths kept off are the server's own, and a network that
        // does not parse (a hand-edited file) stops the start.
        assert_eq!(opts.direct_paths, Default::default());
        let mut vpn_allowed = discovery_off;
        vpn_allowed.direct_paths.exclude_vpn_paths = false;
        vpn_allowed.direct_paths.exclude_direct_paths = vec!["10.147.0.0/16".into()];
        let opts = options(&vpn_allowed).unwrap();
        assert!(!opts.direct_paths.excludes_vpn());
        assert_eq!(opts.direct_paths.excluded_networks().len(), 1);
        vpn_allowed.direct_paths.exclude_direct_paths = vec!["zt0".into()];
        assert!(options(&vpn_allowed).is_err());
    }

    #[test]
    fn options_reject_a_bad_secret_or_key_document() {
        let mut bad_secret = config();
        bad_secret.secret = "not base64!".into();
        assert!(options(&bad_secret).is_err());

        let mut bad_auth_key = config();
        bad_auth_key.auth_secret = String::new();
        assert!(options(&bad_auth_key).is_err());

        let mut bad_client = config();
        bad_client.authorized_clients[0].public_key_id = "mldsa87-id:nope".into();
        assert!(options(&bad_client).is_err());
    }
}
