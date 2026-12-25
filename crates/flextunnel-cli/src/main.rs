//! flextunnel
//!
//! A SOCKS5/HTTP-proxy- and port-forward-over-QUIC split tunnel via iroh P2P
//! connections. The client names any number of servers as destinations in its
//! config and runs optional local SOCKS5/HTTP proxy listeners and port
//! forwards (also declared there; `flextunnel client control` shows their
//! state); a routed target is tunneled as a reliable QUIC bi-stream to its
//! destination's server — connected on first use, closed when idle — which
//! resolves DNS and connects from its own network. Uses a fixed ALPN for
//! protocol selection, ML-DSA-87 keypairs for authentication in both
//! directions (the server proves the key its clients pin, each client a key
//! the server authorizes), and TLS 1.3/QUIC with an ML-KEM-1024 key exchange
//! for encryption. Neither side needs admin/root (no TUN device).

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

mod client_session;
mod clients_db;
mod ipc;
mod local_socket;
mod lock;
mod nc;
#[cfg(windows)]
mod pipe_security;
mod prompt;
mod server_clients;
mod server_control;
mod status;
mod tui;

use flextunnel_core::app;
use flextunnel_core::iroh::{EndpointId, SecretKey};
use flextunnel_core::secret::secret_to_endpoint_id;
use flextunnel_core::transport::endpoint::{DirectPaths, PendingCloses};
use flextunnel_core::{auth, config, secret, server};

#[derive(Parser)]
#[command(name = "flextunnel")]
#[command(version = flextunnel_core::proxy::signaling::VERSION_WITH_PROTOCOL)]
#[command(about = "SOCKS5/HTTP proxy and port forwards over QUIC — split tunnel via iroh P2P")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the proxy server.
    #[command(arg_required_else_help = true)]
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },
    /// Start or control the proxy client.
    #[command(arg_required_else_help = true)]
    Client {
        #[command(subcommand)]
        action: ClientAction,
    },
    /// Generate a new iroh private key for persistent server identity.
    GenerateIrohKey {
        /// Path where to save the private key file. Defaults to stdout ("-").
        #[arg(short, long, default_value = "-")]
        output: PathBuf,
        /// Overwrite existing file if it exists.
        #[arg(long)]
        force: bool,
        /// Print machine-readable JSON to stdout (for automation).
        #[arg(long)]
        json: bool,
    },
    /// Show the public iroh id (EndpointId) derived from an iroh private key.
    #[command(arg_required_else_help = true)]
    ShowIrohId {
        /// Config file path (TOML). CLI flags override file values.
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
        /// Load config from ~/.config/flextunnel/server.toml.
        #[arg(long)]
        default_config: bool,
        /// Path to the private key file (overrides secret_file/secret in the config).
        #[arg(short, long)]
        secret_file: Option<PathBuf>,
        /// Print machine-readable JSON to stdout (for automation).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ServerAction {
    /// Start the proxy server (SOCKS5/HTTP proxy over QUIC). Needs at least one
    /// flag: `-c`/other options load a config (the default
    /// ~/.config/flextunnel/server.toml with --default-config), or `--quick`
    /// runs an ephemeral one-off server. Run with no arguments to print this help.
    #[command(arg_required_else_help = true)]
    Start {
        /// Config file path (TOML). CLI flags override file values.
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
        /// Load config from ~/.config/flextunnel/server.toml.
        #[arg(long)]
        default_config: bool,
        /// Secret key file for the server's persistent identity (its
        /// EndpointId, which clients dial).
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// File containing the server's authentication key (from
        /// `flexaccess-keys generate-server-key`). The server proves it to every
        /// client; clients pin its fingerprint, which is logged at startup.
        #[arg(long)]
        auth_key_file: Option<PathBuf>,
        /// The authorized-clients file (ssh authorized_keys style: one
        /// client's `mldsa87-id:...` public key ID per line, optionally
        /// followed by a comment naming the client). Not with
        /// --expiring-clients-db: a server uses one or the other.
        #[arg(long)]
        authorized_clients_file: Option<PathBuf>,
        /// Beta. The expiring-clients database, in place of the
        /// authorized-clients file: every client is admitted until its own
        /// date, at most 30 days ahead, and is disconnected when it passes.
        /// The server keeps them in this file, which it creates; `flextunnel
        /// server clients` asks the running server to add and list them, set
        /// their dates and remove them.
        #[arg(long, value_name = "FILE", conflicts_with = "authorized_clients_file")]
        expiring_clients_db: Option<PathBuf>,
        /// Custom relay server URL(s) for failover (repeatable).
        #[arg(long = "relay-url")]
        relay_urls: Vec<String>,
        /// Shared bearer token sent to every custom relay (custom relays only).
        #[arg(long)]
        relay_auth_token: Option<String>,
        /// Whether the custom relays serve QUIC address discovery, all of them
        /// or none (default: true; custom relays only). Pass false for relays
        /// behind a Cloudflare Tunnel or another HTTP-only front, which
        /// otherwise delay startup by up to 3 s.
        #[arg(long, value_name = "BOOL")]
        relay_quic_addr_discovery: Option<bool>,
        /// Keep the tunnel off direct paths through another VPN this machine
        /// is on (default: true): the paths of its tunnel interfaces
        /// (WireGuard, Tailscale, OpenVPN tun, IPsec), other than the one the
        /// default route goes through. Pass false to allow them, for clients that
        /// reach this server only through the VPN.
        #[arg(long, value_name = "BOOL")]
        exclude_vpn_paths: Option<bool>,
        /// Network (CIDR) or IP address whose direct paths the tunnel is kept
        /// off (repeatable). For a VPN the detection misses: one with an
        /// Ethernet-like interface, such as ZeroTier or OpenVPN in tap mode.
        #[arg(long = "exclude-direct-path", value_name = "CIDR")]
        exclude_direct_paths: Vec<String>,
        /// Ephemeral one-off server. Run `client start --quick` FIRST — it
        /// prints the public key ID of the client's key for this session;
        /// enter it at this server's prompt to make that client the only one
        /// admitted.
        /// Generates an in-memory identity and authentication key,
        /// full-tunnels all traffic, prints this server's EndpointId and key
        /// fingerprint to enter back at the client's prompts, and exits if
        /// the client doesn't connect within 5 minutes. Needs an interactive
        /// terminal. Nothing is persisted.
        #[arg(
            long,
            conflicts_with_all = ["config", "default_config", "secret_file",
                "auth_key_file", "authorized_clients_file", "expiring_clients_db"]
        )]
        quick: bool,
    },
    /// Beta. Manage the clients of a running server whose client
    /// authorizations expire (its `expiring_clients_db`): add and list them,
    /// set their dates and remove them, by asking that server, named with
    /// --server by the EndpointId it logs at startup. Run as the user the
    /// server runs as.
    #[command(arg_required_else_help = true)]
    Clients {
        #[command(subcommand)]
        action: server_clients::ClientsAction,
    },
}

#[derive(Subcommand)]
enum ClientAction {
    /// Start the proxy client (optional SOCKS5 + HTTP proxy listeners, plus the
    /// port forwards declared in the config). The servers it reaches are the
    /// config's `[[destinations]]`; each is connected on first use. Needs at
    /// least one flag: `-c`/other options load a config (the default
    /// ~/.config/flextunnel/client.toml when no -c is given), or `--quick`
    /// prompts for the connection details without persisting them. One client
    /// runs per user (`--quick` sessions aside). Run with no arguments to
    /// print this help.
    #[command(arg_required_else_help = true)]
    Start {
        /// Config file path (TOML). CLI flags override file values. Without
        /// this, ~/.config/flextunnel/client.toml is used if it exists.
        #[arg(short = 'c', long)]
        config: Option<PathBuf>,
        /// Loopback port for the optional SOCKS5 listener (binds 127.0.0.1
        /// only), e.g. 1080. Disabled unless set here or in the config.
        #[arg(long)]
        socks_port: Option<u16>,
        /// Loopback port for the optional HTTP proxy listener (CONNECT +
        /// plain-HTTP forwarding; binds 127.0.0.1 only), e.g. 8081. Disabled
        /// unless set.
        #[arg(long)]
        http_port: Option<u16>,
        /// Inline client secret key (`mldsa87-sec:...`) used to authenticate
        /// to every destination that does not name its own key file.
        #[arg(long, conflicts_with = "auth_key_file")]
        auth_key: Option<String>,
        /// File containing the client secret key (from `flexaccess-keys
        /// generate-client-key`), for every destination that does not name its
        /// own.
        #[arg(long)]
        auth_key_file: Option<PathBuf>,
        /// Custom relay server URL(s) (repeatable; two or more for failover),
        /// for every destination that does not name its own.
        #[arg(long = "relay-url")]
        relay_urls: Vec<String>,
        /// Shared bearer token sent to every custom relay (custom relays only).
        #[arg(long)]
        relay_auth_token: Option<String>,
        /// Whether the --relay-url relays serve QUIC address discovery, all of
        /// them or none (default: true; needs --relay-url or the config's
        /// top-level relay_urls). Pass false for relays behind a Cloudflare
        /// Tunnel or another HTTP-only front, which otherwise delay startup by
        /// up to 3 s. A destination that names its own relays has its own
        /// setting in the config.
        #[arg(long, value_name = "BOOL")]
        relay_quic_addr_discovery: Option<bool>,
        /// Keep the tunnel off direct paths through another VPN this machine
        /// is on (default: true): the paths of its tunnel interfaces
        /// (WireGuard, Tailscale, OpenVPN tun, IPsec), other than the one the
        /// default route goes through. Pass false to allow them, for a server
        /// this client reaches only through the VPN.
        #[arg(long, value_name = "BOOL")]
        exclude_vpn_paths: Option<bool>,
        /// Network (CIDR) or IP address whose direct paths the tunnel is kept
        /// off (repeatable). For a VPN the detection misses: one with an
        /// Ethernet-like interface, such as ZeroTier or OpenVPN in tap mode.
        #[arg(long = "exclude-direct-path", value_name = "CIDR")]
        exclude_direct_paths: Vec<String>,
        /// Seconds a destination's connection is kept with nothing using it
        /// (default 300; 0 never closes an idle connection).
        #[arg(long, value_name = "SECS", conflicts_with = "quick")]
        idle_timeout: Option<u64>,
        /// Ignore any saved config, print the public key ID of a client key
        /// made for this session (enter it on the quick server, which admits
        /// that key alone), and prompt for the server's EndpointId and key
        /// fingerprint (pairs with `server start --quick`). Nothing is
        /// persisted. Quick sessions have no instance limit: any number run at
        /// once, alongside the user's one `client start` and each other.
        #[arg(long, conflicts_with_all = ["config", "auth_key", "auth_key_file"])]
        quick: bool,
    },
    /// Attach the read-only control panel to a running client: live status of
    /// its destinations and of its config-declared port forwards (in this
    /// terminal). A user runs one client at a time, so there is nothing to
    /// pick.
    Control,
    /// Print the status of a running client: its listeners, its destinations
    /// with their state and, for a connected one, the connection's paths
    /// (direct or relay, and which is in use) and its custom relays' health,
    /// and its port forwards. Asking never makes a destination connect. When
    /// the client is not running, this says so and exits 0.
    Status {
        /// Print the status as JSON: `"state": "running"` with the client's
        /// snapshot and a `connections` object of each connected
        /// destination's paths, or `"state": "not_running"`.
        #[arg(long)]
        json: bool,
    },
    /// Relay stdin/stdout through the running client to HOST:PORT behind one
    /// of its destinations, for SSH's `ProxyCommand`:
    /// `ProxyCommand flextunnel client nc %h %p`. HOST is routed like a port
    /// forward: a destination's own name reaches that server's loopback, and
    /// the destination connects if it is not connected.
    #[command(arg_required_else_help = true)]
    Nc {
        /// Target host: a destination's <name>.localhost.flextunnel.internal,
        /// or one a destination routes.
        host: String,
        /// Target port.
        port: u16,
    },
}

fn log_version() {
    app::log_version(env!("CARGO_PKG_NAME"));
}

/// Whether the command runs with the stderr logger. Not for `client start
/// --quick`, whose in-process TUI must own the terminal without a logger
/// writing over it, nor `client nc`, which runs under ssh and only reports
/// its own errors, nor `client status`, whose output is all it prints.
fn wants_logger(command: &Command) -> bool {
    !matches!(
        command,
        Command::Client {
            action: ClientAction::Start { quick: true, .. }
                | ClientAction::Nc { .. }
                | ClientAction::Status { .. }
        }
    )
}

fn main() -> Result<()> {
    let args = Args::parse();
    // `log::*` calls are silent no-ops when the logger is not set.
    if wants_logger(&args.command) {
        app::init_logger(app::DEFAULT_LOG_FILTER);
    }

    match args.command {
        // The control panel drives the terminal with its own blocking event
        // loop (and a small runtime for the IPC calls), so it never enters the
        // shared multi-thread runtime below.
        Command::Client {
            action: ClientAction::Control,
        } => tui::run(),
        // Runs its own small runtime, like `client control`.
        Command::Client {
            action: ClientAction::Status { json },
        } => status::run(json),
        // Runs its own small runtime, like `client control`.
        Command::Client {
            action: ClientAction::Nc { host, port },
        } => nc::run(host, port),
        // Runs its own small runtime, like `client control`.
        Command::Server {
            action: ServerAction::Clients { action },
        } => server_clients::run(action),
        Command::GenerateIrohKey {
            output,
            force,
            json,
        } => secret::generate_iroh_key(output, force, json),
        Command::ShowIrohId {
            config,
            default_config,
            secret_file,
            json,
        } => {
            // Resolve the secret the same way the server does: an explicit
            // --secret-file wins, otherwise fall back to secret_file/secret in
            // the config file. Reuses `resolve_server` for the merge + tilde
            // expansion; no async runtime needed for this path.
            let cli = config::ServerConfig {
                secret_file,
                ..Default::default()
            };
            let file = config::load_server_config(config.as_deref(), default_config)?;
            let r = config::resolve_server(cli, file)?;
            secret::show_iroh_id(r.secret_file.as_deref(), json)
        }
        command => app::build_runtime()?.block_on(run_async(command)),
    }
}

async fn run_async(command: Command) -> Result<()> {
    // Long-running proxy processes hold a socket per connection; lift the soft
    // fd limit (per-process, best-effort) so macOS's default 256 doesn't choke
    // a busy client/server.
    app::raise_fd_limit();
    match command {
        Command::Server {
            action:
                ServerAction::Start {
                    config: config_path,
                    default_config,
                    secret_file,
                    auth_key_file,
                    authorized_clients_file,
                    expiring_clients_db,
                    relay_urls,
                    relay_auth_token,
                    relay_quic_addr_discovery,
                    exclude_vpn_paths,
                    exclude_direct_paths,
                    quick,
                },
        } => {
            log_version();
            if quick {
                // Ephemeral one-off server: prompt for the public key ID of
                // the client's session key and admit that client alone,
                // then mint an in-memory identity and authentication key,
                // full-tunnel everything, print the bootstrap, and exit if no
                // client connects within QUICK_IDLE_TIMEOUT. `--quick` conflicts with
                // the config/key flags (clap-enforced), so the ephemeral
                // values are the whole configuration. The prompt needs a TTY,
                // so a piped `--quick` fails fast.
                if !std::io::stdin().is_terminal() {
                    anyhow::bail!("`server start --quick` needs an interactive terminal.");
                }
                println!(
                    "Quick mode — ephemeral server, full tunnel (all traffic routed). Nothing saved."
                );
                println!(
                    "Start the client first if you haven't: `flextunnel client start --quick` \
                     prints the public key ID to enter below."
                );
                let client = tokio::task::spawn_blocking(|| {
                    prompt::prompt_authorized_client(
                        "Client's public key ID (shown by `flextunnel client start --quick`)",
                    )
                })
                .await??;
                let (cli, secret) = quick_server_config(config::ServerConfig {
                    relay_urls: (!relay_urls.is_empty()).then_some(relay_urls),
                    relay_auth_token,
                    relay_quic_addr_discovery,
                    exclude_vpn_paths,
                    exclude_direct_paths: (!exclude_direct_paths.is_empty())
                        .then_some(exclude_direct_paths),
                    ..Default::default()
                });
                let auth_key = auth::generate_server_key()?;
                print_quick_server_bootstrap(
                    &secret_to_endpoint_id(&secret),
                    &auth_key.fingerprint(),
                );
                return run_server(
                    config::resolve_server(cli, None)?,
                    Some(QuickServer {
                        client,
                        secret,
                        auth_key,
                    }),
                )
                .await;
            }
            let cli = config::ServerConfig {
                secret_file,
                auth_key_file,
                authorized_clients_file,
                expiring_clients_db,
                relay_urls: (!relay_urls.is_empty()).then_some(relay_urls),
                relay_auth_token,
                relay_quic_addr_discovery,
                exclude_vpn_paths,
                exclude_direct_paths: (!exclude_direct_paths.is_empty())
                    .then_some(exclude_direct_paths),
                host_aliases: None,            // config-file only; no CLI flag
                allow_implicit_loopback: None, // config-file only; no CLI flag
                routed_domains: None,          // config-file only; no CLI flag
                routed_cidrs: None,            // config-file only; no CLI flag
            };
            let file = config::load_server_config(config_path.as_deref(), default_config)?;
            run_server(config::resolve_server(cli, file)?, None).await
        }
        Command::Client {
            action:
                ClientAction::Start {
                    config: config_path,
                    socks_port,
                    http_port,
                    auth_key,
                    auth_key_file,
                    relay_urls,
                    relay_auth_token,
                    relay_quic_addr_discovery,
                    exclude_vpn_paths,
                    exclude_direct_paths,
                    idle_timeout,
                    quick,
                },
        } => {
            log_version();
            // `--quick` is a self-contained ephemeral session: it ignores any
            // saved config, mints a client key for the session (its public
            // key ID is printed here for the user to enter on the quick
            // server, which admits that key alone), prompts for the remaining
            // connection details, and then runs a live control panel in this terminal
            // (pairs with `server start --quick`). Both the prompt and the
            // panel need a TTY, so a piped `--quick` fails fast instead of
            // hanging. Nothing is persisted and no control socket is exposed.
            // A bare `client start` never reaches here — clap prints help
            // (arg_required_else_help).
            if quick {
                if !std::io::stdin().is_terminal() {
                    anyhow::bail!("`client start --quick` needs an interactive terminal.");
                }
                let client_key = auth::ClientKey::generate()?;
                println!("Quick mode. Enter connection details (nothing will be saved):");
                println!(
                    "  Your public key ID: {}",
                    auth::public_key_id(&client_key.public_key())
                );
                println!(
                    "Enter it at the `flextunnel server start --quick` prompt — the server \
                     admits the key it names, made for this session, and no other."
                );
                let details = tokio::task::spawn_blocking(move || {
                    prompt::quick_client(socks_port, http_port)
                })
                .await??;
                return client_session::run_quick(
                    client_session::QuickSession {
                        server_id: details.server_id,
                        server_fingerprint: details.server_fingerprint,
                        socks_port: details.socks_port,
                        http_port: details.http_port,
                        relay_urls,
                        relay_auth_token,
                        relay_quic_addr_discovery,
                        exclude_vpn_paths,
                        exclude_direct_paths,
                    },
                    client_key,
                )
                .await;
            }
            let cli = config::ClientConfig {
                socks_port,
                http_port,
                auth_key,
                auth_key_file,
                relay_urls: (!relay_urls.is_empty()).then_some(relay_urls),
                relay_auth_token,
                relay_quic_addr_discovery,
                exclude_vpn_paths,
                exclude_direct_paths: (!exclude_direct_paths.is_empty())
                    .then_some(exclude_direct_paths),
                idle_timeout_secs: idle_timeout,
                destinations: None, // config-file only; no CLI flag
                forwards: None,     // config-file only; no CLI flag
            };
            let file = config::load_client_config(config_path.as_deref())?;
            client_session::run(config::resolve_client(cli, file)).await
        }
        _ => unreachable!("synchronous commands handled in main()"),
    }
}

/// How long a `server start --quick` server waits for its first client before
/// exiting on its own. A one-shot grace window: once a client connects the timer
/// is cancelled for the rest of the process's life.
const QUICK_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Quick-mode (`server start --quick`) parameters for [`run_server`]: `Some`
/// arms the idle-exit grace timer, skips the single-instance lock and the
/// key files, and admits the one client whose public key ID was entered.
struct QuickServer {
    /// The single client admitted: the authorized-clients entry (public key
    /// ID, optionally a name) entered at the prompt.
    client: auth::AuthorizedClient,
    /// The server's ephemeral in-memory identity. Carried here — never through
    /// the config, which quick mode does not use for keys.
    secret: SecretKey,
    /// The server's ephemeral in-memory authentication key, whose fingerprint
    /// the client is given to pin.
    auth_key: auth::ServerKey,
}

/// How long to wait for a graceful `endpoint.close()` during shutdown before
/// forcing exit. iroh's close normally completes promptly, but a lingering
/// relay/connection teardown must never leave the process unkillable.
const SHUTDOWN_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Build the ephemeral `ServerConfig` for `server start --quick`: a full-tunnel
/// routed set (`routed_domains = ["*"]`, `routed_cidrs = ["0.0.0.0/0", "::/0"]`)
/// plus a freshly generated in-memory identity, returned *alongside* the config —
/// quick mode never goes through config files, so no key rides in the config.
/// No authorized-clients file — the one client key whose public key ID
/// was entered is the sole credential. Nothing is written to disk. The transport flags stay compatible with
/// `--quick` and arrive in `flags`, which is kept as given: any relays, with
/// their token and QUIC address discovery setting, and the direct paths to
/// keep off.
fn quick_server_config(flags: config::ServerConfig) -> (config::ServerConfig, SecretKey) {
    let secret = SecretKey::generate();
    let cli = config::ServerConfig {
        routed_domains: Some(vec!["*".to_string()]),
        routed_cidrs: Some(vec!["0.0.0.0/0".to_string(), "::/0".to_string()]),
        ..flags
    };
    (cli, secret)
}

/// Print the bootstrap lines for a quick-mode server: the EndpointId and the
/// key fingerprint to enter at the client's prompts. The client is already
/// running at this point — it was started first to show the fingerprint just
/// entered here — and is sitting at its "Server EndpointId" prompt.
fn print_quick_server_bootstrap(endpoint_id: &EndpointId, fingerprint: &auth::Fingerprint) {
    println!("  Server EndpointId: {endpoint_id}");
    println!("  Server key fingerprint: {fingerprint}");
    println!(
        "Enter them at the client's \"Server EndpointId\" and \"Server key fingerprint\" \
         prompts to connect."
    );
    println!("Waiting for the client — will exit in 5 minutes if it does not connect.");
}

async fn run_server(r: config::ResolvedServer, quick: Option<QuickServer>) -> Result<()> {
    // A quick server's identity is the ephemeral in-memory key it carries;
    // a regular server's comes from its key file.
    let secret_key = match &quick {
        Some(q) => q.secret.clone(),
        None => secret::resolve_secret_key(r.secret_file.as_deref())?,
    };
    // Enforce one server per identity before doing any other work (held for
    // the process lifetime; released automatically on exit or crash) — except
    // a quick server, whose identity is fresh and in-memory, so it can never
    // be running twice.
    let _lock = match &quick {
        Some(_) => None,
        None => Some(server::acquire_server_lock(&secret_key.public())?),
    };

    // Likewise its authentication key, and the clients it admits: a quick
    // server has no key files, only the key it made and the one client whose
    // public key ID was entered. A regular server's clients are those of its
    // expiring-clients database or of its authorized-clients file, never of
    // both (`config::resolve_server` refuses the two together).
    let (auth_key, (authorized_clients, _clients_control)) = match &quick {
        Some(q) => (
            q.auth_key.clone(),
            (auth::AuthorizedClients::One(q.client.clone()), None),
        ),
        None => (
            resolve_server_auth_key(r.auth_key_file.as_deref())?,
            clients_of(
                r.expiring_clients_db.as_deref(),
                r.authorized_clients_file.as_deref(),
                &secret_key.public(),
            )?,
        ),
    };
    // Quick mode arms an idle-exit timer; the server fires this on the first
    // client to cancel it. `None` for a normal server (the timer never runs).
    let first_client = quick.as_ref().map(|_| Arc::new(Notify::new()));
    let prepared = server::prepare(server::ServerOptions {
        secret_key,
        auth_key,
        authorized_clients,
        first_client: first_client.clone(),
        relay_urls: r.relay_urls,
        relay_auth_token: r.relay_auth_token,
        relay_quic_addr_discovery: r.relay_quic_addr_discovery,
        direct_paths: DirectPaths::from_settings(r.exclude_vpn_paths, &r.exclude_direct_paths)
            .context("Invalid exclude_direct_paths")?,
        host_aliases: r.host_aliases,
        allow_implicit_loopback: r.allow_implicit_loopback,
        routed_domains: r.routed_domains,
        routed_cidrs: r.routed_cidrs,
        blocklist_file: r.blocklist_file,
    })?;
    let fingerprint = prepared.fingerprint();
    let closes = PendingCloses::new();
    let running = match prepared.bind(closes.clone()).await {
        Ok(running) => running,
        Err(e) => return Err(closed_or_exit_failed(closes.finished(), e).await),
    };

    match &quick {
        Some(_) => log::info!(
            "Quick mode: enter this server's EndpointId ({}) and key fingerprint \
             ({fingerprint}) at the waiting client's prompts",
            running.endpoint().id()
        ),
        // A snippet that can be pasted into a client config as it stands.
        None => log::info!(
            "Clients reach this server with a destination in their config:\n\
             [[destinations]]\n\
             name = \"<a name for this machine: one DNS label, e.g. machine1>\"\n\
             server_node_id = \"{}\"\n\
             server_fingerprint = \"{fingerprint}\"",
            running.endpoint().id()
        ),
    }

    // Quick-mode grace window: fire after `QUICK_IDLE_TIMEOUT` unless a client
    // connects first (which resolves `notified()` and parks this future
    // forever). `first_client` is `Some` exactly in quick mode; a normal server
    // parks here immediately, so the arm never fires. `notify_one` stores a
    // permit, so a client that connects before this future is first polled is
    // not missed.
    let grace = async {
        match &first_client {
            Some(notify) => {
                tokio::select! {
                    _ = notify.notified() => std::future::pending::<()>().await,
                    _ = tokio::time::sleep(QUICK_IDLE_TIMEOUT) => {}
                }
            }
            None => std::future::pending::<()>().await,
        }
    };

    // Serve until the server ends, a shutdown signal arrives, or the
    // quick-mode grace expires.
    let res = tokio::select! {
        res = running.serve() => res,
        sig = app::shutdown_signal() => sig.map(|()| {
            log::info!("Received shutdown signal, stopping server");
        }),
        _ = grace => {
            log::warn!("Quick mode: no client connected within 5 minutes — exiting");
            Ok(())
        }
    };

    close_or_exit(running.close()).await;
    res
}

/// The clients a regular server admits, and with them, for a server whose
/// client authorizations expire, the control channel its clients are managed
/// over (served for as long as the guard is held). Only that server has one:
/// a server with an authorized-clients file, or with no client, serves
/// nothing beside its endpoint.
fn clients_of(
    expiring_clients_db: Option<&Path>,
    authorized_clients_file: Option<&Path>,
    own_id: &EndpointId,
) -> Result<(auth::AuthorizedClients, Option<local_socket::ListenerGuard>)> {
    Ok(match (expiring_clients_db, authorized_clients_file) {
        (Some(path), _) => {
            let (clients, control) = expiring_clients(path, own_id)?;
            (clients, Some(control))
        }
        (None, Some(path)) => (
            auth::AuthorizedClients::List(
                auth::load_authorized_clients(path)
                    .context("Failed to load the authorized-clients file")?,
            ),
            None,
        ),
        (None, None) => (auth::AuthorizedClients::List(Default::default()), None),
    })
}

/// The clients of the server `own_id`, whose client authorizations expire:
/// its database, opened here and by nothing else, to be read at every check
/// from here on, with a word on how its clients stand now; and the control
/// channel that `flextunnel server clients` changes them over.
fn expiring_clients(
    path: &Path,
    own_id: &EndpointId,
) -> Result<(auth::AuthorizedClients, local_socket::ListenerGuard)> {
    let db = Arc::new(clients_db::ClientsDb::open(path)?);
    let (clients, expired) = db.counts(std::time::SystemTime::now())?;
    let control = server_control::spawn(own_id, db.clone())?;
    log::info!(
        "Expiring clients (beta, {}): {} authorized, {expired} expired. Manage them while the server \
         runs with: flextunnel server clients list --server {own_id}",
        path.display(),
        clients - expired
    );
    if clients == expired {
        log::warn!(
            "No client is authorized right now: every client is refused until one is added \
             (flextunnel server clients add <PUBLIC_KEY_ID> --for 30d --server {own_id}) or given \
             a date ahead (flextunnel server clients set-expiry)."
        );
    }
    Ok((auth::AuthorizedClients::expiring(db), control))
}

/// Load a regular server's authentication key from its key file — the only
/// source (there is no inline variant; quick mode's ephemeral key never goes
/// through here).
fn resolve_server_auth_key(auth_key_file: Option<&Path>) -> Result<auth::ServerKey> {
    match auth_key_file {
        Some(path) => auth::load_server_key_from_file(path).with_context(|| {
            format!(
                "Failed to load the server's authentication key file {}\n\
                 Generate one with: flexaccess-keys generate-server-key --output {}",
                path.display(),
                path.display()
            )
        }),
        None => anyhow::bail!(
            "No server authentication key configured.\n\
             Generate one with: flexaccess-keys generate-server-key -o <FILE>\n\
             Then pass --auth-key-file <FILE> or set auth_key_file in the config. Clients pin \
             its fingerprint (server_fingerprint), which the server logs at startup."
        ),
    }
}

/// Run `close` — a graceful close of one or more iroh endpoints — to
/// completion before they are dropped: skipping the close makes iroh tear down
/// its relay tasks via an ungraceful abort, which panics (`JoinSet::join_all`
/// on a cancelled task), fatal under panic=abort. But never let a slow teardown
/// make the process unkillable: once we are already shutting down, a second
/// shutdown signal (e.g. another Ctrl-C) or `SHUTDOWN_CLOSE_TIMEOUT` forces an
/// immediate clean exit. `std::process::exit` skips destructors, so it avoids
/// the very ungraceful-drop panic the graceful close exists to prevent. Shared
/// by the server ([`run_server`], its one endpoint) and the client
/// (`client_session`, the endpoints of the destinations in use).
pub(crate) async fn close_or_exit(close: impl Future<Output = ()>) {
    tokio::select! {
        _ = close => {}
        _ = app::shutdown_signal() => {
            log::warn!("Second shutdown signal — exiting now");
            std::process::exit(0);
        }
        _ = tokio::time::sleep(SHUTDOWN_CLOSE_TIMEOUT) => {
            log::warn!("Endpoint close is taking too long — exiting now");
            std::process::exit(0);
        }
    }
}

/// [`close_or_exit`] for a start that failed with `error`, over what it left
/// running (a relay probe, the close of an endpoint that never came online):
/// returns the error once that is over. Past `SHUTDOWN_CLOSE_TIMEOUT` it
/// reports the error and exits with a failure status itself, as returning it
/// would have done, but without dropping the runtime under that work.
async fn closed_or_exit_failed(
    close: impl Future<Output = ()>,
    error: anyhow::Error,
) -> anyhow::Error {
    if tokio::time::timeout(SHUTDOWN_CLOSE_TIMEOUT, close)
        .await
        .is_err()
    {
        log::warn!("Endpoint close is taking too long — exiting now");
        eprintln!("Error: {error:?}");
        std::process::exit(1);
    }
    error
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn client_requires_an_action() {
        let Err(error) = Args::try_parse_from(["flextunnel", "client"]) else {
            panic!("client without an action must be rejected");
        };
        assert_eq!(
            error.kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn client_start_accepts_startup_flags() {
        let args = Args::try_parse_from([
            "flextunnel",
            "client",
            "start",
            "--socks-port",
            "1080",
            "--idle-timeout",
            "0",
            "--auth-key",
            "mldsa87-sec:XXXX",
        ])
        .unwrap_or_else(|error| panic!("client start should parse: {error}"));

        assert!(matches!(
            args.command,
            Command::Client {
                action: ClientAction::Start { .. }
            }
        ));
    }

    #[test]
    fn bare_start_subcommands_show_help() {
        // `client start` / `server start` with no flags print help rather than
        // starting (arg_required_else_help): there is nothing to run with.
        for args in [
            ["flextunnel", "client", "start"],
            ["flextunnel", "server", "start"],
        ] {
            let Err(error) = Args::try_parse_from(args) else {
                panic!("bare {args:?} must display help, not parse");
            };
            assert_eq!(
                error.kind(),
                ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand,
                "{args:?}"
            );
        }
    }

    #[test]
    fn start_subcommands_parse_with_one_flag() {
        // A single flag satisfies arg_required_else_help and reaches dispatch.
        Args::try_parse_from(["flextunnel", "client", "start", "--socks-port", "1080"])
            .unwrap_or_else(|error| panic!("client start with a flag should parse: {error}"));
        Args::try_parse_from(["flextunnel", "server", "start", "--default-config"])
            .unwrap_or_else(|error| panic!("server start with a flag should parse: {error}"));
    }

    #[test]
    fn client_rejects_removed_default_config_flag() {
        for action in ["start", "control"] {
            let Err(error) =
                Args::try_parse_from(["flextunnel", "client", action, "--default-config"])
            else {
                panic!("--default-config must be rejected for client {action}");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn client_start_takes_no_server_or_reconnect_flags() {
        // Destinations are config-file only, and there is no session-wide
        // reconnect policy to switch off or cap.
        for flag in [
            vec!["--server-node-id", "server-id"],
            vec!["-n", "server-id"],
            vec!["--auto-reconnect"],
            vec!["--no-auto-reconnect"],
            vec!["--max-reconnect-attempts", "3"],
        ] {
            let mut args = vec!["flextunnel", "client", "start", "--socks-port", "1080"];
            args.extend(&flag);
            let Err(error) = Args::try_parse_from(&args) else {
                panic!("{flag:?} must be rejected for client start");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{flag:?}");
        }
    }

    #[test]
    fn attaching_commands_take_no_client_selector() {
        let args = Args::try_parse_from(["flextunnel", "client", "control"]).unwrap();
        assert!(matches!(
            args.command,
            Command::Client {
                action: ClientAction::Control
            }
        ));
        let args = Args::try_parse_from(["flextunnel", "client", "status", "--json"]).unwrap();
        assert!(matches!(
            args.command,
            Command::Client {
                action: ClientAction::Status { json: true }
            }
        ));
        let args = Args::try_parse_from([
            "flextunnel",
            "client",
            "nc",
            "machine1.localhost.flextunnel.internal",
            "22",
        ])
        .unwrap();
        assert!(matches!(
            args.command,
            Command::Client {
                action: ClientAction::Nc { host, port: 22 }
            } if host == "machine1.localhost.flextunnel.internal"
        ));
        for args in [
            &["flextunnel", "client", "control", "-n", "work"][..],
            &["flextunnel", "client", "status", "-c", "work.toml"],
            &["flextunnel", "client", "nc", "-c", "work.toml", "h", "22"],
        ] {
            let Err(error) = Args::try_parse_from(args) else {
                panic!("{args:?} must be rejected");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument, "{args:?}");
        }
    }

    /// `--relay-quic-addr-discovery` takes its value, on both roles and
    /// alongside `--quick`, and is unset when not passed.
    #[test]
    fn start_parses_relay_quic_addr_discovery() {
        let parse = |role: &str, rest: &[&str]| {
            let args = [
                "flextunnel",
                role,
                "start",
                "--relay-url",
                "https://r.example",
            ]
            .into_iter()
            .chain(rest.iter().copied());
            match Args::try_parse_from(args)
                .unwrap_or_else(|error| panic!("{role} start {rest:?} should parse: {error}"))
                .command
            {
                Command::Server {
                    action:
                        ServerAction::Start {
                            relay_quic_addr_discovery,
                            ..
                        },
                }
                | Command::Client {
                    action:
                        ClientAction::Start {
                            relay_quic_addr_discovery,
                            ..
                        },
                } => relay_quic_addr_discovery,
                _ => panic!("not a start command"),
            }
        };
        for role in ["server", "client"] {
            assert_eq!(parse(role, &[]), None);
            assert_eq!(
                parse(role, &["--relay-quic-addr-discovery", "false"]),
                Some(false)
            );
            assert_eq!(
                parse(role, &["--quick", "--relay-quic-addr-discovery", "true"]),
                Some(true)
            );
        }
    }

    /// `--exclude-vpn-paths` and the repeatable `--exclude-direct-path` take
    /// their values, on both roles and alongside `--quick`, and are unset when
    /// not passed.
    #[test]
    fn start_parses_the_direct_path_exclusions() {
        let parse = |role: &str, rest: &[&str]| {
            // A flag of some kind: a bare `start` prints the help.
            let args = [
                "flextunnel",
                role,
                "start",
                "--relay-url",
                "https://r.example",
            ]
            .into_iter()
            .chain(rest.iter().copied());
            match Args::try_parse_from(args)
                .unwrap_or_else(|error| panic!("{role} start {rest:?} should parse: {error}"))
                .command
            {
                Command::Server {
                    action:
                        ServerAction::Start {
                            exclude_vpn_paths,
                            exclude_direct_paths,
                            ..
                        },
                }
                | Command::Client {
                    action:
                        ClientAction::Start {
                            exclude_vpn_paths,
                            exclude_direct_paths,
                            ..
                        },
                } => (exclude_vpn_paths, exclude_direct_paths),
                _ => panic!("not a start command"),
            }
        };
        for role in ["server", "client"] {
            assert_eq!(parse(role, &[]), (None, Vec::new()));
            assert_eq!(
                parse(role, &["--exclude-vpn-paths", "false"]),
                (Some(false), Vec::new())
            );
            assert_eq!(
                parse(
                    role,
                    &[
                        "--quick",
                        "--exclude-direct-path",
                        "10.147.0.0/16",
                        "--exclude-direct-path",
                        "fd7a::/16",
                    ]
                ),
                (
                    None,
                    vec!["10.147.0.0/16".to_string(), "fd7a::/16".to_string()]
                )
            );
        }
    }

    /// The flags override the config file's values, which stand otherwise;
    /// the list is replaced, not added to.
    #[test]
    fn direct_path_exclusion_flags_override_the_config() {
        let file = || config::ServerConfig {
            exclude_vpn_paths: Some(false),
            exclude_direct_paths: Some(vec!["10.147.0.0/16".to_string()]),
            ..Default::default()
        };
        let resolved = |cli| {
            let r = config::resolve_server(cli, Some(file())).expect("config must resolve");
            (r.exclude_vpn_paths, r.exclude_direct_paths)
        };
        assert_eq!(
            resolved(config::ServerConfig::default()),
            (Some(false), vec!["10.147.0.0/16".to_string()])
        );
        assert_eq!(
            resolved(config::ServerConfig {
                exclude_vpn_paths: Some(true),
                exclude_direct_paths: Some(vec!["192.168.191.0/24".to_string()]),
                ..Default::default()
            }),
            (Some(true), vec!["192.168.191.0/24".to_string()])
        );
    }

    /// The flag overrides the config file's value, which stands otherwise.
    #[test]
    fn relay_quic_addr_discovery_flag_overrides_the_config() {
        let file = || config::ServerConfig {
            relay_quic_addr_discovery: Some(false),
            ..Default::default()
        };
        let flag = |relay_quic_addr_discovery| config::ServerConfig {
            relay_quic_addr_discovery,
            ..Default::default()
        };
        let resolved = |cli| {
            config::resolve_server(cli, Some(file()))
                .expect("config must resolve")
                .relay_quic_addr_discovery
        };
        assert_eq!(resolved(flag(None)), Some(false));
        assert_eq!(resolved(flag(Some(true))), Some(true));
    }

    #[test]
    fn server_start_parses_quick_flag() {
        let args = Args::try_parse_from(["flextunnel", "server", "start", "--quick"])
            .unwrap_or_else(|error| panic!("server start --quick should parse: {error}"));
        assert!(matches!(
            args.command,
            Command::Server {
                action: ServerAction::Start { quick: true, .. }
            }
        ));
    }

    #[test]
    fn client_start_parses_quick_flag() {
        let args = Args::try_parse_from(["flextunnel", "client", "start", "--quick"])
            .unwrap_or_else(|error| panic!("client start --quick should parse: {error}"));
        assert!(matches!(
            args.command,
            Command::Client {
                action: ClientAction::Start { quick: true, .. }
            }
        ));
    }

    #[test]
    fn quick_conflicts_with_config_and_secret() {
        // `--quick` mints everything ephemerally, so it is mutually exclusive
        // with the config/secret/key flags on both sides.
        let cases = [
            vec![
                "flextunnel",
                "server",
                "start",
                "--quick",
                "-c",
                "server.toml",
            ],
            vec![
                "flextunnel",
                "server",
                "start",
                "--quick",
                "--secret-file",
                "k.key",
            ],
            vec![
                "flextunnel",
                "server",
                "start",
                "--quick",
                "--auth-key-file",
                "s.key",
            ],
            vec![
                "flextunnel",
                "server",
                "start",
                "--quick",
                "--authorized-clients-file",
                "ac.txt",
            ],
            vec![
                "flextunnel",
                "client",
                "start",
                "--quick",
                "-c",
                "client.toml",
            ],
            // A quick client's key is made for the session, so key flags are
            // rejected too.
            vec![
                "flextunnel",
                "client",
                "start",
                "--quick",
                "--auth-key",
                "mldsa87-sec:X",
            ],
            vec![
                "flextunnel",
                "client",
                "start",
                "--quick",
                "--auth-key-file",
                "c.key",
            ],
            // A quick session is kept connected; there is no idle timeout to set.
            vec![
                "flextunnel",
                "client",
                "start",
                "--quick",
                "--idle-timeout",
                "60",
            ],
        ];
        for case in cases {
            let Err(error) = Args::try_parse_from(&case) else {
                panic!("expected a conflict for {case:?}");
            };
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{case:?}");
        }
    }

    #[test]
    fn quick_server_config_is_full_tunnel_without_client_keys() {
        let (cli, _secret) = quick_server_config(config::ServerConfig {
            exclude_vpn_paths: Some(false),
            exclude_direct_paths: Some(vec!["10.147.0.0/16".to_string()]),
            ..Default::default()
        });
        // The transport flags are kept as given.
        assert_eq!(cli.exclude_vpn_paths, Some(false));
        assert_eq!(
            cli.exclude_direct_paths.as_deref(),
            Some(["10.147.0.0/16".to_string()].as_slice())
        );
        // No key files in quick mode: the one client key whose public key ID
        // was entered is the sole credential. The ephemeral identity is returned
        // alongside — never through the config, which carries no key at all.
        assert_eq!(cli.authorized_clients_file, None);
        assert_eq!(cli.auth_key_file, None);
        assert_eq!(cli.secret_file, None);
        // Full tunnel: the catch-alls for domains and both IP families.
        assert_eq!(
            cli.routed_domains.as_deref(),
            Some(["*".to_string()].as_slice())
        );
        assert_eq!(
            cli.routed_cidrs.as_deref(),
            Some(["0.0.0.0/0".to_string(), "::/0".to_string()].as_slice())
        );
        // The config resolves (validation passes).
        config::resolve_server(cli, None).expect("quick config must resolve");
    }

    #[test]
    fn client_help_lists_all_actions() {
        let Err(error) = Args::try_parse_from(["flextunnel", "client", "help"]) else {
            panic!("help is rendered as a clap display-help result");
        };
        assert_eq!(error.kind(), ErrorKind::DisplayHelp);
        let help = error.to_string();
        assert!(help.contains("start"));
        assert!(help.contains("control"));
        assert!(help.contains("help"));
    }

    /// `--expiring-clients-db` puts the server in its other mode, so it is
    /// never taken beside the authorized-clients file, nor by a quick server,
    /// which has neither.
    #[test]
    fn start_takes_one_source_of_clients() {
        let start = |rest: &[&str]| {
            Args::try_parse_from(
                ["flextunnel", "server", "start"]
                    .into_iter()
                    .chain(rest.iter().copied()),
            )
        };
        let Ok(Args {
            command:
                Command::Server {
                    action:
                        ServerAction::Start {
                            expiring_clients_db,
                            authorized_clients_file,
                            ..
                        },
                },
        }) = start(&["--expiring-clients-db", "clients.db"])
        else {
            panic!("server start --expiring-clients-db should parse");
        };
        assert_eq!(expiring_clients_db, Some(PathBuf::from("clients.db")));
        assert_eq!(authorized_clients_file, None);

        for both in [
            &[
                "--expiring-clients-db",
                "clients.db",
                "--authorized-clients-file",
                "clients",
            ][..],
            &["--expiring-clients-db", "clients.db", "--quick"],
        ] {
            let Err(error) = start(both) else {
                panic!("{both:?} must be rejected");
            };
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict, "{both:?}");
        }
    }

    /// `server clients <args>`, parsed and run as the command line would.
    fn clients(args: &[&str]) -> Result<()> {
        let args = ["flextunnel", "server", "clients"]
            .into_iter()
            .chain(args.iter().copied());
        match Args::try_parse_from(args)?.command {
            Command::Server {
                action: ServerAction::Clients { action },
            } => server_clients::run(action),
            _ => panic!("not a clients command"),
        }
    }

    /// The public key ID of a client key made from `seed`.
    fn client_id(seed: u8) -> String {
        let key = flextunnel_core::flexaccess_keys::PrivateKey::from_seed(&[seed; 32]).unwrap();
        key.public_key().id().to_string()
    }

    fn clap_kind(result: Result<()>) -> ErrorKind {
        let error = result.expect_err("the arguments must be rejected");
        error
            .downcast_ref::<clap::Error>()
            .expect("a clap error")
            .kind()
    }

    /// An EndpointId to name a server by.
    fn server_id() -> String {
        SecretKey::generate().public().to_string()
    }

    #[test]
    fn clients_commands_need_a_date_given_one_way() {
        let (id, server) = (client_id(1), server_id());
        // A new client's date is counted from now (`--for`); `set-expiry` moves
        // the date the client has (`--by`), and neither takes the other's.
        for (action, [relative, good], other, bad) in [
            (
                &["add", &id][..],
                ["--for", "1d"],
                "--by",
                ["soon", "30", "+1d"],
            ),
            (
                &["set-expiry", "laptop"],
                ["--by", "+1d"],
                "--for",
                ["soon", "+30", "1d"],
            ),
        ] {
            let with = |rest: &[&str]| clients(&[action, &["--server", &server], rest].concat());
            assert_eq!(clap_kind(with(&[])), ErrorKind::MissingRequiredArgument);
            assert_eq!(
                clap_kind(with(&[relative, good, "--until", "2027-01-01T00:00:00Z"])),
                ErrorKind::ArgumentConflict
            );
            assert_eq!(clap_kind(with(&[other, "1d"])), ErrorKind::UnknownArgument);
            for bad in bad {
                assert_eq!(
                    clap_kind(with(&[relative, bad])),
                    ErrorKind::ValueValidation,
                    "{relative} {bad}"
                );
            }
            for bad in ["tomorrow", "2027-01-01"] {
                assert_eq!(
                    clap_kind(with(&["--until", bad])),
                    ErrorKind::ValueValidation,
                    "--until {bad}"
                );
            }
        }
        // A mistyped public key ID is refused where it is read.
        let mut mistyped = id.clone();
        mistyped.pop();
        assert_eq!(
            clap_kind(clients(&[
                "add", &mistyped, "--for", "1d", "--server", &server
            ])),
            ErrorKind::ValueValidation
        );
        assert_eq!(
            clap_kind(clients(&[])),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    /// Every command names its server, by its EndpointId: once, after its
    /// own name, and by nothing else — no config and no database, which a
    /// command never opens.
    #[test]
    fn clients_commands_name_their_server() {
        let (id, server, other) = (client_id(1), server_id(), server_id());
        let (server, other) = (server.as_str(), other.as_str());
        for args in [
            vec!["add", &id, "--for", "1d"],
            vec!["set-expiry", "laptop", "--by", "+1d"],
            vec!["set-expiry", "laptop", "--by", "-1d"],
            vec!["set-expiry", "laptop", "--by=-1d"],
            vec!["list", "--json"],
            vec!["remove", "laptop"],
        ] {
            assert_eq!(
                clap_kind(clients(&args)),
                ErrorKind::MissingRequiredArgument,
                "{args:?}"
            );
        }
        for (args, kind) in [
            // Not an EndpointId: a mistyped one, or a name.
            (
                vec!["list", "--server", &server[1..]],
                ErrorKind::ValueValidation,
            ),
            (
                vec!["list", "--server", "laptop"],
                ErrorKind::ValueValidation,
            ),
            // Twice, or before the command's name, where a second could hide.
            (
                vec!["list", "--server", server, "--server", other],
                ErrorKind::ArgumentConflict,
            ),
            (
                vec!["--server", server, "remove", "laptop"],
                ErrorKind::UnknownArgument,
            ),
            (
                vec!["--server", other, "remove", "laptop", "--server", server],
                ErrorKind::UnknownArgument,
            ),
            // The server is not found through its files.
            (
                vec!["list", "-c", "server.toml"],
                ErrorKind::UnknownArgument,
            ),
            (vec!["list", "--default-config"], ErrorKind::UnknownArgument),
            (
                vec!["list", "--db", "clients.db"],
                ErrorKind::UnknownArgument,
            ),
        ] {
            assert_eq!(clap_kind(clients(&args)), kind, "{args:?}");
        }
    }

    /// `list` asks for a page: 100 clients from the first unless told, and
    /// never more than 1000.
    #[test]
    fn list_takes_a_page() {
        let server = server_id();
        let page = |rest: &[&str]| {
            let args = [
                "flextunnel",
                "server",
                "clients",
                "list",
                "--server",
                &server,
            ]
            .into_iter()
            .chain(rest.iter().copied());
            match Args::try_parse_from(args).map(|args| args.command) {
                Ok(Command::Server {
                    action:
                        ServerAction::Clients {
                            action: server_clients::ClientsAction::List { limit, offset, .. },
                        },
                }) => Ok((limit, offset)),
                Ok(_) => panic!("not a list"),
                Err(error) => Err(error.kind()),
            }
        };
        assert_eq!(page(&[]), Ok((100, 0)));
        assert_eq!(
            page(&["--limit", "1000", "--offset", "5000"]),
            Ok((1000, 5000))
        );
        assert_eq!(page(&["--limit", "1"]), Ok((1, 0)));
        for bad in [
            &["--limit", "0"][..],
            &["--limit", "1001"],
            &["--limit", "all"],
            &["--offset", "many"],
        ] {
            assert_eq!(page(bad), Err(ErrorKind::ValueValidation), "{bad:?}");
        }
    }

    /// `list` is of all the clients, or of the expired or of those not
    /// expired: of one of the two at most.
    #[test]
    fn list_takes_the_expired_or_those_not_expired() {
        let server = server_id();
        let shown = |rest: &[&str]| {
            let args = [
                "flextunnel",
                "server",
                "clients",
                "list",
                "--server",
                &server,
            ]
            .into_iter()
            .chain(rest.iter().copied());
            match Args::try_parse_from(args).map(|args| args.command) {
                Ok(Command::Server {
                    action:
                        ServerAction::Clients {
                            action:
                                server_clients::ClientsAction::List {
                                    expired,
                                    not_expired,
                                    ..
                                },
                        },
                }) => Ok((expired, not_expired)),
                Ok(_) => panic!("not a list"),
                Err(error) => Err(error.kind()),
            }
        };
        assert_eq!(shown(&[]), Ok((false, false)));
        assert_eq!(shown(&["--expired"]), Ok((true, false)));
        assert_eq!(shown(&["--not-expired", "--limit", "5"]), Ok((false, true)));
        assert_eq!(
            shown(&["--expired", "--not-expired"]),
            Err(ErrorKind::ArgumentConflict)
        );
    }

    /// A command reaches the server it names or none: with no such server
    /// running it says so, and leaves nothing behind.
    #[test]
    fn a_clients_command_needs_its_server_running() {
        let (id, server) = (client_id(1), server_id());
        for args in [
            vec!["add", &id, "--for", "1d", "--server", &server],
            vec!["list", "--server", &server],
        ] {
            let error = clients(&args).unwrap_err().to_string();
            assert!(error.contains(&server), "{error}");
            assert!(error.contains("not running"), "{error}");
        }
    }

    /// Only a server whose client authorizations expire has a control
    /// channel: one with an authorized-clients file, or with no client at
    /// all, starts as it did before there was one, and serves none.
    #[test]
    fn a_server_without_expiring_clients_serves_no_control_channel() {
        let dir = tempfile::tempdir().unwrap();
        let listed = dir.path().join("authorized_clients");
        std::fs::write(&listed, format!("{} laptop\n", client_id(1))).unwrap();
        let own_id = SecretKey::generate().public();

        for file in [Some(listed.as_path()), None] {
            let (clients, control) = clients_of(None, file, &own_id).unwrap();
            assert!(matches!(clients, auth::AuthorizedClients::List(_)));
            assert!(control.is_none());
        }
        #[cfg(unix)]
        assert!(!server::instance_file(&own_id, "sock").unwrap().exists());
    }
}
