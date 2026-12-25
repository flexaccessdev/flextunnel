//! Server startup shared by every front-end that runs a flextunnel server —
//! the CLI's `server start` and the desktop app's built-in server — so both
//! validate and bind identically. Inputs arrive in memory ([`ServerOptions`]):
//! loading the identity key, the authentication key and the authorized
//! clients from files is the CLI's business, the desktop keeps them in its
//! own store.
//!
//! Startup is split in three so a GUI can react between the steps:
//! [`prepare`] runs every check that needs no network (fails fast, binds
//! nothing), [`PreparedServer::bind`] creates the iroh endpoint (may take a
//! while — the relay online-wait), and [`RunningServer::serve`] runs until the
//! server ends. The caller owns shutdown: it races `serve` against its own
//! stop signal, then awaits [`RunningServer::close`] (an ungraceful drop
//! panics under panic=abort).

use crate::blocklist::BlockList;
use crate::flexaccess_iroh::endpoint::CreatedEndpoint;
use crate::flexaccess_iroh::relay::RelayProbes;
use crate::flexaccess_iroh::relay_failover::fail_over_home_relay;
use crate::lock::InstanceLock;
use crate::proxy::{ProxyServer, ProxyServerParams, RoutedSet};
use crate::secret::secret_to_endpoint_id;
use crate::transport::endpoint::{
    DirectPaths, PendingCloses, RelayConfig, create_server_endpoint, server_setup,
};
use anyhow::{Context, Result};
use iroh::endpoint::Builder as EndpointBuilder;
use iroh::{Endpoint, EndpointId, SecretKey};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;

/// Everything a server needs, already loaded into memory.
pub struct ServerOptions {
    /// The server's persistent identity (or quick mode's ephemeral one):
    /// the endpoint id clients dial. It authenticates nothing.
    pub secret_key: SecretKey,
    /// The server's authentication key (or quick mode's ephemeral one), which
    /// it proves to every client. Clients pin its fingerprint.
    pub auth_key: crate::auth::ServerKey,
    /// The clients admitted: an authorized-clients list (an empty one admits
    /// no one), an expiring-clients store, or in quick mode the one client
    /// whose public key ID was entered.
    pub authorized_clients: crate::auth::AuthorizedClients,
    /// Fired on the first client connection (quick mode's idle-exit timer).
    pub first_client: Option<Arc<Notify>>,
    pub relay_urls: Vec<String>,
    /// Shared bearer token for custom relays (custom relays only).
    pub relay_auth_token: Option<String>,
    /// Whether the custom relays serve QUIC address discovery (custom relays
    /// only); `None` keeps the default, on.
    pub relay_quic_addr_discovery: Option<bool>,
    /// The direct paths the server's endpoint keeps off.
    pub direct_paths: DirectPaths,
    /// Server-side host aliases, keys lowercased.
    pub host_aliases: HashMap<String, String>,
    /// Whether clients reach this machine's own loopback through a
    /// destination's `<name>.localhost.flextunnel.internal`.
    pub allow_implicit_loopback: bool,
    /// The tunnel set; may be empty (the status page is reachable
    /// regardless, and the server's own loopback with `allow_implicit_loopback`).
    pub routed_domains: Vec<String>,
    pub routed_cidrs: Vec<String>,
    /// The duplicate-id blocklist (always
    /// [`crate::blocklist::default_blocklist_path`] outside tests).
    pub blocklist_file: PathBuf,
}

/// How much of the server's own EndpointId names what belongs to one server
/// identity. 16 hex chars (64 bits) cannot collide by accident between
/// distinct identities.
const INSTANCE_KEY_LEN: usize = 16;

/// What names the things one server identity has for itself on this machine:
/// its lock file, and whatever a front-end serves beside it under the same
/// lock (the CLI server's control socket).
pub fn instance_key(own_id: &EndpointId) -> String {
    own_id.to_string()[..INSTANCE_KEY_LEN].to_string()
}

/// A file of the server identity `own_id`,
/// `~/.config/flextunnel/server-<instance key>.<extension>`; `None` when the
/// home dir is unknown.
pub fn instance_file(own_id: &EndpointId, extension: &str) -> Option<PathBuf> {
    let key = instance_key(own_id);
    dirs::home_dir().map(|home| {
        home.join(".config")
            .join("flextunnel")
            .join(format!("server-{key}.{extension}"))
    })
}

/// Acquire the single-instance lock for the server identity `own_id`: one
/// flextunnel server per identity per user, whichever front-end runs it (a CLI
/// server and the desktop app's server contend for it when they share an
/// identity, and run side by side when they don't). Hold it for as long as the
/// server runs.
pub fn acquire_server_lock(own_id: &EndpointId) -> Result<InstanceLock> {
    // There is deliberately no temp-dir fallback: if the home dir is
    // unavailable the server fails fast rather than silently narrowing the
    // guarantee to a fallback lock that a second process could sidestep.
    let path = instance_file(own_id, "lock").context(
        "Could not determine the home directory, so the single-instance lock \
         (~/.config/flextunnel/server-<id>.lock) cannot be enforced",
    )?;
    InstanceLock::acquire(
        &path,
        &format!(
            "Another flextunnel server with this identity ({own_id}) is already \
             running for this user. Only one server per identity is allowed."
        ),
    )
}

/// A validated server, not yet bound to an endpoint.
pub struct PreparedServer {
    own_id: EndpointId,
    secret_key: SecretKey,
    fingerprint: crate::auth::Fingerprint,
    server: Arc<ProxyServer>,
    relay_config: RelayConfig,
    direct_paths: DirectPaths,
}

/// Validate `opts` and build the server — everything short of binding the
/// endpoint, so a bad config fails before any network work.
pub fn prepare(opts: ServerOptions) -> Result<PreparedServer> {
    let ServerOptions {
        secret_key,
        auth_key,
        authorized_clients,
        first_client,
        relay_urls,
        relay_auth_token,
        relay_quic_addr_discovery,
        direct_paths,
        host_aliases,
        allow_implicit_loopback,
        routed_domains,
        routed_cidrs,
        blocklist_file,
    } = opts;

    // The reserved namespace is the server's own: an alias under it (one for a
    // loopback name above all, which would outrank the implicit loopback's
    // wildcard alias) is refused here as well as at config resolution, since
    // an embedder builds these options directly.
    if let Some(key) = host_aliases
        .keys()
        .find(|key| crate::proxy::reserved::is_reserved_host(key))
    {
        anyhow::bail!(
            "alias '{key}' uses the reserved flextunnel.internal namespace and \
             cannot be used as a host alias name"
        );
    }

    match &authorized_clients {
        // Allowed, so a server can be set up before its first client: it runs
        // and refuses every client until one is authorized.
        crate::auth::AuthorizedClients::List(clients) if clients.is_empty() => log::warn!(
            "No authorized clients: every client is refused until one is added and the \
             server restarted.\n\
             Each client generates a keypair with: flexaccess-keys generate-client-key -o <FILE>\n\
             Add each client's public key ID (one `mldsa87-id:...` per line, from \
             `flexaccess-keys show-client-key --private-key-file <FILE>`) to the server's \
             authorized clients."
        ),
        crate::auth::AuthorizedClients::List(clients) => {
            log::info!("Loaded {} authorized client(s)", clients.len())
        }
        crate::auth::AuthorizedClients::One(client) => {
            log::info!("Quick mode: the one client admitted is {client}")
        }
        crate::auth::AuthorizedClients::Expiring { .. } => log::info!(
            "Client authorizations expire: each client is admitted until its own date, read \
             from the expiring-clients store at every check"
        ),
    }
    let fingerprint = auth_key.fingerprint();

    let own_id = secret_to_endpoint_id(&secret_key);

    // Load the duplicate-id blocklist and refuse to start if this server's own id
    // is recorded as a conflict (duplicate-server self-block guard). Done before
    // creating the endpoint so a self-blocked identity never binds.
    let blocklist = BlockList::load(blocklist_file.clone())
        .with_context(|| format!("Failed to load blocklist {}", blocklist_file.display()))?;
    if blocklist.is_server_conflicted(&own_id.to_string()) {
        anyhow::bail!(
            "Refusing to start: server id {own_id} is recorded as a duplicate-id conflict in \
             {}.\nAnother server was detected sharing this identity. Stop the other server, \
             then remove the entry from the blocklist to start again.",
            blocklist_file.display()
        );
    }

    // The tunnel set may be empty: a client reaches the server's status page,
    // and its own loopback with `allow_implicit_loopback`, regardless of it. With
    // neither, nothing is routed: allowed (a server set up before its routes),
    // but said.
    let routed_set = RoutedSet::new(&routed_domains, &routed_cidrs)
        .context("Invalid routed-set configuration")?;
    if !allow_implicit_loopback {
        if routed_domains.is_empty() && routed_cidrs.is_empty() {
            log::warn!(
                "Nothing is routed: allow_implicit_loopback is off and the tunnel set is empty, so \
                 clients reach only this server's status page. Add routed_domains / \
                 routed_cidrs, or turn allow_implicit_loopback back on."
            );
        } else {
            log::info!(
                "Implicit loopback is off: <name>.localhost.flextunnel.internal is refused \
                 (loopback the tunnel set names stays reachable)"
            );
        }
    }

    let relay_config =
        RelayConfig::from_settings(&relay_urls, relay_auth_token, relay_quic_addr_discovery)
            .context("Invalid relay configuration")?;

    if !host_aliases.is_empty() {
        log::info!("Loaded {} host alias(es)", host_aliases.len());
    }
    log::info!(
        "Tunnel set: {} domain rule(s), {} CIDR(s) — off-list tunnel requests are rejected",
        routed_domains.len(),
        routed_cidrs.len()
    );
    log::info!("Connections: {direct_paths}");
    let server = ProxyServer::new(ProxyServerParams {
        own_id,
        server_key: auth_key,
        authorized_clients,
        host_aliases,
        allow_implicit_loopback,
        routed_set,
        routed_domains,
        routed_cidrs,
        blocklist,
        first_client,
    });
    Ok(PreparedServer {
        own_id,
        secret_key,
        fingerprint,
        server,
        relay_config,
        direct_paths,
    })
}

impl PreparedServer {
    /// The endpoint id clients connect to.
    pub fn own_id(&self) -> EndpointId {
        self.own_id
    }

    /// The fingerprint of the key this server proves to its clients: what
    /// each of them pins for it.
    pub fn fingerprint(&self) -> crate::auth::Fingerprint {
        self.fingerprint
    }

    /// This server's endpoint, built on `base`: its identity and the ALPN.
    /// The only place the prepared identity reaches an endpoint, whichever
    /// way it is bound.
    fn endpoint_on(&self, base: EndpointBuilder) -> EndpointBuilder {
        server_setup(base, self.secret_key.clone())
    }

    /// Bind the iroh endpoint (with every configured relay; the startup probe
    /// runs beside it and takes out the relays that fail). Can take several
    /// seconds (the relay online-wait).
    ///
    /// `closes` is the caller's, since a bind that fails leaves work in it
    /// too: the startup probe's task and endpoints, and the close of an
    /// endpoint that never came online, if it is slow. A caller whose runtime
    /// ends with the failed start waits for [`PendingCloses::finished`] first.
    /// On success the server keeps it, and [`RunningServer::close`] drains it.
    pub async fn bind(self, closes: PendingCloses) -> Result<RunningServer> {
        let CreatedEndpoint { endpoint, relays } =
            create_server_endpoint(&self.relay_config, &self.direct_paths, &closes, |base| {
                self.endpoint_on(base)
            })
            .await
            .context("Failed to create iroh endpoint")?;
        log::info!("flextunnel server Node ID: {}", endpoint.id());
        log::info!("flextunnel server key fingerprint: {}", self.fingerprint);
        Ok(RunningServer {
            endpoint,
            server: self.server,
            relay_config: self.relay_config,
            relays: Some(relays),
            closes,
        })
    }

    /// [`bind`](Self::bind) on a caller-built base instead of the relay
    /// setup, which needs a network (hermetic loopback tests). Like `bind`,
    /// the endpoint is [`endpoint_on`](Self::endpoint_on) that base.
    #[cfg(test)]
    pub(crate) async fn bind_with(self, base: EndpointBuilder) -> RunningServer {
        let endpoint = self
            .endpoint_on(base)
            .bind()
            .await
            .expect("bind the test endpoint");
        RunningServer {
            endpoint,
            server: self.server,
            relay_config: self.relay_config,
            relays: None,
            closes: PendingCloses::new(),
        }
    }
}

/// A bound server, ready to [`serve`](Self::serve).
pub struct RunningServer {
    endpoint: Endpoint,
    server: Arc<ProxyServer>,
    relay_config: RelayConfig,
    /// The startup relay probe the failover waits for and restores from;
    /// `None` on a test endpoint bound without the relay setup, which runs no
    /// failover.
    relays: Option<RelayProbes>,
    /// The startup probe's task and endpoints, which may outlast the bind,
    /// and any close the bind stopped waiting for: drained by [`Self::close`].
    closes: PendingCloses,
}

impl RunningServer {
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The public key IDs of the clients connected right now (see
    /// [`ProxyServer::connected_client_keys`]).
    pub fn connected_client_keys(&self) -> Vec<String> {
        self.server.connected_client_keys()
    }

    /// Serve until the server ends. Alongside, with custom relays, the shared
    /// home-relay failover keeps the server dialable: a custom-relay server is
    /// reachable from off the LAN only through its home relay (n0 discovery is
    /// off, clients dial by relay hint), and if that relay is lost for a minute
    /// without iroh re-homing on its own, the failover moves the endpoint onto
    /// another configured relay in place (a single custom relay has none to
    /// move to). Nothing is torn down: the identity, the direct paths and the
    /// established connections all stay.
    /// Relays the startup probe could not connect (taken out of the relay map)
    /// are put back by the same failover once they are. With the default
    /// relays the failover future is pending forever.
    ///
    /// Cancel-safe: drop the future to stop serving, then await
    /// [`close`](Self::close).
    pub async fn serve(&self) -> Result<()> {
        tokio::select! {
            res = Arc::clone(&self.server).run(&self.endpoint) => {
                res.map_err(|e| anyhow::anyhow!("Server error: {e}"))
            }
            () = self.fail_over() => Ok(()),
        }
    }

    /// Close the endpoint gracefully, then wait for what its startup left
    /// running: the relay probe, whose probe endpoints are still open for up
    /// to [`RELAY_CONNECT_TIMEOUT`] after the start when a relay does not
    /// answer (the endpoint's close stops the probe, which closes them), and
    /// any close the bind stopped waiting for. A process or runtime that
    /// ended sooner would drop them without `close()`. Neither close has a
    /// deadline of its own: the caller bounds the whole.
    ///
    /// [`RELAY_CONNECT_TIMEOUT`]: crate::flexaccess_iroh::relay::RELAY_CONNECT_TIMEOUT
    pub async fn close(&self) {
        self.endpoint.close().await;
        self.closes.finished().await;
    }

    /// The home-relay failover, pending forever without a startup probe.
    async fn fail_over(&self) {
        match &self.relays {
            Some(relays) => fail_over_home_relay(&self.endpoint, &self.relay_config, relays).await,
            None => std::future::pending().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthorizedClient, AuthorizedClients, ClientKey};
    use flexaccess_iroh::flexaccess_keys::{self, PrivateKey};

    fn options(dir: &std::path::Path) -> ServerOptions {
        let client = ClientKey::generate().unwrap();
        ServerOptions {
            secret_key: SecretKey::generate(),
            auth_key: PrivateKey::generate().unwrap().into(),
            authorized_clients: AuthorizedClients::List(
                flexaccess_keys::parse_authorized_client_entries(
                    &[crate::auth::public_key_id(&client.public_key())],
                    "test",
                )
                .unwrap(),
            ),
            first_client: None,
            relay_urls: Vec::new(),
            relay_auth_token: None,
            relay_quic_addr_discovery: None,
            direct_paths: DirectPaths::default(),
            host_aliases: HashMap::new(),
            allow_implicit_loopback: true,
            routed_domains: vec!["*".into()],
            routed_cidrs: Vec::new(),
            blocklist_file: dir.join("blocklist.json"),
        }
    }

    #[test]
    fn prepare_accepts_a_minimal_server() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path());
        let expected = secret_to_endpoint_id(&opts.secret_key);
        let fingerprint = opts.auth_key.fingerprint();
        let prepared = prepare(opts).unwrap();
        assert_eq!(prepared.own_id(), expected);
        assert_eq!(prepared.fingerprint(), fingerprint);
    }

    #[test]
    fn prepare_accepts_no_authorized_clients() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options(dir.path());
        opts.authorized_clients = AuthorizedClients::List(Default::default());
        assert!(
            prepare(opts).is_ok(),
            "a server is set up before its first client"
        );

        let mut quick = options(dir.path());
        quick.authorized_clients = AuthorizedClients::One(AuthorizedClient::from(
            ClientKey::generate().unwrap().public_key().id(),
        ));
        assert!(
            prepare(quick).is_ok(),
            "quick mode needs no authorized-clients list"
        );
    }

    #[test]
    fn prepare_accepts_an_empty_tunnel_set() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options(dir.path());
        opts.routed_domains.clear();
        assert!(
            prepare(opts).is_ok(),
            "loopback and status need no routed set"
        );
    }

    /// Loopback off with an empty tunnel set routes nothing: a warning, not
    /// a refusal to start.
    #[test]
    fn prepare_accepts_nothing_routed() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options(dir.path());
        opts.allow_implicit_loopback = false;
        opts.routed_domains.clear();
        assert!(prepare(opts).is_ok(), "nothing routed is only warned about");
    }

    /// The implicit loopback's route is the server's to add: a configured
    /// list naming it — or any reserved name — is refused, whether the
    /// implicit loopback is on or off.
    #[test]
    fn prepare_refuses_reserved_names_in_the_tunnel_set() {
        let dir = tempfile::tempdir().unwrap();
        for allow_implicit_loopback in [true, false] {
            for name in [
                crate::proxy::reserved::IMPLICIT_LOOPBACK_ROUTE,
                "flextunnel.internal",
                "*.flextunnel.internal",
            ] {
                let mut opts = options(dir.path());
                opts.allow_implicit_loopback = allow_implicit_loopback;
                opts.routed_domains = vec![name.to_string()];
                let err = prepare(opts).err().expect("a reserved name");
                assert!(format!("{err:#}").contains("reserved"), "{name}: {err:#}");
            }
        }
    }

    /// Options built directly (not from a config file) cannot alias a
    /// reserved name either, so no alias outranks the implicit loopback's.
    #[test]
    fn prepare_refuses_reserved_alias_names() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "nas.localhost.flextunnel.internal",
            crate::proxy::reserved::IMPLICIT_LOOPBACK_ROUTE,
            "flextunnel.internal",
        ] {
            let mut opts = options(dir.path());
            opts.host_aliases = HashMap::from([(name.to_string(), "192.168.1.20".to_string())]);
            let err = prepare(opts).err().expect("a reserved alias");
            assert!(format!("{err:#}").contains("reserved"), "{name}: {err:#}");
        }
    }

    /// One custom relay is reduced-redundancy mode (no failover), not an error.
    #[test]
    fn prepare_accepts_a_single_custom_relay() {
        let dir = tempfile::tempdir().unwrap();
        let mut opts = options(dir.path());
        opts.relay_urls = vec!["https://only.example".into()];
        let prepared = prepare(opts).unwrap();
        assert_eq!(prepared.relay_config.custom_urls().len(), 1);
        assert_eq!(prepared.relay_config.quic_addr_discovery(), Some(true));
    }

    /// QUIC address discovery follows the option for custom relays, and the
    /// option is refused with the default relays, which keep iroh's own.
    #[test]
    fn prepare_takes_the_relay_quic_addr_discovery_setting() {
        let dir = tempfile::tempdir().unwrap();
        let mut off = options(dir.path());
        off.relay_urls = vec!["https://only.example".into()];
        off.relay_quic_addr_discovery = Some(false);
        let prepared = prepare(off).unwrap();
        assert_eq!(prepared.relay_config.quic_addr_discovery(), Some(false));

        let mut stray = options(dir.path());
        stray.relay_quic_addr_discovery = Some(false);
        let err = prepare(stray).err().expect("default relays");
        assert!(format!("{err:#}").contains("relay_urls"), "{err:#}");
    }

    #[test]
    fn prepare_refuses_a_blocklisted_identity() {
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path());
        let own_id = secret_to_endpoint_id(&opts.secret_key).to_string();
        let mut blocklist = BlockList::load(opts.blocklist_file.clone()).unwrap();
        blocklist.add_conflicted_server(&own_id, "test");
        crate::blocklist::write_atomic(&opts.blocklist_file, &blocklist.to_json().unwrap())
            .unwrap();
        let err = prepare(opts).err().expect("self-blocked id");
        assert!(err.to_string().contains("Refusing to start"), "{err}");
    }

    #[test]
    fn server_lock_is_keyed_by_identity() {
        let a = SecretKey::generate().public();
        let b = SecretKey::generate().public();
        let path_a = instance_file(&a, "lock").unwrap();
        assert_eq!(path_a, instance_file(&a, "lock").unwrap());
        assert_ne!(path_a, instance_file(&b, "lock").unwrap());
        let name = path_a.file_name().unwrap().to_str().unwrap();
        assert_eq!(name, format!("server-{}.lock", instance_key(&a)));
    }
}
