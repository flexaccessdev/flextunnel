//! Client, server and auth-key persistence. The app runs one client
//! ([`ClientSettings`]): its local proxy ports, its port forwards, and any
//! number of [`Destination`]s — a name for one flextunnel server each.
//! Client auth keys live in a shared, named list so several destinations can
//! authenticate with the same keypair; each destination references one by
//! [`AuthKey::id`]. The optional [`ServerConfig`] runs the one flextunnel
//! server the app hosts in-process.
//!
//! Each role has a file of its own in the store directory (`flextunnel` under
//! the local data dir): `client.json` holds the key list and the client,
//! `server.json` the server, and `app.json` what belongs to neither (see
//! [`AppState`]). They are loaded, reset and saved one by one, so that a
//! role's file that cannot be read — or whose secrets cannot — costs the
//! other role nothing: a change to one role never writes the other's file.
//!
//! The non-secret data (key names and public halves, destination names,
//! server ids, routes, ports, forwards, the server's tunnel set and
//! authorized clients) is plaintext JSON — same treatment as the iOS app's
//! `forwards.json`. The secrets (auth-key secret halves and the destinations'
//! custom relay auth tokens in `client.json`; the server's identity key,
//! authentication key and relay auth token in `server.json`) ride in their
//! role's file, sealed the way Chrome/Slack/Notion store their secrets: a
//! single keychain entry ("Flextunnel Safe Storage", macOS Keychain / Windows
//! Credential Manager) holds a random 256-bit master key, and each role's id →
//! secret map is AES-256-GCM-encrypted with it into that file's
//! [`StoredSecrets::Sealed`] blob, under a format version of the role's own.
//! The keychain holds one small fixed-size entry regardless of how many keys
//! exist, so a fresh install (or a rebuilt, differently-signed binary)
//! triggers at most one macOS keychain prompt per run — and none at all
//! until a secret actually needs sealing or unsealing.
//!
//! Development escape hatch: setting `FLEXTUNNEL_DEV_CONFIG` swaps the store
//! directory for one whose files keep their secrets in plaintext
//! ([`StoredSecrets::Plain`]), so a rebuild loop doesn't hit the macOS
//! keychain access prompt on every unsigned binary. Never set it for a real
//! install — the secrets are stored unencrypted.
//!
//! `FLEXTUNNEL_KEYCHAIN=mock` keeps the sealed store but puts the Safe Storage
//! master key in keyring-core's in-memory store instead of the platform
//! keychain, for an end-to-end test or a QA run on a machine whose keychain
//! would answer with a system prompt (an unsigned build meets it again after
//! every rebuild). The master key is generated at start and gone at exit, so
//! the store is sealed into a `mock` directory of its own, emptied at start:
//! the account's keychain and its real store are never read or written.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit};
use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use flextunnel_core::forwards::{PortForward, validate_label, validate_remote_host};
use flextunnel_core::proxy::routed_set::Coverage;
use flextunnel_core::proxy::{
    DestinationStatus, RouteSpec, RouteTable, RoutedSet, validate_destination_name,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const DEFAULT_SOCKS_PORT: u16 = 1080;
/// Suggested HTTP proxy port for the proxy form. Deliberately high — 8080
/// is taken by half the dev servers in the world (mirrors the iOS FFI's
/// choice of 18080 for its SOCKS default).
pub const DEFAULT_HTTP_PORT: u16 = 18080;

/// The one keychain entry: it holds the random master key that seals both
/// roles' secrets into their files — never the secrets themselves. Named
/// after the "Chrome Safe Storage" / "Slack Safe Storage" convention so it's
/// recognizable in Keychain Access.
const SAFE_STORAGE_SERVICE: &str = "Flextunnel Safe Storage";
const SAFE_STORAGE_USER: &str = "Flextunnel";

/// The format of the client's sealed secrets: which secrets the map holds
/// (each auth key's, under the key's id, and each destination's relay auth
/// token, under [`DESTINATION_RELAY_PREFIX`] plus the destination's id) and
/// their encoding. Bump it on any change a client file sealed before would
/// only half match: one sealed under another version then loads with every
/// client secret empty, to be re-entered — one fresh start instead of some
/// secrets loading and others silently missing. The server's secrets have
/// [`SERVER_SEALED_VERSION`], so that a change to one role's never discards
/// the other's. The master key is not versioned: it is random bytes whatever
/// the format.
///
/// Version 2: the auth-key secrets end in a checksum (flexaccess-keys
/// v0.2.0), and one sealed without it is no longer a key.
const CLIENT_SEALED_VERSION: u32 = 2;

/// [`CLIENT_SEALED_VERSION`] for the server's sealed secrets: its identity
/// key under [`SERVER_IDENTITY_SECRET_ID`], its authentication key under
/// [`SERVER_AUTH_SECRET_ID`] and its relay auth token under
/// [`SERVER_RELAY_SECRET_ID`]. Version 2 for the same change as the
/// client's: the authentication key ends in a checksum.
const SERVER_SEALED_VERSION: u32 = 2;

/// Set this (to `1`/`true` for the default dev directory, or to an explicit
/// directory path) to store the settings with their secrets in plaintext,
/// away from the system keychain. Development only — see the module docs.
const DEV_CONFIG_ENV: &str = "FLEXTUNNEL_DEV_CONFIG";

/// The variable that, set to `mock`, keeps the Safe Storage master key in
/// memory rather than in the platform keychain. See the module docs.
const KEYCHAIN_ENV: &str = "FLEXTUNNEL_KEYCHAIN";

/// The client's file in the store directory: the key list, the client and
/// their secrets.
const CLIENT_FILE: &str = "client.json";
/// The server's file: the server and its secrets.
const SERVER_FILE: &str = "server.json";
/// What belongs to neither role (see [`AppState`]).
const APP_FILE: &str = "app.json";

/// Where the store lives, set once by `init_store`. Unset (a refused
/// `FLEXTUNNEL_KEYCHAIN`, both escape hatches at once, or no local data
/// directory), loads and saves fail rather than reach the account's real
/// store.
static BACKEND: OnceLock<Backend> = OnceLock::new();

struct Backend {
    /// The directory of [`CLIENT_FILE`], [`SERVER_FILE`] and [`APP_FILE`].
    dir: PathBuf,
    kind: BackendKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BackendKind {
    /// The store directory, its secrets sealed under the Safe Storage master
    /// key held by the platform keychain via `keyring-core`.
    Keychain,
    /// The `mock` directory, sealed the same way under a master key kept in
    /// keyring-core's in-memory mock store (`FLEXTUNNEL_KEYCHAIN=mock`).
    MockKeychain,
    /// The plaintext dev directory (`FLEXTUNNEL_DEV_CONFIG`).
    DevFiles,
}

/// How a store keeps its secrets: sealed under the master key this yields —
/// asked for only when there is a secret to seal or a blob to open, so a
/// store without secrets never touches the keychain — or, with none, in
/// plaintext (the dev store).
type Master<'a> = Option<&'a dyn Fn() -> Result<[u8; 32]>>;

impl Backend {
    fn master(&self) -> Master<'static> {
        match self.kind {
            BackendKind::Keychain | BackendKind::MockKeychain => Some(&safe_storage_key),
            BackendKind::DevFiles => None,
        }
    }
}

/// One named client auth keypair, shared across destinations: any number of
/// destinations can pick the same key to authenticate with (it then only
/// needs one entry in each server's authorized-clients file).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthKey {
    pub id: String,
    pub name: String,
    /// The key's public key ID (`mldsa87-id:...`, canonical). Derived
    /// from the secret, but stored plaintext on purpose: it is not a secret
    /// (it's what goes in the server's authorized-clients file), and keeping
    /// it here lets the UI identify the key even when its keychain entry is
    /// lost.
    pub public_key_id: String,
    /// The secret half. Never serialized here: it rides in the client file's
    /// [`StoredSecrets`], under the key's id.
    #[serde(skip)]
    pub secret: String,
}

impl AuthKey {
    pub fn new_id() -> String {
        random_id()
    }
}

/// The key with the given id, if any (an empty id never matches).
pub fn find_key<'a>(keys: &'a [AuthKey], id: &str) -> Option<&'a AuthKey> {
    keys.iter().find(|k| k.id == id)
}

fn random_id() -> String {
    format!("{:016x}", rand::random::<u64>())
}

/// A well-formed key or authorized-client name: 1-64 characters, words separated by
/// single spaces — no leading/trailing spaces, no consecutive spaces, no
/// other whitespace. The forms normalize into this shape; only a hand-edited
/// file can violate it.
pub fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= 64
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && !name.contains("  ")
        && !name.chars().any(|c| c.is_whitespace() && c != ' ')
}

/// One destination of the client — the desktop equivalent of a
/// `[[destinations]]` table in `client.toml`: a name for one flextunnel
/// server, the key to authenticate with, and what else to send through it.
/// The client connects to it when something is first sent there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    pub id: String,
    /// The destination's name — one DNS label, unique among the
    /// destinations — in the core's stored (lowercased) form:
    /// `<name>.localhost.flextunnel.internal:<port>` through the client's
    /// proxy or a forward reaches that port on the server's own loopback.
    pub name: String,
    pub server_node_id: String,
    /// The fingerprint (`SHA384:...`) of the server's authentication key, in
    /// its canonical form: the server has to prove that key before the client
    /// sends it anything. Empty when not entered yet (a hand-written import);
    /// the destination cannot be used until it is, nor with one that is no
    /// fingerprint (a hand-edited store) — see [`destination_blocker`].
    #[serde(default)]
    pub server_fingerprint: String,
    /// Further domains sent through the server (exact, `*.suffix`, or `*`).
    /// The server must route them too.
    #[serde(default)]
    pub routed_domains: Vec<String>,
    /// Further networks or bare IPs sent through the server. The server must
    /// route them too.
    #[serde(default)]
    pub routed_cidrs: Vec<String>,
    /// Which shared [`AuthKey`] this destination authenticates with; empty
    /// when none is picked yet (fresh import). A plain reference, not a
    /// secret — it serializes with the rest of the destination.
    #[serde(default)]
    pub auth_key_id: String,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    /// Shared bearer token sent to every custom relay (custom relays only).
    /// A secret, so never serialized here: it rides in the client file's
    /// [`StoredSecrets`]. Never exported or imported.
    #[serde(skip)]
    pub relay_auth_token: Option<String>,
    /// Whether the custom relays serve QUIC address discovery, all of them or
    /// none (custom relays only; see [`relay_quic_addr_discovery_setting`]).
    /// Not a secret: it describes the relays, and travels with their URLs.
    #[serde(default = "on")]
    pub relay_quic_addr_discovery: bool,
}

/// Serde's default for a setting that is on unless stored otherwise.
fn on() -> bool {
    true
}

/// A stored `relay_quic_addr_discovery` as the core takes it: left unset
/// while on, which is the default, so that only turning it off is a setting.
/// The core refuses one without custom relays, as it does a relay auth token.
pub fn relay_quic_addr_discovery_setting(enabled: bool) -> Option<bool> {
    (!enabled).then_some(false)
}

impl Destination {
    pub fn new_id() -> String {
        random_id()
    }
}

/// The direct paths a role's endpoints keep off — the desktop's
/// `exclude_vpn_paths` and `exclude_direct_paths`, which
/// [`DirectPaths`](flextunnel_core::transport::endpoint::DirectPaths)
/// describes. The client's go for every destination. They are about this
/// computer's networks, so an export leaves them behind, like the proxy ports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DirectPathSettings {
    /// Keep off the paths through the other VPNs this computer is on.
    pub exclude_vpn_paths: bool,
    /// Networks (CIDR) or addresses whose paths are kept off as well.
    pub exclude_direct_paths: Vec<String>,
}

impl Default for DirectPathSettings {
    /// VPN paths kept off and no network named, like a config file that says
    /// nothing.
    fn default() -> Self {
        Self {
            exclude_vpn_paths: true,
            exclude_direct_paths: Vec::new(),
        }
    }
}

impl DirectPathSettings {
    /// The settings as the core takes them, or which entry is not a network.
    pub fn resolve(&self) -> Result<flextunnel_core::transport::endpoint::DirectPaths> {
        flextunnel_core::transport::endpoint::DirectPaths::from_settings(
            Some(self.exclude_vpn_paths),
            &self.exclude_direct_paths,
        )
    }
}

/// The app's one client — the desktop equivalent of a `client.toml`: the local
/// proxy front-ends, the port forwards, and the destinations they reach. One
/// session serves them all, connecting to each destination on demand.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientSettings {
    /// Whether the client is meant to run: an enabled client starts with the
    /// app, and once it becomes startable (its first destination added); a
    /// disabled one stays stopped, at every launch, until enabled again.
    pub enabled: bool,
    /// Local SOCKS5 proxy port; `None` leaves that front-end disabled.
    pub socks_port: Option<u16>,
    /// Local HTTP proxy port; `None` leaves the HTTP front-end disabled.
    pub http_port: Option<u16>,
    /// The direct paths every destination's connection is kept off.
    pub direct_paths: DirectPathSettings,
    pub destinations: Vec<Destination>,
    pub forwards: Vec<PortForward>,
}

impl Default for ClientSettings {
    /// A fresh install's client: enabled, so it starts with its first
    /// destination, with the SOCKS5 proxy on its usual port.
    fn default() -> Self {
        Self {
            enabled: true,
            socks_port: Some(DEFAULT_SOCKS_PORT),
            http_port: None,
            direct_paths: DirectPathSettings::default(),
            destinations: Vec::new(),
            forwards: Vec::new(),
        }
    }
}

impl ClientSettings {
    pub fn destination(&self, id: &str) -> Option<&Destination> {
        self.destinations.iter().find(|d| d.id == id)
    }

    /// The client's routing as the core will see it: every destination's name
    /// and routes, validated together. The error names what to fix.
    pub fn route_table(&self) -> Result<RouteTable, String> {
        route_table_of(&self.destinations)
    }

    /// Why the client cannot start, if it can't: it has no destination, none
    /// of them can be used yet (see [`destination_blocker`]; the first one's
    /// reason is given), or the destinations' routes do not fit together. One
    /// destination that cannot be used does not block the others: the client
    /// starts without it, holding its routes — refused rather than connected
    /// directly (see [`Self::held_blocker`]).
    pub fn start_blocker(&self, keys: &[AuthKey]) -> Option<String> {
        self.start_blocker_with(keys, || self.route_table().err())
    }

    /// [`Self::start_blocker`], with why the destinations' names and routes do
    /// not make a routing table (if they don't) from `routes_error`, asked
    /// only when nothing else blocks — the view takes it from its cached
    /// table instead of building one on every redraw.
    pub fn start_blocker_with(
        &self,
        keys: &[AuthKey],
        routes_error: impl FnOnce() -> Option<String>,
    ) -> Option<String> {
        if self.destinations.is_empty() {
            return Some("Add a destination to start the client.".into());
        }
        if let Some((_, blocker)) = self.held_blocker(keys)
            && self
                .destinations
                .iter()
                .all(|destination| destination_blocker(destination, keys).is_some())
        {
            return Some(blocker);
        }
        routes_error().map(|e| format!("Fix the destinations' names and routes: {e}"))
    }

    /// The first destination that cannot be used yet, if one can't, and why
    /// (see [`destination_blocker`]): a client that runs holds it, refusing
    /// what it routes.
    pub fn held_blocker(&self, keys: &[AuthKey]) -> Option<(&Destination, String)> {
        self.destinations.iter().find_map(|destination| {
            destination_blocker(destination, keys).map(|blocker| (destination, blocker))
        })
    }

    pub fn is_ready(&self, keys: &[AuthKey]) -> bool {
        self.start_blocker(keys).is_none()
    }
}

/// Why `destination` cannot be used, if it can't: it lacks its server, the
/// fingerprint of its server's key or a
/// usable key (the secret goes missing when the key's keychain entry was lost
/// — re-entered in the Keys pane).
pub fn destination_blocker(destination: &Destination, keys: &[AuthKey]) -> Option<String> {
    let name = &destination.name;
    if destination.server_node_id.is_empty() {
        return Some(format!(
            "Destination \"{name}\" has no server node id — edit it."
        ));
    }
    if destination.server_fingerprint.is_empty() {
        return Some(format!(
            "Destination \"{name}\" has no server key fingerprint — edit it to enter the one \
             its server shows."
        ));
    }
    if parse_fingerprint(&destination.server_fingerprint).is_err() {
        return Some(format!(
            "Destination \"{name}\" has an invalid server key fingerprint — edit it to enter \
             the one its server shows."
        ));
    }
    match find_key(keys, &destination.auth_key_id) {
        None => Some(format!(
            "Destination \"{name}\" has no auth key — edit it to pick one."
        )),
        Some(key) if key.secret.is_empty() => Some(format!(
            "The secret of key \"{}\" (used by \"{name}\") is missing — re-enter it in the \
             Keys pane.",
            key.name
        )),
        Some(_) => None,
    }
}

/// The core's routing table over `destinations`, in their order.
pub fn route_table_of<'a>(
    destinations: impl IntoIterator<Item = &'a Destination>,
) -> Result<RouteTable, String> {
    let specs: Vec<RouteSpec<'_>> = destinations
        .into_iter()
        .map(|d| RouteSpec {
            name: &d.name,
            routed_domains: &d.routed_domains,
            routed_cidrs: &d.routed_cidrs,
        })
        .collect();
    RouteTable::new(&specs).map_err(|e| format!("{e:#}"))
}

/// Where the destination at `dest` of `table` overlaps the others, one line
/// each: a rule of another destination's that takes part of one of its own,
/// or one of its own that takes part of another's. The narrower rule wins.
pub fn overlap_lines(table: &RouteTable, dest: usize) -> Vec<String> {
    let name = |i: usize| table.names().nth(i).unwrap_or_default().to_string();
    table
        .overlaps()
        .iter()
        .filter_map(|o| {
            if o.outer.dest == dest {
                Some(format!(
                    "{} contains {}'s narrower {}",
                    o.outer.rule,
                    name(o.inner.dest),
                    o.inner.rule
                ))
            } else if o.inner.dest == dest {
                Some(format!(
                    "{} is inside {}'s broader {}",
                    o.inner.rule,
                    name(o.outer.dest),
                    o.outer.rule
                ))
            } else {
                None
            }
        })
        .collect()
}

/// How much of one configured rule — a `routed_domains` entry, or a
/// `routed_cidrs` one when `cidr` — its server routes, as the running
/// destination (`status`) graded it when its latest connection read the
/// server's lists. `None` while that is not known: never connected, the
/// server's lists could not be read, or the rule is not the running one's.
pub fn server_coverage(
    status: Option<&DestinationStatus>,
    raw: &str,
    cidr: bool,
) -> Option<Coverage> {
    let one = vec![raw.to_string()];
    let own = if cidr {
        RoutedSet::new(&[], &one)
    } else {
        RoutedSet::new(&one, &[])
    }
    .ok()?;
    let rule = own.rules().into_iter().next()?;
    status?.server_coverage.get(&rule).copied()
}

/// Whether the running destination (`status`) last read lists in which its
/// server refuses the destination's loopback name (the server turned its
/// implicit loopback off). `false` while that is not known.
pub fn loopback_refused(status: Option<&DestinationStatus>) -> bool {
    status
        .and_then(|status| status.server_routes.as_ref())
        .is_some_and(|routes| !routes.implicit_loopback())
}

/// The server's iroh identity secret in the server's secret map.
const SERVER_IDENTITY_SECRET_ID: &str = "identity";
/// The server's authentication key secret in that map.
const SERVER_AUTH_SECRET_ID: &str = "auth";
/// The server's custom relay auth token in that map.
const SERVER_RELAY_SECRET_ID: &str = "relay";
/// In the client's secret map, a destination's custom relay auth token is
/// under this prefix plus the destination id. Key ids are 16 hex digits (see
/// `random_id`), so it can only clash with a hand-edited key id, which
/// `drop_invalid_keys` rejects.
const DESTINATION_RELAY_PREFIX: &str = "relay:";

fn destination_relay_secret_id(destination_id: &str) -> String {
    format!("{DESTINATION_RELAY_PREFIX}{destination_id}")
}

/// Whether a key id would collide with a non-key entry of the client's
/// secret map.
fn is_reserved_secret_id(id: &str) -> bool {
    id.starts_with(DESTINATION_RELAY_PREFIX)
}

/// One client the server lets in: the public key ID of the client's auth
/// key, under a name for it (the comment of an authorized-clients entry).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedClient {
    pub name: String,
    /// `mldsa87-id:...`, in its canonical form.
    pub public_key_id: String,
}

/// The app's one server — the desktop equivalent of a `server.toml`, core
/// settings only: an iroh identity, an authentication key, the authorized
/// clients, the tunnel set and relays (no host aliases). Runs in-process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// The endpoint id clients connect to. Derived from the secret, but stored
    /// plaintext on purpose (it is public — clients need it) so the UI can
    /// show it even when the secret is lost.
    pub endpoint_id: String,
    /// The iroh identity secret, base64 (the secret line of a
    /// `flextunnel generate-iroh-key` file). Never serialized here: it rides
    /// in the server file's [`StoredSecrets`].
    #[serde(skip)]
    pub secret: String,
    /// The fingerprint (`SHA384:...`) of the server's authentication key,
    /// which every client pins for this server. Derived from the key's
    /// secret, but stored plaintext like the endpoint id (it is public —
    /// clients need it) so the UI can show it even when the secret is lost.
    /// Empty for a server that has no authentication key.
    #[serde(default)]
    pub fingerprint: String,
    /// The authentication key's secret (`mldsa87-sec:...`, the token of a
    /// `flexaccess-keys generate-server-key` file). Stored like
    /// [`Self::secret`].
    #[serde(skip)]
    pub auth_secret: String,
    /// The clients allowed to connect. May be empty: the server is then set up
    /// but cannot start until one is added.
    #[serde(default)]
    pub authorized_clients: Vec<AuthorizedClient>,
    /// Whether clients reach this machine's own loopback through a
    /// destination's `<name>.localhost.flextunnel.internal` (default: they do).
    #[serde(default = "on")]
    pub allow_implicit_loopback: bool,
    /// The tunnel set; may be empty (clients reach the server's status page
    /// regardless, and this machine's own loopback with `allow_implicit_loopback`).
    #[serde(default)]
    pub routed_domains: Vec<String>,
    #[serde(default)]
    pub routed_cidrs: Vec<String>,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    /// Shared bearer token sent to every custom relay (custom relays only).
    /// Stored like [`Self::secret`].
    #[serde(skip)]
    pub relay_auth_token: Option<String>,
    /// Whether the custom relays serve QUIC address discovery, as
    /// [`Destination::relay_quic_addr_discovery`].
    #[serde(default = "on")]
    pub relay_quic_addr_discovery: bool,
    /// The direct paths the server's connections are kept off.
    #[serde(default)]
    pub direct_paths: DirectPathSettings,
    /// Whether the server is meant to run: an enabled server starts with the
    /// app, and once it becomes startable; a disabled one stays stopped, at
    /// every launch, until enabled again.
    #[serde(default)]
    pub enabled: bool,
}

impl ServerConfig {
    /// Whether clients reach nothing through this server but its status
    /// page: the loopback is off and the tunnel set empty. Allowed, and
    /// warned about.
    pub fn routes_nothing(&self) -> bool {
        !self.allow_implicit_loopback
            && self.routed_domains.is_empty()
            && self.routed_cidrs.is_empty()
    }

    /// Why the server cannot start, if it can't: its identity secret or its
    /// authentication key is missing (the keychain entry was lost — import it
    /// again). A server with no authorized client starts, and refuses every
    /// client until one is authorized.
    pub fn start_blocker(&self) -> Option<&'static str> {
        if self.secret.is_empty() {
            Some(
                "The identity key is missing from the keychain — import it, or generate a new \
                 identity, under Endpoint ID.",
            )
        } else if self.auth_secret.is_empty() {
            Some(
                "The server has no authentication key — import it, or generate a new one, \
                 under Key fingerprint.",
            )
        } else {
            None
        }
    }

    pub fn is_ready(&self) -> bool {
        self.start_blocker().is_none()
    }
}

/// The canonical form of a client key's public key ID (`mldsa87-id:...`,
/// without the comment a pasted authorized-clients entry may carry), or why
/// it isn't one.
pub fn parse_public_key_id(value: &str) -> Result<String, String> {
    flextunnel_core::auth::parse_authorized_client(value)
        .map(|client| client.id().to_string())
        .map_err(|e| format!("Invalid public key ID: {e:#}"))
}

/// The canonical `SHA384:...` form of a key fingerprint, or why it isn't one.
pub fn parse_fingerprint(value: &str) -> Result<String, String> {
    flextunnel_core::auth::parse_fingerprint(value)
        .map(|fingerprint| fingerprint.to_string())
        .map_err(|e| format!("{e:#}"))
}

/// Drop structurally invalid authorized clients from a (possibly hand-edited)
/// store, keeping the first occurrence of duplicates: a malformed name or key
/// can't be loaded into the server, a duplicate name makes the list ambiguous,
/// and a duplicate key is the same client added twice. The form rejects all
/// of these; this is the backstop.
fn drop_invalid_clients(clients: Vec<AuthorizedClient>) -> Vec<AuthorizedClient> {
    let mut names = std::collections::HashSet::new();
    let mut public_key_ids = std::collections::HashSet::new();
    clients
        .into_iter()
        .filter(|c| {
            if !is_valid_name(&c.name) {
                log::error!("Ignoring an authorized client: invalid name {:?}", c.name);
                return false;
            }
            if parse_public_key_id(&c.public_key_id).as_deref() != Ok(c.public_key_id.as_str()) {
                log::error!(
                    "Ignoring authorized client \"{}\": not a canonical public key ID",
                    c.name
                );
                return false;
            }
            // Both checked before either is reserved: a dropped entry must
            // not shadow a later valid one sharing its name or key.
            if names.contains(&c.name) {
                log::error!(
                    "Ignoring an authorized client: duplicate name \"{}\"",
                    c.name
                );
                return false;
            }
            if public_key_ids.contains(&c.public_key_id) {
                log::error!(
                    "Ignoring authorized client \"{}\": another client already holds its key",
                    c.name
                );
                return false;
            }
            names.insert(c.name.clone());
            public_key_ids.insert(c.public_key_id.clone());
            true
        })
        .collect()
}

/// A role's secrets as its file holds them: the id → secret map, sealed or —
/// in the dev store only — as it is. A role without a secret has none.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredSecrets {
    /// Sealed under the Safe Storage master key: `blob` is base64 of 12-byte
    /// nonce ‖ AES-256-GCM ciphertext, and `version` the role's sealed format
    /// version it was sealed under.
    Sealed { version: u32, blob: String },
    /// In plaintext (`FLEXTUNNEL_DEV_CONFIG`, development only).
    Plain(BTreeMap<String, String>),
}

/// Why every secret of a role loaded empty.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretsLost {
    /// They were sealed under this other format version of the role's (see
    /// [`CLIENT_SEALED_VERSION`]), which this build discards. They are still
    /// on disk until the role's next save, which drops them for good.
    Version(u32),
    /// The blob will not open under the keychain's current master key: it is
    /// damaged, or the key is not the one that sealed it (the keychain entry
    /// was replaced or lost). A save would replace it with nothing —
    /// unrecoverable even once the keychain entry is restored.
    Unsealable,
}

/// One role's part of the store as loaded from its file.
#[derive(Debug)]
pub struct Loaded<T> {
    pub value: T,
    /// Set when the role's secrets are all empty though its file has some:
    /// nothing may be saved over them until the user chooses to.
    pub secrets_lost: Option<SecretsLost>,
}

/// What [`CLIENT_FILE`] holds: the shared key list plus the client whose
/// destinations reference into it. Saved as one JSON document so a
/// destination can never be written without the key list it points into.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClientStore {
    pub keys: Vec<AuthKey>,
    pub client: ClientSettings,
}

/// [`CLIENT_FILE`] as read. A top-level field that is not the client's fails
/// the load: the server's file put in this one's place (files swapped in a
/// restore) would otherwise read as a client with nothing saved, and the
/// next save would write over it.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientFile {
    #[serde(default)]
    keys: Vec<AuthKey>,
    #[serde(default)]
    client: ClientSettings,
    #[serde(default)]
    secrets: Option<StoredSecrets>,
}

/// Borrowing twin of [`ClientFile`] so saves don't clone the app state.
#[derive(Serialize)]
struct ClientFileRef<'a> {
    keys: &'a [AuthKey],
    client: &'a ClientSettings,
    #[serde(skip_serializing_if = "Option::is_none")]
    secrets: Option<StoredSecrets>,
}

/// [`SERVER_FILE`] as read, refusing what is not the server's as
/// [`ClientFile`] does: the client's file here would read as no server.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerFile {
    #[serde(default)]
    server: Option<ServerConfig>,
    #[serde(default)]
    secrets: Option<StoredSecrets>,
}

/// Borrowing twin of [`ServerFile`].
#[derive(Serialize)]
struct ServerFileRef<'a> {
    server: Option<&'a ServerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secrets: Option<StoredSecrets>,
}

/// What [`APP_FILE`] holds: the app's own state, which belongs to neither
/// role and so is reset with neither.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    /// Whether the first-launch login-item registration has happened (see
    /// `App::boot`). Set once and never cleared: from then on the OS
    /// registration is the truth, so a user who switched it off is never
    /// re-registered.
    #[serde(default)]
    pub login_item_set_up: bool,
}

/// The store directory of the account: `flextunnel` under the local data dir.
fn store_dir() -> Result<PathBuf> {
    dirs::data_local_dir()
        .map(|d| d.join("flextunnel"))
        .ok_or_else(|| anyhow::anyhow!("no local data directory to store settings in"))
}

/// The plaintext dev store's directory for `FLEXTUNNEL_DEV_CONFIG`'s `value`,
/// `None` when it is unset or empty. `1`/`true` picks `dev` under the store
/// directory; any other value is taken as the directory's path, as the OS
/// gave it — one that is not Unicode is a path all the same, never read as
/// unset, which would put a development run on the account's real store.
fn dev_config_dir(value: Option<std::ffi::OsString>) -> Result<Option<PathBuf>> {
    let Some(value) = value else {
        return Ok(None);
    };
    match value.to_str() {
        Some("") => Ok(None),
        Some("1" | "true") => Ok(Some(store_dir()?.join("dev"))),
        _ => Ok(Some(PathBuf::from(value))),
    }
}

/// Whether `FLEXTUNNEL_KEYCHAIN` asks for the in-memory mock keychain. It takes
/// `mock` or nothing: any other value is refused rather than read as the real
/// keychain.
fn mock_keychain(value: Option<&std::ffi::OsStr>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some(value) if value == "mock" => Ok(true),
        Some(value) => {
            anyhow::bail!("{KEYCHAIN_ENV} is {value:?}; the only value it takes is \"mock\"")
        }
    }
}

fn backend() -> Result<&'static Backend> {
    BACKEND
        .get()
        .context("No settings store: see the startup error in the log")
}

/// Whether a development store is in use — the plaintext dev directory
/// (`FLEXTUNNEL_DEV_CONFIG`) or the mock keychain (`FLEXTUNNEL_KEYCHAIN=mock`)
/// — or none could be set up: no real install's state (its login item) is
/// touched then.
pub fn dev_store() -> bool {
    !matches!(BACKEND.get(), Some(backend) if backend.kind == BackendKind::Keychain)
}

/// Choose the storage backend: the dev directory when `FLEXTUNNEL_DEV_CONFIG`
/// is set, the mock keychain when `FLEXTUNNEL_KEYCHAIN=mock`, else the platform
/// keychain (the macOS Keychain, Windows Credential Manager). Must run before
/// any load/save.
pub fn init_store() -> Result<()> {
    let mock = mock_keychain(std::env::var_os(KEYCHAIN_ENV).as_deref())?;
    if let Some(dir) = dev_config_dir(std::env::var_os(DEV_CONFIG_ENV))? {
        anyhow::ensure!(
            !mock,
            "{DEV_CONFIG_ENV} and {KEYCHAIN_ENV}=mock are both set; pick one"
        );
        log::warn!(
            "{DEV_CONFIG_ENV} set: storing settings (secret keys included) UNENCRYPTED in {} \
             (development only)",
            dir.display()
        );
        let _ = BACKEND.set(Backend {
            dir,
            kind: BackendKind::DevFiles,
        });
        return Ok(());
    }
    if mock {
        // The master key dies with the process, so the last mock run's files
        // could never be unsealed: every mock run starts empty.
        let dir = store_dir()?.join("mock");
        for file in [CLIENT_FILE, SERVER_FILE, APP_FILE] {
            let path = dir.join(file);
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e).with_context(|| format!("Failed to empty {}", path.display()));
                }
            }
        }
        log::warn!(
            "{KEYCHAIN_ENV}=mock: the Safe Storage key lives in memory and the store in {} \
             is emptied each run (testing only)",
            dir.display()
        );
        keyring_core::set_default_store(
            keyring_core::mock::Store::new().context("Failed to open the mock keychain")?,
        );
        let _ = BACKEND.set(Backend {
            dir,
            kind: BackendKind::MockKeychain,
        });
        return Ok(());
    }
    // Set before the keychain opens: a store without secrets still loads and
    // saves when it won't (see `open_stored`).
    let _ = BACKEND.set(Backend {
        dir: store_dir()?,
        kind: BackendKind::Keychain,
    });
    #[cfg(target_os = "macos")]
    let store = apple_native_keyring_store::keychain::Store::new();
    #[cfg(windows)]
    let store = windows_native_keyring_store::Store::new();
    keyring_core::set_default_store(store.context("Failed to open the system keychain")?);
    Ok(())
}

/// The Safe Storage master key: read from its keychain entry, generated (and
/// stored) on first use, and cached for the process lifetime — so the
/// keychain is touched at most once per run, which on macOS means at most
/// one authorization prompt no matter how often the store saves.
fn safe_storage_key() -> Result<[u8; 32]> {
    static CACHE: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);
    let mut cache = CACHE.lock().unwrap();
    if let Some(key) = *cache {
        return Ok(key);
    }
    let entry = keyring_core::Entry::new(SAFE_STORAGE_SERVICE, SAFE_STORAGE_USER)
        .context("Failed to open the Safe Storage keychain entry")?;
    let key = match entry.get_password() {
        Ok(b64) => BASE64
            .decode(&b64)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(|| {
                anyhow::anyhow!("The {SAFE_STORAGE_SERVICE} entry is not a base64 32-byte key")
            })?,
        Err(keyring_core::Error::NoEntry) => {
            let key: [u8; 32] = rand::random();
            entry
                .set_password(&BASE64.encode(key))
                .context("Failed to store the Safe Storage key in the keychain")?;
            key
        }
        Err(e) => return Err(e).context("Failed to read the Safe Storage key from the keychain"),
    };
    *cache = Some(key);
    Ok(key)
}

/// The `(id, secret)` pairs of the client's secret map: every auth key's
/// secret under the key's id, and every destination's relay auth token under
/// its [`destination_relay_secret_id`].
fn client_secret_entries<'a>(
    keys: &'a [AuthKey],
    destinations: &'a [Destination],
) -> impl Iterator<Item = (String, &'a str)> {
    keys.iter()
        .map(|k| (k.id.clone(), k.secret.as_str()))
        .chain(destinations.iter().map(|d| {
            (
                destination_relay_secret_id(&d.id),
                d.relay_auth_token.as_deref().unwrap_or_default(),
            )
        }))
}

/// The `(id, secret)` pairs of the server's secret map: its identity key, its
/// authentication key and its relay auth token.
fn server_secret_entries(server: &ServerConfig) -> impl Iterator<Item = (String, &str)> {
    [
        (SERVER_IDENTITY_SECRET_ID, server.secret.as_str()),
        (SERVER_AUTH_SECRET_ID, server.auth_secret.as_str()),
        (
            SERVER_RELAY_SECRET_ID,
            server.relay_auth_token.as_deref().unwrap_or_default(),
        ),
    ]
    .into_iter()
    .map(|(id, secret)| (id.to_owned(), secret))
}

/// A role's secrets for its file: the id → secret map of `entries`, sealed
/// under `master` and tagged with the role's sealed `version`, or as it is
/// for the dev store. Secretless entries (lost secrets, destinations without
/// a relay token) are left out so a later load warns about them again instead
/// of loading an empty secret; with nothing left there is nothing to store,
/// and the keychain is not asked for the master key.
fn store_secrets<'a>(
    entries: impl Iterator<Item = (String, &'a str)>,
    master: Master<'_>,
    version: u32,
) -> Result<Option<StoredSecrets>> {
    let map: BTreeMap<String, &str> = entries.filter(|(_, secret)| !secret.is_empty()).collect();
    if map.is_empty() {
        return Ok(None);
    }
    Ok(Some(match master {
        Some(master) => StoredSecrets::Sealed {
            version,
            blob: seal_secrets(&master()?, &map)?,
        },
        None => StoredSecrets::Plain(
            map.into_iter()
                .map(|(id, secret)| (id, secret.to_owned()))
                .collect(),
        ),
    }))
}

/// Seal an id → secret map into a [`StoredSecrets::Sealed`] blob.
fn seal_secrets(master: &[u8; 32], map: &BTreeMap<String, &str>) -> Result<String> {
    let cipher = Aes256Gcm::new(master.into());
    let nonce: [u8; 12] = rand::random();
    let ciphertext = cipher
        .encrypt((&nonce).into(), serde_json::to_vec(map)?.as_slice())
        .map_err(|_| anyhow::anyhow!("Failed to encrypt the secrets"))?;
    Ok(BASE64.encode([&nonce[..], &ciphertext].concat()))
}

/// Decrypt a [`StoredSecrets::Sealed`] blob back into the id → secret map.
/// Fails when the blob is malformed or was sealed under a different master
/// key (i.e. the Safe Storage keychain entry was lost and regenerated).
fn open_secrets(master: &[u8; 32], sealed: &str) -> Result<HashMap<String, String>> {
    let blob = BASE64
        .decode(sealed)
        .context("The sealed blob is not base64")?;
    let (nonce, ciphertext) = blob
        .split_first_chunk::<12>()
        .context("The sealed blob is too short")?;
    let cipher = Aes256Gcm::new(master.into());
    let plain = cipher
        .decrypt(nonce.into(), ciphertext)
        .map_err(|_| anyhow::anyhow!("Failed to decrypt the sealed secrets"))?;
    serde_json::from_slice(&plain).context("Failed to parse the unsealed secrets")
}

/// Drop structurally invalid keys from a (possibly hand-edited) store,
/// keeping the first occurrence of duplicates: an empty id would match
/// destinations with no key picked, duplicate ids break the destinations' references
/// and the keychain keying, malformed or duplicate names break the picker,
/// a public key ID that is not one cannot name a usable key,
/// and a duplicate one means the same keypair was accidentally added
/// twice. The form rejects all of these; this is the backstop.
fn drop_invalid_keys(keys: Vec<AuthKey>) -> Vec<AuthKey> {
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    let mut public_key_ids = std::collections::HashSet::new();
    keys.into_iter()
        .filter(|k| {
            // An empty id would match every destination that has no key picked
            // (`auth_key_id` defaults to empty) — see `find_key`.
            if k.id.is_empty() {
                log::error!("Ignoring key \"{}\": empty key id", k.name);
                return false;
            }
            // Every check before anything is reserved: a dropped entry must
            // not shadow a later valid one sharing its id, name or public
            // key ID.
            if ids.contains(&k.id) {
                log::error!("Ignoring key \"{}\": duplicate key id {}", k.name, k.id);
                return false;
            }
            if is_reserved_secret_id(&k.id) {
                log::error!("Ignoring key \"{}\": reserved key id {}", k.name, k.id);
                return false;
            }
            if !is_valid_name(&k.name) {
                log::error!(
                    "Ignoring key {}: invalid name {:?} (1-64 chars, single spaces \
                     between words only)",
                    k.id,
                    k.name
                );
                return false;
            }
            if names.contains(&k.name) {
                log::error!("Ignoring a key: duplicate key name \"{}\"", k.name);
                return false;
            }
            if parse_public_key_id(&k.public_key_id).as_deref() != Ok(k.public_key_id.as_str()) {
                log::error!(
                    "Ignoring key \"{}\": its public key ID is not canonical",
                    k.name
                );
                return false;
            }
            if public_key_ids.contains(&k.public_key_id) {
                log::error!(
                    "Ignoring key \"{}\": another key already holds its public key ID",
                    k.name
                );
                return false;
            }
            ids.insert(k.id.clone());
            names.insert(k.name.clone());
            public_key_ids.insert(k.public_key_id.clone());
            true
        })
        .collect()
}

/// Drop structurally invalid destinations from a (possibly hand-edited)
/// store, keeping the first occurrence of duplicates: duplicate ids break the
/// selection and the relay-token keying, a name the core would not store as
/// written (or a duplicate one) breaks everything keyed by name, and a
/// duplicate server node id means two destinations for one server, which the
/// core refuses. The form rejects all of these; this is the backstop.
fn drop_invalid(destinations: Vec<Destination>) -> Vec<Destination> {
    let mut ids = std::collections::HashSet::new();
    let mut names = std::collections::HashSet::new();
    let mut servers = std::collections::HashSet::new();
    destinations
        .into_iter()
        .filter(|d| {
            // Every check before anything is reserved: a dropped entry must
            // not shadow a later valid one sharing its id, name or server.
            if ids.contains(&d.id) {
                log::error!("Ignoring destination \"{}\": duplicate id {}", d.name, d.id);
                return false;
            }
            if validate_destination_name(&d.name).as_deref() != Ok(d.name.as_str()) {
                log::error!("Ignoring destination {}: invalid name {:?}", d.id, d.name);
                return false;
            }
            if names.contains(&d.name) {
                log::error!("Ignoring a destination: duplicate name \"{}\"", d.name);
                return false;
            }
            if servers.contains(&d.server_node_id) {
                log::error!(
                    "Ignoring destination \"{}\": another destination already uses its server \
                     node id",
                    d.name
                );
                return false;
            }
            ids.insert(d.id.clone());
            names.insert(d.name.clone());
            servers.insert(d.server_node_id.clone());
            true
        })
        .collect()
}

/// Drop forwards a (possibly hand-edited) store or import file gets wrong —
/// a field the form would reject, or a second forward on one local port —
/// keeping the first occurrence.
fn drop_invalid_forwards(forwards: Vec<PortForward>) -> Vec<PortForward> {
    let mut ids = std::collections::HashSet::new();
    let mut ports = std::collections::HashSet::new();
    forwards
        .into_iter()
        .filter(|f| {
            let well_formed = f.local_port != 0
                && f.remote_port != 0
                && validate_label(&f.label).as_deref() == Ok(f.label.as_str())
                && validate_remote_host(&f.remote_host).as_deref() == Ok(f.remote_host.as_str());
            if !well_formed {
                log::error!("Ignoring forward \"{}\": invalid entry", f.display_name());
                return false;
            }
            // Both checked before either is reserved: a forward dropped for
            // its port must not take its id from a later valid one.
            if ids.contains(&f.id) || ports.contains(&f.local_port) {
                log::error!(
                    "Ignoring forward \"{}\": duplicate id or local port {}",
                    f.display_name(),
                    f.local_port
                );
                return false;
            }
            ids.insert(f.id.clone());
            ports.insert(f.local_port);
            true
        })
        .collect()
}

/// A master key lookup asked at most once: its answer, a failure included, is
/// every caller's. The two loads of a launch share one, so that one answer to
/// the keychain's authorization prompt goes for both roles — a prompt denied
/// for the first is not raised again for the second, which could then load
/// while the first shows a reset warning over a key that is there after all.
struct AskedOnce<'a> {
    lookup: &'a dyn Fn() -> Result<[u8; 32]>,
    answer: std::cell::OnceCell<Result<[u8; 32], String>>,
}

impl<'a> AskedOnce<'a> {
    fn new(lookup: &'a dyn Fn() -> Result<[u8; 32]>) -> Self {
        Self {
            lookup,
            answer: std::cell::OnceCell::new(),
        }
    }

    fn get(&self) -> Result<[u8; 32]> {
        self.answer
            .get_or_init(|| (self.lookup)().map_err(|e| format!("{e:#}")))
            .clone()
            .map_err(|e| anyhow::anyhow!(e))
    }
}

/// Load both roles' parts of the store, each from its own file and each with
/// its own outcome: neither load reads the other's file, so neither role can
/// cost the other anything. They share one master key lookup (see
/// [`AskedOnce`]).
pub fn load_roles() -> (
    Result<Loaded<ClientStore>>,
    Result<Loaded<Option<ServerConfig>>>,
) {
    let backend = match backend() {
        Ok(backend) => backend,
        Err(e) => return (Err(anyhow::anyhow!("{e:#}")), Err(e)),
    };
    load_roles_from(&backend.dir, backend.master())
}

fn load_roles_from(
    dir: &Path,
    master: Master<'_>,
) -> (
    Result<Loaded<ClientStore>>,
    Result<Loaded<Option<ServerConfig>>>,
) {
    let once = master.map(AskedOnce::new);
    let lookup;
    let master: Master<'_> = match &once {
        Some(once) => {
            lookup = || once.get();
            Some(&lookup)
        }
        None => None,
    };
    (load_client_from(dir, master), load_server_from(dir, master))
}

/// The id → secret map out of a role's stored secrets, and why it is empty
/// if they could not be had. A role with none stored never touches the
/// keychain (a store without secrets never prompts), nor does one sealed
/// under another format version than the role's `version`: those are
/// discarded whole, and the role's next save drops the blob. `role` names it
/// in the log.
fn open_stored(
    stored: Option<StoredSecrets>,
    master: Master<'_>,
    version: u32,
    role: &str,
) -> Result<(HashMap<String, String>, Option<SecretsLost>)> {
    match (stored, master) {
        (None, _) => Ok(Default::default()),
        (Some(StoredSecrets::Plain(map)), None) => Ok((map.into_iter().collect(), None)),
        (
            Some(StoredSecrets::Sealed {
                version: sealed, ..
            }),
            Some(_),
        ) if sealed != version => {
            log::warn!(
                "The {role}'s stored secrets were sealed by format version {sealed}, this build \
                 reads version {version}: starting fresh, every one of them must be re-entered"
            );
            Ok((Default::default(), Some(SecretsLost::Version(sealed))))
        }
        (Some(StoredSecrets::Sealed { blob, .. }), Some(master)) => {
            match open_secrets(&master()?, &blob) {
                Ok(map) => Ok((map, None)),
                Err(e) => {
                    log::error!(
                        "Failed to unseal the {role}'s stored secrets (is the file damaged, or \
                         was the \"{SAFE_STORAGE_SERVICE}\" keychain entry replaced?): {e:#}"
                    );
                    Ok((Default::default(), Some(SecretsLost::Unsealable)))
                }
            }
        }
        (Some(StoredSecrets::Plain(_)), Some(_)) => anyhow::bail!(
            "the {role}'s secrets are stored in plaintext, which only a development store \
             ({DEV_CONFIG_ENV}) reads"
        ),
        (Some(StoredSecrets::Sealed { .. }), None) => anyhow::bail!(
            "the {role}'s secrets are sealed, which a development store ({DEV_CONFIG_ENV}) \
             does not read"
        ),
    }
}

/// Load the client's part of the store — the key list and the client — from
/// its own file; empty when nothing has been saved yet. Nothing here reads
/// the server's file, so neither can cost the other anything. Each key's
/// secret and every relay auth token is filled from the file's stored
/// secrets — a missing secret (or a blob the current Safe Storage key can't
/// decrypt) loads as an empty secret with a warning instead of failing.
/// Structurally invalid keys, destinations and forwards are ignored (see the
/// `drop_invalid*` backstops); a destination referencing an unknown key is
/// kept, and the client can't start until a key is picked for it.
fn load_client_from(dir: &Path, master: Master<'_>) -> Result<Loaded<ClientStore>> {
    let file: ClientFile = read_json(&dir.join(CLIENT_FILE))?.unwrap_or_default();
    let mut keys = drop_invalid_keys(file.keys);
    let mut client = file.client;
    let (secrets, secrets_lost) =
        open_stored(file.secrets, master, CLIENT_SEALED_VERSION, "client")?;
    for key in &mut keys {
        match secrets.get(&key.id) {
            Some(secret) => key.secret = secret.clone(),
            None => log::warn!(
                "No stored secret for key \"{}\"; its secret must be re-entered",
                key.name
            ),
        }
    }
    // A relay token is optional, so a missing one is not lost.
    for destination in &mut client.destinations {
        destination.relay_auth_token = secrets
            .get(&destination_relay_secret_id(&destination.id))
            .cloned();
    }
    client.destinations = drop_invalid(std::mem::take(&mut client.destinations));
    client.forwards = drop_invalid_forwards(std::mem::take(&mut client.forwards));
    for destination in &client.destinations {
        if !destination.auth_key_id.is_empty()
            && find_key(&keys, &destination.auth_key_id).is_none()
        {
            log::warn!(
                "Destination \"{}\" references an unknown auth key; pick one to use it",
                destination.name
            );
        }
    }
    Ok(Loaded {
        value: ClientStore { keys, client },
        secrets_lost,
    })
}

/// Load the server from its own file; `None` when none is set up. Its
/// identity key, authentication key and relay auth token are filled from the
/// file's stored secrets, a missing one loading empty with a warning, and
/// structurally invalid authorized clients are ignored (see
/// `drop_invalid_clients`). A file with stored secrets and no server to hold
/// them is refused: no save writes one, so the server's record was lost, and
/// read as "no server" its keys would go with the next server set up.
fn load_server_from(dir: &Path, master: Master<'_>) -> Result<Loaded<Option<ServerConfig>>> {
    let path = dir.join(SERVER_FILE);
    let file: ServerFile = read_json(&path)?.unwrap_or_default();
    let Some(mut server) = file.server else {
        // Told from the file alone: the keychain is not asked.
        anyhow::ensure!(
            file.secrets.is_none(),
            "{} holds a server's secrets but no server",
            path.display()
        );
        return Ok(Loaded {
            value: None,
            secrets_lost: None,
        });
    };
    let (secrets, secrets_lost) =
        open_stored(file.secrets, master, SERVER_SEALED_VERSION, "server")?;
    match secrets.get(SERVER_IDENTITY_SECRET_ID) {
        Some(secret) => server.secret = secret.clone(),
        None => log::warn!("No stored secret for the server; its identity key must be re-entered"),
    }
    match secrets.get(SERVER_AUTH_SECRET_ID) {
        Some(secret) => server.auth_secret = secret.clone(),
        None => log::warn!(
            "No stored secret for the server's authentication key; it must be imported again or \
             replaced"
        ),
    }
    server.relay_auth_token = secrets.get(SERVER_RELAY_SECRET_ID).cloned();
    server.authorized_clients =
        drop_invalid_clients(std::mem::take(&mut server.authorized_clients));
    Ok(Loaded {
        value: Some(server),
        secrets_lost,
    })
}

/// Load the app's own state; a fresh install's when none has been saved yet.
pub fn load_app_state() -> Result<AppState> {
    Ok(read_json(&backend()?.dir.join(APP_FILE))?.unwrap_or_default())
}

/// Persist the key list and the client, secrets sealed, to the client's file
/// — the whole save of that role: one atomic file write covers adds, edits,
/// and deletions alike, and the server's file is not touched. The Safe
/// Storage key is cached after its first use, so routine saves after a
/// forward toggle never touch the keychain (and a client holding no secrets
/// skips it entirely).
pub fn save_client(keys: &[AuthKey], client: &ClientSettings) -> Result<()> {
    let backend = backend()?;
    save_client_to(&backend.dir, backend.master(), keys, client)
}

fn save_client_to(
    dir: &Path,
    master: Master<'_>,
    keys: &[AuthKey],
    client: &ClientSettings,
) -> Result<()> {
    let secrets = store_secrets(
        client_secret_entries(keys, &client.destinations),
        master,
        CLIENT_SEALED_VERSION,
    )?;
    write_json(
        &dir.join(CLIENT_FILE),
        &ClientFileRef {
            keys,
            client,
            secrets,
        },
    )
}

/// Persist the server — or that there is none — to the server's file, its
/// secrets sealed. The client's file is not touched.
pub fn save_server(server: Option<&ServerConfig>) -> Result<()> {
    let backend = backend()?;
    save_server_to(&backend.dir, backend.master(), server)
}

fn save_server_to(dir: &Path, master: Master<'_>, server: Option<&ServerConfig>) -> Result<()> {
    let secrets = match server {
        Some(server) => {
            store_secrets(server_secret_entries(server), master, SERVER_SEALED_VERSION)?
        }
        None => None,
    };
    write_json(&dir.join(SERVER_FILE), &ServerFileRef { server, secrets })
}

/// Persist the app's own state.
pub fn save_app_state(state: AppState) -> Result<()> {
    write_json(&backend()?.dir.join(APP_FILE), &state)
}

/// What an export file carries and an import reads back: the client's
/// destinations and forwards. The proxy ports stay behind — which local ports
/// are free is this computer's business.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Portable {
    #[serde(default)]
    pub destinations: Vec<Destination>,
    #[serde(default)]
    pub forwards: Vec<PortForward>,
}

/// Export the client's destinations and forwards to a user-chosen file.
/// Non-secrets only, whatever the backend: a destination's one secret, its
/// relay auth token, never serializes. Destination ids, forward ids, and the
/// auth-key reference are stripped too — they are app-local keys that mean
/// nothing in another install, not part of the portable data.
pub fn export_client(path: &Path, client: &ClientSettings) -> Result<()> {
    let mut doc = serde_json::json!({
        "destinations": client.destinations,
        "forwards": client.forwards,
    });
    for destination in objects_of(&mut doc, "destinations") {
        destination.remove("id");
        destination.remove("auth_key_id");
    }
    for forward in objects_of(&mut doc, "forwards") {
        forward.remove("id");
    }
    write_json(path, &doc)
}

/// Read an export file back. The destinations come back exactly as the file
/// has them — the caller's merge checks them strictly and refuses the import
/// over any that do not fit, rather than importing a file in part — while
/// forwards a load would drop (a bad field, a second one on a local port) are
/// dropped here too, with logs. The caller merges the result into the current
/// client and assigns final ids; missing ids (the normal export shape) get
/// placeholders here so the entries deserialize. No secret or key reference is
/// imported: neither is ever in an
/// export, and a hand-written auth-key reference is dropped rather than
/// trusted (a hand-written relay auth token never deserializes), so imported
/// destinations come back with both empty.
pub fn import_client(path: &Path) -> Result<Portable> {
    let mut doc: serde_json::Value =
        read_json(path)?.ok_or_else(|| anyhow::anyhow!("{} does not exist", path.display()))?;
    anyhow::ensure!(
        doc.is_object(),
        "{} is not a flextunnel export (destinations and forwards)",
        path.display()
    );
    for destination in objects_of(&mut doc, "destinations") {
        destination
            .entry("id")
            .or_insert_with(|| Destination::new_id().into());
        destination.remove("auth_key_id");
    }
    for forward in objects_of(&mut doc, "forwards") {
        forward
            .entry("id")
            .or_insert_with(|| PortForward::new_id().into());
    }
    let portable: Portable = serde_json::from_value(doc)
        .with_context(|| format!("Failed to parse {}", path.display()))?;
    Ok(Portable {
        destinations: portable.destinations,
        forwards: drop_invalid_forwards(portable.forwards),
    })
}

/// The mutable objects of the array at `key` of a JSON document (empty when
/// absent or not an array).
fn objects_of<'a>(
    doc: &'a mut serde_json::Value,
    key: &str,
) -> impl Iterator<Item = &'a mut serde_json::Map<String, serde_json::Value>> {
    doc.get_mut(key)
        .and_then(|v| v.as_array_mut())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_object_mut())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match std::fs::read(path) {
        Ok(raw) => {
            Ok(Some(serde_json::from_slice(&raw).with_context(|| {
                format!("Failed to parse {}", path.display())
            })?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("Failed to read {}", path.display())),
    }
}

/// Write via a temp file + rename so a crash mid-write can't truncate the file.
fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("settings path has no parent directory"))?;
    std::fs::create_dir_all(dir).with_context(|| format!("Failed to create {}", dir.display()))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(value)?)
        .with_context(|| format!("Failed to write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("Failed to persist {}", path.display()))?;
    Ok(())
}

/// A well-formed key fingerprint for test fixtures, in its canonical form;
/// no key behind it is ever asked for.
#[cfg(test)]
pub(crate) const TEST_FINGERPRINT: &str =
    "SHA384:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> AuthKey {
        AuthKey {
            id: "key1".into(),
            name: "work laptop".into(),
            public_key_id: "mldsa87-id:abc".into(),
            // Distinctive sentinel so the leak-check assertions match the
            // secret *value* and don't collide with field names.
            secret: "ftc-secret-authtok".into(),
        }
    }

    fn client_public_key_id() -> String {
        let key = flextunnel_core::auth::ClientKey::generate().unwrap();
        flextunnel_core::auth::public_key_id(&key.public_key())
    }

    fn server() -> ServerConfig {
        ServerConfig {
            endpoint_id: "endpoint".into(),
            secret: "ftc-secret-identity".into(),
            fingerprint: TEST_FINGERPRINT.into(),
            auth_secret: "ftc-secret-serverauth".into(),
            authorized_clients: vec![AuthorizedClient {
                name: "work laptop".into(),
                public_key_id: "mldsa87-id:abc".into(),
            }],
            allow_implicit_loopback: true,
            routed_domains: vec!["*.internal".into()],
            routed_cidrs: vec!["10.0.0.0/8".into()],
            relay_urls: vec!["https://relay.example".into()],
            relay_auth_token: Some("ftc-secret-serverpsk".into()),
            relay_quic_addr_discovery: false,
            direct_paths: DirectPathSettings {
                exclude_vpn_paths: true,
                exclude_direct_paths: vec!["192.168.191.0/24".into()],
            },
            enabled: true,
        }
    }

    /// A server routes nothing only with the loopback off and both lists
    /// empty; the loopback is on when a stored server says nothing of it.
    #[test]
    fn a_server_routes_nothing_only_without_loopback_or_routes() {
        let mut server = server();
        assert!(!server.routes_nothing());
        server.routed_domains.clear();
        server.routed_cidrs.clear();
        assert!(!server.routes_nothing(), "the loopback is still on");
        server.allow_implicit_loopback = false;
        assert!(server.routes_nothing());
        server.routed_cidrs = vec!["10.0.0.0/8".into()];
        assert!(!server.routes_nothing());

        let stored: ServerConfig = serde_json::from_str(r#"{"endpoint_id": "endpoint"}"#).unwrap();
        assert!(stored.allow_implicit_loopback);
    }

    /// The master key of the tests' sealed stores, and the store that
    /// yields it.
    const MASTER: [u8; 32] = [7u8; 32];

    fn master() -> Result<[u8; 32]> {
        Ok(MASTER)
    }

    /// A keychain that must not be asked.
    fn no_keychain() -> Result<[u8; 32]> {
        panic!("the keychain was asked for the master key")
    }

    /// The blob `keys`' secrets seal into under `master`.
    fn seal(master: [u8; 32], keys: &[AuthKey]) -> String {
        match store_secrets(
            client_secret_entries(keys, &[]),
            Some(&move || Ok(master)),
            CLIENT_SEALED_VERSION,
        )
        .unwrap()
        {
            Some(StoredSecrets::Sealed { blob, .. }) => blob,
            other => panic!("not sealed: {other:?}"),
        }
    }

    fn destination() -> Destination {
        Destination {
            id: "00000000deadbeef".into(),
            name: "prod".into(),
            server_node_id: "node".into(),
            server_fingerprint: crate::config::TEST_FINGERPRINT.into(),
            routed_domains: vec!["*.corp.example".into()],
            routed_cidrs: vec!["10.0.0.0/8".into()],
            auth_key_id: "key1".into(),
            relay_urls: vec!["https://relay.example".into()],
            relay_auth_token: Some("ftc-secret-relaypsk".into()),
            relay_quic_addr_discovery: false,
        }
    }

    fn forward() -> PortForward {
        PortForward {
            id: "aaaa".into(),
            label: "db".into(),
            local_port: 5432,
            remote_host: "db.internal".into(),
            remote_port: 5432,
            enabled: true,
        }
    }

    fn client() -> ClientSettings {
        ClientSettings {
            enabled: true,
            socks_port: Some(1085),
            http_port: Some(8081),
            direct_paths: DirectPathSettings {
                exclude_vpn_paths: false,
                exclude_direct_paths: vec!["10.147.0.0/16".into()],
            },
            destinations: vec![destination()],
            forwards: vec![forward()],
        }
    }

    #[test]
    fn optional_fields_default_when_absent() {
        let d: Destination =
            serde_json::from_str(r#"{"id":"1","name":"n","server_node_id":"abc"}"#).unwrap();
        assert!(d.routed_domains.is_empty() && d.routed_cidrs.is_empty());
        assert!(d.relay_urls.is_empty());
        assert!(d.auth_key_id.is_empty());
    }

    /// A client file that says nothing of the client loads with a fresh one:
    /// enabled, SOCKS5 on its usual port, nothing to reach yet. A saved client
    /// keeps what it says, a switched-off proxy included.
    #[test]
    fn a_missing_client_is_a_fresh_one() {
        let file: ClientFile = serde_json::from_str("{}").unwrap();
        assert_eq!(file.client, ClientSettings::default());
        assert!(file.client.enabled);
        assert_eq!(file.client.socks_port, Some(DEFAULT_SOCKS_PORT));
        assert_eq!(file.client.http_port, None);

        let file: ClientFile =
            serde_json::from_str(r#"{"client":{"enabled":false,"socks_port":null}}"#).unwrap();
        assert!(!file.client.enabled);
        assert_eq!(file.client.socks_port, None);
    }

    /// A store that says nothing of direct paths keeps VPN paths off and
    /// names no network, for the client and for the server; either setting
    /// alone leaves the other at that.
    #[test]
    fn direct_paths_default_to_vpn_paths_kept_off() {
        let fresh = DirectPathSettings::default();
        assert!(fresh.exclude_vpn_paths && fresh.exclude_direct_paths.is_empty());
        assert_eq!(
            fresh.resolve().unwrap(),
            flextunnel_core::transport::endpoint::DirectPaths::default()
        );

        let file: ClientFile = serde_json::from_str(r#"{"client":{"enabled":true}}"#).unwrap();
        assert_eq!(file.client.direct_paths, fresh);
        let file: ServerFile =
            serde_json::from_str(r#"{"server":{"endpoint_id":"endpoint"}}"#).unwrap();
        assert_eq!(file.server.unwrap().direct_paths, fresh);

        let off: DirectPathSettings =
            serde_json::from_str(r#"{"exclude_vpn_paths":false}"#).unwrap();
        assert!(!off.exclude_vpn_paths && off.exclude_direct_paths.is_empty());
        let named: DirectPathSettings =
            serde_json::from_str(r#"{"exclude_direct_paths":["10.147.0.0/16"]}"#).unwrap();
        assert!(named.exclude_vpn_paths);
        let resolved = named.resolve().unwrap();
        assert_eq!(resolved.excluded_networks().len(), 1);

        let bad = DirectPathSettings {
            exclude_direct_paths: vec!["zt0".into()],
            ..fresh
        };
        assert!(bad.resolve().is_err());
    }

    #[test]
    fn secret_never_serializes_in_store() {
        let client_json = serde_json::to_string(&ClientFileRef {
            keys: &[key()],
            client: &client(),
            secrets: None,
        })
        .unwrap();
        let server_json = serde_json::to_string(&ServerFileRef {
            server: Some(&server()),
            secrets: None,
        })
        .unwrap();
        let client_doc: serde_json::Value = serde_json::from_str(&client_json).unwrap();
        let server_doc: serde_json::Value = serde_json::from_str(&server_json).unwrap();
        // Checked over both files at once.
        let json = format!("{client_json}\n{server_json}");
        assert!(
            !json.contains("ftc-secret-authtok"),
            "secret leaked: {json}"
        );
        assert!(
            !json.contains("ftc-secret-identity"),
            "server secret leaked: {json}"
        );
        assert!(
            !json.contains("ftc-secret-serverauth"),
            "server authentication key leaked: {json}"
        );
        assert!(
            json.contains(&format!("\"fingerprint\":\"{TEST_FINGERPRINT}\"")),
            "key fingerprint dropped: {json}"
        );
        // The server's public identity and settings persist.
        assert!(
            json.contains("\"endpoint_id\":\"endpoint\""),
            "endpoint id dropped: {json}"
        );
        assert!(json.contains("*.internal"), "tunnel set dropped: {json}");
        // The non-secret halves of the key persist, as does the destination's
        // reference to it.
        assert!(
            json.contains("mldsa87-id:abc"),
            "public key ID dropped: {json}"
        );
        assert!(
            json.contains("\"auth_key_id\":\"key1\""),
            "reference dropped: {json}"
        );
        // `enabled` is runtime-only on forwards and must not leak either; the
        // server's is its persisted intent.
        let forward = &client_doc["client"]["forwards"][0];
        assert_eq!(forward["local_port"], 5432);
        assert!(
            forward.get("enabled").is_none(),
            "forward enabled leaked: {json}"
        );
        assert_eq!(
            server_doc["server"]["enabled"], true,
            "server enabled dropped: {json}"
        );
        assert_eq!(
            client_doc["client"]["enabled"], true,
            "client enabled dropped: {json}"
        );
        assert_eq!(client_doc["client"]["destinations"][0]["name"], "prod");
        // Each file holds its own role and nothing of the other.
        assert!(client_doc.get("server").is_none(), "{client_json}");
        assert!(
            server_doc.get("client").is_none() && server_doc.get("keys").is_none(),
            "{server_json}"
        );
        // The relay tokens are secrets: sealed, never plaintext.
        assert!(
            !json.contains("relay_auth_token"),
            "relay token field leaked: {json}"
        );
        assert!(
            !json.contains("ftc-secret-relaypsk"),
            "destination relay token leaked: {json}"
        );
        assert!(
            !json.contains("ftc-secret-serverpsk"),
            "server relay token leaked: {json}"
        );
    }

    /// Each role's secrets seal into a blob of its own, which holds nothing of
    /// the other role's.
    #[test]
    fn sealed_secrets_roundtrip_without_leaking_plaintext() {
        let mut no_relay = destination();
        no_relay.id = "00000000feedface".into();
        no_relay.relay_auth_token = None;
        let (keys, destinations, server) = ([key()], [destination(), no_relay], server());
        let sealed = |entries: Option<StoredSecrets>| match entries {
            Some(StoredSecrets::Sealed { version, blob }) => (version, blob),
            other => panic!("not sealed: {other:?}"),
        };
        let (client_version, client_blob) = sealed(
            store_secrets(
                client_secret_entries(&keys, &destinations),
                Some(&master),
                CLIENT_SEALED_VERSION,
            )
            .unwrap(),
        );
        let (server_version, server_blob) = sealed(
            store_secrets(
                server_secret_entries(&server),
                Some(&master),
                SERVER_SEALED_VERSION,
            )
            .unwrap(),
        );
        assert_eq!(client_version, CLIENT_SEALED_VERSION);
        assert_eq!(server_version, SERVER_SEALED_VERSION);
        for blob in [&client_blob, &server_blob] {
            for secret in [
                "ftc-secret-authtok",
                "ftc-secret-identity",
                "ftc-secret-serverauth",
                "ftc-secret-relaypsk",
                "ftc-secret-serverpsk",
            ] {
                assert!(!blob.contains(secret), "{secret} leaked: {blob}");
            }
        }

        let map = open_secrets(&MASTER, &client_blob).unwrap();
        // The destination without a relay token seals nothing.
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(
            map.get("key1").map(String::as_str),
            Some("ftc-secret-authtok")
        );
        assert_eq!(
            map.get(&destination_relay_secret_id(&destination().id))
                .map(String::as_str),
            Some("ftc-secret-relaypsk")
        );

        let map = open_secrets(&MASTER, &server_blob).unwrap();
        assert_eq!(map.len(), 3, "{map:?}");
        assert_eq!(
            map.get(SERVER_IDENTITY_SECRET_ID).map(String::as_str),
            Some("ftc-secret-identity")
        );
        assert_eq!(
            map.get(SERVER_AUTH_SECRET_ID).map(String::as_str),
            Some("ftc-secret-serverauth")
        );
        assert_eq!(
            map.get(SERVER_RELAY_SECRET_ID).map(String::as_str),
            Some("ftc-secret-serverpsk")
        );
    }

    /// Secretless keys stay out of the seal (so a load warns about them),
    /// and an all-secretless list stores no secrets at all, without the
    /// keychain being asked for the master key.
    #[test]
    fn secretless_keys_are_not_sealed() {
        let mut lost = key();
        lost.secret = String::new();

        let stored = store_secrets(
            client_secret_entries(std::slice::from_ref(&lost), &[]),
            Some(&no_keychain),
            CLIENT_SEALED_VERSION,
        )
        .unwrap();
        assert!(stored.is_none(), "{stored:?}");

        let mut other = key();
        other.id = "key2".into();
        let sealed = seal(MASTER, &[lost, other]);
        let map = open_secrets(&MASTER, &sealed).unwrap();
        assert_eq!(map.keys().collect::<Vec<_>>(), ["key2"]);
    }

    /// A blob sealed under another format version of its role's is discarded
    /// whole, before the keychain is asked for the master key: no secret
    /// loads, and it is not an unseal failure.
    #[test]
    fn a_blob_of_another_sealed_version_starts_fresh() {
        for version in [0, CLIENT_SEALED_VERSION + 1] {
            let stored = StoredSecrets::Sealed {
                version,
                blob: seal(MASTER, &[key()]),
            };
            let (secrets, lost) = open_stored(
                Some(stored),
                Some(&no_keychain),
                CLIENT_SEALED_VERSION,
                "client",
            )
            .unwrap();
            assert!(secrets.is_empty(), "version {version}: {secrets:?}");
            assert_eq!(lost, Some(SecretsLost::Version(version)));
        }
        // No secrets stored: nothing lost, and the keychain is left alone.
        let (secrets, lost) =
            open_stored(None, Some(&no_keychain), CLIENT_SEALED_VERSION, "client").unwrap();
        assert!(secrets.is_empty() && lost.is_none());
    }

    /// A blob the master key does not open loads no secret and says so; one
    /// stored for the other kind of store is refused rather than read.
    #[test]
    fn stored_secrets_open_only_as_they_were_stored() {
        let sealed = || StoredSecrets::Sealed {
            version: CLIENT_SEALED_VERSION,
            blob: seal(MASTER, &[key()]),
        };
        let plain =
            || StoredSecrets::Plain(BTreeMap::from([("key1".to_string(), "s".to_string())]));

        let (secrets, lost) = open_stored(
            Some(sealed()),
            Some(&master),
            CLIENT_SEALED_VERSION,
            "client",
        )
        .unwrap();
        assert_eq!(secrets["key1"], "ftc-secret-authtok");
        assert_eq!(lost, None);

        let other_master = || Ok([8u8; 32]);
        let (secrets, lost) = open_stored(
            Some(sealed()),
            Some(&other_master),
            CLIENT_SEALED_VERSION,
            "client",
        )
        .unwrap();
        assert!(secrets.is_empty());
        assert_eq!(lost, Some(SecretsLost::Unsealable));

        // A keychain that cannot be read is an error, not lost secrets.
        let denied = || anyhow::bail!("keychain access denied");
        let e = open_stored(
            Some(sealed()),
            Some(&denied),
            CLIENT_SEALED_VERSION,
            "client",
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("denied"), "{e:#}");

        let (secrets, lost) =
            open_stored(Some(plain()), None, CLIENT_SEALED_VERSION, "client").unwrap();
        assert_eq!(secrets["key1"], "s");
        assert_eq!(lost, None);
        assert!(
            open_stored(
                Some(plain()),
                Some(&master),
                CLIENT_SEALED_VERSION,
                "client"
            )
            .is_err()
        );
        assert!(open_stored(Some(sealed()), None, CLIENT_SEALED_VERSION, "client").is_err());
    }

    /// A blob sealed under a different master key (a replaced Safe Storage
    /// entry) or malformed base64 must fail loudly, not decrypt to garbage.
    #[test]
    fn unsealing_rejects_wrong_key_and_malformed_blobs() {
        let sealed = seal(MASTER, &[key()]);
        assert!(
            open_secrets(&[8u8; 32], &sealed).is_err(),
            "wrong master key"
        );
        assert!(open_secrets(&[7u8; 32], "not base64!").is_err());
        assert!(
            open_secrets(&[7u8; 32], "AAAA").is_err(),
            "shorter than a nonce"
        );
    }

    #[test]
    fn client_start_blockers() {
        let keys = [key()];
        assert_eq!(client().start_blocker(&keys), None);
        assert!(client().is_ready(&keys));

        let empty = ClientSettings::default();
        assert!(
            empty
                .start_blocker(&keys)
                .unwrap()
                .contains("Add a destination")
        );

        let mut lost = key();
        lost.secret = String::new();
        let blocker = client().start_blocker(&[lost]).unwrap();
        assert!(
            blocker.contains("work laptop") && blocker.contains("Keys pane"),
            "{blocker}"
        );

        assert!(
            client().start_blocker(&[]).unwrap().contains("no auth key"),
            "dangling key reference"
        );
        let mut unpicked = client();
        unpicked.destinations[0].auth_key_id = String::new();
        assert!(
            unpicked
                .start_blocker(&keys)
                .unwrap()
                .contains("no auth key")
        );

        let mut serverless = client();
        serverless.destinations[0].server_node_id = String::new();
        assert!(
            serverless
                .start_blocker(&keys)
                .unwrap()
                .contains("server node id")
        );

        let mut unpinned = client();
        unpinned.destinations[0].server_fingerprint = String::new();
        assert!(
            unpinned
                .start_blocker(&keys)
                .unwrap()
                .contains("no server key fingerprint")
        );
        for bad in ["SHA256:abc", "nope", "SHA384:tooshort"] {
            let mut mispinned = client();
            mispinned.destinations[0].server_fingerprint = bad.into();
            let blocker = mispinned.start_blocker(&keys).unwrap();
            assert!(
                blocker.contains("invalid server key fingerprint"),
                "{bad:?}: {blocker}"
            );
        }

        // The destinations' routes are checked together, by the core's table.
        let mut bad_route = client();
        bad_route.destinations[0].routed_cidrs = vec!["not-a-cidr".into()];
        assert!(bad_route.start_blocker(&keys).unwrap().contains("routes"));
        let mut overlap = client();
        let mut second = destination();
        second.id = "second".into();
        second.name = "staging".into();
        second.server_node_id = "node-2".into();
        overlap.destinations.push(second);
        let blocker = overlap.start_blocker(&keys).unwrap();
        assert!(blocker.contains("both route"), "{blocker}");
        overlap.destinations[1].routed_domains.clear();
        overlap.destinations[1].routed_cidrs.clear();
        assert_eq!(overlap.start_blocker(&keys), None, "a host alone is enough");
        assert_eq!(overlap.route_table().unwrap().names().count(), 2);

        // One destination that cannot be used is held; the client starts with
        // the other. With neither usable, it cannot start.
        assert_eq!(overlap.held_blocker(&keys), None);
        overlap.destinations[1].server_fingerprint = String::new();
        assert_eq!(
            overlap.start_blocker(&keys),
            None,
            "starts with the usable one"
        );
        let (held, why) = overlap.held_blocker(&keys).unwrap();
        assert_eq!(held.name, "staging");
        let held = why;
        assert!(
            held.contains("\"staging\" has no server key fingerprint"),
            "{held}"
        );
        overlap.destinations[0].auth_key_id = String::new();
        let blocker = overlap.start_blocker(&keys).unwrap();
        assert!(
            blocker.contains("no auth key"),
            "the first one's reason: {blocker}"
        );
    }

    /// Each destination sees the overlaps it takes part in, from its own
    /// side: what another destination takes from it, or what it takes.
    #[test]
    fn overlaps_are_told_from_each_side() {
        let dest = |host: &str, domains: &[&str], cidrs: &[&str]| Destination {
            id: host.into(),
            name: host.into(),
            server_node_id: format!("node-{host}"),
            server_fingerprint: crate::config::TEST_FINGERPRINT.into(),
            routed_domains: domains.iter().map(|d| d.to_string()).collect(),
            routed_cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
            auth_key_id: String::new(),
            relay_urls: Vec::new(),
            relay_auth_token: None,
            relay_quic_addr_discovery: true,
        };
        let destinations = [
            dest("nas", &["*.corp.example"], &["10.0.0.0/8"]),
            dest("lab", &["*.dev.corp.example"], &["10.1.0.0/16"]),
            dest("wiki", &["wiki.example"], &[]),
        ];
        let table = route_table_of(&destinations).unwrap();
        assert_eq!(
            overlap_lines(&table, 0),
            [
                "*.corp.example contains lab's narrower *.dev.corp.example",
                "10.0.0.0/8 contains lab's narrower 10.1.0.0/16",
            ]
        );
        assert_eq!(
            overlap_lines(&table, 1),
            [
                "*.dev.corp.example is inside nas's broader *.corp.example",
                "10.1.0.0/16 is inside nas's broader 10.0.0.0/8",
            ]
        );
        assert!(overlap_lines(&table, 2).is_empty());
    }

    /// A rule's server check is the running destination's grade of it from
    /// what the server said on its latest connection, and is unknown until
    /// one has, or for a rule the running destination does not have.
    #[test]
    fn a_rule_is_checked_against_the_servers_routes() {
        let mut status = DestinationStatus {
            name: "nas".into(),
            server_node_id: String::new(),
            state: flextunnel_core::proxy::DestinationState::Connected,
            connected_since: None,
            open_streams: 0,
            waiting: 0,
            client_node_id: None,
            failed_attempts: 0,
            next_attempt_at: None,
            last_error: None,
            routed_domains: Vec::new(),
            routed_cidrs: Vec::new(),
            relay_urls: Vec::new(),
            server_routes: None,
            server_routes_error: None,
            server_coverage: Default::default(),
            server_routes_pending: false,
        };
        assert_eq!(
            server_coverage(Some(&status), "*.corp.example", false),
            None
        );
        assert_eq!(server_coverage(None, "*.corp.example", false), None);
        let routes = flextunnel_core::proxy::ServerRoutes {
            routed_domains: vec!["*.corp.example".into()],
            routed_cidrs: vec!["10.0.0.0/16".into()],
        };
        let own = RoutedSet::new(
            &[
                "*.corp.example".into(),
                "api.corp.example".into(),
                "*".into(),
                "wiki.example".into(),
            ],
            &[
                "10.0.0.0/8".into(),
                "10.0.1.0/24".into(),
                "192.168.0.0/16".into(),
            ],
        )
        .unwrap();
        status.server_coverage = std::sync::Arc::new(routes.coverage_of(&own).unwrap());
        status.server_routes = Some(routes);
        assert_eq!(
            server_coverage(Some(&status), "*.other.example", false),
            None,
            "not a running rule"
        );
        for (rule, cidr, coverage) in [
            ("*.corp.example", false, Coverage::Full),
            ("api.corp.example", false, Coverage::Full),
            ("*", false, Coverage::Partial),
            ("wiki.example", false, Coverage::None),
            ("10.0.0.0/8", true, Coverage::Partial),
            ("10.0.1.0/24", true, Coverage::Full),
            ("192.168.0.0/16", true, Coverage::None),
        ] {
            assert_eq!(
                server_coverage(Some(&status), rule, cidr),
                Some(coverage),
                "{rule}"
            );
        }

        // These lists carry no implicit loopback: the server refuses it.
        assert!(loopback_refused(Some(&status)));
        status.server_routes = Some(flextunnel_core::proxy::ServerRoutes {
            routed_domains: vec!["*.localhost.flextunnel.internal".into()],
            routed_cidrs: Vec::new(),
        });
        assert!(!loopback_refused(Some(&status)));
        status.server_routes = None;
        assert!(!loopback_refused(Some(&status)), "not known yet");
        assert!(!loopback_refused(None));
    }

    #[test]
    fn server_start_blockers() {
        let mut ready = server();
        assert_eq!(ready.start_blocker(), None);
        ready.authorized_clients.clear();
        assert_eq!(ready.start_blocker(), None, "no client yet still starts");
        let mut lost = server();
        lost.secret = String::new();
        assert!(
            lost.start_blocker().unwrap().contains("identity"),
            "lost identity"
        );
        let mut no_auth_key = server();
        no_auth_key.auth_secret = String::new();
        assert!(
            no_auth_key
                .start_blocker()
                .unwrap()
                .contains("authentication key"),
            "no authentication key"
        );
    }

    #[test]
    fn invalid_and_duplicate_clients_are_dropped() {
        let (a_key, b_key) = (client_public_key_id(), client_public_key_id());
        let client = |name: &str, public_key_id: &str| AuthorizedClient {
            name: name.into(),
            public_key_id: public_key_id.into(),
        };
        let kept = drop_invalid_clients(vec![
            client("laptop", &a_key),
            client("laptop", &b_key),
            // Dropped for its key, so it doesn't reserve "phone".
            client("phone", &a_key),
            client(" padded", &b_key),
            client("garbage", "mldsa87-id:nope"),
            client("spaced", &format!(" {b_key}")),
            client("phone", &b_key),
        ]);
        assert_eq!(
            kept,
            vec![client("laptop", &a_key), client("phone", &b_key)]
        );
    }

    #[test]
    fn invalid_and_duplicate_keys_are_dropped() {
        let mut a = key();
        a.public_key_id = client_public_key_id();
        let mut same_id = a.clone();
        same_id.name = "other".into();
        same_id.public_key_id = client_public_key_id();
        let mut same_name = a.clone();
        same_name.id = "key2".into();
        same_name.public_key_id = client_public_key_id();
        let mut same_public = a.clone();
        same_public.id = "key3".into();
        same_public.name = "same pubkey".into();
        let mut bad_name = a.clone();
        bad_name.id = "key4".into();
        bad_name.name = " padded ".into();
        bad_name.public_key_id = client_public_key_id();
        let mut empty_id = a.clone();
        empty_id.id = String::new();
        empty_id.name = "no id".into();
        empty_id.public_key_id = client_public_key_id();
        // What is no key of this format cannot be half of a usable one: a
        // key of another format, or one not in its canonical spelling.
        let mut not_a_key = a.clone();
        not_a_key.id = "key6".into();
        not_a_key.name = "no key".into();
        not_a_key.public_key_id = "ed25519-pub:abc".into();
        let mut respelled = a.clone();
        respelled.id = "key7".into();
        respelled.name = "respelled".into();
        respelled.public_key_id = format!(" {}", client_public_key_id());
        // Dropped for its key, so `not_a_key` took neither its id nor its
        // name from the valid entry after it.
        let mut after_dropped = a.clone();
        after_dropped.id = not_a_key.id.clone();
        after_dropped.name = not_a_key.name.clone();
        after_dropped.public_key_id = client_public_key_id();
        // A destination's relay token's slot in the client's secret map.
        let mut destination_relay_id = a.clone();
        destination_relay_id.id = destination_relay_secret_id("00000000deadbeef");
        destination_relay_id.name = "destination relay".into();
        destination_relay_id.public_key_id = client_public_key_id();
        let mut unique = a.clone();
        unique.id = "key5".into();
        unique.name = "home".into();
        unique.public_key_id = client_public_key_id();

        let kept = drop_invalid_keys(vec![
            a.clone(),
            same_id,
            same_name,
            same_public,
            bad_name,
            empty_id,
            not_a_key,
            respelled,
            after_dropped.clone(),
            destination_relay_id,
            unique.clone(),
        ]);
        assert_eq!(kept, vec![a, after_dropped, unique]);
    }

    #[test]
    fn invalid_and_duplicate_destinations_are_dropped() {
        let a = destination();
        let variant = |id: &str, host: &str, server: &str| Destination {
            id: id.into(),
            name: host.into(),
            server_node_id: server.into(),
            server_fingerprint: crate::config::TEST_FINGERPRINT.into(),
            ..destination()
        };
        let unique = variant("d", "staging", "unique");
        // A fingerprint that is none keeps its destination, and so the routes
        // it holds back from going direct: it waits to be edited (see
        // `client_start_blockers`).
        let mut bad_pin = variant("p", "pinless", "pinless-server");
        bad_pin.server_fingerprint = "SHA256:abc".into();
        // Dropped for its server, "late"; so neither its id nor its
        // host is taken from the entry after it.
        let late = variant("late", "late", "late-server");
        let kept = drop_invalid(vec![
            a.clone(),
            variant("b", "b", "node"),
            variant("00000000deadbeef", "c", "other"),
            variant("n", "prod", "elsewhere"),
            variant("late", "late", "node"),
            late.clone(),
            // Not the form the core stores: uppercase, an address, reserved.
            variant("u", "Upper", "upper"),
            variant("i", "10.0.0.1", "address"),
            variant("r", "flextunnel.internal", "reserved"),
            variant("e", "", "hostless"),
            bad_pin.clone(),
            unique.clone(),
        ]);
        assert_eq!(kept, vec![a, late, bad_pin, unique]);
    }

    #[test]
    fn invalid_and_duplicate_forwards_are_dropped() {
        let a = forward();
        let variant = |id: &str, local_port: u16, remote_host: &str| PortForward {
            id: id.into(),
            local_port,
            remote_host: remote_host.into(),
            ..forward()
        };
        let unique = variant("bbbb", 5433, "db.internal");
        // "cccc" is dropped for its port, which must not cost this one its id.
        let reused_id = variant("cccc", 5434, "db.internal");
        let kept = drop_invalid_forwards(vec![
            a.clone(),
            variant("cccc", 5432, "other.internal"),
            reused_id.clone(),
            variant("aaaa", 6000, "other.internal"),
            variant("dddd", 0, "db.internal"),
            variant("eeee", 7000, "bad..name"),
            variant("ffff", 7001, " padded "),
            unique.clone(),
        ]);
        assert_eq!(kept, vec![a, reused_id, unique]);
    }

    #[test]
    fn export_strips_ids_and_import_regenerates_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.json");

        export_client(&path, &client()).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("\"id\""), "ids leaked into the export: {raw}");
        assert!(
            !raw.contains("auth_key_id"),
            "app-local key reference leaked into the export: {raw}"
        );
        assert!(
            !raw.contains("ftc-secret-relaypsk") && !raw.contains("relay_auth_token"),
            "relay auth token leaked into the export: {raw}"
        );
        // The proxy ports, the on/off switch and the direct paths kept off
        // are this computer's own.
        assert!(
            !raw.contains("socks_port") && !raw.contains("enabled") && !raw.contains("exclude_"),
            "{raw}"
        );
        // The non-secret relay setting it pairs with still travels.
        assert!(
            raw.contains("https://relay.example"),
            "relay urls dropped: {raw}"
        );

        let imported = import_client(&path).unwrap();
        assert_eq!(imported.destinations.len(), 1);
        let d = &imported.destinations[0];
        assert!(!d.id.is_empty(), "placeholder destination id assigned");
        assert!(d.auth_key_id.is_empty());
        assert_eq!(d.relay_auth_token, None);
        assert_eq!(d.relay_urls, destination().relay_urls);
        // …and so does what it says of them.
        assert!(!destination().relay_quic_addr_discovery);
        assert!(!d.relay_quic_addr_discovery);
        assert_eq!(d.name, destination().name);
        assert_eq!(d.routed_domains, destination().routed_domains);
        assert_eq!(imported.forwards.len(), 1);
        assert!(
            !imported.forwards[0].id.is_empty(),
            "placeholder forward id assigned"
        );
        assert_eq!(imported.forwards[0].local_port, forward().local_port);
    }

    /// Hand-written files can carry the relay token or an auth-key reference;
    /// both are dropped rather than trusted, same as if never written.
    #[test]
    fn import_drops_untrusted_fields_present_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.json");
        std::fs::write(
            &path,
            r#"{"destinations":[{"name":"prod","server_node_id":"node",
                 "auth_key_id":"key1",
                 "relay_urls":["https://relay.example"],
                 "relay_auth_token":"ftc-secret-relaypsk"}]}"#,
        )
        .unwrap();

        let imported = import_client(&path).unwrap();
        assert_eq!(imported.destinations.len(), 1);
        assert!(imported.destinations[0].auth_key_id.is_empty());
        assert_eq!(imported.destinations[0].relay_auth_token, None);
        assert_eq!(
            imported.destinations[0].relay_urls,
            vec!["https://relay.example"]
        );
        // Left out of the file, QUIC address discovery is on.
        assert!(imported.destinations[0].relay_quic_addr_discovery);
        assert!(imported.forwards.is_empty());

        // A file of another shape — a bare list — is refused, not read as empty.
        std::fs::write(&path, r#"[{"name":"prod","server_node_id":"node"}]"#).unwrap();
        let e = import_client(&path).unwrap_err();
        assert!(
            format!("{e:#}").contains("not a flextunnel export"),
            "{e:#}"
        );
        assert!(import_client(&dir.path().join("missing.json")).is_err());
    }

    #[test]
    fn name_format_rules() {
        assert!(is_valid_name("prod"));
        assert!(is_valid_name("staging aws kube"));

        assert!(!is_valid_name(""));
        assert!(!is_valid_name(" prod"));
        assert!(!is_valid_name("prod "));
        assert!(!is_valid_name("staging  aws"));
        assert!(!is_valid_name("staging\taws"));
        assert!(!is_valid_name("staging\naws"));
        assert!(!is_valid_name(&"a".repeat(65)));
    }

    /// What a save of both roles leaves in `dir`, by file name.
    fn files_in(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// [`key`] with the public key ID of a real key, which a load keeps (see
    /// `drop_invalid_keys`).
    fn real_key() -> AuthKey {
        AuthKey {
            public_key_id: client_public_key_id(),
            ..key()
        }
    }

    /// [`server`] with an authorized client a load keeps.
    fn real_server() -> ServerConfig {
        let mut server = server();
        server.authorized_clients[0].public_key_id = client_public_key_id();
        server
    }

    /// [`client`] under `key` as a load gives it back: a forward's `enabled`
    /// is runtime-only, so it comes back off.
    fn loaded_client(key: &AuthKey) -> ClientStore {
        let mut client = client();
        client.forwards[0].enabled = false;
        ClientStore {
            keys: vec![key.clone()],
            client,
        }
    }

    #[test]
    fn the_dev_store_roundtrips_with_secrets_and_missing_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("nested").join("dev");

        let empty = load_client_from(&dir, None).unwrap();
        assert_eq!(empty.value, ClientStore::default());
        assert_eq!(empty.secrets_lost, None);
        let empty = load_server_from(&dir, None).unwrap();
        assert!(empty.value.is_none() && empty.secrets_lost.is_none());

        let (key, server) = (real_key(), real_server());
        save_client_to(&dir, None, std::slice::from_ref(&key), &client()).unwrap();
        save_server_to(&dir, None, Some(&server)).unwrap();
        assert_eq!(files_in(&dir), [CLIENT_FILE, SERVER_FILE]);
        let raw = std::fs::read_to_string(dir.join(CLIENT_FILE)).unwrap();
        assert!(
            raw.contains("\"key1\": \"ftc-secret-authtok\""),
            "secret missing: {raw}"
        );
        assert!(
            raw.contains("\"relay:00000000deadbeef\": \"ftc-secret-relaypsk\""),
            "destination relay token missing: {raw}"
        );
        assert!(!raw.contains("ftc-secret-identity"), "{raw}");
        let raw = std::fs::read_to_string(dir.join(SERVER_FILE)).unwrap();
        assert!(
            raw.contains("\"identity\": \"ftc-secret-identity\""),
            "server secret missing: {raw}"
        );
        assert!(
            raw.contains("\"auth\": \"ftc-secret-serverauth\""),
            "server authentication key missing: {raw}"
        );
        assert!(
            raw.contains("\"relay\": \"ftc-secret-serverpsk\""),
            "server relay token missing: {raw}"
        );
        assert!(!raw.contains("ftc-secret-authtok"), "{raw}");

        let loaded = load_client_from(&dir, None).unwrap();
        assert_eq!(loaded.value, loaded_client(&key));
        assert_eq!(loaded.secrets_lost, None);
        let loaded = load_server_from(&dir, None).unwrap();
        assert_eq!(loaded.value, Some(server));
        assert_eq!(loaded.secrets_lost, None);

        // A server that is deleted leaves no secret behind.
        save_server_to(&dir, None, None).unwrap();
        let raw = std::fs::read_to_string(dir.join(SERVER_FILE)).unwrap();
        assert!(!raw.contains("ftc-secret"), "{raw}");
        assert!(load_server_from(&dir, None).unwrap().value.is_none());
    }

    /// A server file whose server is gone while its secrets are still there
    /// is refused, not read as "no server" — whose next save would drop the
    /// keys. The keychain is not asked to tell. A deleted server's file, with
    /// neither, loads as none.
    #[test]
    fn secrets_without_a_server_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        save_server_to(dir, Some(&master), Some(&real_server())).unwrap();
        let path = dir.join(SERVER_FILE);
        let mut doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        doc["server"] = serde_json::Value::Null;
        std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        let e = load_server_from(dir, Some(&no_keychain)).unwrap_err();
        assert!(format!("{e:#}").contains("but no server"), "{e:#}");

        save_server_to(dir, Some(&no_keychain), None).unwrap();
        let loaded = load_server_from(dir, Some(&no_keychain)).unwrap();
        assert!(loaded.value.is_none() && loaded.secrets_lost.is_none());
    }

    /// `FLEXTUNNEL_DEV_CONFIG` unset or empty leaves the dev store off; any
    /// other value turns it on — a path that is not Unicode included, as the
    /// OS gave it, rather than read as unset and the real store used.
    #[test]
    fn the_dev_store_is_off_only_when_unset() {
        use std::ffi::OsString;
        assert_eq!(dev_config_dir(None).unwrap(), None);
        assert_eq!(dev_config_dir(Some(OsString::new())).unwrap(), None);
        assert_eq!(
            dev_config_dir(Some("/tmp/dev store".into())).unwrap(),
            Some(PathBuf::from("/tmp/dev store"))
        );
        if let Ok(dir) = store_dir() {
            for default in ["1", "true"] {
                assert_eq!(
                    dev_config_dir(Some(default.into())).unwrap(),
                    Some(dir.join("dev"))
                );
            }
        }

        #[cfg(unix)]
        let not_unicode = {
            use std::os::unix::ffi::OsStringExt;
            OsString::from_vec(b"/tmp/dev-\xff".to_vec())
        };
        #[cfg(windows)]
        let not_unicode = {
            use std::os::windows::ffi::OsStringExt;
            OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800])
        };
        assert!(not_unicode.to_str().is_none());
        assert_eq!(
            dev_config_dir(Some(not_unicode.clone())).unwrap(),
            Some(PathBuf::from(not_unicode))
        );
    }

    #[test]
    fn the_sealed_store_roundtrips_without_plaintext_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (key, server) = (real_key(), real_server());
        save_client_to(dir, Some(&master), std::slice::from_ref(&key), &client()).unwrap();
        save_server_to(dir, Some(&master), Some(&server)).unwrap();
        for file in [CLIENT_FILE, SERVER_FILE] {
            let raw = std::fs::read_to_string(dir.join(file)).unwrap();
            assert!(!raw.contains("ftc-secret"), "{file} leaked a secret: {raw}");
            assert!(raw.contains("\"sealed\""), "{file}: {raw}");
        }
        let loaded = load_client_from(dir, Some(&master)).unwrap();
        assert_eq!(loaded.value, loaded_client(&key));
        assert_eq!(loaded.secrets_lost, None);
        let loaded = load_server_from(dir, Some(&master)).unwrap();
        assert_eq!(loaded.value, Some(server));
        assert_eq!(loaded.secrets_lost, None);

        // A store without a secret never asks the keychain, to save or load.
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let mut secretless = client();
        secretless.destinations[0].relay_auth_token = None;
        save_client_to(dir, Some(&no_keychain), &[], &secretless).unwrap();
        save_server_to(dir, Some(&no_keychain), None).unwrap();
        load_client_from(dir, Some(&no_keychain)).unwrap();
        load_server_from(dir, Some(&no_keychain)).unwrap();
    }

    /// A client file that does not parse — here a key saved under a field
    /// name this build does not know — fails the client's load alone: the
    /// server loads whole, and resetting the client (saving an empty one)
    /// leaves the server's file as it was. And the other way round.
    #[test]
    fn a_role_that_does_not_parse_leaves_the_other_alone() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (key, server) = (real_key(), real_server());
        save_client_to(dir, Some(&master), std::slice::from_ref(&key), &client()).unwrap();
        save_server_to(dir, Some(&master), Some(&server)).unwrap();
        let read = |file: &str| std::fs::read(dir.join(file)).unwrap();
        let (client_saved, server_saved) = (read(CLIENT_FILE), read(SERVER_FILE));

        // The client's file goes bad.
        std::fs::write(
            dir.join(CLIENT_FILE),
            r#"{"keys":[{"id":"key1","name":"work laptop","authorized_key":"mldsa87-id:abc"}]}"#,
        )
        .unwrap();
        let e = load_client_from(dir, Some(&master)).unwrap_err();
        assert!(format!("{e:#}").contains(CLIENT_FILE), "{e:#}");
        let loaded = load_server_from(dir, Some(&master)).unwrap();
        assert_eq!(loaded.value.as_ref(), Some(&server));
        assert_eq!(loaded.secrets_lost, None);
        // Starting the client fresh writes its file only.
        save_client_to(dir, Some(&master), &[], &ClientSettings::default()).unwrap();
        assert_eq!(read(SERVER_FILE), server_saved);
        assert_eq!(
            load_client_from(dir, Some(&master)).unwrap().value,
            ClientStore::default()
        );

        // The server's file goes bad.
        std::fs::write(dir.join(CLIENT_FILE), &client_saved).unwrap();
        std::fs::write(
            dir.join(SERVER_FILE),
            r#"{"server":{"endpoint_id":"endpoint","authorized_clients":[{"name":"laptop"}]}}"#,
        )
        .unwrap();
        let e = load_server_from(dir, Some(&master)).unwrap_err();
        assert!(format!("{e:#}").contains(SERVER_FILE), "{e:#}");
        let loaded = load_client_from(dir, Some(&master)).unwrap();
        assert_eq!(loaded.value, loaded_client(&key));
        assert_eq!(loaded.secrets_lost, None);
        // Starting the server fresh writes its file only.
        save_server_to(dir, Some(&master), None).unwrap();
        assert_eq!(read(CLIENT_FILE), client_saved);
        assert!(
            load_server_from(dir, Some(&master))
                .unwrap()
                .value
                .is_none()
        );

        // Not even a file that is no JSON at all reaches the other role.
        std::fs::write(dir.join(SERVER_FILE), "{").unwrap();
        assert!(load_server_from(dir, Some(&master)).is_err());
        assert_eq!(
            load_client_from(dir, Some(&master)).unwrap().value,
            loaded_client(&key)
        );
    }

    /// Each role's file put in the other's place (swapped in a restore) is
    /// refused by both loads, rather than read as a client and a server with
    /// nothing saved — which the next save would write over them.
    #[test]
    fn a_role_does_not_load_the_other_roles_file() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (key, server) = (real_key(), real_server());
        save_client_to(dir, Some(&master), std::slice::from_ref(&key), &client()).unwrap();
        save_server_to(dir, Some(&master), Some(&server)).unwrap();
        let swap = dir.join("swap.json");
        std::fs::rename(dir.join(CLIENT_FILE), &swap).unwrap();
        std::fs::rename(dir.join(SERVER_FILE), dir.join(CLIENT_FILE)).unwrap();
        std::fs::rename(&swap, dir.join(SERVER_FILE)).unwrap();

        let e = load_client_from(dir, Some(&master)).unwrap_err();
        assert!(format!("{e:#}").contains("unknown field `server`"), "{e:#}");
        let e = load_server_from(dir, Some(&master)).unwrap_err();
        assert!(format!("{e:#}").contains("unknown field"), "{e:#}");
    }

    /// The two loads of a launch ask the keychain for the master key once,
    /// and a failure is both roles' answer: a prompt denied for the client is
    /// not raised again for the server.
    #[test]
    fn both_loads_share_one_master_key_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (key, server) = (real_key(), real_server());
        save_client_to(dir, Some(&master), std::slice::from_ref(&key), &client()).unwrap();
        save_server_to(dir, Some(&master), Some(&server)).unwrap();

        let asked = std::cell::Cell::new(0);
        let granted = || {
            asked.set(asked.get() + 1);
            Ok(MASTER)
        };
        let (loaded_client_store, loaded_server) = load_roles_from(dir, Some(&granted));
        assert_eq!(asked.get(), 1);
        assert_eq!(loaded_client_store.unwrap().value, loaded_client(&key));
        assert_eq!(loaded_server.unwrap().value, Some(server));

        // Denied the first time, it would be granted the second.
        asked.set(0);
        let denied_once = || {
            asked.set(asked.get() + 1);
            anyhow::ensure!(asked.get() > 1, "keychain access denied");
            Ok(MASTER)
        };
        let (loaded_client_store, loaded_server) = load_roles_from(dir, Some(&denied_once));
        assert_eq!(asked.get(), 1);
        for e in [
            format!("{:#}", loaded_client_store.unwrap_err()),
            format!("{:#}", loaded_server.unwrap_err()),
        ] {
            assert!(e.contains("denied"), "{e}");
        }

        // A store without a secret asks for nothing, and so does a plaintext one.
        let dir = tempfile::tempdir().unwrap();
        let (client_store, no_server) = load_roles_from(dir.path(), Some(&no_keychain));
        assert_eq!(client_store.unwrap().value, ClientStore::default());
        assert!(no_server.unwrap().value.is_none());
        let (client_store, no_server) = load_roles_from(dir.path(), None);
        assert!(client_store.is_ok() && no_server.is_ok());
    }

    /// One role's secrets sealed under another format version are lost to
    /// that role alone: the other's still open.
    #[test]
    fn a_role_sealed_under_another_version_leaves_the_other_alone() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let (key, server) = (real_key(), real_server());
        save_client_to(dir, Some(&master), std::slice::from_ref(&key), &client()).unwrap();
        save_server_to(dir, Some(&master), Some(&server)).unwrap();
        let reversion = |file: &str, version: u32| {
            let path = dir.join(file);
            let mut doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            doc["secrets"]["sealed"]["version"] = version.into();
            std::fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        };

        reversion(CLIENT_FILE, CLIENT_SEALED_VERSION + 1);
        let loaded = load_client_from(dir, Some(&master)).unwrap();
        assert_eq!(
            loaded.secrets_lost,
            Some(SecretsLost::Version(CLIENT_SEALED_VERSION + 1))
        );
        // The settings are there, without their secrets.
        assert_eq!(loaded.value.keys[0].name, "work laptop");
        assert!(loaded.value.keys[0].secret.is_empty());
        assert_eq!(loaded.value.client.destinations[0].relay_auth_token, None);
        let loaded = load_server_from(dir, Some(&master)).unwrap();
        assert_eq!(loaded.value.as_ref(), Some(&server));
        assert_eq!(loaded.secrets_lost, None);

        reversion(CLIENT_FILE, CLIENT_SEALED_VERSION);
        reversion(SERVER_FILE, SERVER_SEALED_VERSION + 1);
        let loaded = load_server_from(dir, Some(&master)).unwrap();
        assert_eq!(
            loaded.secrets_lost,
            Some(SecretsLost::Version(SERVER_SEALED_VERSION + 1))
        );
        let lost = loaded.value.unwrap();
        assert_eq!(lost.endpoint_id, "endpoint");
        assert!(lost.secret.is_empty() && lost.auth_secret.is_empty());
        assert_eq!(lost.relay_auth_token, None);
        let loaded = load_client_from(dir, Some(&master)).unwrap();
        assert_eq!(loaded.value, loaded_client(&key));
        assert_eq!(loaded.secrets_lost, None);
    }

    /// `FLEXTUNNEL_KEYCHAIN` takes `mock` or nothing: a typo is not the real
    /// keychain.
    #[test]
    fn the_mock_keychain_is_asked_for_by_name_only() {
        use std::ffi::OsStr;
        assert!(!mock_keychain(None).unwrap());
        assert!(mock_keychain(Some(OsStr::new("mock"))).unwrap());
        for wrong in ["", "Mock", "memory", "1"] {
            let e = mock_keychain(Some(OsStr::new(wrong))).unwrap_err();
            assert!(
                format!("{e:#}").contains("only value it takes"),
                "{wrong:?}: {e:#}"
            );
        }
    }

    /// On the mock keychain the Safe Storage key is generated on first use,
    /// kept in the store's entry, and sealed secrets open under it — the
    /// path a `FLEXTUNNEL_KEYCHAIN=mock` run takes. The only test that installs
    /// a keychain store, so the process-wide store and key cache are its own.
    #[test]
    fn the_mock_keychain_holds_the_safe_storage_key() {
        keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
        let master = safe_storage_key().unwrap();
        let entry = keyring_core::Entry::new(SAFE_STORAGE_SERVICE, SAFE_STORAGE_USER).unwrap();
        assert_eq!(entry.get_password().unwrap(), BASE64.encode(master));
        let sealed = seal(master, &[key()]);
        let opened = open_secrets(&safe_storage_key().unwrap(), &sealed).unwrap();
        assert_eq!(opened["key1"], "ftc-secret-authtok");
    }
}
