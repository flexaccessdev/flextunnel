//! The iced daemon state machine: a sidebar of the client, its destinations
//! and the app's server plus a detail pane, driven alongside the system tray.
//! The two roles weigh the same and either can go unused. The client is one
//! session over every destination — its optional proxy ports and its port
//! forwards — that connects to a destination when something is first sent to
//! it; the server is a flextunnel server run in-process (the app hosts one;
//! its lock, per identity, is shared with the CLI). Each is enabled or
//! disabled, started with the app while enabled, and every save applies at
//! once — the client's in place, the server's by restarting it. The daemon
//! owns all state, so closing the window (which destroys it) loses nothing —
//! the tray re-opens it on demand. Tray/menu events are forwarded from
//! tray-icon's handlers into a channel drained by a
//! [`Subscription`], so a tray click wakes the runtime even while no window
//! exists; a 500 ms tick keeps the snapshots and the tray state fresh the rest
//! of the time.

use crate::autostart;
use crate::config::{
    self, AuthKey, AuthorizedClient, ClientSettings, DEFAULT_HTTP_PORT, DEFAULT_SOCKS_PORT,
    Destination, DirectPathSettings, Portable, ServerConfig,
};
use crate::icon;
use crate::logging;
use crate::server_session::{self, ServerPhase, ServerSnapshot};
use crate::tray::{self, Tray};
use crate::tunnel::{
    self, CLIENT_THREAD_NAME, ClientPhase, ClientSnapshot, ClientSpec, Controller, DestinationId,
    RoutesQuery,
};
use crate::view;
use flextunnel_core::flexaccess_iroh::local_network::{LocalNetworkStatus, local_network_status};
use flextunnel_core::forwards::{
    PortForward, disable_failed_forwards, parse_port, validate_label, validate_remote_host,
};
use flextunnel_core::proxy::{
    DestinationStatus, RouteSpec, RouteTable, ServerRoutes, validate_destination_name,
};
use flextunnel_core::transport::paths::ConnectionSnapshot;
use iced::futures::Stream;
use iced::{Element, Size, Subscription, Task, window};
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tray_icon::TrayIconEvent;
use tray_icon::menu::MenuEvent;

/// One of the app's two roles. Each has its own part of the store — its own
/// file, loaded, reset and saved without the other's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// The client: its settings, destinations and forwards, and the auth keys.
    Client,
    /// The server the app hosts.
    Server,
}

impl Role {
    /// The role as a sentence names it.
    fn name(self) -> &'static str {
        match self {
            Role::Client => "client",
            Role::Server => "server",
        }
    }
}

/// Why a role's saved part of the store could not be used whole at launch
/// (see [`Resets`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum StoreReset {
    /// The role's secrets were sealed under another sealed format version
    /// (see `config::SecretsLost::Version`), which this build discards.
    Version(u32),
    /// The role's sealed secrets do not open under the keychain's current
    /// master key (see `config::SecretsLost::Unsealable`): the file is
    /// damaged, or the Safe Storage entry was deleted or replaced — which
    /// restoring it undoes.
    Unsealable,
    /// The role's file did not load at all (it does not parse, or the
    /// keychain could not be read): the role runs on empty settings, which a
    /// save would write over the whole file. The error, for the warning.
    Unreadable(String),
}

/// An install's first launch: register the app as a login item and record
/// that it was done (`record(true)`), returning whether both happened. The
/// record is written first and nothing is registered without it: a
/// registration with no record would be made again at the next launch, over
/// a switch-off the user made from the tray in between, which leaves no
/// trace of its own. A registration that fails takes the record back, so
/// that either failure is retried next launch.
fn set_up_login_item(
    record: impl Fn(bool) -> anyhow::Result<()>,
    register: impl FnOnce() -> anyhow::Result<()>,
) -> bool {
    if let Err(e) = record(true) {
        log::error!(
            "Not registering as a login item: the app's state could not be saved first: {e:#}"
        );
        return false;
    }
    match register() {
        Ok(()) => {
            log::info!("First launch: registered as a login item");
            true
        }
        Err(e) => {
            log::error!("Failed to register as a login item: {e:#}");
            if let Err(e) = record(false) {
                log::error!("Failed to save the app's state: {e:#}");
            }
            false
        }
    }
}

/// A role's part of the store as [`App::boot`] takes it: what loaded — its
/// empty default when the file did not load at all — and why that is not
/// what is on disk, if it isn't.
fn loaded_or_reset<T: Default>(
    role: Role,
    loaded: anyhow::Result<config::Loaded<T>>,
) -> (T, Option<StoreReset>) {
    match loaded {
        Ok(loaded) => {
            let reset = loaded.secrets_lost.map(|lost| match lost {
                config::SecretsLost::Version(version) => StoreReset::Version(version),
                config::SecretsLost::Unsealable => StoreReset::Unsealable,
            });
            (loaded.value, reset)
        }
        Err(e) => {
            log::error!("The {}'s settings did not load: {e:#}", role.name());
            (T::default(), Some(StoreReset::Unreadable(format!("{e:#}"))))
        }
    }
}

/// The roles whose part of the store is not what is on disk this launch,
/// each until the user chooses what becomes of it. Such a role is locked: its
/// file is not saved meanwhile — a save would replace what is on disk with
/// only what was entered since — so it stays there, for the build that wrote
/// it or for once the cause is fixed, and its panes offer nothing to change.
/// The other role is not held up: it loaded from its own file, runs, and
/// saves there.
///
/// A locked role's warning is a modal over the window, with three answers:
/// quit, start the role fresh, or not now. Not now puts the warning away for
/// this launch and leaves the role locked, so that the other role can be
/// used without first deciding the fate of this one's settings.
#[derive(Default)]
pub struct Resets {
    client: Option<PendingReset>,
    server: Option<PendingReset>,
}

struct PendingReset {
    why: StoreReset,
    /// Put away with "Not now": the role stays locked, its warning hidden
    /// until it is asked for again.
    deferred: bool,
}

impl Resets {
    fn new(client: Option<StoreReset>, server: Option<StoreReset>) -> Self {
        let pending = |why| PendingReset {
            why,
            deferred: false,
        };
        Self {
            client: client.map(pending),
            server: server.map(pending),
        }
    }

    fn of_mut(&mut self, role: Role) -> &mut Option<PendingReset> {
        match role {
            Role::Client => &mut self.client,
            Role::Server => &mut self.server,
        }
    }

    /// Whether `role`'s part of the store is not to be changed or saved.
    pub fn locked(&self, role: Role) -> bool {
        match role {
            Role::Client => self.client.is_some(),
            Role::Server => self.server.is_some(),
        }
    }

    /// The warning waiting for an answer, if any, and whose it is: the
    /// client's first, then the server's. Each is answered on its own.
    pub fn warning(&self) -> Option<(Role, &StoreReset)> {
        [(Role::Client, &self.client), (Role::Server, &self.server)]
            .into_iter()
            .find_map(|(role, reset)| match reset {
                Some(reset) if !reset.deferred => Some((role, &reset.why)),
                _ => None,
            })
    }

    /// Put `role`'s warning away, the role staying locked.
    fn defer(&mut self, role: Role) {
        if let Some(reset) = self.of_mut(role) {
            reset.deferred = true;
        }
    }

    /// Bring `role`'s warning back, if the role is locked.
    fn review(&mut self, role: Role) {
        if let Some(reset) = self.of_mut(role) {
            reset.deferred = false;
        }
    }

    /// `role` was started fresh, its file written: unlock it.
    fn clear(&mut self, role: Role) {
        *self.of_mut(role) = None;
    }
}

/// What the detail pane shows (the sidebar's selected row).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Selection {
    /// Nothing set up yet: the pane points at the sidebar, offering neither
    /// role as the one to pick.
    Empty,
    /// The client pane: its on/off switch, proxy ports and port forwards.
    Client,
    Destination(DestinationId),
    /// The server pane — or, with no server set up, its welcome, whose
    /// buttons open the setup form.
    Server,
    Keys,
    Logs,
}

/// How a [`Notice`] reads, and how long it stays.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NoticeKind {
    /// Something was done: it goes away by itself.
    Done,
    /// Something to know or to do next: it stays until dismissed or replaced.
    Note,
    /// Something did not work: it stays until dismissed or replaced.
    Failed,
}

/// The window's one status line: what the last action did, or why it did
/// not. It is drawn over the bottom of the detail pane, not in it, so it is
/// seen wherever the pane is scrolled to and moves nothing when it comes and
/// goes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Notice {
    pub kind: NoticeKind,
    pub text: String,
    shown_at: Instant,
}

impl Notice {
    fn new(kind: NoticeKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            shown_at: Instant::now(),
        }
    }

    /// Whether a notice shown for `age` has been up long enough to go: only
    /// one that says something was done, after the time it takes to read —
    /// three seconds and a little more per character, twelve at most.
    fn expired(&self, age: Duration) -> bool {
        let reading = Duration::from_millis(3000 + 60 * self.text.chars().count() as u64);
        self.kind == NoticeKind::Done && age >= reading.min(Duration::from_secs(12))
    }
}

/// An action that takes two clicks: the first arms it — its button then says
/// what a second click does — and the second does it (see [`Armed`]). One is
/// armed at a time, app-wide.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Confirm {
    DeleteDestination(DestinationId),
    /// By forward id.
    DeleteForward(String),
    /// By key id.
    DeleteKey(String),
    /// Copy the secret of the key with this id to the clipboard.
    ExportKey(String),
    DeleteServer,
    /// By public key ID.
    RemoveClient(String),
    /// Copy the server's identity secret to the clipboard.
    ExportServerSecret,
    /// Copy the server's authentication key secret to the clipboard.
    ExportServerAuthSecret,
    /// Leave a destination or server settings form whose changes are not
    /// saved.
    DiscardForm,
}

/// The armed [`Confirm`], and since when.
struct Armed {
    what: Confirm,
    at: Instant,
}

impl Armed {
    /// A second click sooner than this is the other half of a double click,
    /// not a confirmation: the button it lands on is the one just clicked.
    const SETTLE: Duration = Duration::from_millis(500);
    /// Left alone this long, the action is no longer armed: a button that
    /// deletes on one click is not left behind for a later, unrelated click.
    const EXPIRY: Duration = Duration::from_secs(8);
}

impl Message {
    /// Whether a discard asked about (see [`App::holds_unsaved_form`]) is
    /// still asked after this: after what the user did not do — the clock,
    /// a result coming in — and at the clicks it holds back, which answer it
    /// themselves. Closing the window withdraws it, by the title bar or by
    /// the tray's icon: both arrive as [`Message::WindowClosed`].
    fn keeps_discard_question(&self) -> bool {
        match self {
            Message::Tick
            | Message::SetupTray
            | Message::TrayIcon(_)
            | Message::WindowOpened
            | Message::ServerRoutesFetched(..)
            | Message::ExportPicked(_)
            | Message::ImportPicked(_)
            | Message::Select(_)
            | Message::AddDestination
            | Message::SetUpServer => true,
            Message::TrayMenu(id) => id == tray::MENU_SET_UP_SERVER,
            _ => false,
        }
    }
}

/// Take a click on a two-click action at `now`: whether it is the confirming
/// one. The first click arms `what` (in place of whatever was armed) and the
/// next one on it confirms — unless it follows too closely to be meant (see
/// [`Armed::SETTLE`]), which leaves it armed.
fn confirm_click(armed: &mut Option<Armed>, what: Confirm, now: Instant) -> bool {
    match armed {
        Some(current) if current.what == what => {
            if now.duration_since(current.at) < Armed::SETTLE {
                return false;
            }
            *armed = None;
            true
        }
        _ => {
            *armed = Some(Armed { what, at: now });
            false
        }
    }
}

/// How a destination stands in the client session right now.
pub enum DestinationLive<'a> {
    /// The client is not running: nothing reaches any destination.
    Stopped,
    /// The client runs, but not with this destination as saved — it was just
    /// added or edited, and the session is taking it in.
    Applying,
    /// The client runs, but not with this destination as saved, and won't
    /// until what this says is fixed: it runs on as it was.
    NotApplied(String),
    /// The destination's state in the running session.
    Live(&'a DestinationStatus),
}

/// One entry of the destination form's auth-key picker. Keys are picked by name
/// (names are unique — see `drop_invalid_keys`); the id travels along so the
/// selection maps back to the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyChoice {
    pub id: String,
    pub name: String,
}

impl std::fmt::Display for KeyChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)
    }
}

#[derive(Debug, Clone)]
pub enum Message {
    Tick,
    SetupTray,
    TrayMenu(String),
    TrayIcon(TrayIconEvent),
    WindowOpened,
    WindowClosed(window::Id),
    Select(Selection),
    CopyText(String),
    /// An edit attempt on a read-only field (shown in a text input only so
    /// its value can be selected and copied by hand): ignored.
    ReadOnlyEdited,
    /// Put the [`Notice`] away.
    DismissNotice,
    /// Tab and Shift+Tab: move the keyboard focus to the next or the
    /// previous field.
    FocusNext,
    FocusPrevious,
    /// Escape, with no field focused: put away what is on top — the
    /// connection-path modal, an armed two-click action, the notice.
    Escape,
    /// Fetch the selected destination's current iroh connection path
    /// (relay/direct) once and open the modal showing it.
    ShowConnPath,
    /// Close the connection-path modal.
    DismissConnPath,
    /// Answers to a role's store reset warning (see [`Resets`]): quit with
    /// what is on disk left untouched, start that role fresh, saving its part
    /// of the store without what could not be read, or put the warning away
    /// with the role left locked. The other role's part is not written by
    /// any of them.
    StoreResetQuit,
    StoreResetContinue(Role),
    StoreResetLater(Role),
    /// A locked role's pane asks for its warning back.
    StoreResetReview(Role),
    // Client
    /// The client pane's Enabled switch and the tray's Enable/Disable item —
    /// the client's only on/off control: enabled, it runs (starting with the
    /// app); disabled, it stops and stays stopped across launches.
    SetClientEnabled(bool),
    /// Open the client pane's proxy-ports form.
    EditProxies,
    SocksEnabledToggled(bool),
    SocksPortChanged(String),
    HttpEnabledToggled(bool),
    HttpPortChanged(String),
    ProxyFormSave,
    ProxyFormCancel,
    /// Open the client pane's direct-paths form.
    EditDirectPaths,
    ExcludeVpnPathsToggled(bool),
    ExcludeDirectPathsChanged(String),
    DirectPathsFormSave,
    DirectPathsFormCancel,
    ExportClient,
    ImportClient,
    ExportPicked(Option<std::path::PathBuf>),
    ImportPicked(Option<std::path::PathBuf>),
    // Destinations
    AddDestination,
    EditDestination(DestinationId),
    DeleteDestination(DestinationId),
    // Destination form
    DestinationNameChanged(String),
    ServerNodeIdChanged(String),
    ServerFingerprintChanged(String),
    DestinationRoutedDomainsChanged(String),
    DestinationRoutedCidrsChanged(String),
    /// Ask the form's server what it routes, to fill the two routed fields.
    FetchServerRoutes,
    /// The server's answer to the fetch numbered so (see [`RoutesFetch`]).
    ServerRoutesFetched(u64, Result<ServerRoutes, String>),
    /// Pick a shared auth key for the destination being edited.
    AuthKeyPicked(KeyChoice),
    /// Open the Keys pane's add-key form inside the destination form, to
    /// import a key (paste its secret) or generate one; once saved it is the
    /// destination's key.
    DestinationAddKey,
    RelayUrlsChanged(String),
    RelayAuthTokenChanged(String),
    RelayQuicAddrDiscoveryToggled(bool),
    DestinationFormSave,
    DestinationFormCancel,
    // Auth keys (the Keys pane)
    AddKey,
    EditKey(String),
    DeleteKey(String),
    /// Copy the key's secret to the clipboard (two-click, like delete) so it
    /// can be imported on another device.
    ExportKey(String),
    KeyNameChanged(String),
    KeySecretChanged(String),
    /// Fill the key form's secret field with a freshly generated keypair.
    KeyGenerateSecret,
    KeyFormSave,
    KeyFormCancel,
    // Forwards
    AddForward,
    EditForward(String),
    DeleteForward(String),
    ToggleForward(String, bool),
    FormLabelChanged(String),
    FormLocalPortChanged(String),
    FormRemoteHostChanged(String),
    FormRemotePortChanged(String),
    FormEnabledToggled(bool),
    FormSave,
    FormCancel,
    // Server
    /// Show the server's welcome (or the server, once set up): the sidebar's
    /// "Set up server…" and the tray's.
    SetUpServer,
    /// Open the setup form from the welcome.
    BeginServerSetup,
    /// Open the server's settings form (tunnel set and relays).
    EditServer,
    DeleteServer,
    /// The server pane's Enabled switch and the tray's Enable/Disable item —
    /// the server's only on/off control: enabled, it runs (starting with the
    /// app); disabled, it stops and stays stopped across launches.
    SetServerEnabled(bool),
    /// The setup form's identity: import an existing key (`true`) or use the
    /// generated one.
    ServerImportToggled(bool),
    ServerImportSecretChanged(String),
    /// The setup form's generated identity: roll a different one.
    ServerRegenerateIdentity,
    ServerRoutedDomainsChanged(String),
    ServerRoutedCidrsChanged(String),
    ServerRelayUrlsChanged(String),
    ServerRelayAuthTokenChanged(String),
    ServerAllowImplicitLoopbackToggled(bool),
    ServerRelayQuicAddrDiscoveryToggled(bool),
    ServerExcludeVpnPathsToggled(bool),
    ServerExcludeDirectPathsChanged(String),
    ServerFormSave,
    ServerFormCancel,
    // Authorized clients (the server pane)
    AuthorizeClient,
    ClientNameChanged(String),
    ClientPublicKeyIdChanged(String),
    ClientFormSave,
    ClientFormCancel,
    /// Two-click removal, by public key ID.
    RemoveClient(String),
    // Server identity
    /// Copy the identity secret to the clipboard (two-click), to move the
    /// server to another computer.
    ExportServerSecret,
    /// Open the identity form: a new identity, or (`true`) an imported key —
    /// how a lost identity is restored, or replaced when its key is gone for
    /// good.
    ReplaceIdentity(bool),
    IdentityImportToggled(bool),
    IdentitySecretChanged(String),
    IdentityRegenerate,
    IdentityFormSave,
    IdentityFormCancel,
    // Server authentication key
    /// Copy the authentication key's secret to the clipboard (two-click), to
    /// move the server to another computer.
    ExportServerAuthSecret,
    /// Open the authentication key form: a new key, or (`true`) an imported
    /// one — how a lost key is restored, a moved server's brought along, or
    /// the key replaced.
    ReplaceServerKey(bool),
    ServerKeyImportToggled(bool),
    ServerKeySecretChanged(String),
    ServerKeyRegenerate,
    ServerKeyFormSave,
    ServerKeyFormCancel,
    // Logs
    LogFilterChanged(LogFilter),
    OpenLogFolder,
    /// Open the system's Local Network access settings (macOS).
    OpenLocalNetworkSettings,
    CopyLogs,
}

/// The Logs pane's filter: everything, the client session's threads
/// (`[client]`), or the server's (`[server]`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LogFilter {
    #[default]
    All,
    Client,
    Server,
}

impl std::fmt::Display for LogFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            LogFilter::All => "All",
            LogFilter::Client => "Client",
            LogFilter::Server => "Server",
        })
    }
}

/// The fields that take the keyboard focus when their form opens to add
/// something, by widget id.
pub const FIELD_DESTINATION_NAME: &str = "destination-name";
pub const FIELD_KEY_NAME: &str = "key-name";
pub const FIELD_FORWARD_LABEL: &str = "forward-label";
pub const FIELD_CLIENT_KEY_ID: &str = "client-public-key-id";

/// A comma-separated list field, trimmed, empty entries dropped.
fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// What already holds a local port of the client. Its proxy front-ends and its
/// forwards share one namespace of local ports, whichever destination a
/// forward goes through and whether or not it is switched on: a local port
/// always means the same thing.
#[derive(Debug, PartialEq, Eq)]
enum PortOwner<'a> {
    Socks,
    Http,
    Forward(&'a PortForward),
}

impl PortOwner<'_> {
    /// The owner in words. A forward is named with the destination that
    /// carries it by `table`, when one does: several destinations often have a
    /// forward for the same service, with much the same name.
    fn describe(&self, table: Option<&RouteTable>) -> String {
        let forward = match self {
            Self::Socks => return "the SOCKS5 proxy".into(),
            Self::Http => return "the HTTP proxy".into(),
            Self::Forward(forward) => forward,
        };
        let name = forward.display_name();
        match view::forward_route(table, forward).flatten() {
            Some(destination) => format!("forward \"{name}\" via {destination}"),
            None => format!("forward \"{name}\""),
        }
    }
}

/// What already holds `port`, if anything does. `exclude_proxies` skips the
/// proxy ports (their own form edits them); `exclude_forward` skips the
/// forward being edited.
fn port_owner<'a>(
    client: &'a ClientSettings,
    port: u16,
    exclude_proxies: bool,
    exclude_forward: Option<&str>,
) -> Option<PortOwner<'a>> {
    if !exclude_proxies {
        if client.socks_port == Some(port) {
            return Some(PortOwner::Socks);
        }
        if client.http_port == Some(port) {
            return Some(PortOwner::Http);
        }
    }
    client
        .forwards
        .iter()
        .find(|f| f.local_port == port && Some(f.id.as_str()) != exclude_forward)
        .map(PortOwner::Forward)
}

/// A forward form's local port that is taken: what to say about it, and the
/// next port nothing of the client's holds, to offer instead. Whether another
/// program holds that one is only known once the forward binds it.
#[derive(Debug, PartialEq, Eq)]
pub struct PortCollision {
    pub message: String,
    pub free_port: Option<u16>,
}

/// The server a forward goes through, by the client's destinations and the
/// `table` made of them.
fn forward_server<'a>(
    client: &'a ClientSettings,
    table: Option<&RouteTable>,
    forward: &PortForward,
) -> Option<&'a str> {
    let name = view::forward_route(table, forward)??;
    client
        .destinations
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(name))
        .map(|d| d.server_node_id.as_str())
}

/// How many skipped forwards an import's notice names before it only counts.
const MAX_SKIPPED_NAMED: usize = 3;

/// What an import changed, for its notice.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub destinations_added: usize,
    pub destinations_replaced: usize,
    pub forwards_added: usize,
    /// The ids of the forwards the import replaced (matched by local port).
    pub forwards_replaced: Vec<String>,
    /// Imported forwards left out, each with what holds its local port here:
    /// a proxy, or a forward to somewhere else.
    pub forwards_skipped: Vec<String>,
    /// The names of replaced destinations whose relay auth token was dropped:
    /// the import changed their relays, and a token is for the relays it was
    /// entered with.
    pub relay_tokens_needed: Vec<String>,
}

impl std::fmt::Display for ImportSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Imported: {} destination(s) added, {} replaced; {} forward(s) added, {} replaced",
            self.destinations_added,
            self.destinations_replaced,
            self.forwards_added,
            self.forwards_replaced.len()
        )?;
        match self.forwards_skipped.as_slice() {
            [] => f.write_str(".")?,
            skipped => {
                let named = &skipped[..skipped.len().min(MAX_SKIPPED_NAMED)];
                write!(
                    f,
                    ", {} skipped because the local port is already used here: {}",
                    skipped.len(),
                    named.join("; ")
                )?;
                match skipped.len() - named.len() {
                    0 => f.write_str(".")?,
                    more => write!(f, "; and {more} more.")?,
                }
            }
        }
        if !self.relay_tokens_needed.is_empty() {
            write!(
                f,
                " The relays of {} changed: its relay auth token was cleared — enter the \
                 new relays' token if they need one.",
                self.relay_tokens_needed.join(", ")
            )?;
        }
        Ok(())
    }
}

/// The client with an imported set of destinations and forwards merged in, or
/// why they do not fit. An import is all or nothing: the file's destinations
/// are checked first, every one of them, the way the form checks one — a name,
/// server node id or relay list the client could not start with, or a name or
/// server the file names twice, rejects the import before anything is merged,
/// rather than quietly leaving an entry out or saving one that stops every
/// destination from starting.
///
/// A destination whose server node id is already here replaces that
/// destination's settings but keeps its id and auth-key reference — and its
/// relay auth token, unless the import changes its relays: a token is for
/// the relays it was entered with and is not sent to others. Any other
/// destination is added with a fresh id, no key picked and no relay token —
/// imports never carry them. A forward on a local port already forwarded
/// replaces that forward (stopped, like any imported one) when it is the same
/// one brought up to date: to the same remote endpoint, or through the same
/// server. One that goes elsewhere is left out, and so is one on a proxy's
/// port. Any other is added. The merged destinations must still make one valid
/// routing table — a name or a route claimed twice rejects the whole import,
/// leaving the client as it was.
///
/// The imported routes apply to everything the client carries, the forwards
/// kept here included, as when a destination is edited by hand: a narrower
/// route in the file can move one to another destination. Its row, and the
/// notice when it is why a forward was left out, name the new one.
fn merge_imported(
    client: &ClientSettings,
    imported: Portable,
) -> Result<(ClientSettings, ImportSummary), String> {
    let mut incoming_destinations = imported.destinations;
    let (mut names, mut servers) = (
        std::collections::HashSet::new(),
        std::collections::HashSet::new(),
    );
    for destination in &mut incoming_destinations {
        // Stored the way the core spells them, like what is typed into the
        // form: one server is one id, so the match against the destinations
        // already here (and the duplicate check below) is on that spelling.
        destination.name = validate_destination_name(&destination.name)?;
        let named = |e: String| format!("destination \"{}\": {e}", destination.name);
        destination.server_node_id =
            parse_server_node_id(&destination.server_node_id).map_err(named)?;
        // A file may leave the fingerprint out (a hand-written one): the
        // destination then waits for it, like one without a key. One that is
        // there is stored in its canonical form, like one typed into the form.
        if !destination.server_fingerprint.trim().is_empty() {
            destination.server_fingerprint =
                parse_server_fingerprint(&destination.server_fingerprint).map_err(named)?;
        } else {
            destination.server_fingerprint = String::new();
        }
        // An import carries no token, so its relays stand on their own.
        check_relays(
            &destination.relay_urls,
            None,
            destination.relay_quic_addr_discovery,
        )
        .map_err(named)?;
        if !names.insert(destination.name.clone()) {
            return Err(format!(
                "the file has destination \"{}\" more than once",
                destination.name
            ));
        }
        if !servers.insert(destination.server_node_id.clone()) {
            return Err(format!(
                "the file has more than one destination for server {} (\"{}\" is one)",
                destination.server_node_id, destination.name
            ));
        }
    }

    let mut merged = client.clone();
    let mut summary = ImportSummary::default();
    for mut incoming in incoming_destinations {
        match merged
            .destinations
            .iter()
            .position(|d| d.server_node_id == incoming.server_node_id)
        {
            Some(pos) => {
                let current = &merged.destinations[pos];
                incoming.id = current.id.clone();
                incoming.auth_key_id = current.auth_key_id.clone();
                incoming.relay_auth_token = if incoming.relay_urls == current.relay_urls {
                    current.relay_auth_token.clone()
                } else {
                    // Worth a word only where a token was lost and there are
                    // relays that may want one.
                    if current.relay_auth_token.is_some() && !incoming.relay_urls.is_empty() {
                        summary.relay_tokens_needed.push(incoming.name.clone());
                    }
                    None
                };
                merged.destinations[pos] = incoming;
                summary.destinations_replaced += 1;
            }
            None => {
                incoming.id = Destination::new_id();
                incoming.auth_key_id = String::new();
                incoming.relay_auth_token = None;
                merged.destinations.push(incoming);
                summary.destinations_added += 1;
            }
        }
    }
    let current_table = client.route_table().ok();
    let merged_table = merged.route_table()?;
    for mut incoming in imported.forwards {
        incoming.enabled = false;
        let owner = port_owner(&merged, incoming.local_port, false, None);
        let replaced = match &owner {
            None => {
                incoming.id = PortForward::new_id();
                merged.forwards.push(incoming);
                summary.forwards_added += 1;
                continue;
            }
            // Each by its own side's destinations: an import may rename one,
            // and the forward here still has the old name in its host.
            // The same remote endpoint needs no look at the servers: from here
            // on one table routes both, and routes them alike.
            Some(PortOwner::Forward(current)) => {
                let same_remote = current.remote_port == incoming.remote_port
                    && current
                        .remote_host
                        .eq_ignore_ascii_case(&incoming.remote_host);
                let same_server = || {
                    forward_server(client, current_table.as_ref(), current).is_some_and(|server| {
                        forward_server(&merged, Some(&merged_table), &incoming) == Some(server)
                    })
                };
                (same_remote || same_server()).then(|| current.id.clone())
            }
            Some(PortOwner::Socks | PortOwner::Http) => None,
        };
        match (replaced, owner) {
            (Some(id), _) => {
                incoming.id = id.clone();
                if let Some(slot) = merged.forwards.iter_mut().find(|f| f.id == id) {
                    *slot = incoming;
                }
                summary.forwards_replaced.push(id);
            }
            (None, owner) => summary.forwards_skipped.push(format!(
                "\"{}\" (port {} is {})",
                incoming.display_name(),
                incoming.local_port,
                owner
                    .map(|o| o.describe(Some(&merged_table)))
                    .unwrap_or_default()
            )),
        }
    }
    Ok((merged, summary))
}

/// A server key fingerprint as the session will parse it, in its canonical
/// spelling.
fn parse_server_fingerprint(input: &str) -> Result<String, String> {
    config::parse_fingerprint(input).map_err(|e| {
        format!("Invalid server key fingerprint ({e}): enter the SHA384:… the server shows")
    })
}

/// A server node id as the session will parse it, in the parser's own
/// spelling: an id that is stored is one the client can dial, and one server
/// is one id however it was typed.
fn parse_server_node_id(input: &str) -> Result<String, String> {
    input
        .trim()
        .parse::<flextunnel_core::iroh::EndpointId>()
        .map(|id| id.to_string())
        .map_err(|e| format!("Server node id is not an endpoint id: {e}"))
}

/// The core's own relay rules — URLs that parse, a token and QUIC address
/// discovery turned off only with custom relays — so relay settings that are
/// stored are ones the client can start with.
fn check_relays(
    relay_urls: &[String],
    relay_auth_token: Option<String>,
    relay_quic_addr_discovery: bool,
) -> Result<(), String> {
    flextunnel_core::transport::endpoint::RelayConfig::from_settings(
        relay_urls,
        relay_auth_token,
        config::relay_quic_addr_discovery_setting(relay_quic_addr_discovery),
    )
    .map(|_| ())
    .map_err(|e| format!("{e:#}"))
}

/// A form's QUIC address discovery tick as stored: the tick for custom
/// relays, and on — the default — with none, where the setting applies to
/// nothing and the form does not show it.
fn stored_quic_addr_discovery(relay_urls: &[String], ticked: bool) -> bool {
    relay_urls.is_empty() || ticked
}

/// Whether a form's relay URLs field names any relay, which is when the form
/// shows its QUIC address discovery tick.
pub fn names_relays(relay_urls: &str) -> bool {
    !split_list(relay_urls).is_empty()
}

/// Where the destination form's "Fetch from server" stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RoutesFetch {
    #[default]
    Idle,
    /// The server was asked; this is the request's number, so that only its
    /// own answer is taken — not one to an earlier request, or for a server
    /// the form has since been pointed away from.
    Fetching(u64),
    /// The routed fields were filled from the server's answer; what to say.
    Filled(String),
    Failed(String),
}

/// Editable destination buffers (the add/edit form). `editing_id` is `None`
/// when adding.
pub struct DestinationForm {
    editing_id: Option<DestinationId>,
    /// The destination's name (one DNS label):
    /// `<name>.localhost.flextunnel.internal:<port>` is the server's own
    /// loopback.
    pub name: String,
    pub server_node_id: String,
    /// The fingerprint of the server's authentication key, as the server
    /// shows it.
    pub server_fingerprint: String,
    /// Comma-separated further domains sent through the server.
    pub routed_domains: String,
    /// Comma-separated further networks sent through the server.
    pub routed_cidrs: String,
    /// The picked shared key ([`AuthKey::id`]); empty while none is picked.
    pub auth_key_id: String,
    /// The Keys pane's add-key form, opened in this form by "Add key…"; the
    /// key it saves is picked here. `None` while closed.
    pub new_key: Option<KeyForm>,
    pub relay_urls: String,
    pub relay_auth_token: String,
    /// Whether the custom relays serve QUIC address discovery; shown, and
    /// stored as ticked, only while there are relay URLs (see
    /// [`stored_quic_addr_discovery`]).
    pub relay_quic_addr_discovery: bool,
    pub routes_fetch: RoutesFetch,
    /// What [`Self::routing`] last made, kept across the view's redraws.
    routing: RefCell<FormRouting>,
}

/// An empty form, for adding: QUIC address discovery is on, as it is for
/// relays that say nothing of it.
impl Default for DestinationForm {
    fn default() -> Self {
        Self {
            editing_id: None,
            name: String::new(),
            server_node_id: String::new(),
            server_fingerprint: String::new(),
            routed_domains: String::new(),
            routed_cidrs: String::new(),
            auth_key_id: String::new(),
            new_key: None,
            relay_urls: String::new(),
            relay_auth_token: String::new(),
            relay_quic_addr_discovery: true,
            routes_fetch: RoutesFetch::default(),
            routing: RefCell::default(),
        }
    }
}

/// The form's name and routes checked with the other destinations' (see
/// [`DestinationForm::routing`]), and what that was made from.
#[derive(Default)]
struct FormRouting {
    /// Every destination's name and routes, the form's last, as checked.
    built_from: Vec<(String, Vec<String>, Vec<String>)>,
    /// The form's name as the table stores it and its overlap lines, or why
    /// the routes do not make a table; `None` before the first check.
    made: Option<Result<(String, Vec<String>), String>>,
}

impl DestinationForm {
    pub fn is_edit(&self) -> bool {
        self.editing_id.is_some()
    }

    /// What the form's fields hold, to tell whether any was changed.
    fn fields(&self) -> ([&str; 8], bool) {
        (
            [
                &self.name,
                &self.server_node_id,
                &self.server_fingerprint,
                &self.routed_domains,
                &self.routed_cidrs,
                &self.auth_key_id,
                &self.relay_urls,
                &self.relay_auth_token,
            ],
            self.relay_quic_addr_discovery,
        )
    }

    /// Whether this is a form to add a destination with nothing entered yet:
    /// one just opened, which is not told what it lacks until something is.
    pub fn is_blank(&self) -> bool {
        !self.is_edit() && self.fields() == Self::default().fields()
    }

    /// Whether closing the form would lose something: its fields are not as
    /// they were when it opened — the destination's own, or empty — or its
    /// add-key form has something typed into it.
    pub fn is_dirty(&self, destinations: &[Destination]) -> bool {
        let editing = self.editing_id.as_deref();
        let opened = match destinations.iter().find(|d| Some(d.id.as_str()) == editing) {
            Some(destination) => Self::edit(destination),
            None => Self::default(),
        };
        self.fields() != opened.fields()
            || (self.new_key.as_ref())
                .is_some_and(|key| !(key.name.is_empty() && key.secret.is_empty()))
    }

    /// What it takes to ask the form's server for its routes — the server, the
    /// fingerprint of its key, the
    /// picked key and the relays, as the form has them now — or what is still
    /// missing. The name and the routed fields play no part: asking is how the
    /// latter get filled.
    pub fn routes_query(
        &self,
        keys: &[AuthKey],
        direct_paths: &DirectPathSettings,
    ) -> Result<RoutesQuery, String> {
        let server_id = self
            .server_node_id
            .trim()
            .parse()
            .map_err(|_| "Enter the server node id first".to_string())?;
        let server_fingerprint = flextunnel_core::auth::parse_fingerprint(&self.server_fingerprint)
            .map_err(|_| "Enter the server key fingerprint first".to_string())?;
        let key = config::find_key(keys, &self.auth_key_id)
            .filter(|key| !key.secret.is_empty())
            .ok_or("Pick an auth key the server authorizes first")?;
        let key = flextunnel_core::auth::ClientKey::from_secret_str(key.secret.trim())
            .map_err(|e| format!("Auth key \"{}\" is not usable: {e:#}", key.name))?;
        let relay_urls = split_list(&self.relay_urls);
        let relay = flextunnel_core::transport::endpoint::RelayConfig::from_settings(
            &relay_urls,
            self.relay_auth_token(),
            config::relay_quic_addr_discovery_setting(stored_quic_addr_discovery(
                &relay_urls,
                self.relay_quic_addr_discovery,
            )),
        )
        .map_err(|e| format!("{e:#}"))?;
        let direct_paths = direct_paths
            .resolve()
            .map_err(|e| format!("Invalid excluded networks: {e:#}"))?;
        Ok(RoutesQuery {
            server_id,
            server_fingerprint,
            key,
            relay,
            direct_paths,
        })
    }

    /// The relay token as stored: trimmed, and absent when left empty.
    fn relay_auth_token(&self) -> Option<String> {
        let token = self.relay_auth_token.trim();
        (!token.is_empty()).then(|| token.to_string())
    }

    /// Take the server's answer to fetch `id`: fill the two routed fields with
    /// its lists, replacing what they held, or keep them and say why not. An
    /// answer the form is not waiting for is dropped.
    ///
    /// The fields are comma-separated text, so an entry is only filled in if
    /// it reads back from them as the one rule it is. A server takes any text
    /// as an exact domain, and one like `a.example, b.example` would save here
    /// as two rules the server does not have.
    fn routes_fetched(&mut self, id: u64, fetched: Result<ServerRoutes, String>) {
        if self.routes_fetch != RoutesFetch::Fetching(id) {
            return;
        }
        self.routes_fetch = match fetched {
            Ok(routes) => {
                let mut rules = routes.routed_domains.iter().chain(&routes.routed_cidrs);
                // A server trims its entries and reports them as configured,
                // so padding is not a second rule.
                match rules.find(|rule| split_list(rule) != [rule.trim()]) {
                    Some(odd) => RoutesFetch::Failed(format!(
                        "The server lists {odd:?}, which these fields cannot hold as one rule. \
                         Nothing was filled in."
                    )),
                    None => {
                        let filled = match (routes.routed_domains.len(), routes.routed_cidrs.len())
                        {
                            (0, 0) => "The server routes nothing beyond itself.".to_string(),
                            (domains, cidrs) => format!(
                                "Filled in the server's {domains} domain(s) and {cidrs} CIDR(s)."
                            ),
                        };
                        let field = |rules: &[String]| {
                            rules
                                .iter()
                                .map(|rule| rule.trim())
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        self.routed_domains = field(&routes.routed_domains);
                        self.routed_cidrs = field(&routes.routed_cidrs);
                        RoutesFetch::Filled(filled)
                    }
                }
            }
            Err(reason) => RoutesFetch::Failed(reason),
        };
    }

    /// A routed field was edited by hand. The answer to a fetch in flight
    /// would replace both fields, and what was just typed with them, so it is
    /// no longer waited for.
    fn routes_edited(&mut self) {
        if matches!(self.routes_fetch, RoutesFetch::Fetching(_)) {
            self.routes_fetch = RoutesFetch::Idle;
        }
    }

    /// The server, its fingerprint, the key or the relays changed: a fetch in flight was for what they
    /// were, and its outcome no longer describes the form.
    fn server_changed(&mut self) {
        self.routes_fetch = RoutesFetch::Idle;
    }

    fn edit(destination: &Destination) -> Self {
        Self {
            editing_id: Some(destination.id.clone()),
            name: destination.name.clone(),
            server_node_id: destination.server_node_id.clone(),
            server_fingerprint: destination.server_fingerprint.clone(),
            routed_domains: destination.routed_domains.join(", "),
            routed_cidrs: destination.routed_cidrs.join(", "),
            auth_key_id: destination.auth_key_id.clone(),
            new_key: None,
            relay_urls: destination.relay_urls.join(", "),
            relay_auth_token: destination.relay_auth_token.clone().unwrap_or_default(),
            relay_quic_addr_discovery: destination.relay_quic_addr_discovery,
            routes_fetch: RoutesFetch::Idle,
            routing: RefCell::default(),
        }
    }

    /// Where this destination's routes, as the form has them — typed in, or
    /// filled from the server — overlap the other destinations', one line
    /// each (see [`config::overlap_lines`]). Empty while the name and routes
    /// do not make a table with the others; the form's error says why.
    pub fn overlaps(&self, destinations: &[Destination]) -> Vec<String> {
        self.routing(destinations)
            .map(|(_, lines)| lines)
            .unwrap_or_default()
    }

    /// The form's name and routes checked with the other destinations' by
    /// the core's routing table — the same check the session makes: the name
    /// as the table stores it and the form's overlap lines (see
    /// [`config::overlap_lines`]), or why they do not fit. The view asks on
    /// every redraw, so the table is built only when a name or routes changed.
    fn routing(&self, destinations: &[Destination]) -> Result<(String, Vec<String>), String> {
        let editing = self.editing_id.as_deref();
        let routed_domains = split_list(&self.routed_domains);
        let routed_cidrs = split_list(&self.routed_cidrs);
        // This destination goes last, so its stored name is the table's last.
        let mut specs: Vec<RouteSpec<'_>> = destinations
            .iter()
            .filter(|d| Some(d.id.as_str()) != editing)
            .map(|d| RouteSpec {
                name: &d.name,
                routed_domains: &d.routed_domains,
                routed_cidrs: &d.routed_cidrs,
            })
            .collect();
        specs.push(RouteSpec {
            name: &self.name,
            routed_domains: &routed_domains,
            routed_cidrs: &routed_cidrs,
        });
        let mut memo = self.routing.borrow_mut();
        let fresh = memo.made.is_some()
            && memo.built_from.len() == specs.len()
            && memo
                .built_from
                .iter()
                .zip(&specs)
                .all(|((name, domains, cidrs), spec)| {
                    name == spec.name
                        && domains[..] == *spec.routed_domains
                        && cidrs[..] == *spec.routed_cidrs
                });
        if !fresh {
            let made = RouteTable::new(&specs)
                .map_err(|e| format!("{e:#}"))
                .map(|table| {
                    let name = table
                        .names()
                        .last()
                        .map(String::from)
                        .expect("the table has this destination");
                    (name, config::overlap_lines(&table, specs.len() - 1))
                });
            memo.built_from = specs
                .iter()
                .map(|spec| {
                    (
                        spec.name.to_string(),
                        spec.routed_domains.to_vec(),
                        spec.routed_cidrs.to_vec(),
                    )
                })
                .collect();
            memo.made = Some(made);
        }
        memo.made.clone().expect("checked above")
    }

    /// The destination this form describes, checked against the others: the
    /// name and routes are validated by the core's own routing table over
    /// every destination — the same check the session makes — so what saves
    /// here starts.
    pub fn validate(
        &self,
        destinations: &[Destination],
        keys: &[AuthKey],
    ) -> Result<Destination, String> {
        let editing = self.editing_id.as_deref();
        let others = || {
            destinations
                .iter()
                .filter(|d| Some(d.id.as_str()) != editing)
        };
        if self.name.trim().is_empty() {
            return Err("Name is required — one DNS label for this server, e.g. nas".into());
        }
        let server_node_id = self.server_node_id.trim();
        if server_node_id.is_empty() {
            return Err("Server node id is required".into());
        }
        let server_node_id = parse_server_node_id(server_node_id)?;
        // One destination per server: a second name for the same server is an
        // accidental duplicate, not a use case (and the core refuses it).
        if let Some(other) = others().find(|d| d.server_node_id == server_node_id) {
            return Err(format!(
                "Destination \"{}\" already reaches this server",
                other.name
            ));
        }
        if self.server_fingerprint.trim().is_empty() {
            return Err(
                "Server key fingerprint is required — the SHA384:… the server shows".into(),
            );
        }
        let server_fingerprint = parse_server_fingerprint(&self.server_fingerprint)?;
        let (name, _) = self.routing(destinations)?;
        let routed_domains = split_list(&self.routed_domains);
        let routed_cidrs = split_list(&self.routed_cidrs);
        if config::find_key(keys, &self.auth_key_id).is_none() {
            return Err("Pick an auth key (or add one with Add key…)".into());
        }
        let relay_urls = split_list(&self.relay_urls);
        let relay_auth_token = self.relay_auth_token();
        let relay_quic_addr_discovery =
            stored_quic_addr_discovery(&relay_urls, self.relay_quic_addr_discovery);
        check_relays(
            &relay_urls,
            relay_auth_token.clone(),
            relay_quic_addr_discovery,
        )?;
        Ok(Destination {
            id: self.editing_id.clone().unwrap_or_else(Destination::new_id),
            name,
            server_node_id,
            server_fingerprint,
            routed_domains,
            routed_cidrs,
            auth_key_id: self.auth_key_id.clone(),
            relay_urls,
            relay_auth_token,
            relay_quic_addr_discovery,
        })
    }
}

/// Editable buffers for the client's two proxy front-ends (the client pane's
/// inline form).
pub struct ProxyForm {
    pub socks_enabled: bool,
    pub socks_port: String,
    pub http_enabled: bool,
    pub http_port: String,
}

impl ProxyForm {
    fn edit(client: &ClientSettings) -> Self {
        Self {
            socks_enabled: client.socks_port.is_some(),
            socks_port: client.socks_port.unwrap_or(DEFAULT_SOCKS_PORT).to_string(),
            http_enabled: client.http_port.is_some(),
            http_port: client.http_port.unwrap_or(DEFAULT_HTTP_PORT).to_string(),
        }
    }

    /// The `(SOCKS5, HTTP)` ports this form gives the client; `None` leaves a
    /// front-end off. Neither may be a forward's local port. `table` is the
    /// client's routing, to name such a forward's destination.
    pub fn validate(
        &self,
        client: &ClientSettings,
        table: Option<&RouteTable>,
    ) -> Result<(Option<u16>, Option<u16>), String> {
        let socks_port = if self.socks_enabled {
            let port = parse_port(&self.socks_port, "SOCKS5 port")?;
            if let Some(owner) = port_owner(client, port, true, None) {
                return Err(format!(
                    "SOCKS5 port {port} is already used by {}",
                    owner.describe(table)
                ));
            }
            Some(port)
        } else {
            None
        };
        let http_port = if self.http_enabled {
            let port = parse_port(&self.http_port, "HTTP port")?;
            if socks_port == Some(port) {
                return Err("HTTP port must differ from the SOCKS5 port".into());
            }
            if let Some(owner) = port_owner(client, port, true, None) {
                return Err(format!(
                    "HTTP port {port} is already used by {}",
                    owner.describe(table)
                ));
            }
            Some(port)
        } else {
            None
        };
        Ok((socks_port, http_port))
    }
}

/// Editable buffers for a role's direct-path exclusions: the client pane's
/// inline form, and part of the server's settings form.
pub struct DirectPathsForm {
    pub exclude_vpn_paths: bool,
    /// The excluded networks, comma-separated.
    pub exclude_direct_paths: String,
}

impl DirectPathsForm {
    fn edit(settings: &DirectPathSettings) -> Self {
        Self {
            exclude_vpn_paths: settings.exclude_vpn_paths,
            exclude_direct_paths: settings.exclude_direct_paths.join(", "),
        }
    }

    /// The settings this form gives, each network checked as the core will
    /// read it.
    pub fn validate(&self) -> Result<DirectPathSettings, String> {
        let settings = DirectPathSettings {
            exclude_vpn_paths: self.exclude_vpn_paths,
            exclude_direct_paths: split_list(&self.exclude_direct_paths),
        };
        settings
            .resolve()
            .map_err(|e| format!("Excluded networks: {e:#}"))?;
        Ok(settings)
    }
}

/// Editable buffers for one shared auth key (the Keys pane's add/edit form).
/// `editing_id` is `None` when adding.
#[derive(Default)]
pub struct KeyForm {
    editing_id: Option<String>,
    pub name: String,
    pub secret: String,
}

impl KeyForm {
    pub fn is_edit(&self) -> bool {
        self.editing_id.is_some()
    }

    /// The id of the key being edited (`None` when adding), so the Keys pane
    /// can hide that key's card while its form is open.
    pub fn editing_id(&self) -> Option<&str> {
        self.editing_id.as_deref()
    }

    fn edit(key: &AuthKey) -> Self {
        Self {
            editing_id: Some(key.id.clone()),
            name: key.name.clone(),
            secret: key.secret.clone(),
        }
    }

    /// The public key ID derived from the form's secret, when it parses. It
    /// is never a secret — the UI shows it unmasked so it can be copied into
    /// the server's authorized-clients file.
    pub fn public_key_id(&self) -> Option<String> {
        flextunnel_core::auth::ClientKey::from_secret_str(self.secret.trim())
            .ok()
            .map(|key| flextunnel_core::auth::public_key_id(&key.public_key()))
    }

    pub fn validate(&self, keys: &[AuthKey]) -> Result<AuthKey, String> {
        let name = validate_key_name(&self.name, keys, self.editing_id.as_deref())?;
        let secret = self.secret.trim();
        if secret.is_empty() {
            return Err(
                "Secret key is required (generate one, or paste an mldsa87-sec: key)".into(),
            );
        }
        let client_key = flextunnel_core::auth::ClientKey::from_secret_str(secret)
            .map_err(|e| format!("Invalid secret key: {e}"))?;
        let public_key_id = flextunnel_core::auth::public_key_id(&client_key.public_key());
        // The same keypair twice under two names is an accidental re-add, not
        // a use case — destinations share one entry instead.
        if let Some(other) = keys.iter().find(|k| {
            k.public_key_id == public_key_id && Some(k.id.as_str()) != self.editing_id.as_deref()
        }) {
            return Err(format!("Key \"{}\" already holds this secret", other.name));
        }
        Ok(AuthKey {
            id: self.editing_id.clone().unwrap_or_else(AuthKey::new_id),
            name,
            public_key_id,
            secret: secret.into(),
        })
    }
}

/// Normalize and validate a key name (see `config::is_valid_name`), rejecting
/// duplicates of any key other than `own_id`. Unique names keep the
/// destination form's key picker unambiguous.
pub fn validate_key_name(
    name: &str,
    keys: &[AuthKey],
    own_id: Option<&str>,
) -> Result<String, String> {
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return Err("Key name is required".into());
    }
    if name.chars().count() > 64 {
        return Err("Key name must be 64 characters or fewer".into());
    }
    if keys
        .iter()
        .any(|k| k.name == name && Some(k.id.as_str()) != own_id)
    {
        return Err(format!("Another key is already named \"{name}\""));
    }
    Ok(name)
}

/// Words separated by single spaces, nothing leading or trailing — the
/// stored shape of every name (see `config::is_valid_name`).
fn normalize_name(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A fresh iroh identity secret, base64 — the secret line of a
/// `flextunnel generate-iroh-key` file.
pub fn generate_server_secret() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .encode(flextunnel_core::iroh::SecretKey::generate().to_bytes())
}

/// A server identity being chosen — at setup, or to replace the current one:
/// a freshly generated key unless the user imports an existing one. The secret
/// is never shown; the endpoint id it gives is.
pub struct IdentityChoice {
    generated: String,
    /// `Some` while importing instead: the pasted secret.
    pub import: Option<String>,
}

impl IdentityChoice {
    fn new() -> Self {
        Self {
            generated: generate_server_secret(),
            import: None,
        }
    }

    fn importing() -> Self {
        Self {
            import: Some(String::new()),
            ..Self::new()
        }
    }

    /// Roll a different generated key (and so endpoint id).
    fn regenerate(&mut self) {
        self.generated = generate_server_secret();
    }

    fn secret(&self) -> &str {
        self.import.as_deref().unwrap_or(&self.generated).trim()
    }

    /// The `(secret, endpoint id)` this choice gives the server — the endpoint
    /// id is what clients enter as the server node id.
    pub fn resolve(&self) -> Result<(String, String), String> {
        let secret = self.secret();
        if secret.is_empty() {
            return Err("Paste the identity key to import".into());
        }
        let endpoint_id = flextunnel_core::secret::load_secret_from_string(secret)
            .map_err(|e| format!("Invalid identity key: {e:#}"))?
            .public()
            .to_string();
        Ok((secret.into(), endpoint_id))
    }
}

/// A fresh server authentication key: its secret token (`mldsa87-sec:...`,
/// the token of a `flexaccess-keys generate-server-key` file) and the
/// fingerprint clients pin.
pub fn generate_server_auth_key() -> (String, String) {
    let key =
        flextunnel_core::flexaccess_keys::PrivateKey::generate().expect("system RNG unavailable");
    (key.to_token(), key.public_key().fingerprint().to_string())
}

/// A server authentication key being chosen, to replace the current one or
/// stand in for a lost one: a freshly generated key unless the user imports
/// an existing one. The secret is never shown; the fingerprint it gives is.
pub struct ServerKeyChoice {
    /// The generated key's secret and fingerprint.
    generated: (String, String),
    /// `Some` while importing instead: the pasted secret.
    pub import: Option<String>,
}

impl ServerKeyChoice {
    fn new() -> Self {
        Self {
            generated: generate_server_auth_key(),
            import: None,
        }
    }

    fn importing() -> Self {
        Self {
            import: Some(String::new()),
            ..Self::new()
        }
    }

    /// Roll a different generated key (and so fingerprint).
    fn regenerate(&mut self) {
        self.generated = generate_server_auth_key();
    }

    /// The `(secret, fingerprint)` this choice gives the server — the
    /// fingerprint is what clients enter as the server key fingerprint.
    pub fn resolve(&self) -> Result<(String, String), String> {
        let Some(secret) = self.import.as_deref().map(str::trim) else {
            return Ok(self.generated.clone());
        };
        if secret.is_empty() {
            return Err("Paste the authentication key to import".into());
        }
        let fingerprint = flextunnel_core::auth::server_key_from_secret_str(secret)
            .map_err(|e| format!("Invalid authentication key: {e:#}"))?
            .fingerprint()
            .to_string();
        Ok((secret.into(), fingerprint))
    }
}

/// Editable buffers for the server's setup form and its settings form. The
/// identity is chosen at setup only (afterwards it is replaced through its own
/// form, see [`IdentityChoice`]), and the authorized clients are managed on
/// the server pane, not here. Which form it is follows whether the server
/// has an identity yet: without one, setup chooses it (`identity` is `Some`)
/// and creates the server; with one, it edits the tunnel set and relays.
pub struct ServerForm {
    /// `Some` when setting up (choosing the identity); `None` when editing the
    /// settings.
    pub identity: Option<IdentityChoice>,
    /// The authentication key setup makes for the new server, as
    /// [`generate_server_auth_key`] gives it; empty when editing the
    /// settings. Replaced, or a moved server's imported, on the server pane.
    new_auth_key: (String, String),
    /// Whether clients reach this machine's own loopback.
    pub allow_implicit_loopback: bool,
    pub routed_domains: String,
    pub routed_cidrs: String,
    pub relay_urls: String,
    pub relay_auth_token: String,
    /// Whether the custom relays serve QUIC address discovery, as
    /// [`DestinationForm::relay_quic_addr_discovery`].
    pub relay_quic_addr_discovery: bool,
    /// The direct paths the server keeps off.
    pub direct_paths: DirectPathsForm,
}

/// An empty form: QUIC address discovery is on, as it is for relays that say
/// nothing of it, and so are keeping off VPN paths and the loopback.
impl Default for ServerForm {
    fn default() -> Self {
        Self {
            identity: None,
            new_auth_key: Default::default(),
            allow_implicit_loopback: true,
            routed_domains: String::new(),
            routed_cidrs: String::new(),
            relay_urls: String::new(),
            relay_auth_token: String::new(),
            relay_quic_addr_discovery: true,
            direct_paths: DirectPathsForm::edit(&DirectPathSettings::default()),
        }
    }
}

impl ServerForm {
    fn add() -> Self {
        Self {
            identity: Some(IdentityChoice::new()),
            new_auth_key: generate_server_auth_key(),
            ..Self::default()
        }
    }

    fn edit(server: &ServerConfig) -> Self {
        Self {
            identity: None,
            new_auth_key: Default::default(),
            allow_implicit_loopback: server.allow_implicit_loopback,
            routed_domains: server.routed_domains.join(", "),
            routed_cidrs: server.routed_cidrs.join(", "),
            relay_urls: server.relay_urls.join(", "),
            relay_auth_token: server.relay_auth_token.clone().unwrap_or_default(),
            relay_quic_addr_discovery: server.relay_quic_addr_discovery,
            direct_paths: DirectPathsForm::edit(&server.direct_paths),
        }
    }

    /// What the settings form's fields hold, to tell whether any was changed.
    fn fields(&self) -> ([&str; 5], [bool; 3]) {
        (
            [
                &self.routed_domains,
                &self.routed_cidrs,
                &self.relay_urls,
                &self.relay_auth_token,
                &self.direct_paths.exclude_direct_paths,
            ],
            [
                self.allow_implicit_loopback,
                self.relay_quic_addr_discovery,
                self.direct_paths.exclude_vpn_paths,
            ],
        )
    }

    /// Whether closing the form would lose something: the settings form's
    /// fields are not `current`'s. The setup form holds nothing that takes
    /// effort to enter again — an identity is generated, or pasted.
    pub fn is_dirty(&self, current: Option<&ServerConfig>) -> bool {
        match (&self.identity, current) {
            (None, Some(current)) => self.fields() != Self::edit(current).fields(),
            _ => false,
        }
    }

    /// The server this form describes: a new one (no clients yet) when
    /// setting up, else `current` with the form's settings.
    pub fn validate(&self, current: Option<&ServerConfig>) -> Result<ServerConfig, String> {
        let (secret, endpoint_id, (auth_secret, fingerprint), authorized_clients, enabled) =
            match (&self.identity, current) {
                // A new server is enabled: it starts right away, refusing
                // every client until one is authorized.
                (Some(identity), _) => {
                    let (secret, endpoint_id) = identity.resolve()?;
                    (
                        secret,
                        endpoint_id,
                        self.new_auth_key.clone(),
                        Vec::new(),
                        true,
                    )
                }
                (None, Some(current)) => (
                    current.secret.clone(),
                    current.endpoint_id.clone(),
                    (current.auth_secret.clone(), current.fingerprint.clone()),
                    current.authorized_clients.clone(),
                    current.enabled,
                ),
                (None, None) => return Err("The server was deleted".into()),
            };
        let routed_domains = split_list(&self.routed_domains);
        let routed_cidrs = split_list(&self.routed_cidrs);
        flextunnel_core::proxy::RoutedSet::new(&routed_domains, &routed_cidrs)
            .map_err(|e| format!("Invalid tunnel set: {e:#}"))?;
        let relay_urls = split_list(&self.relay_urls);
        let relay_auth_token = {
            let token = self.relay_auth_token.trim();
            (!token.is_empty()).then(|| token.to_string())
        };
        if relay_auth_token.is_some() && relay_urls.is_empty() {
            return Err("A relay auth token requires at least one relay URL".into());
        }
        let relay_quic_addr_discovery =
            stored_quic_addr_discovery(&relay_urls, self.relay_quic_addr_discovery);
        // Checked here, as for a destination: a save applies at once, and a
        // server restarted on relays it cannot start with would stop.
        check_relays(
            &relay_urls,
            relay_auth_token.clone(),
            relay_quic_addr_discovery,
        )?;
        let direct_paths = self.direct_paths.validate()?;
        Ok(ServerConfig {
            endpoint_id,
            secret,
            fingerprint,
            auth_secret,
            authorized_clients,
            allow_implicit_loopback: self.allow_implicit_loopback,
            routed_domains,
            routed_cidrs,
            relay_urls,
            relay_auth_token,
            relay_quic_addr_discovery,
            direct_paths,
            enabled,
        })
    }
}

/// Editable buffers for authorizing one client on the server pane: a name for
/// it and its auth key's public key ID.
#[derive(Default)]
pub struct ClientForm {
    pub name: String,
    pub public_key_id: String,
    /// The name is the comment of the entry pasted into the public key ID
    /// field, not one typed: it belongs to that entry's key, and goes when
    /// the field takes another.
    name_from_paste: bool,
}

impl ClientForm {
    /// Take the name field's new value: a typed name, which a pasted entry's
    /// comment does not replace.
    fn set_name(&mut self, value: String) {
        self.name = value;
        self.name_from_paste = false;
    }

    /// Take the public key ID field's new value. An authorized-clients entry
    /// with a comment (`mldsa87-id:... alice laptop`, as it is written in
    /// an authorized-clients file) is split: the public key ID stays in the
    /// field, and the comment names the client unless a name was typed
    /// already. A name that came from an earlier entry's comment is not a
    /// typed one: the next entry's comment replaces it, and a public key ID
    /// with no comment clears it, so that no key is saved under the name of
    /// another.
    fn set_public_key_id(&mut self, value: String) {
        match value.trim().split_once(char::is_whitespace) {
            Some((id, comment)) => {
                if self.name_from_paste || self.name.trim().is_empty() {
                    self.name = normalize_name(comment);
                    self.name_from_paste = true;
                }
                self.public_key_id = id.into();
            }
            None => {
                if self.name_from_paste && value.trim() != self.public_key_id.trim() {
                    self.name.clear();
                    self.name_from_paste = false;
                }
                self.public_key_id = value;
            }
        }
    }

    pub fn validate(&self, clients: &[AuthorizedClient]) -> Result<AuthorizedClient, String> {
        let name = normalize_name(&self.name);
        if name.is_empty() {
            return Err("Name the client (e.g. the device it runs on)".into());
        }
        if name.chars().count() > 64 {
            return Err("Client name must be 64 characters or fewer".into());
        }
        if clients.iter().any(|c| c.name == name) {
            return Err(format!("Another client is already named \"{name}\""));
        }
        if self.public_key_id.trim().is_empty() {
            return Err("Paste the client's public key ID (mldsa87-id:…)".into());
        }
        let public_key_id = config::parse_public_key_id(&self.public_key_id)?;
        if let Some(other) = clients.iter().find(|c| c.public_key_id == public_key_id) {
            return Err(format!("Client \"{}\" already has this key", other.name));
        }
        Ok(AuthorizedClient {
            name,
            public_key_id,
        })
    }
}

/// Editable add/edit buffers for one port forward, mirroring the iOS sheet.
/// `editing_id` is `None` when adding.
pub struct ForwardForm {
    editing_id: Option<String>,
    pub label: String,
    pub local_port: String,
    pub remote_host: String,
    pub remote_port: String,
    pub enabled: bool,
}

impl ForwardForm {
    pub fn is_edit(&self) -> bool {
        self.editing_id.is_some()
    }

    /// The id of the forward being edited (`None` when adding), so the client
    /// pane can show the form in that forward's place.
    pub fn editing_id(&self) -> Option<&str> {
        self.editing_id.as_deref()
    }

    /// Whether this is a form to add a forward with nothing entered yet: one
    /// just opened, which is not told what it lacks until something is.
    pub fn is_blank(&self) -> bool {
        !self.is_edit()
            && [
                &self.label,
                &self.local_port,
                &self.remote_host,
                &self.remote_port,
            ]
            .iter()
            .all(|field| field.is_empty())
    }

    fn add() -> Self {
        Self {
            editing_id: None,
            label: String::new(),
            local_port: String::new(),
            remote_host: String::new(),
            remote_port: String::new(),
            enabled: true,
        }
    }

    fn edit(forward: &PortForward) -> Self {
        Self {
            editing_id: Some(forward.id.clone()),
            label: forward.label.clone(),
            local_port: forward.local_port.to_string(),
            remote_host: forward.remote_host.clone(),
            remote_port: forward.remote_port.to_string(),
            enabled: forward.enabled,
        }
    }

    /// What else of the client's holds the local port typed so far, whatever
    /// the other fields say: shown at the field as soon as it is a port.
    /// `table` is the client's routing, to name a forward's destination.
    pub fn port_collision(
        &self,
        client: &ClientSettings,
        table: Option<&RouteTable>,
    ) -> Option<PortCollision> {
        let port = parse_port(&self.local_port, "Local port").ok()?;
        let owner = |port| port_owner(client, port, false, self.editing_id());
        let message = format!(
            "Port {port} is already used by {}",
            owner(port)?.describe(table)
        );
        // The next one up, else the nearest below; never a privileged port.
        let free_port = (port.max(1023)..=u16::MAX)
            .skip(1)
            .chain((1024..port).rev())
            .find(|port| owner(*port).is_none());
        Some(PortCollision { message, free_port })
    }

    /// Validate against the client: its proxy ports and forwards share one
    /// namespace of local ports.
    pub fn validate(
        &self,
        client: &ClientSettings,
        table: Option<&RouteTable>,
    ) -> Result<PortForward, String> {
        let label = validate_label(&self.label)?;
        let local_port = parse_port(&self.local_port, "Local port")?;
        let remote_host = validate_remote_host(&self.remote_host)?;
        let remote_port = parse_port(&self.remote_port, "Remote port")?;
        if let Some(collision) = self.port_collision(client, table) {
            return Err(collision.message);
        }
        Ok(PortForward {
            id: self.editing_id.clone().unwrap_or_else(PortForward::new_id),
            label,
            local_port,
            remote_host,
            remote_port,
            enabled: self.enabled,
        })
    }
}

pub fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h {m:02}m {s:02}s")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

/// System Settings at Privacy & Security, whose Local Network list holds each
/// app's Local Network access (macOS 26 opens no deeper than Privacy &
/// Security for this link). Nothing to open elsewhere: the check reports a
/// denial on macOS only.
fn open_local_network_settings() {
    #[cfg(target_os = "macos")]
    {
        const PANE: &str =
            "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork";
        // Waited for on a thread of its own, so the finished `open` is reaped.
        std::thread::spawn(
            || match std::process::Command::new("open").arg(PANE).status() {
                Ok(status) if status.success() => {}
                Ok(status) => {
                    log::error!("Failed to open the Local Network settings: open {status}")
                }
                Err(e) => log::error!("Failed to open the Local Network settings: {e}"),
            },
        );
    }
}

fn open_log_folder() {
    let Some(dir) = logging::log_dir() else {
        return;
    };
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("open").arg(&dir).spawn();
    #[cfg(windows)]
    let result = std::process::Command::new("explorer").arg(&dir).spawn();
    if let Err(e) = result {
        log::error!("Failed to open the log folder {}: {e}", dir.display());
    }
}

/// Menu-bar app with a Dock presence only while the window is open: Regular
/// (Dock icon, app switcher) when it exists, Accessory when it closes. winit
/// applies Regular during launch anyway (overriding the bundle's LSUIElement),
/// so this only has to run on the open/close transitions afterwards. No-op off
/// macOS.
fn set_activation_policy(regular: bool) {
    #[cfg(target_os = "macos")]
    {
        use objc2::MainThreadMarker;
        use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};
        match MainThreadMarker::new() {
            Some(mtm) => {
                let app = NSApplication::sharedApplication(mtm);
                app.setActivationPolicy(if regular {
                    NSApplicationActivationPolicy::Regular
                } else {
                    NSApplicationActivationPolicy::Accessory
                });
                if regular {
                    // Switching Accessory → Regular does not bring the app
                    // forward on its own.
                    #[allow(deprecated)]
                    app.activateIgnoringOtherApps(true);
                }
            }
            None => log::warn!("Not on the main thread; leaving the activation policy alone"),
        }
    }
    #[cfg(windows)]
    let _ = regular;
}

fn window_settings() -> window::Settings {
    let (rgba, width, height) = icon::window_icon_rgba(256);
    window::Settings {
        size: Size::new(860.0, 640.0),
        min_size: Some(Size::new(680.0, 500.0)),
        icon: window::icon::from_rgba(rgba, width, height).ok(),
        ..window::Settings::default()
    }
}

pub struct App {
    controller: Controller,
    tray: Option<Tray>,
    window: Option<window::Id>,
    /// The client — its proxy ports, forwards and destinations (in sidebar
    /// order); persisted via `config::save_client`.
    pub client: ClientSettings,
    /// The shared auth keys destinations reference into; persisted alongside.
    pub keys: Vec<AuthKey>,
    /// The app's one server, when configured; persisted alongside.
    pub server: Option<ServerConfig>,
    pub selection: Selection,
    /// The open destination add/edit form (replaces the detail pane).
    pub destination_form: Option<DestinationForm>,
    /// The number of the last "Fetch from server" request (see
    /// [`RoutesFetch::Fetching`]).
    routes_fetch_seq: u64,
    /// The client pane's open proxy-ports form.
    pub proxy_form: Option<ProxyForm>,
    /// The client pane's open direct-paths form.
    pub direct_paths_form: Option<DirectPathsForm>,
    /// The Keys pane's open add/edit form.
    pub key_form: Option<KeyForm>,
    /// The open server setup/settings form (replaces the detail pane, like
    /// the destination form).
    pub server_form: Option<ServerForm>,
    /// The server pane's open "authorize a client" form.
    pub client_form: Option<ClientForm>,
    /// The server pane's open "replace identity" form.
    pub identity_form: Option<IdentityChoice>,
    /// The server pane's open "replace authentication key" form.
    pub server_key_form: Option<ServerKeyChoice>,
    /// The client pane's open forward form.
    pub forward_form: Option<ForwardForm>,
    /// The two-click action its first click has armed, if any (see
    /// [`Confirm`]).
    confirm: Option<Armed>,
    /// What the last action did, or why it did not (see [`Notice`]).
    pub notice: Option<Notice>,
    /// Open connection-path modal: a point-in-time path snapshot (`ezvpn
    /// status`-style), overlaid until dismissed. `None` when closed.
    pub conn_path_modal: Option<ConnectionSnapshot>,
    /// The roles locked because their part of this launch's store is not
    /// what is on disk — its sealed secrets all empty, or all of it.
    pub resets: Resets,
    /// Why starting a role fresh did not work, for its warning, which stays
    /// up until the role's file is written: the save's error.
    pub reset_error: Option<String>,
    /// Setup-failure reason per forward id, retained after the failed forward
    /// is auto-stopped (see [`disable_failed_forwards`]) so the row can keep
    /// showing why; cleared when the forward is started again or removed.
    pub forward_errors: HashMap<String, String>,
    /// The forwards' advisory routing table (which destination carries each,
    /// if any) by the saved settings: rebuilt only when a destination's name
    /// or routes change.
    pub routed_cache: view::RoutedCache,
    /// The same by what the client session is running with — where a forward
    /// goes right now (see [`App::running_route_table`]).
    running_routed_cache: view::RoutedCache,
    log_revision: u64,
    /// Logs-pane filter (see [`LogFilter`]).
    pub log_filter: LogFilter,
    /// The in-memory log ring, filtered and joined for the Logs pane;
    /// rebuilt on revision or filter change only.
    pub log_text: String,
    clipboard: Option<arboard::Clipboard>,
    /// The client session's snapshot, refreshed by [`App::refresh`] on every
    /// tick, rendered by `view`.
    pub client_snapshot: ClientSnapshot,
    /// The server session's snapshot, refreshed alongside.
    pub server_snapshot: ServerSnapshot,
    /// Whether this process can reach its local network, as the shared
    /// crate's check last found while a client or server endpoint is open
    /// (see [`local_network_status`]); `None` while none is. Refreshed
    /// alongside the snapshots.
    pub local_network: Option<LocalNetworkStatus>,
    /// Whether the app is registered as a login item — the OS's answer
    /// (`autostart::is_enabled`), re-read every tick so a change made in the
    /// system settings shows in the tray checkbox.
    pub launch_at_login: bool,
    /// Persisted on its own; see `config::AppState::login_item_set_up`.
    login_item_set_up: bool,
}

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        let controller = Controller::start();

        // Each role loads from its own file, so one that cannot be used
        // costs the other nothing. A role whose file fails to load runs on
        // empty settings, one whose secrets failed to unseal or were sealed
        // under another version runs without them: nothing may be written
        // back over what is on disk for that role — still recoverable, once
        // the cause is fixed — until the user chooses to start it fresh (see
        // `Resets`).
        let (client_loaded, server_loaded) = config::load_roles();
        let (store, client_reset) = loaded_or_reset(Role::Client, client_loaded);
        let (server, server_reset) = loaded_or_reset(Role::Server, server_loaded);
        // The app's own state is one flag, with nothing in it to keep: read
        // as set when it cannot be read, so that the login item is left as
        // the user has it, and written back so the next launch reads it.
        let login_item_set_up = match config::load_app_state() {
            Ok(state) => state.login_item_set_up,
            Err(e) => {
                log::error!("The app's state did not load; leaving the login item alone: {e:#}");
                let state = config::AppState {
                    login_item_set_up: true,
                };
                if let Err(e) = config::save_app_state(state) {
                    log::error!("Failed to save the app's state: {e:#}");
                }
                true
            }
        };
        // The client once it has somewhere to go, else the server — or, with
        // neither, the empty pane pointing at the sidebar.
        let selection = match (store.client.destinations.is_empty(), &server) {
            (false, _) => Selection::Client,
            (true, Some(_)) => Selection::Server,
            (true, None) => Selection::Empty,
        };

        let mut app = Self {
            controller,
            tray: None,
            window: None,
            client: store.client,
            keys: store.keys,
            server,
            selection,
            destination_form: None,
            routes_fetch_seq: 0,
            proxy_form: None,
            direct_paths_form: None,
            key_form: None,
            server_form: None,
            client_form: None,
            identity_form: None,
            server_key_form: None,
            forward_form: None,
            confirm: None,
            notice: None,
            conn_path_modal: None,
            resets: Resets::new(client_reset, server_reset),
            reset_error: None,
            forward_errors: HashMap::new(),
            routed_cache: view::RoutedCache::default(),
            running_routed_cache: view::RoutedCache::default(),
            // MAX so the first refresh always builds the log text.
            log_revision: u64::MAX,
            log_filter: LogFilter::All,
            log_text: String::new(),
            clipboard: None,
            client_snapshot: ClientSnapshot::default(),
            server_snapshot: ServerSnapshot::default(),
            local_network: None,
            launch_at_login: false,
            login_item_set_up,
        };
        // First launch of an install: start at login by default, as tray
        // apps do on both platforms. The OS registration is the truth from
        // then on, so a checkbox the user cleared is never re-ticked. A dev
        // store (`FLEXTUNNEL_DEV_CONFIG` or `FLEXTUNNEL_KEYCHAIN=mock`) never
        // touches the login item, so a debug or test binary neither becomes
        // one nor re-points a real install's.
        if config::dev_store() {
            log::info!("Dev store: leaving the login item alone");
        } else if !app.login_item_set_up {
            // A login item the OS's own settings have switched off stays off.
            app.login_item_set_up = set_up_login_item(
                |set_up| {
                    config::save_app_state(config::AppState {
                        login_item_set_up: set_up,
                    })
                },
                autostart::set_up,
            );
        } else if let Err(e) = autostart::refresh() {
            log::warn!("Failed to refresh the login item: {e:#}");
        }
        app.launch_at_login = autostart::is_enabled();
        // A configured server is meant to be running: it starts with the app.
        if let Some(server) = &app.server {
            match server.start_blocker() {
                _ if !server.enabled => log::info!("The server is disabled; not starting it"),
                None => log::info!("Starting the configured server"),
                Some(blocker) => log::warn!("Not starting the server yet: {blocker}"),
            }
            app.apply_server();
        }
        // So is an enabled client. Starting it binds its local ports only: it
        // connects to a destination when something is first sent there.
        if !app.client.destinations.is_empty() {
            match app.client.start_blocker(&app.keys) {
                _ if !app.client.enabled => log::info!("The client is disabled; not starting it"),
                None => log::info!("Starting the client"),
                Some(blocker) => log::warn!("Not starting the client yet: {blocker}"),
            }
            app.apply_client();
        }
        // Launched as a login item, the app stays in the tray; the window is
        // a click away — unless a store reset warning needs answering.
        let open = if autostart::launched_at_login() && app.resets.warning().is_none() {
            Task::none()
        } else {
            app.open_window()
        };
        // The tray is created via a task so it lands on the main thread with
        // the event loop already running (a macOS requirement).
        (app, Task::batch([Task::done(Message::SetupTray), open]))
    }

    pub fn title(&self, _window: window::Id) -> String {
        "flextunnel".into()
    }

    pub fn style(&self, theme: &iced::Theme) -> iced::theme::Style {
        crate::style::app(theme)
    }

    pub fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            // Steady heartbeat so the snapshots and tray state stay fresh even
            // while no window exists; tray events wake the runtime instantly.
            iced::time::every(Duration::from_millis(500)).map(|_| Message::Tick),
            window::close_events().map(Message::WindowClosed),
            // Key presses no widget took: a focused field takes its own
            // (text, and Escape to give up the focus), but not Tab.
            iced::keyboard::listen().filter_map(|event| {
                use iced::keyboard::key::Named;
                use iced::keyboard::{Event, Key};
                match event {
                    Event::KeyPressed {
                        key: Key::Named(Named::Tab),
                        modifiers,
                        ..
                    } => Some(if modifiers.shift() {
                        Message::FocusPrevious
                    } else {
                        Message::FocusNext
                    }),
                    Event::KeyPressed {
                        key: Key::Named(Named::Escape),
                        ..
                    } => Some(Message::Escape),
                    _ => None,
                }
            }),
            Subscription::run(tray_events),
        ])
    }

    pub fn view(&self, _window: window::Id) -> Element<'_, Message> {
        view::root(self)
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let task = self.handle(message);
        // The view reads the saved destinations' table from here, so it is
        // brought up to date after anything that may have changed them —
        // rebuilt only when a name or routes did.
        view::refresh_routed_cache(&mut self.routed_cache, &self.client.destinations);
        task
    }

    fn handle(&mut self, message: Message) -> Task<Message> {
        // A discard that was asked about is answered by what the user does
        // next: the same kind of click discards, and anything else —
        // dismissing the question, typing on — withdraws it.
        if !message.keeps_discard_question() {
            self.drop_discard_guard();
        }
        match message {
            Message::Tick => {
                self.refresh();
                Task::none()
            }
            Message::SetupTray => {
                set_activation_policy(self.window.is_some());
                match Tray::new() {
                    Ok(tray) => {
                        tray.set_launch_at_login(self.launch_at_login);
                        self.tray = Some(tray);
                    }
                    Err(e) => log::error!("Failed to create the tray icon: {e:#}"),
                }
                self.refresh();
                Task::none()
            }
            Message::TrayMenu(id) => self.handle_menu_event(&id),
            Message::TrayIcon(event) => {
                // Windows convention: left click on the tray icon toggles the
                // window. On macOS the left click opens the menu natively.
                #[cfg(windows)]
                if let TrayIconEvent::Click {
                    button: tray_icon::MouseButton::Left,
                    button_state: tray_icon::MouseButtonState::Up,
                    ..
                } = event
                {
                    return match self.window.take() {
                        Some(id) => window::close(id),
                        None => self.open_window(),
                    };
                }
                let _ = event;
                Task::none()
            }
            Message::WindowOpened => Task::none(),
            Message::WindowClosed(id) => {
                // Closing the window destroys it; the app lives on in the
                // tray (and off the Dock). Quit comes from the tray menu.
                if self.window == Some(id) {
                    self.window = None;
                    set_activation_policy(false);
                }
                Task::none()
            }
            Message::Select(selection) => {
                if self.holds_unsaved_form() {
                    return Task::none();
                }
                self.selection = selection;
                self.close_forms();
                self.conn_path_modal = None;
                Task::none()
            }
            Message::ReadOnlyEdited => Task::none(),
            Message::CopyText(text) => {
                self.copy_noticed(text);
                Task::none()
            }
            Message::DismissNotice => {
                self.notice = None;
                Task::none()
            }
            // A known limit: the field focused is not scrolled into view (iced
            // has no operation for it), so Tab past the fold of a long form —
            // the destination's relay fields in a small window — focuses a
            // field that has to be scrolled to.
            Message::FocusNext => iced::widget::operation::focus_next(),
            Message::FocusPrevious => iced::widget::operation::focus_previous(),
            Message::Escape => {
                if self.conn_path_modal.take().is_none() && self.confirm.take().is_none() {
                    self.notice = None;
                }
                Task::none()
            }
            Message::ShowConnPath => {
                // A one-shot readout shown in a dismissable modal overlay — a
                // point-in-time snapshot that sits above the layout (not in it)
                // so it can't be mistaken for a live field and leaves the pane
                // untouched.
                if let Selection::Destination(id) = &self.selection
                    && let Some(destination) = self.client.destination(id)
                {
                    let snapshot = self.controller.query_conn_path(&destination.name);
                    self.conn_path_modal = Some(snapshot);
                }
                Task::none()
            }
            Message::DismissConnPath => {
                self.conn_path_modal = None;
                Task::none()
            }
            Message::StoreResetQuit => {
                self.controller.shutdown();
                iced::exit()
            }
            Message::StoreResetContinue(role) => {
                // The role's warning stays until its file is written: a save
                // that failed left on disk what the warning is about, and
                // the next warning, if any, waits behind this one.
                match self.save(role) {
                    Ok(()) => {
                        self.resets.clear(role);
                        self.reset_error = None;
                    }
                    Err(e) => {
                        log::error!("Failed to start the {} fresh: {e:#}", role.name());
                        self.reset_error = Some(format!("{e:#}"));
                    }
                }
                Task::none()
            }
            Message::StoreResetLater(role) => {
                self.resets.defer(role);
                self.reset_error = None;
                Task::none()
            }
            Message::StoreResetReview(role) => {
                self.resets.review(role);
                Task::none()
            }
            Message::SetClientEnabled(enabled) => self.set_client_enabled(enabled),
            Message::EditProxies => {
                self.forward_form = None;
                self.direct_paths_form = None;
                self.notice = None;
                self.proxy_form = Some(ProxyForm::edit(&self.client));
                Task::none()
            }
            Message::SocksEnabledToggled(enabled) => {
                if let Some(form) = &mut self.proxy_form {
                    form.socks_enabled = enabled;
                }
                Task::none()
            }
            Message::SocksPortChanged(value) => {
                if let Some(form) = &mut self.proxy_form {
                    form.socks_port = value;
                }
                Task::none()
            }
            Message::HttpEnabledToggled(enabled) => {
                if let Some(form) = &mut self.proxy_form {
                    form.http_enabled = enabled;
                }
                Task::none()
            }
            Message::HttpPortChanged(value) => {
                if let Some(form) = &mut self.proxy_form {
                    form.http_port = value;
                }
                Task::none()
            }
            Message::ProxyFormSave => {
                self.save_proxy_form();
                Task::none()
            }
            Message::ProxyFormCancel => {
                self.proxy_form = None;
                Task::none()
            }
            Message::EditDirectPaths => {
                self.forward_form = None;
                self.proxy_form = None;
                self.notice = None;
                self.direct_paths_form = Some(DirectPathsForm::edit(&self.client.direct_paths));
                Task::none()
            }
            Message::ExcludeVpnPathsToggled(value) => {
                if let Some(form) = &mut self.direct_paths_form {
                    form.exclude_vpn_paths = value;
                }
                Task::none()
            }
            Message::ExcludeDirectPathsChanged(value) => {
                if let Some(form) = &mut self.direct_paths_form {
                    form.exclude_direct_paths = value;
                }
                Task::none()
            }
            Message::DirectPathsFormSave => {
                self.save_direct_paths_form();
                Task::none()
            }
            Message::DirectPathsFormCancel => {
                self.direct_paths_form = None;
                Task::none()
            }
            Message::ExportClient => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .add_filter("JSON", &["json"])
                        .set_file_name("flextunnel-destinations.json")
                        .save_file()
                        .await
                        .map(|file| file.path().to_path_buf())
                },
                Message::ExportPicked,
            ),
            Message::ImportClient => {
                if self.import_waits_for_form() {
                    return Task::none();
                }
                Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .add_filter("JSON", &["json"])
                            .pick_file()
                            .await
                            .map(|file| file.path().to_path_buf())
                    },
                    Message::ImportPicked,
                )
            }
            Message::ExportPicked(path) => {
                if let Some(path) = path {
                    match config::export_client(&path, &self.client) {
                        Ok(()) => self.done(format!(
                            "Exported {} destination(s), {} forward(s).",
                            self.client.destinations.len(),
                            self.client.forwards.len()
                        )),
                        Err(e) => {
                            log::error!("{e:#}");
                            self.failed(format!("Export failed: {e:#}"));
                        }
                    }
                }
                Task::none()
            }
            Message::ImportPicked(path) => {
                // Asked again: the form may have been typed into while the
                // file was picked.
                if let Some(path) = path
                    && !self.import_waits_for_form()
                {
                    self.import_client(&path);
                }
                Task::none()
            }
            Message::AddDestination => {
                if self.holds_unsaved_form() {
                    return Task::none();
                }
                self.close_forms();
                self.destination_form = Some(DestinationForm::default());
                iced::widget::operation::focus(FIELD_DESTINATION_NAME)
            }
            Message::EditDestination(id) => {
                if let Some(destination) = self.client.destination(&id) {
                    let form = DestinationForm::edit(destination);
                    self.close_forms();
                    self.destination_form = Some(form);
                }
                Task::none()
            }
            Message::DeleteDestination(id) => {
                self.delete_destination(id);
                Task::none()
            }
            Message::DestinationNameChanged(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.name = value;
                }
                Task::none()
            }
            Message::ServerNodeIdChanged(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.server_node_id = value;
                    form.server_changed();
                }
                Task::none()
            }
            Message::ServerFingerprintChanged(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.server_fingerprint = value;
                    form.server_changed();
                }
                Task::none()
            }
            Message::DestinationRoutedDomainsChanged(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.routed_domains = value;
                    form.routes_edited();
                }
                Task::none()
            }
            Message::DestinationRoutedCidrsChanged(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.routed_cidrs = value;
                    form.routes_edited();
                }
                Task::none()
            }
            Message::FetchServerRoutes => self.fetch_server_routes(),
            Message::ServerRoutesFetched(id, fetched) => {
                if let Some(form) = &mut self.destination_form {
                    form.routes_fetched(id, fetched);
                }
                Task::none()
            }
            Message::AuthKeyPicked(choice) => {
                if let Some(form) = &mut self.destination_form {
                    form.auth_key_id = choice.id;
                    form.server_changed();
                }
                Task::none()
            }
            Message::DestinationAddKey => {
                if let Some(form) = &mut self.destination_form
                    && form.new_key.is_none()
                {
                    form.new_key = Some(KeyForm::default());
                    return iced::widget::operation::focus(FIELD_KEY_NAME);
                }
                Task::none()
            }
            Message::RelayUrlsChanged(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.relay_urls = value;
                    form.server_changed();
                }
                Task::none()
            }
            Message::RelayAuthTokenChanged(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.relay_auth_token = value;
                    form.server_changed();
                }
                Task::none()
            }
            Message::RelayQuicAddrDiscoveryToggled(value) => {
                if let Some(form) = &mut self.destination_form {
                    form.relay_quic_addr_discovery = value;
                    form.server_changed();
                }
                Task::none()
            }
            Message::DestinationFormSave => {
                self.save_destination_form();
                Task::none()
            }
            Message::DestinationFormCancel => {
                self.destination_form = None;
                Task::none()
            }
            Message::AddKey => {
                self.key_form = Some(KeyForm::default());
                self.confirm = None;
                self.notice = None;
                iced::widget::operation::focus(FIELD_KEY_NAME)
            }
            Message::EditKey(id) => {
                if let Some(key) = config::find_key(&self.keys, &id) {
                    self.key_form = Some(KeyForm::edit(key));
                    self.confirm = None;
                    self.notice = None;
                }
                Task::none()
            }
            Message::DeleteKey(id) => {
                self.delete_key(id);
                Task::none()
            }
            Message::ExportKey(id) => {
                self.export_key(id);
                Task::none()
            }
            Message::KeyNameChanged(value) => {
                if let Some(form) = self.open_key_form() {
                    form.name = value;
                }
                Task::none()
            }
            Message::KeySecretChanged(value) => {
                if let Some(form) = self.open_key_form() {
                    form.secret = value;
                }
                Task::none()
            }
            Message::KeyGenerateSecret => {
                if let Some(form) = self.open_key_form() {
                    form.secret = flextunnel_core::auth::ClientKey::generate()
                        .expect("system RNG unavailable")
                        .secret_str();
                }
                Task::none()
            }
            Message::KeyFormSave => {
                self.save_key_form();
                Task::none()
            }
            Message::KeyFormCancel => {
                match &mut self.destination_form {
                    Some(form) if form.new_key.is_some() => form.new_key = None,
                    _ => self.key_form = None,
                }
                Task::none()
            }
            Message::AddForward => {
                self.proxy_form = None;
                self.direct_paths_form = None;
                self.forward_form = Some(ForwardForm::add());
                iced::widget::operation::focus(FIELD_FORWARD_LABEL)
            }
            Message::EditForward(forward_id) => {
                if let Some(forward) = self.client.forwards.iter().find(|f| f.id == forward_id) {
                    self.proxy_form = None;
                    self.direct_paths_form = None;
                    self.forward_form = Some(ForwardForm::edit(forward));
                }
                Task::none()
            }
            Message::DeleteForward(forward_id) => {
                if !self.confirmed(Confirm::DeleteForward(forward_id.clone())) {
                    return Task::none();
                }
                let before = self.client.forwards.len();
                self.client.forwards.retain(|f| f.id != forward_id);
                if self.client.forwards.len() != before {
                    self.forward_errors.remove(&forward_id);
                    self.commit_forwards();
                }
                Task::none()
            }
            Message::ToggleForward(forward_id, enabled) => {
                if let Some(forward) = self.client.forwards.iter_mut().find(|f| f.id == forward_id)
                {
                    // Desired state, but not a plain checkbox: enabling
                    // attempts the setup now, and a setup failure snaps the
                    // switch back off (see disable_failed_forwards).
                    forward.enabled = enabled;
                    if enabled {
                        // A fresh start attempt supersedes the old failure.
                        self.forward_errors.remove(&forward_id);
                    }
                    self.commit_forwards();
                }
                Task::none()
            }
            Message::FormLabelChanged(value) => {
                if let Some(form) = &mut self.forward_form {
                    form.label = value;
                }
                Task::none()
            }
            Message::FormLocalPortChanged(value) => {
                if let Some(form) = &mut self.forward_form {
                    form.local_port = value;
                }
                Task::none()
            }
            Message::FormRemoteHostChanged(value) => {
                if let Some(form) = &mut self.forward_form {
                    form.remote_host = value;
                }
                Task::none()
            }
            Message::FormRemotePortChanged(value) => {
                if let Some(form) = &mut self.forward_form {
                    form.remote_port = value;
                }
                Task::none()
            }
            Message::FormEnabledToggled(enabled) => {
                if let Some(form) = &mut self.forward_form {
                    form.enabled = enabled;
                }
                Task::none()
            }
            Message::FormSave => {
                self.save_forward_form();
                Task::none()
            }
            Message::FormCancel => {
                self.forward_form = None;
                Task::none()
            }
            Message::SetUpServer => self.set_up_server(),
            Message::BeginServerSetup => {
                if self.server.is_none() {
                    self.close_forms();
                    self.selection = Selection::Server;
                    self.server_form = Some(ServerForm::add());
                }
                Task::none()
            }
            Message::EditServer => {
                if let Some(server) = &self.server {
                    let form = ServerForm::edit(server);
                    self.close_forms();
                    self.server_form = Some(form);
                }
                Task::none()
            }
            Message::DeleteServer => {
                self.delete_server();
                Task::none()
            }
            Message::SetServerEnabled(enabled) => self.set_server_enabled(enabled),
            Message::ServerImportToggled(import) => {
                if let Some(identity) = self.server_form.as_mut().and_then(|f| f.identity.as_mut())
                {
                    identity.import = import.then(String::new);
                }
                Task::none()
            }
            Message::ServerRegenerateIdentity => {
                if let Some(identity) = self.server_form.as_mut().and_then(|f| f.identity.as_mut())
                {
                    identity.regenerate();
                }
                Task::none()
            }
            Message::ServerImportSecretChanged(value) => {
                if let Some(secret) = self
                    .server_form
                    .as_mut()
                    .and_then(|f| f.identity.as_mut())
                    .and_then(|i| i.import.as_mut())
                {
                    *secret = value;
                }
                Task::none()
            }
            Message::ServerRoutedDomainsChanged(value) => {
                if let Some(form) = &mut self.server_form {
                    form.routed_domains = value;
                }
                Task::none()
            }
            Message::ServerRoutedCidrsChanged(value) => {
                if let Some(form) = &mut self.server_form {
                    form.routed_cidrs = value;
                }
                Task::none()
            }
            Message::ServerRelayUrlsChanged(value) => {
                if let Some(form) = &mut self.server_form {
                    form.relay_urls = value;
                }
                Task::none()
            }
            Message::ServerRelayAuthTokenChanged(value) => {
                if let Some(form) = &mut self.server_form {
                    form.relay_auth_token = value;
                }
                Task::none()
            }
            Message::ServerAllowImplicitLoopbackToggled(value) => {
                if let Some(form) = &mut self.server_form {
                    form.allow_implicit_loopback = value;
                }
                Task::none()
            }
            Message::ServerRelayQuicAddrDiscoveryToggled(value) => {
                if let Some(form) = &mut self.server_form {
                    form.relay_quic_addr_discovery = value;
                }
                Task::none()
            }
            Message::ServerExcludeVpnPathsToggled(value) => {
                if let Some(form) = &mut self.server_form {
                    form.direct_paths.exclude_vpn_paths = value;
                }
                Task::none()
            }
            Message::ServerExcludeDirectPathsChanged(value) => {
                if let Some(form) = &mut self.server_form {
                    form.direct_paths.exclude_direct_paths = value;
                }
                Task::none()
            }
            Message::ServerFormSave => {
                self.save_server_form();
                Task::none()
            }
            Message::ServerFormCancel => {
                self.server_form = None;
                Task::none()
            }
            Message::AuthorizeClient => {
                self.client_form = Some(ClientForm::default());
                self.identity_form = None;
                self.server_key_form = None;
                self.confirm = None;
                self.notice = None;
                iced::widget::operation::focus(FIELD_CLIENT_KEY_ID)
            }
            Message::ClientNameChanged(value) => {
                if let Some(form) = &mut self.client_form {
                    form.set_name(value);
                }
                Task::none()
            }
            Message::ClientPublicKeyIdChanged(value) => {
                if let Some(form) = &mut self.client_form {
                    form.set_public_key_id(value);
                }
                Task::none()
            }
            Message::ClientFormSave => {
                self.save_client_form();
                Task::none()
            }
            Message::ClientFormCancel => {
                self.client_form = None;
                Task::none()
            }
            Message::RemoveClient(public_key_id) => {
                self.remove_client(public_key_id);
                Task::none()
            }
            Message::ExportServerSecret => {
                self.export_server_secret();
                Task::none()
            }
            Message::ReplaceIdentity(import) => {
                self.identity_form = Some(if import {
                    IdentityChoice::importing()
                } else {
                    IdentityChoice::new()
                });
                self.server_key_form = None;
                self.client_form = None;
                self.confirm = None;
                self.notice = None;
                Task::none()
            }
            Message::IdentityImportToggled(import) => {
                if let Some(identity) = &mut self.identity_form {
                    identity.import = import.then(String::new);
                }
                Task::none()
            }
            Message::IdentityRegenerate => {
                if let Some(identity) = &mut self.identity_form {
                    identity.regenerate();
                }
                Task::none()
            }
            Message::IdentitySecretChanged(value) => {
                if let Some(secret) = self.identity_form.as_mut().and_then(|i| i.import.as_mut()) {
                    *secret = value;
                }
                Task::none()
            }
            Message::IdentityFormSave => {
                self.save_identity_form();
                Task::none()
            }
            Message::IdentityFormCancel => {
                self.identity_form = None;
                Task::none()
            }
            Message::ExportServerAuthSecret => {
                self.export_server_auth_secret();
                Task::none()
            }
            Message::ReplaceServerKey(import) => {
                self.server_key_form = Some(if import {
                    ServerKeyChoice::importing()
                } else {
                    ServerKeyChoice::new()
                });
                self.identity_form = None;
                self.client_form = None;
                self.confirm = None;
                self.notice = None;
                Task::none()
            }
            Message::ServerKeyImportToggled(import) => {
                if let Some(key) = &mut self.server_key_form {
                    key.import = import.then(String::new);
                }
                Task::none()
            }
            Message::ServerKeyRegenerate => {
                if let Some(key) = &mut self.server_key_form {
                    key.regenerate();
                }
                Task::none()
            }
            Message::ServerKeySecretChanged(value) => {
                if let Some(secret) = self
                    .server_key_form
                    .as_mut()
                    .and_then(|k| k.import.as_mut())
                {
                    *secret = value;
                }
                Task::none()
            }
            Message::ServerKeyFormSave => {
                self.save_server_key_form();
                Task::none()
            }
            Message::ServerKeyFormCancel => {
                self.server_key_form = None;
                Task::none()
            }
            Message::LogFilterChanged(filter) => {
                self.log_filter = filter;
                self.rebuild_log_text();
                Task::none()
            }
            Message::OpenLocalNetworkSettings => {
                open_local_network_settings();
                Task::none()
            }
            Message::OpenLogFolder => {
                open_log_folder();
                Task::none()
            }
            Message::CopyLogs => {
                let text = self.log_text.clone();
                self.copy_noticed(text);
                Task::none()
            }
        }
    }

    /// How `destination` stands in the client session: live only when the
    /// session was started with it exactly as saved — the same settings and
    /// the same credential. Both are read from the session's own snapshot, so
    /// a destination whose key was just edited is applying, not live under
    /// the new key.
    pub fn destination_live(&self, destination: &Destination) -> DestinationLive<'_> {
        if self.client_snapshot.phase != ClientPhase::Running {
            return DestinationLive::Stopped;
        }
        let Some(running) = &self.client_snapshot.spec else {
            return DestinationLive::Stopped;
        };
        let secret =
            config::find_key(&self.keys, &destination.auth_key_id).map(|k| k.secret.as_str());
        let applied = running
            .destinations
            .iter()
            .any(|d| d.destination == *destination && Some(d.auth_secret.as_str()) == secret);
        if !applied {
            // Held for what it lacks, refused for the routes, or refused by
            // the session for this very version of it; otherwise its apply is
            // still on its way.
            let refused = self
                .client_snapshot
                .destinations_refused
                .as_ref()
                .filter(|(asked, _)| {
                    asked.iter().any(|d| {
                        d.destination == *destination && Some(d.auth_secret.as_str()) == secret
                    })
                })
                .map(|(_, reason)| reason.clone());
            let reason = config::destination_blocker(destination, &self.keys)
                .or_else(|| {
                    let routes = self.routed_cache.error.as_ref();
                    routes.map(|e| format!("Fix the destinations' names and routes: {e}"))
                })
                .or(refused);
            return match reason {
                Some(reason) => DestinationLive::NotApplied(reason),
                None => DestinationLive::Applying,
            };
        }
        match self
            .client_snapshot
            .destinations
            .iter()
            .find(|status| status.name == destination.name)
        {
            Some(status) => DestinationLive::Live(status),
            // Running, with its first status a poll away.
            None => DestinationLive::Stopped,
        }
    }

    /// The routing table of the running client session — where a forward
    /// goes right now — or `None` while no session is starting or running.
    pub fn running_route_table(&self) -> Option<&RouteTable> {
        let active = matches!(
            self.client_snapshot.phase,
            ClientPhase::Starting | ClientPhase::Running
        ) && self.client_snapshot.spec.is_some();
        self.running_routed_cache.table.as_ref().filter(|_| active)
    }

    fn open_window(&mut self) -> Task<Message> {
        let (id, open) = window::open(window_settings());
        self.window = Some(id);
        set_activation_policy(true);
        open.map(|_| Message::WindowOpened)
    }

    fn show_window(&mut self) -> Task<Message> {
        match self.window {
            Some(id) => window::gain_focus(id),
            None => self.open_window(),
        }
    }

    /// Apply the saved client settings — how every saved change takes effect.
    /// An enabled client runs them: started when it is down, and otherwise
    /// taking them in place — a changed or removed destination is closed (a
    /// changed one connects afresh when next used), the others keep their
    /// connections, and changed proxy ports are rebound. A destination that
    /// cannot be used yet — one imported without its key, say — is held
    /// ([`ClientSpec::held`]): the client starts, or runs on, with the
    /// others, and refuses what the held one routes rather than connecting
    /// it directly; its own row says what it lacks. With none usable it is
    /// stopped. Settings that cannot run at all (routes that do not fit
    /// together) are refused by a running client, which runs on as it was,
    /// and do not start one that is down. A disabled client stays stopped.
    /// The supervisor decides between those by what it actually runs, not by
    /// the polled snapshot. Forwards are not part of it: they apply on their
    /// own (see [`App::commit_forwards`]).
    fn apply_client(&mut self) {
        if !self.client.enabled {
            return;
        }
        let spec = ClientSpec::resolve(&self.client, &self.keys);
        if self.client.is_ready(&self.keys) {
            self.controller
                .apply_client(spec, self.client.forwards.clone());
        } else if spec.destinations.is_empty() {
            self.controller.stop_client();
        } else {
            self.controller.narrow_client(spec);
        }
    }

    /// Enable or disable the client, persisted: enabling starts it — or shows
    /// what it is missing — and disabling stops it and keeps it stopped.
    /// Switching it off and on again is also how a failed client is retried.
    fn set_client_enabled(&mut self, enabled: bool) -> Task<Message> {
        if self.client.enabled != enabled {
            self.client.enabled = enabled;
            self.notice = None;
            self.persist_client();
        }
        if !enabled {
            self.controller.stop_client();
            return Task::none();
        }
        let Some(blocker) = self.client.start_blocker(&self.keys) else {
            self.apply_client();
            return Task::none();
        };
        // Show what is missing; with nowhere to go yet, that is a destination
        // (its form open). A form with changes that are not saved stays as it
        // is — the tray's menu leads here too — and is told over.
        if !self.has_unsaved_form() {
            self.close_forms();
            self.selection = Selection::Client;
            if self.client.destinations.is_empty() {
                self.destination_form = Some(DestinationForm::default());
            }
        }
        self.note(blocker);
        self.show_window()
    }

    fn delete_destination(&mut self, id: DestinationId) {
        if !self.confirmed(Confirm::DeleteDestination(id.clone())) {
            return;
        }
        let Some(pos) = self.client.destinations.iter().position(|d| d.id == id) else {
            return;
        };
        // The referenced auth key stays — it's shared, managed in the Keys
        // pane. So do the forwards: one that pointed here now shows "no route".
        let removed = self.client.destinations.remove(pos);
        self.notice = None;
        if !self.persist_client() {
            // Not on disk: the destination stays, and so does the client.
            self.client.destinations.insert(pos, removed);
            return;
        }
        if self.selection == Selection::Destination(id) {
            self.selection = self
                .client
                .destinations
                .get(pos.min(self.client.destinations.len().saturating_sub(1)))
                .map(|d| Selection::Destination(d.id.clone()))
                .unwrap_or(Selection::Client);
        }
        // Closed in the running client — which stops with no destination
        // left. And a client that was held back by this very destination (no
        // key picked for it, say) can start now.
        self.apply_client();
    }

    /// Close every form and two-click guard of the detail pane.
    fn close_forms(&mut self) {
        self.destination_form = None;
        self.proxy_form = None;
        self.direct_paths_form = None;
        self.key_form = None;
        self.server_form = None;
        self.client_form = None;
        self.identity_form = None;
        self.server_key_form = None;
        self.forward_form = None;
        self.confirm = None;
        self.notice = None;
    }

    /// Whether `what` is armed: its button says what the next click does.
    pub fn confirming(&self, what: &Confirm) -> bool {
        (self.confirm.as_ref()).is_some_and(|armed| armed.what == *what)
    }

    /// Take a click on the two-click action `what`: whether it is the one
    /// that confirms it (see [`confirm_click`]).
    fn confirmed(&mut self, what: Confirm) -> bool {
        confirm_click(&mut self.confirm, what, Instant::now())
    }

    /// Whether a click that would close the open destination or server
    /// settings form is held back, because the form has changes that are not
    /// saved: the first such click says so, and the next goes through and
    /// discards them. Cancel in the form itself is not asked twice.
    fn holds_unsaved_form(&mut self) -> bool {
        if !self.has_unsaved_form() || self.confirmed(Confirm::DiscardForm) {
            return false;
        }
        // Not through `say`, which withdraws the question this one asks.
        self.notice = Some(Notice::new(
            NoticeKind::Note,
            "This form has changes that are not saved. Click again to discard them, or save \
             the form first.",
        ));
        true
    }

    /// Whether the open destination or server settings form has changes that
    /// are not saved.
    fn has_unsaved_form(&self) -> bool {
        (self.destination_form.as_ref())
            .is_some_and(|form| form.is_dirty(&self.client.destinations))
            || (self.server_form.as_ref()).is_some_and(|form| form.is_dirty(self.server.as_ref()))
    }

    /// Withdraw the question [`Self::holds_unsaved_form`] asked, with the
    /// notice that asked it.
    fn drop_discard_guard(&mut self) {
        if self.confirming(&Confirm::DiscardForm) {
            self.confirm = None;
            self.notice = None;
        }
    }

    /// Say that something was done.
    fn done(&mut self, text: impl Into<String>) {
        self.say(NoticeKind::Done, text.into());
    }

    /// Say something to know or to do next.
    fn note(&mut self, text: impl Into<String>) {
        self.say(NoticeKind::Note, text.into());
    }

    /// Say that something did not work.
    fn failed(&mut self, text: impl Into<String>) {
        self.say(NoticeKind::Failed, text.into());
    }

    /// Put a notice up, in place of the one that was: a discard that one
    /// asked about is no longer asked.
    fn say(&mut self, kind: NoticeKind, text: String) {
        if self.confirming(&Confirm::DiscardForm) {
            self.confirm = None;
        }
        self.notice = Some(Notice::new(kind, text));
    }

    /// Let go of what has been up long enough: a notice that something was
    /// done, and a two-click action nobody clicked a second time.
    fn expire(&mut self, now: Instant) {
        if (self.notice.as_ref())
            .is_some_and(|notice| notice.expired(now.duration_since(notice.shown_at)))
        {
            self.notice = None;
        }
        if let Some(armed) = &self.confirm
            && now.duration_since(armed.at) >= Armed::EXPIRY
        {
            // The notice that said a second click discards the form goes
            // with it: that click would now be a first one.
            if armed.what == Confirm::DiscardForm {
                self.notice = None;
            }
            self.confirm = None;
        }
    }

    /// Show the server pane: with no server yet, its welcome — what a server
    /// is for and how setup goes — whose buttons open the setup form. There
    /// is only one server, so once set up this just selects it.
    fn set_up_server(&mut self) -> Task<Message> {
        // Already showing it (a setup form half filled in, say): left as is.
        if self.selection != Selection::Server || self.destination_form.is_some() {
            // A form with changes is asked about first — in the window, which
            // the tray's menu leads here without.
            if self.holds_unsaved_form() {
                return self.show_window();
            }
            self.close_forms();
        }
        self.selection = Selection::Server;
        self.show_window()
    }

    /// Apply the saved server settings — how every saved change takes effect:
    /// an enabled server runs them (started, or restarted when it runs
    /// others: it takes its settings only at start), or is stopped when
    /// they no longer start (the last client removed, the identity lost). A
    /// revocation must not wait: a server still running the old settings
    /// lets the removed client in. Returns whether a session is up — one a
    /// changed config restarts.
    fn apply_server(&mut self) -> bool {
        let Some(server) = self.server.clone().filter(|s| s.enabled) else {
            return false;
        };
        if !server.is_ready() {
            self.controller.stop_server();
            return false;
        }
        let up = matches!(
            self.controller.server_snapshot().phase,
            ServerPhase::Starting | ServerPhase::Running
        );
        self.controller.apply_server(server);
        up
    }

    /// Enable or disable the server, persisted: enabling starts it — or shows
    /// what it is missing — and disabling stops it and keeps it stopped.
    /// Switching it off and on again is also how a failed server is retried.
    fn set_server_enabled(&mut self, enabled: bool) -> Task<Message> {
        let Some(server) = &mut self.server else {
            return Task::none();
        };
        if server.enabled != enabled {
            server.enabled = enabled;
            self.notice = None;
            self.persist_server();
        }
        if !enabled {
            self.controller.stop_server();
            return Task::none();
        }
        let Some(server) = self.server.clone() else {
            return Task::none();
        };
        if server.is_ready() {
            self.apply_server();
            return Task::none();
        }
        // Show what is missing: the identity secret or the authentication key
        // is not in the keychain (the pane offers importing it or a new one).
        // A form with changes that are not saved stays as it is, and is told
        // over.
        if !self.has_unsaved_form() {
            self.selection = Selection::Server;
            self.close_forms();
        }
        if let Some(blocker) = server.start_blocker() {
            self.note(blocker);
        }
        self.show_window()
    }

    fn delete_server(&mut self) {
        if !self.confirmed(Confirm::DeleteServer) {
            return;
        }
        if self.server.take().is_none() {
            return;
        }
        self.controller.remove_server();
        self.server_snapshot = ServerSnapshot::default();
        self.close_forms();
        if self.log_filter == LogFilter::Server {
            self.log_filter = LogFilter::All;
            self.rebuild_log_text();
        }
        // The server's file is rewritten without it, so this also erases
        // its secrets.
        self.persist_server();
        if self.selection == Selection::Server {
            self.selection = if self.client.destinations.is_empty() {
                Selection::Empty
            } else {
                Selection::Client
            };
        }
    }

    /// Save the server form: setup creates the server with the chosen identity
    /// (no tunnel set, relays or clients yet — the tunnel set and relays are
    /// optional and edited any time), the settings form updates it. Either way
    /// the server runs, and one without clients goes straight on to
    /// authorizing the first: until then it refuses every client.
    fn save_server_form(&mut self) {
        let Some(form) = &self.server_form else {
            return;
        };
        let Ok(server) = form.validate(self.server.as_ref()) else {
            return;
        };
        let setting_up = self.server.is_none();
        let changed = self.server.as_ref() != Some(&server);
        let previous = self.server.replace(server);
        self.notice = None;
        // Not on disk, not applied: the server would run settings the next
        // launch forgets. The form stays open, under the failure's notice.
        if !self.persist_server() {
            self.server = previous;
            return;
        }
        self.selection = Selection::Server;
        self.server_form = None;
        let restarted = self.apply_server() && changed;
        if self.notice.is_some() {
            return;
        }
        if self
            .server
            .as_ref()
            .is_some_and(|s| s.authorized_clients.is_empty())
        {
            self.client_form = Some(ClientForm::default());
            self.done(if setting_up {
                "Server created. Authorize a client so it can connect.".into()
            } else {
                format!(
                    "{} Authorize a client so it can connect.",
                    Self::server_saved_notice("Saved", restarted)
                )
            });
        } else {
            self.done(Self::server_saved_notice("Saved", restarted));
        }
    }

    /// The notice for a server save: `done`, and whether a running server was
    /// asked to restart to apply it, which closes its clients' connections.
    /// Asked, not done: the replacement's own state is in the server pane.
    fn server_saved_notice(done: &str, restarted: bool) -> String {
        if restarted {
            format!("{done} — the server is restarting to apply it.")
        } else {
            format!("{done}.")
        }
    }

    fn save_client_form(&mut self) {
        let (Some(form), Some(server)) = (&self.client_form, &mut self.server) else {
            return;
        };
        let Ok(client) = form.validate(&server.authorized_clients) else {
            return;
        };
        let name = client.name.clone();
        server.authorized_clients.push(client);
        self.notice = None;
        // A grant that is not on disk is not applied: the server would let the
        // client in until the next launch forgets it. The form stays open,
        // with what was typed into it, under the failure's notice.
        if !self.persist_server() {
            if let Some(server) = &mut self.server {
                server.authorized_clients.pop();
            }
            return;
        }
        self.client_form = None;
        // Restarted with the client.
        let restarted = self.apply_server();
        if self.notice.is_none() {
            self.done(Self::server_saved_notice(
                &format!("Authorized \"{name}\""),
                restarted,
            ));
        }
    }

    fn remove_client(&mut self, public_key_id: String) {
        if !self.confirmed(Confirm::RemoveClient(public_key_id.clone())) {
            return;
        }
        let Some(server) = &mut self.server else {
            return;
        };
        let Some(pos) =
            (server.authorized_clients.iter()).position(|c| c.public_key_id == public_key_id)
        else {
            return;
        };
        let name = server.authorized_clients.remove(pos).name;
        self.notice = None;
        self.persist_server();
        // Restarted without the client: with none left it refuses everyone.
        let restarted = self.apply_server();
        if self.notice.is_none() {
            self.done(Self::server_saved_notice(
                &format!("Removed \"{name}\""),
                restarted,
            ));
        }
    }

    /// Two-click export: the second click puts the identity secret on the
    /// clipboard, to import on another computer (or into a CLI server's key
    /// file). The clipboard is the export channel on purpose — the secret
    /// never lands in a file or on screen.
    fn export_server_secret(&mut self) {
        if !self.confirmed(Confirm::ExportServerSecret) {
            return;
        }
        let Some(secret) = self.server.as_ref().map(|s| s.secret.clone()) else {
            return;
        };
        if secret.is_empty() {
            return;
        }
        if self.copy_text(secret) {
            self.done(
                "Identity key copied — import it on the other computer, then delete the \
                 server here: one identity must run on one server only.",
            );
        } else {
            self.failed("Clipboard unavailable — the identity key was not copied.");
        }
    }

    /// Two-click export of the authentication key's secret, as
    /// [`Self::export_server_secret`] is of the identity's: a server moved to
    /// another computer (or to a CLI server's `auth_key_file`) takes both.
    fn export_server_auth_secret(&mut self) {
        if !self.confirmed(Confirm::ExportServerAuthSecret) {
            return;
        }
        let Some(secret) = self.server.as_ref().map(|s| s.auth_secret.clone()) else {
            return;
        };
        if secret.is_empty() {
            return;
        }
        if self.copy_text(secret) {
            self.done(
                "Authentication key copied — import it on the other computer, with the \
                 identity key, so clients keep the fingerprint they pinned.",
            );
        } else {
            self.failed("Clipboard unavailable — the authentication key was not copied.");
        }
    }

    fn save_server_key_form(&mut self) {
        let (Some(key), Some(server)) = (&self.server_key_form, &mut self.server) else {
            return;
        };
        let Ok((auth_secret, fingerprint)) = key.resolve() else {
            return;
        };
        let changed = fingerprint != server.fingerprint;
        let previous = server.clone();
        server.auth_secret = auth_secret;
        server.fingerprint = fingerprint;
        self.notice = None;
        // Not on disk, not applied: a server proving a key the next launch
        // forgets would have its clients pin a fingerprint that goes away.
        // The form stays open, under the failure's notice.
        if !self.persist_server() {
            self.server = Some(previous);
            return;
        }
        self.server_key_form = None;
        if self.notice.is_none() {
            self.done(if changed {
                "New authentication key saved — every client must enter the new key \
                 fingerprint."
            } else {
                "Authentication key restored."
            });
        }
        // An imported key makes a stopped server startable again; a new one
        // restarts a running server to prove it.
        self.apply_server();
    }

    fn save_identity_form(&mut self) {
        let (Some(identity), Some(server)) = (&self.identity_form, &mut self.server) else {
            return;
        };
        let Ok((secret, endpoint_id)) = identity.resolve() else {
            return;
        };
        let changed = endpoint_id != server.endpoint_id;
        let previous = server.clone();
        server.secret = secret;
        server.endpoint_id = endpoint_id;
        self.notice = None;
        // Not on disk, not applied: a server under an identity the next
        // launch forgets would send its clients to the wrong endpoint id. The
        // form stays open, under the failure's notice.
        if !self.persist_server() {
            self.server = Some(previous);
            return;
        }
        self.identity_form = None;
        if self.notice.is_none() {
            self.done(if changed {
                "New identity saved — every client must switch to the new endpoint id."
            } else {
                "Identity key restored."
            });
        }
        // A re-imported identity makes a stopped server startable again; a
        // new one restarts a running server under it.
        self.apply_server();
    }

    fn handle_menu_event(&mut self, id: &str) -> Task<Message> {
        match id {
            tray::MENU_OPEN => self.show_window(),
            tray::MENU_QUIT => {
                self.controller.shutdown();
                iced::exit()
            }
            tray::MENU_TOGGLE_CLIENT => self.set_client_enabled(!self.client.enabled),
            tray::MENU_TOGGLE_SERVER => match &self.server {
                Some(server) => self.set_server_enabled(!server.enabled),
                None => Task::none(),
            },
            tray::MENU_SET_UP_SERVER => self.set_up_server(),
            tray::MENU_COPY_SERVER_ID => {
                if let Some(endpoint_id) = self.server.as_ref().map(|s| s.endpoint_id.clone()) {
                    self.copy_text(endpoint_id);
                }
                Task::none()
            }
            tray::MENU_COPY_SERVER_FINGERPRINT => {
                // Nothing to copy from a server that has no key yet.
                if let Some(fingerprint) = self
                    .server
                    .as_ref()
                    .map(|s| s.fingerprint.clone())
                    .filter(|fingerprint| !fingerprint.is_empty())
                {
                    self.copy_text(fingerprint);
                }
                Task::none()
            }
            tray::MENU_LAUNCH_AT_LOGIN => {
                // The dev store's checkbox is disabled; this is the backstop.
                if config::dev_store() {
                    log::warn!("Dev store: ignoring the start-at-login toggle");
                    return Task::none();
                }
                let enable = !self.launch_at_login;
                if let Err(e) = autostart::set_enabled(enable) {
                    let verb = if enable { "enable" } else { "disable" };
                    log::error!("Failed to {verb} start at login: {e:#}");
                }
                self.sync_launch_at_login(true);
                Task::none()
            }
            _ => Task::none(),
        }
    }

    /// Poll the session snapshots and derived state; runs on every tick and
    /// after the tray is created.
    fn refresh(&mut self) {
        self.client_snapshot = self.controller.client_snapshot();
        self.server_snapshot = self.controller.server_snapshot();
        self.local_network = local_network_status();
        self.sync_launch_at_login(false);
        self.expire(Instant::now());

        // Runs every tick so a forward whose setup failed snaps back to
        // stopped promptly.
        let failed =
            disable_failed_forwards(&mut self.client.forwards, &self.client_snapshot.forwards);
        if !failed.is_empty() {
            self.forward_errors.extend(failed);
            self.controller.set_forwards(self.client.forwards.clone());
            self.persist_client();
        }
        view::refresh_routed_cache(&mut self.routed_cache, &self.client.destinations);
        let running = self.client_snapshot.spec.as_deref();
        view::refresh_routed_cache(
            &mut self.running_routed_cache,
            // In the core's order: the held ones route too, after the others.
            running.into_iter().flat_map(|spec| {
                (spec.destinations.iter().map(|d| &d.destination)).chain(&spec.held)
            }),
        );

        let revision = logging::revision();
        if revision != self.log_revision {
            self.log_revision = revision;
            self.rebuild_log_text();
        }

        if let Some(tray) = &mut self.tray {
            tray.sync(
                &self.client,
                &self.client_snapshot,
                self.server.as_ref(),
                &self.server_snapshot,
            );
        }
    }

    fn save_destination_form(&mut self) {
        // The view disables Save while the inline key form is open; this is
        // the backstop.
        let Some(form) = self
            .destination_form
            .as_ref()
            .filter(|f| f.new_key.is_none())
        else {
            return;
        };
        let Ok(destination) = form.validate(&self.client.destinations, &self.keys) else {
            return;
        };
        let id = destination.id.clone();
        let previous = self.client.destinations.clone();
        match self.client.destinations.iter_mut().find(|d| d.id == id) {
            Some(slot) => *slot = destination,
            None => self.client.destinations.push(destination),
        }
        self.notice = None;
        // A change that is not on disk is not applied: the form stays open,
        // with what was typed into it, under the failure's notice.
        if !self.persist_client() {
            self.client.destinations = previous;
            return;
        }
        self.selection = Selection::Destination(id);
        self.destination_form = None;
        // The first destination is what an enabled client was waiting for.
        self.apply_client();
        if self.notice.is_none() {
            self.done("Saved.");
        }
    }

    /// The destination form's "Fetch from server": ask the server the form
    /// names what it routes, with the key and relays the form has, and fill
    /// the routed fields from the answer (see
    /// [`DestinationForm::routes_fetched`]). It is one connection of its own,
    /// so it works for a destination not saved yet and with the client off;
    /// the form stays editable meanwhile.
    fn fetch_server_routes(&mut self) -> Task<Message> {
        let Some(form) = &mut self.destination_form else {
            return Task::none();
        };
        if matches!(form.routes_fetch, RoutesFetch::Fetching(_)) {
            return Task::none();
        }
        // The view disables the button until there is enough to ask with;
        // this is the backstop.
        let query = match form.routes_query(&self.keys, &self.client.direct_paths) {
            Ok(query) => query,
            Err(missing) => {
                form.routes_fetch = RoutesFetch::Failed(missing);
                return Task::none();
            }
        };
        self.routes_fetch_seq += 1;
        let id = self.routes_fetch_seq;
        form.routes_fetch = RoutesFetch::Fetching(id);
        Task::perform(tunnel::fetch_server_routes(query), move |fetched| {
            Message::ServerRoutesFetched(id, fetched)
        })
    }

    /// Save the client's direct-path exclusions. They are part of every
    /// destination's connection, so a running client takes them by connecting
    /// its destinations again.
    fn save_direct_paths_form(&mut self) {
        let Some(form) = &self.direct_paths_form else {
            return;
        };
        let Ok(direct_paths) = form.validate() else {
            return;
        };
        let previous = std::mem::replace(&mut self.client.direct_paths, direct_paths);
        self.notice = None;
        // Not on disk, not applied: the form stays open for another try.
        if !self.persist_client() {
            self.client.direct_paths = previous;
            return;
        }
        self.direct_paths_form = None;
        self.apply_client();
        if self.notice.is_none() {
            self.done("Saved.");
        }
    }

    fn save_proxy_form(&mut self) {
        let Some(form) = &self.proxy_form else {
            return;
        };
        let Ok((socks_port, http_port)) =
            form.validate(&self.client, self.routed_cache.table.as_ref())
        else {
            return;
        };
        let previous = (self.client.socks_port, self.client.http_port);
        self.client.socks_port = socks_port;
        self.client.http_port = http_port;
        self.notice = None;
        // Not on disk, not applied: the form stays open for another try.
        if !self.persist_client() {
            (self.client.socks_port, self.client.http_port) = previous;
            return;
        }
        self.proxy_form = None;
        // A taken port is what a failed client was waiting to have changed.
        self.apply_client();
        if self.notice.is_none() {
            self.done("Saved.");
        }
    }

    /// The key form being filled in: the one opened in the destination form
    /// ("Add key…"), else the Keys pane's.
    fn open_key_form(&mut self) -> Option<&mut KeyForm> {
        match &mut self.destination_form {
            Some(DestinationForm {
                new_key: Some(form),
                ..
            }) => Some(form),
            _ => self.key_form.as_mut(),
        }
    }

    /// Save the key form: the Keys pane's adds or edits a key; the one opened
    /// in the destination form adds a key and picks it there. (Cancelling the
    /// destination form afterwards keeps the key — it's in the list,
    /// deletable from the Keys pane.)
    fn save_key_form(&mut self) {
        let (form, for_destination) = match (&self.destination_form, &self.key_form) {
            (
                Some(DestinationForm {
                    new_key: Some(form),
                    ..
                }),
                _,
            ) => (form, true),
            (_, Some(form)) => (form, false),
            _ => return,
        };
        let Ok(key) = form.validate(&self.keys) else {
            return;
        };
        let id = key.id.clone();
        let previous = self.keys.clone();
        match self.keys.iter_mut().find(|k| k.id == key.id) {
            Some(slot) => *slot = key,
            None => self.keys.push(key),
        }
        self.notice = None;
        // Not on disk, not applied: the form stays open for another try.
        if !self.persist_client() {
            self.keys = previous;
            return;
        }
        if for_destination {
            if let Some(form) = &mut self.destination_form {
                form.new_key = None;
                form.auth_key_id = id;
                form.server_changed();
            }
            return;
        }
        self.key_form = None;
        // A re-entered secret is what a client blocked on it was waiting for;
        // in a running one, the destinations using an edited secret reconnect
        // with it.
        self.apply_client();
        if self.notice.is_none() {
            self.done("Saved.");
        }
    }

    fn delete_key(&mut self, id: String) {
        // Shared keys never delete out from under a destination; repoint or
        // delete the destinations first.
        if let Some(user) = self
            .client
            .destinations
            .iter()
            .find(|d| d.auth_key_id == id)
        {
            let user = user.name.clone();
            self.note(format!(
                "This key is used by destination \"{user}\" — repoint or delete that \
                 destination first."
            ));
            self.confirm = None;
            return;
        }
        if !self.confirmed(Confirm::DeleteKey(id.clone())) {
            return;
        }
        self.notice = None;
        self.keys.retain(|k| k.id != id);
        self.key_form = None;
        // The sealed blob is rebuilt from the retained keys, so this also
        // erases the deleted key's secret.
        self.persist_client();
    }

    /// Two-click export: the second click puts the key's secret on the
    /// clipboard, ready to paste into another install's key form (or the iOS
    /// app's key import). The clipboard is the export channel on purpose —
    /// no secret ever lands in a file.
    fn export_key(&mut self, id: String) {
        if !self.confirmed(Confirm::ExportKey(id.clone())) {
            return;
        }
        // The view never offers export for a secretless key, but the list can
        // change between the two clicks.
        let Some(key) = config::find_key(&self.keys, &id).filter(|k| !k.secret.is_empty()) else {
            return;
        };
        let (name, secret) = (key.name.clone(), key.secret.clone());
        // Announce "copied" only when the clipboard write actually took —
        // a false success here would have the user paste nothing elsewhere.
        if self.copy_text(secret) {
            self.done(format!(
                "Secret key of \"{name}\" copied — paste it into the key form of another install."
            ));
        } else {
            self.failed("Clipboard unavailable — the secret key was not copied.");
        }
    }

    fn save_forward_form(&mut self) {
        let Some(form) = &self.forward_form else {
            return;
        };
        let Ok(saved) = form.validate(&self.client, self.routed_cache.table.as_ref()) else {
            return;
        };
        if saved.enabled {
            // The edit may fix what failed (e.g. a new local port); the fresh
            // start attempt supersedes the old failure.
            self.forward_errors.remove(&saved.id);
        }
        match self.client.forwards.iter_mut().find(|f| f.id == saved.id) {
            Some(slot) => *slot = saved,
            None => self.client.forwards.push(saved),
        }
        self.commit_forwards();
        self.forward_form = None;
    }

    /// Persist the forwards and push them to the client session (live apply).
    fn commit_forwards(&mut self) {
        self.persist_client();
        self.controller.set_forwards(self.client.forwards.clone());
    }

    /// Whether an import has to wait, and say so if it does: it closes the
    /// destination's form, and one with changes that are not saved is not
    /// closed unasked.
    ///
    /// A known limit: the forward's form is closed by an import without
    /// being asked about, whatever was typed into it and whether or not the
    /// file has forwards. The unsaved-changes guard is for the two forms
    /// that take the whole pane (see [`Self::holds_unsaved_form`]); the
    /// short inline ones — a forward's, a key's, the proxies' — are dropped
    /// by whatever closes them, a click in the sidebar included.
    fn import_waits_for_form(&mut self) -> bool {
        let unsaved = (self.destination_form.as_ref())
            .is_some_and(|form| form.is_dirty(&self.client.destinations));
        if unsaved {
            self.note(
                "Save or cancel the destination's form first: an import closes it, and its \
                 changes are not saved.",
            );
        }
        unsaved
    }

    fn import_client(&mut self, path: &std::path::Path) {
        let merged = config::import_client(path)
            .map_err(|e| format!("{e:#}"))
            .and_then(|imported| merge_imported(&self.client, imported));
        let (client, summary) = match merged {
            Ok(merged) => merged,
            Err(e) => {
                log::error!("Import failed: {e}");
                self.failed(format!("Import failed: {e}"));
                return;
            }
        };
        // Saved first: an import that is not on disk is not applied — not to
        // the settings shown, not to the running session — and not reported.
        // An open form stays open then, with what was typed into it: nothing
        // it was editing has changed.
        let previous = std::mem::replace(&mut self.client, client);
        if !self.persist_client() {
            // The save's own failure, when it was one, says why; a locked
            // client's warning is back up instead.
            self.client = previous;
            if self.notice.is_none() {
                self.failed("Import failed: the settings could not be saved.");
            }
            return;
        }
        // Imported: a form opened on a destination or a forward from before
        // is obsolete, and so is a click asked of one. The other forms — the
        // server's above all — are on what an import leaves alone.
        self.destination_form = None;
        self.forward_form = None;
        self.confirm = None;
        // A replaced forward comes back stopped, like any fresh load; the
        // session (if live) reconciles to the merged list.
        for id in &summary.forwards_replaced {
            self.forward_errors.remove(id);
        }
        self.controller.set_forwards(self.client.forwards.clone());
        // What still has to be done by hand stays up until it is read.
        if !summary.forwards_skipped.is_empty() || !summary.relay_tokens_needed.is_empty() {
            self.note(summary.to_string());
        } else {
            self.done(summary.to_string());
        }
        // Added destinations still need an auth key picked, which the client
        // pane says; land there unless something that still exists is shown.
        let shown = match &self.selection {
            Selection::Destination(id) => self.client.destination(id).is_some(),
            Selection::Empty => false,
            _ => true,
        };
        if !shown {
            self.selection = Selection::Client;
        }
        self.apply_client();
    }

    /// Re-join the log ring for the Logs pane, keeping only the client's or
    /// the server's session-thread lines (`[client]` / `[server]`) when a
    /// filter is on.
    fn rebuild_log_text(&mut self) {
        let lines = logging::recent_lines();
        let tag = match &self.log_filter {
            LogFilter::All => None,
            LogFilter::Client => Some(format!("[{CLIENT_THREAD_NAME}]")),
            LogFilter::Server => Some(format!("[{}]", server_session::THREAD_NAME)),
        };
        self.log_text = match tag {
            Some(tag) => lines
                .iter()
                .filter(|line| line.contains(&tag))
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            None => lines.join("\n"),
        };
    }

    /// Re-read the login-item registration and push it to the tray checkbox
    /// when it changed — or unconditionally (`force`) after a toggle attempt,
    /// since the native checkbox flips on click even when the toggle failed.
    fn sync_launch_at_login(&mut self, force: bool) {
        let enabled = autostart::is_enabled();
        let changed = enabled != self.launch_at_login;
        self.launch_at_login = enabled;
        if (changed || force)
            && let Some(tray) = &self.tray
        {
            tray.set_launch_at_login(enabled);
        }
    }

    /// Write `role`'s part of the store to its own file: the client's
    /// settings with the auth keys, or the server (or that there is none).
    /// The other role's file is not written.
    fn save(&self, role: Role) -> anyhow::Result<()> {
        match role {
            Role::Client => config::save_client(&self.keys, &self.client),
            Role::Server => config::save_server(self.server.as_ref()),
        }
    }

    /// Save `role`'s settings, returning whether they are on disk now. A
    /// failure leaves its reason in `notice`.
    fn persist(&mut self, role: Role) -> bool {
        // Backstop: a locked role's panes offer nothing to change, but the
        // tray and an import still reach here, and nothing may write over
        // what is on disk before the user chooses to. The warning comes back
        // to say why the change did not stick.
        if self.resets.locked(role) {
            log::warn!(
                "Not saving the {}: its store reset is not confirmed yet",
                role.name()
            );
            self.resets.review(role);
            return false;
        }
        match self.save(role) {
            Ok(()) => true,
            Err(e) => {
                let failure = format!("Failed to save the {}'s settings: {e:#}", role.name());
                log::error!("{failure}");
                self.failed(failure);
                false
            }
        }
    }

    fn persist_client(&mut self) -> bool {
        self.persist(Role::Client)
    }

    fn persist_server(&mut self) -> bool {
        self.persist(Role::Server)
    }

    /// Copy `text` to the clipboard for a Copy button, and say whether it
    /// got there: a button that does nothing to see leaves the user to paste
    /// and find out.
    fn copy_noticed(&mut self, text: String) {
        if self.copy_text(text) {
            self.done("Copied.");
        } else {
            self.failed("Clipboard unavailable — nothing was copied.");
        }
    }

    /// Copy `text` to the clipboard; false (with a log) when the clipboard is
    /// unavailable or rejects the write.
    fn copy_text(&mut self, text: String) -> bool {
        if self.clipboard.is_none() {
            match arboard::Clipboard::new() {
                Ok(clipboard) => self.clipboard = Some(clipboard),
                Err(e) => {
                    log::error!("Clipboard unavailable: {e}");
                    return false;
                }
            }
        }
        let Some(clipboard) = &mut self.clipboard else {
            return false;
        };
        match clipboard.set_text(text) {
            Ok(()) => true,
            Err(e) => {
                log::error!("Failed to copy to the clipboard: {e}");
                false
            }
        }
    }
}

/// Forward tray/menu events into the runtime. The handlers replace tray-icon's
/// default channel delivery; sending through the subscription channel wakes
/// the event loop even while no window exists. Runs (and installs the
/// handlers) once for the daemon's lifetime.
fn tray_events() -> impl Stream<Item = Message> {
    iced::stream::channel(32, async move |mut output| {
        use iced::futures::channel::mpsc;
        use iced::futures::{SinkExt, StreamExt};

        let (tx, mut rx) = mpsc::unbounded();
        let menu_tx = tx.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            let _ = menu_tx.unbounded_send(Message::TrayMenu(event.id().as_ref().to_owned()));
        })));
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            let _ = tx.unbounded_send(Message::TrayIcon(event));
        }));
        while let Some(message) = rx.next().await {
            if output.send(message).await.is_err() {
                return;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A first launch registers the login item only once its record is
    /// written, so that a switch-off from the tray is never registered over
    /// at the next launch; a registration that fails takes the record back.
    #[test]
    fn the_login_item_is_registered_only_with_its_record() {
        use std::cell::RefCell;
        let recorded = RefCell::new(Vec::new());
        let record = |set_up: bool| {
            recorded.borrow_mut().push(set_up);
            Ok(())
        };

        assert!(set_up_login_item(record, || Ok(())));
        assert_eq!(*recorded.borrow(), [true]);

        // The record cannot be written: nothing is registered.
        let registered = std::cell::Cell::new(false);
        let set_up = set_up_login_item(
            |_| anyhow::bail!("read-only"),
            || {
                registered.set(true);
                Ok(())
            },
        );
        assert!(!set_up && !registered.get());

        // The registration fails: the record is taken back, to try again.
        recorded.borrow_mut().clear();
        assert!(!set_up_login_item(record, || anyhow::bail!("no")));
        assert_eq!(*recorded.borrow(), [true, false]);
    }

    /// Each role's warning is answered on its own, the client's first; one
    /// put away leaves its role locked and the other's warning (or none) in
    /// front, and comes back when asked for.
    #[test]
    fn a_deferred_reset_keeps_its_role_locked() {
        let unreadable = || StoreReset::Unreadable("bad".into());
        let none = Resets::default();
        assert!(none.warning().is_none());
        assert!(!none.locked(Role::Client) && !none.locked(Role::Server));

        let mut resets = Resets::new(Some(unreadable()), Some(StoreReset::Unsealable));
        assert_eq!(resets.warning(), Some((Role::Client, &unreadable())));
        resets.defer(Role::Client);
        assert!(resets.locked(Role::Client), "deferred is not decided");
        assert_eq!(
            resets.warning(),
            Some((Role::Server, &StoreReset::Unsealable))
        );
        resets.defer(Role::Server);
        assert!(resets.warning().is_none());
        assert!(resets.locked(Role::Client) && resets.locked(Role::Server));

        resets.review(Role::Server);
        assert_eq!(
            resets.warning(),
            Some((Role::Server, &StoreReset::Unsealable))
        );
        resets.clear(Role::Server);
        assert!(!resets.locked(Role::Server));
        assert!(resets.warning().is_none(), "the client's is still put away");
        resets.review(Role::Client);
        assert_eq!(resets.warning(), Some((Role::Client, &unreadable())));
        resets.clear(Role::Client);
        assert!(resets.warning().is_none() && !resets.locked(Role::Client));

        // A role that is not locked has no warning to put away or bring back.
        let mut server_only = Resets::new(None, Some(unreadable()));
        server_only.defer(Role::Client);
        server_only.review(Role::Client);
        assert!(!server_only.locked(Role::Client));
        assert_eq!(server_only.warning(), Some((Role::Server, &unreadable())));
    }

    fn test_keys() -> Vec<AuthKey> {
        vec![AuthKey {
            id: "k1".into(),
            name: "work laptop".into(),
            public_key_id: "mldsa87-id:abc".into(),
            secret: "mldsa87-sec:xyz".into(),
        }]
    }

    /// A real endpoint id, the same for the same `seed` and different for
    /// different ones: the form parses what it is given.
    fn node_id(seed: &str) -> String {
        let mut bytes = [0u8; 32];
        for (slot, byte) in bytes.iter_mut().zip(seed.bytes()) {
            *slot = byte;
        }
        flextunnel_core::iroh::SecretKey::from_bytes(&bytes)
            .public()
            .to_string()
    }

    fn valid_form() -> DestinationForm {
        DestinationForm {
            editing_id: None,
            name: " Prod ".into(),
            server_node_id: format!(" {} ", node_id("form")),
            server_fingerprint: crate::config::TEST_FINGERPRINT.into(),
            routed_domains: " *.corp.example ,, db.internal ".into(),
            routed_cidrs: " 10.0.0.0/8 ".into(),
            auth_key_id: "k1".into(),
            new_key: None,
            relay_urls: " https://a.example ,, https://b.example ".into(),
            relay_auth_token: String::new(),
            relay_quic_addr_discovery: true,
            routes_fetch: RoutesFetch::Idle,
            routing: RefCell::default(),
        }
    }

    fn valid_forward_form() -> ForwardForm {
        ForwardForm {
            editing_id: None,
            label: "  db  ".into(),
            local_port: "5432".into(),
            remote_host: " db.internal ".into(),
            remote_port: "5432".into(),
            enabled: true,
        }
    }

    fn existing_forward(id: &str, local_port: u16) -> PortForward {
        PortForward {
            id: id.into(),
            label: String::new(),
            local_port,
            remote_host: "other.internal".into(),
            remote_port: 80,
            enabled: true,
        }
    }

    /// A destination called `<id>` on server `node_id(id)`, with no routes.
    fn existing_destination(id: &str) -> Destination {
        Destination {
            id: id.into(),
            name: id.to_string(),
            server_node_id: node_id(id),
            server_fingerprint: crate::config::TEST_FINGERPRINT.into(),
            routed_domains: Vec::new(),
            routed_cidrs: Vec::new(),
            auth_key_id: "k1".into(),
            relay_urls: Vec::new(),
            relay_auth_token: None,
            relay_quic_addr_discovery: true,
        }
    }

    fn client(socks_port: u16, forwards: Vec<PortForward>) -> ClientSettings {
        ClientSettings {
            enabled: true,
            socks_port: Some(socks_port),
            http_port: None,
            direct_paths: DirectPathSettings::default(),
            destinations: vec![existing_destination("p1")],
            forwards,
        }
    }

    #[test]
    fn forward_form_trims_and_builds() {
        let forward = valid_forward_form()
            .validate(&client(1080, vec![]), None)
            .expect("valid");
        assert_eq!(forward.label, "db");
        assert_eq!(forward.local_port, 5432);
        assert_eq!(forward.remote_host, "db.internal");
        assert_eq!(forward.remote_port, 5432);
        assert!(forward.enabled);
        assert!(!forward.id.is_empty());
    }

    #[test]
    fn forward_form_rejects_bad_input() {
        let base = client(1080, vec![]);

        let mut form = valid_forward_form();
        form.local_port = "0".into();
        assert!(form.validate(&base, None).is_err());

        let mut form = valid_forward_form();
        form.remote_host = "  ".into();
        assert!(form.validate(&base, None).is_err());

        let mut form = valid_forward_form();
        form.remote_host = "networking..internal".into();
        assert!(form.validate(&base, None).is_err());

        let mut form = valid_forward_form();
        form.label = "x".repeat(65);
        assert!(form.validate(&base, None).is_err());

        let mut form = valid_forward_form();
        form.remote_port = "70000".into();
        assert!(form.validate(&base, None).is_err());

        // Collisions with the client's proxy ports.
        let form = valid_forward_form();
        assert!(
            form.validate(&client(5432, vec![]), None)
                .unwrap_err()
                .contains("SOCKS5 proxy")
        );
        let mut http = client(1080, vec![]);
        http.http_port = Some(5432);
        assert!(
            form.validate(&http, None)
                .unwrap_err()
                .contains("HTTP proxy")
        );

        // Duplicate local port among the forwards…
        let taken = client(1080, vec![existing_forward("aaaa", 5432)]);
        assert!(form.validate(&taken, None).is_err());

        // …unless it is the forward being edited (id reused).
        let mut form = valid_forward_form();
        form.editing_id = Some("aaaa".into());
        let edited = form
            .validate(&taken, None)
            .expect("editing the same forward");
        assert_eq!(edited.id, "aaaa");
    }

    /// A taken local port is said as soon as it is typed, before the rest of
    /// the form is valid, with the destination that has it and a port that is
    /// free.
    #[test]
    fn a_taken_local_port_names_its_destination_and_a_free_one() {
        let mut nas = existing_forward("f1", 5432);
        nas.label = "postgres".into();
        nas.remote_host = "p1.localhost.flextunnel.internal".into();
        nas.enabled = false;
        let current = client(5433, vec![nas, existing_forward("f2", 5434)]);
        let table = current.route_table().ok();
        let form = |port: &str| ForwardForm {
            local_port: port.into(),
            ..ForwardForm::add()
        };

        // Switched off, it still has its port. 5433 and 5434 are taken too.
        assert_eq!(
            form("5432").port_collision(&current, table.as_ref()),
            Some(PortCollision {
                message: "Port 5432 is already used by forward \"postgres\" via p1".into(),
                free_port: Some(5435),
            })
        );
        // Nothing routes this one, so there is no destination to name.
        assert_eq!(
            form("5434")
                .port_collision(&current, table.as_ref())
                .unwrap()
                .message,
            "Port 5434 is already used by forward \"other.internal:80\""
        );
        assert_eq!(
            form("5433")
                .port_collision(&current, table.as_ref())
                .unwrap()
                .message,
            "Port 5433 is already used by the SOCKS5 proxy"
        );
        for fine in ["", "x", "0", "5435"] {
            assert_eq!(
                form(fine).port_collision(&current, table.as_ref()),
                None,
                "{fine:?}"
            );
        }

        // The port of the forward being edited is its own, to keep or go back
        // to.
        let edit = ForwardForm::edit(&current.forwards[0]);
        assert_eq!(edit.port_collision(&current, table.as_ref()), None);
        let mut moved = ForwardForm::edit(&current.forwards[1]);
        moved.local_port = "5432".into();
        assert_eq!(
            moved
                .port_collision(&current, table.as_ref())
                .unwrap()
                .free_port,
            Some(5434)
        );
        assert!(
            moved
                .validate(&current, table.as_ref())
                .unwrap_err()
                .contains("via p1")
        );

        // At the top of the range the nearest free one below; from a
        // privileged port, the first that is not.
        let edges = client(
            1080,
            [80, 65534, 65535].map(|p| existing_forward("f", p)).into(),
        );
        let free = |port: &str| form(port).port_collision(&edges, None).unwrap().free_port;
        assert_eq!(free("65535"), Some(65533));
        assert_eq!(free("80"), Some(1024));
    }

    #[test]
    fn proxy_ports_share_one_namespace_with_the_forwards() {
        let current = client(1080, vec![existing_forward("f1", 5000)]);
        let form = |socks: Option<&str>, http: Option<&str>| ProxyForm {
            socks_enabled: socks.is_some(),
            socks_port: socks.unwrap_or_default().into(),
            http_enabled: http.is_some(),
            http_port: http.unwrap_or_default().into(),
        };
        // The form opens on what is saved, with a suggestion for what is off.
        let open = ProxyForm::edit(&current);
        assert!(open.socks_enabled && !open.http_enabled);
        assert_eq!(
            (open.socks_port.as_str(), open.http_port.as_str()),
            ("1080", "18080")
        );
        // The client's own current port is not a clash with itself.
        assert_eq!(open.validate(&current, None), Ok((Some(1080), None)));

        assert_eq!(
            form(Some("1081"), Some("8081")).validate(&current, None),
            Ok((Some(1081), Some(8081)))
        );
        assert_eq!(
            form(None, None).validate(&current, None),
            Ok((None, None)),
            "forwards only"
        );
        assert!(form(Some("0"), None).validate(&current, None).is_err());
        assert!(
            form(Some("1081"), Some("1081"))
                .validate(&current, None)
                .is_err(),
            "same port twice"
        );
        // A forward's local port, as SOCKS or HTTP.
        assert!(
            form(Some("5000"), None)
                .validate(&current, None)
                .unwrap_err()
                .contains("forward")
        );
        assert!(
            form(Some("1081"), Some("5000"))
                .validate(&current, None)
                .is_err()
        );
        // A switched-off front-end's port buffer is not looked at.
        let mut off = form(None, None);
        off.socks_port = "garbage".into();
        assert!(off.validate(&current, None).is_ok());
    }

    #[test]
    fn import_merges_destinations_by_server_and_forwards_by_port() {
        // "p1" (with a key and a relay token) and "p2", one
        // forward on 5000, SOCKS on 1080.
        let mut current = client(1080, vec![existing_forward("f1", 5000)]);
        current.forwards[0].remote_host = "p1.localhost.flextunnel.internal".into();
        current.destinations.push(existing_destination("p2"));
        current.destinations[0].auth_key_id = "key-ref".into();
        current.destinations[0].relay_auth_token = Some("relay-psk".into());
        current.forwards[0].enabled = true;

        // Same server as p1: replaces its settings, keeps id + key + token. A
        // relay token on an incoming entry is never trusted (imports strip
        // it); pretend a hand-edited one slipped through to prove that.
        let mut same_server = existing_destination("x");
        same_server.server_node_id = node_id("p1");
        same_server.name = "renamed".into();
        same_server.routed_domains = vec!["*.corp.example".into()];
        same_server.relay_auth_token = Some("imported-psk".into());
        let mut new_server = existing_destination("y");
        new_server.relay_auth_token = Some("imported-psk".into());

        // Through the same server under its new name: the same forward.
        let mut replacing = existing_forward("f2", 5000);
        replacing.remote_host = "renamed.localhost.flextunnel.internal".into();
        replacing.enabled = true;
        let imported = Portable {
            destinations: vec![same_server, new_server],
            forwards: vec![
                replacing,
                existing_forward("f3", 6000),
                existing_forward("f4", 1080),
            ],
        };

        let (merged, summary) = merge_imported(&current, imported).expect("fits");
        assert_eq!(
            summary,
            ImportSummary {
                destinations_added: 1,
                destinations_replaced: 1,
                forwards_added: 1,
                forwards_replaced: vec!["f1".to_string()],
                forwards_skipped: vec![
                    "\"other.internal:80\" (port 1080 is the SOCKS5 proxy)".to_string()
                ],
                relay_tokens_needed: Vec::new(),
            }
        );
        assert_eq!(
            summary.to_string(),
            "Imported: 1 destination(s) added, 1 replaced; 1 forward(s) added, 1 replaced, \
             1 skipped because the local port is already used here: \
             \"other.internal:80\" (port 1080 is the SOCKS5 proxy)."
        );

        let p1 = &merged.destinations[0];
        assert_eq!(p1.id, "p1", "id kept");
        assert_eq!(p1.auth_key_id, "key-ref", "key reference kept");
        assert_eq!(
            p1.relay_auth_token.as_deref(),
            Some("relay-psk"),
            "existing relay token kept, not overwritten by the import"
        );
        assert_eq!(p1.name, "renamed");
        assert_eq!(p1.routed_domains, ["*.corp.example"]);
        assert_eq!(merged.destinations[1], current.destinations[1], "untouched");

        let new = &merged.destinations[2];
        assert_eq!(new.name, "y");
        assert!(new.auth_key_id.is_empty(), "no key reference in imports");
        assert_eq!(new.relay_auth_token, None, "no relay secret in imports");
        assert_ne!(new.id, "y", "imported destination ids are fresh");

        // The proxy ports are this computer's own; forwards come back stopped.
        assert_eq!((merged.socks_port, merged.http_port), (Some(1080), None));
        assert_eq!(merged.forwards.len(), 2);
        assert_eq!(
            merged.forwards[0].id, "f1",
            "a replaced forward keeps its id"
        );
        assert_eq!(
            merged.forwards[0].remote_host,
            "renamed.localhost.flextunnel.internal"
        );
        assert!(!merged.forwards[0].enabled);
        assert_eq!(merged.forwards[1].local_port, 6000);
        assert_ne!(
            merged.forwards[1].id, "f3",
            "imported forward ids are fresh"
        );
    }

    /// An import does not take a local port over for another destination: the
    /// forward here stays as it is, and the notice names both.
    #[test]
    fn an_import_keeps_a_local_port_with_its_destination() {
        let loopback = |id: &str, label: &str, destination: &str| PortForward {
            label: label.into(),
            remote_host: format!("{destination}.localhost.flextunnel.internal"),
            ..existing_forward(id, 5432)
        };
        let current = client(1080, vec![loopback("f1", "db", "p1")]);
        let import = |forward: PortForward| {
            let imported = Portable {
                destinations: vec![existing_destination("p2")],
                forwards: vec![forward],
            };
            merge_imported(&current, imported).expect("fits")
        };

        let (merged, summary) = import(loopback("x", "postgres", "p2"));
        assert_eq!(merged.forwards, current.forwards, "kept, still switched on");
        assert_eq!(summary.destinations_added, 1);
        assert_eq!(
            summary.forwards_skipped,
            ["\"postgres\" (port 5432 is forward \"db\" via p1)"]
        );

        // Through the same server it is an update, whatever else changed.
        let mut update = loopback("x", "postgres", "P1");
        update.remote_port = 5433;
        let (merged, summary) = import(update);
        assert_eq!(summary.forwards_replaced, ["f1"]);
        assert_eq!(merged.forwards[0].remote_port, 5433);

        // Nothing routes either: only the same remote endpoint is the same
        // forward.
        let mut unrouted = current.clone();
        unrouted.forwards = vec![existing_forward("f1", 5432)];
        let import = |forward: PortForward| {
            let imported = Portable {
                destinations: Vec::new(),
                forwards: vec![forward],
            };
            merge_imported(&unrouted, imported).expect("fits").1
        };
        assert_eq!(
            import(existing_forward("x", 5432)).forwards_replaced,
            ["f1"]
        );
        let mut elsewhere = existing_forward("x", 5432);
        elsewhere.remote_port = 81;
        assert_eq!(import(elsewhere).forwards_skipped.len(), 1);
    }

    /// An imported route can move a forward kept here to another destination,
    /// as editing one by hand does; the notice names where it goes now.
    #[test]
    fn an_import_notice_names_the_destination_after_the_import() {
        let mut current = client(1080, vec![existing_forward("f1", 5432)]);
        current.destinations[0].routed_domains = vec!["*.internal".into()];
        let mut narrower = existing_destination("p2");
        narrower.routed_domains = vec!["other.internal".into()];
        let mut elsewhere = existing_forward("x", 5432);
        elsewhere.remote_host = "p2.localhost.flextunnel.internal".into();
        let imported = Portable {
            destinations: vec![narrower],
            forwards: vec![elsewhere],
        };
        let (merged, summary) = merge_imported(&current, imported).expect("fits");
        assert_eq!(merged.forwards, current.forwards);
        let notice = &summary.forwards_skipped[0];
        assert!(notice.contains("\"other.internal:80\" via p2"), "{notice}");
    }

    #[test]
    fn an_import_notice_names_a_few_skipped_forwards() {
        let summary = ImportSummary {
            forwards_skipped: ["a", "b", "c", "d", "e"].map(String::from).to_vec(),
            ..ImportSummary::default()
        };
        assert!(
            summary.to_string().ends_with(
                "5 skipped because the local port is already used here: a; b; c; and 2 more."
            ),
            "{summary}"
        );
    }

    /// A replaced destination keeps its relay auth token only with the relays
    /// it was entered for: an import that changes them drops it — and says so
    /// where the new relays may want one — rather than send it to them.
    #[test]
    fn an_import_that_changes_relays_drops_their_token() {
        let relays = |urls: &[&str]| urls.iter().map(|u| u.to_string()).collect::<Vec<_>>();
        let mut current = client(1080, vec![]);
        current.destinations.push(existing_destination("p2"));
        current.destinations.push(existing_destination("p3"));
        for destination in &mut current.destinations {
            destination.relay_urls = relays(&["https://a.example", "https://b.example"]);
            destination.relay_auth_token = Some("relay-psk".into());
        }
        // p1: the same relays. p2: other relays. p3: no custom relays at all.
        let same = current.destinations[0].clone();
        let mut moved = current.destinations[1].clone();
        moved.relay_urls = relays(&["https://c.example", "https://d.example"]);
        let mut defaulted = current.destinations[2].clone();
        defaulted.relay_urls.clear();
        let imported = Portable {
            destinations: vec![same, moved, defaulted],
            forwards: Vec::new(),
        };

        let (merged, summary) = merge_imported(&current, imported).expect("fits");
        assert_eq!(summary.destinations_replaced, 3);
        assert_eq!(
            merged.destinations[0].relay_auth_token.as_deref(),
            Some("relay-psk")
        );
        assert_eq!(
            merged.destinations[1].relay_auth_token, None,
            "not sent to other relays"
        );
        assert_eq!(
            merged.destinations[1].relay_urls,
            relays(&["https://c.example", "https://d.example"])
        );
        assert_eq!(merged.destinations[2].relay_auth_token, None);
        // Only the one that now has relays to authenticate to is called out.
        assert_eq!(summary.relay_tokens_needed, ["p2"]);
        let notice = summary.to_string();
        assert!(notice.contains("relays of p2 changed"), "{notice}");
        assert!(notice.contains("relay auth token was cleared"), "{notice}");
    }

    /// Every destination in the file is checked before anything is merged: a
    /// host the file has twice (for two servers), a server it has twice, or a
    /// host the core refuses rejects the import, instead of an entry being
    /// left out without a word.
    #[test]
    fn an_import_file_is_checked_whole() {
        let current = client(1080, vec![]);
        let import = |destinations: Vec<Destination>| {
            let forwards = vec![existing_forward("f", 6000)];
            merge_imported(
                &current,
                Portable {
                    destinations,
                    forwards,
                },
            )
        };

        let mut same_host = existing_destination("b");
        same_host.name = "a".into();
        let err = import(vec![existing_destination("a"), same_host]).unwrap_err();
        assert!(err.contains("\"a\" more than once"), "{err}");

        let mut same_server = existing_destination("b");
        same_server.server_node_id = node_id("a");
        let err = import(vec![existing_destination("a"), same_server]).unwrap_err();
        assert!(
            err.contains("more than one destination for server"),
            "{err}"
        );

        for bad_host in ["10.0.0.1", "flextunnel.internal", "bad..name", ""] {
            let mut bad = existing_destination("b");
            bad.name = bad_host.into();
            // A valid entry before it does not get the import through.
            assert!(
                import(vec![existing_destination("a"), bad]).is_err(),
                "{bad_host:?}"
            );
        }

        // What the client could not start with is refused too, by name: a
        // server node id that is not one, relays that do not parse.
        for bad_id in ["", "!", "node-b"] {
            let mut bad = existing_destination("b");
            bad.server_node_id = bad_id.into();
            let err = import(vec![existing_destination("a"), bad]).unwrap_err();
            assert!(
                err.contains("\"b\"") && err.contains("not an endpoint id"),
                "{bad_id:?}: {err}"
            );
        }
        let mut bad = existing_destination("b");
        bad.relay_urls = vec!["not a url".into(), "https://b.example".into()];
        let err = import(vec![existing_destination("a"), bad]).unwrap_err();
        assert!(err.contains("\"b\"") && err.contains("relay"), "{err}");
        // Replacing a working destination is held to the same: its relays
        // are not swapped for ones that would stop the client starting.
        let mut breaking = current.destinations[0].clone();
        breaking.relay_urls = vec!["not a url".into()];
        assert!(import(vec![breaking]).is_err());

        // A server id spelled another way is the same server: it replaces
        // the destination already here instead of being added beside it.
        let mut respelled = current.destinations[0].clone();
        respelled.server_node_id = format!("  {}  ", node_id("p1"));
        respelled.routed_domains = vec!["*.corp.example".into()];
        let (merged, summary) = import(vec![respelled]).expect("the same server");
        assert_eq!(
            (summary.destinations_replaced, summary.destinations_added),
            (1, 0)
        );
        assert_eq!(merged.destinations[0].server_node_id, node_id("p1"));

        // A host spelled another way is stored the way the core spells it.
        let mut shouting = existing_destination("b");
        shouting.name = " B ".into();
        let (merged, summary) = import(vec![shouting]).expect("a valid host");
        assert_eq!(merged.destinations[1].name, "b");
        assert_eq!((summary.destinations_added, summary.forwards_added), (1, 1));
    }

    /// Imported destinations must fit the ones already here: a host or a
    /// route claimed twice rejects the import whole.
    #[test]
    fn an_import_that_breaks_the_routing_changes_nothing() {
        let mut current = client(1080, vec![]);
        current.destinations[0].routed_domains = vec!["*.corp.example".into()];

        // Another server under a host already taken.
        let mut same_host = existing_destination("z");
        same_host.name = "p1".into();
        let clash = Portable {
            destinations: vec![same_host],
            forwards: Vec::new(),
        };
        assert!(
            merge_imported(&current, clash)
                .unwrap_err()
                .contains("more than once")
        );

        // Another server claiming a rule already routed.
        let mut same_rule = existing_destination("z");
        same_rule.routed_domains = vec!["*.corp.example".into()];
        let clash = Portable {
            destinations: vec![existing_destination("ok"), same_rule],
            forwards: vec![existing_forward("f", 6000)],
        };
        assert!(
            merge_imported(&current, clash)
                .unwrap_err()
                .contains("both route")
        );

        // Nothing to import is fine, and changes nothing.
        let (merged, summary) = merge_imported(&current, Portable::default()).unwrap();
        assert_eq!(merged, current);
        assert_eq!(summary, ImportSummary::default());
        assert!(summary.to_string().ends_with("0 replaced."));
    }

    #[test]
    fn validate_trims_and_parses() {
        let destination = valid_form().validate(&[], &test_keys()).expect("valid");
        assert_eq!(
            destination.server_node_id,
            node_id("form"),
            "stored as the parser spells it"
        );
        assert_eq!(destination.name, "prod", "stored trimmed and lowercased");
        assert_eq!(
            destination.routed_domains,
            ["*.corp.example", "db.internal"]
        );
        assert_eq!(destination.routed_cidrs, ["10.0.0.0/8"]);
        assert_eq!(destination.auth_key_id, "k1");
        assert_eq!(
            destination.relay_urls,
            vec![
                "https://a.example".to_string(),
                "https://b.example".to_string()
            ]
        );
        assert_eq!(destination.relay_auth_token, None);
        assert!(!destination.id.is_empty());

        // Editing keeps the id and reads back what was saved.
        let form = DestinationForm::edit(&destination);
        assert!(form.is_edit());
        assert_eq!(form.routed_domains, "*.corp.example, db.internal");
        let again = form
            .validate(std::slice::from_ref(&destination), &test_keys())
            .unwrap();
        assert_eq!(again, destination);
    }

    #[test]
    fn validate_rejects_bad_input() {
        let keys = test_keys();

        // No key picked, and a reference to a key that doesn't exist.
        let mut form = valid_form();
        form.auth_key_id = String::new();
        assert!(form.validate(&[], &keys).is_err());
        form.auth_key_id = "missing".into();
        assert!(form.validate(&[], &keys).is_err());

        let mut form = valid_form();
        form.server_node_id = "  ".into();
        assert!(form.validate(&[], &keys).is_err());
        // Anything the session could not dial is refused here, not at start.
        for bad in ["!", "node-id", "mldsa87-id:abc", &node_id("form")[1..]] {
            let mut form = valid_form();
            form.server_node_id = bad.into();
            let err = form.validate(&[], &keys).unwrap_err();
            assert!(err.contains("not an endpoint id"), "{bad:?}: {err}");
        }

        // The fingerprint of the server's key is required, and must be one.
        let mut form = valid_form();
        form.server_fingerprint = "  ".into();
        let err = form.validate(&[], &keys).unwrap_err();
        assert!(err.contains("fingerprint is required"), "{err}");
        for bad in ["SHA256:abc", "nope", &node_id("form")] {
            let mut form = valid_form();
            form.server_fingerprint = bad.into();
            let err = form.validate(&[], &keys).unwrap_err();
            assert!(
                err.contains("Invalid server key fingerprint"),
                "{bad:?}: {err}"
            );
        }
        // Stored in its canonical spelling, however it was pasted.
        let mut form = valid_form();
        form.server_fingerprint = format!("  {}\n", config::TEST_FINGERPRINT);
        assert_eq!(
            form.validate(&[], &keys).unwrap().server_fingerprint,
            config::TEST_FINGERPRINT
        );

        // The name is required and must be one DNS label; the routes must
        // parse and stay out of the reserved namespace.
        for name in [
            "  ",
            "10.0.0.1",
            "nas.home",
            "flextunnel.internal",
            "my_host",
            "-nas",
        ] {
            let mut form = valid_form();
            form.name = name.into();
            assert!(form.validate(&[], &keys).is_err(), "name {name:?}");
        }
        let mut form = valid_form();
        form.routed_domains = "*.*.example".into();
        assert!(form.validate(&[], &keys).is_err());
        let mut form = valid_form();
        form.routed_cidrs = "not-a-cidr".into();
        assert!(form.validate(&[], &keys).is_err());
        let mut form = valid_form();
        form.routed_domains = "prod.localhost.flextunnel.internal".into();
        assert!(form.validate(&[], &keys).unwrap_err().contains("reserved"));
        // The bare name is just a name: as a routed domain it is another host.
        let mut form = valid_form();
        form.routed_domains = "prod".into();
        assert!(form.validate(&[], &keys).is_ok());
        // No extra routes at all is fine: the loopback name alone reaches the server.
        let mut form = valid_form();
        form.routed_domains = String::new();
        form.routed_cidrs = String::new();
        assert!(form.validate(&[], &keys).is_ok());

        // The core's relay rules: a single custom relay is accepted, and a
        // token needs custom relays.
        let mut form = valid_form();
        form.relay_urls = "https://only.example".into();
        assert!(form.validate(&[], &keys).is_ok(), "a single custom relay");
        let mut form = valid_form();
        form.relay_urls = String::new();
        assert!(form.validate(&[], &keys).is_ok(), "the default relays");
        form.relay_auth_token = "psk".into();
        assert!(form.validate(&[], &keys).is_err(), "token without relays");

        // QUIC address discovery is stored as ticked for custom relays, and
        // as on with the default ones, where the tick is not shown.
        let mut form = valid_form();
        assert!(form.validate(&[], &keys).unwrap().relay_quic_addr_discovery);
        form.relay_quic_addr_discovery = false;
        assert!(!form.validate(&[], &keys).unwrap().relay_quic_addr_discovery);
        form.relay_urls = String::new();
        assert!(form.validate(&[], &keys).unwrap().relay_quic_addr_discovery);
    }

    /// Asking a server for its routes takes its id, a usable key and relays
    /// that parse — not a host, nor routes: those are what is being filled.
    #[test]
    fn a_routes_query_needs_the_server_and_a_key() {
        let secret = flextunnel_core::auth::ClientKey::generate()
            .unwrap()
            .secret_str();
        let keys = vec![AuthKey {
            secret,
            ..test_keys().remove(0)
        }];
        let form = || DestinationForm {
            name: String::new(),
            routed_domains: "*.*.unparseable".into(),
            ..valid_form()
        };

        let query = form()
            .routes_query(&keys, &DirectPathSettings::default())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(query.server_id.to_string(), node_id("form"));
        assert_eq!(
            query.server_fingerprint.to_string(),
            config::TEST_FINGERPRINT
        );
        assert_eq!(query.relay.custom_urls().len(), 2);
        assert_eq!(query.relay.quic_addr_discovery(), Some(true));
        // The server is asked over the relays as the form describes them.
        let unticked = DestinationForm {
            relay_quic_addr_discovery: false,
            ..form()
        };
        let query = unticked
            .routes_query(&keys, &DirectPathSettings::default())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(query.relay.quic_addr_discovery(), Some(false));

        let missing = |form: DestinationForm, keys: &[AuthKey]| match form
            .routes_query(keys, &DirectPathSettings::default())
        {
            Ok(_) => panic!("expected the query to be refused"),
            Err(missing) => missing,
        };
        let mut no_server = form();
        no_server.server_node_id = "nope".into();
        assert!(missing(no_server, &keys).contains("server node id"));
        let mut no_fingerprint = form();
        no_fingerprint.server_fingerprint = String::new();
        assert!(missing(no_fingerprint, &keys).contains("server key fingerprint"));
        let mut no_key = form();
        no_key.auth_key_id = "gone".into();
        assert!(missing(no_key, &keys).contains("auth key"));
        // A key that lost its secret, or holds something that is no key.
        let lost = [AuthKey {
            secret: String::new(),
            ..keys[0].clone()
        }];
        assert!(missing(form(), &lost).contains("auth key"));
        assert!(missing(form(), &test_keys()).contains("not usable"));
        let mut bad_relay = form();
        bad_relay.relay_urls = "not a url".into();
        assert!(
            form()
                .routes_query(&keys, &DirectPathSettings::default())
                .is_ok()
                && bad_relay
                    .routes_query(&keys, &DirectPathSettings::default())
                    .is_err()
        );
    }

    /// The form shows where its routes — typed, or filled from the server —
    /// nest with another destination's, and nothing while they do not
    /// validate.
    #[test]
    fn the_form_shows_its_overlaps() {
        let saved = Destination {
            id: "nas".into(),
            name: "nas".into(),
            server_node_id: "node-nas".into(),
            server_fingerprint: crate::config::TEST_FINGERPRINT.into(),
            routed_domains: vec!["*".into()],
            routed_cidrs: Vec::new(),
            auth_key_id: String::new(),
            relay_urls: Vec::new(),
            relay_auth_token: None,
            relay_quic_addr_discovery: true,
        };
        let mut form = DestinationForm {
            name: "lab".into(),
            routed_domains: "*.corp.example".into(),
            ..DestinationForm::default()
        };
        assert_eq!(
            form.overlaps(std::slice::from_ref(&saved)),
            ["*.corp.example is inside nas's broader *",]
        );
        // The same rule twice is an error, which the form says elsewhere.
        form.routed_domains = "*".into();
        assert!(form.overlaps(std::slice::from_ref(&saved)).is_empty());
        // Editing the saved destination itself compares it with no one.
        let edit = DestinationForm::edit(&saved);
        assert!(edit.overlaps(std::slice::from_ref(&saved)).is_empty());
    }

    /// The server's answer replaces the routed fields — with what then saves
    /// as the lists it sent — and only the answer the form is waiting for.
    #[test]
    fn fetched_routes_fill_the_form() {
        let keys = test_keys();
        let routes = || ServerRoutes {
            routed_domains: vec!["*.lab.example".into(), "nas.example".into()],
            routed_cidrs: vec!["192.168.0.0/16".into()],
        };

        let mut form = valid_form();
        form.routes_fetch = RoutesFetch::Fetching(7);
        form.routes_fetched(7, Ok(routes()));
        assert_eq!(form.routed_domains, "*.lab.example, nas.example");
        assert_eq!(form.routed_cidrs, "192.168.0.0/16");
        assert!(
            matches!(&form.routes_fetch, RoutesFetch::Filled(said) if said.contains("2 domain(s) and 1 CIDR(s)"))
        );
        let saved = form.validate(&[], &keys).unwrap();
        assert_eq!(saved.routed_domains, routes().routed_domains);
        assert_eq!(saved.routed_cidrs, routes().routed_cidrs);

        // Padding around an entry is not part of the rule: a server trims
        // it away too, and reports the entry as it was configured.
        form.routes_fetch = RoutesFetch::Fetching(13);
        form.routes_fetched(
            13,
            Ok(ServerRoutes {
                routed_domains: vec![" padded.example ".into(), "nas.example".into()],
                routed_cidrs: vec![" 10.0.0.0/8\t".into()],
            }),
        );
        assert_eq!(form.routed_domains, "padded.example, nas.example");
        assert_eq!(form.routed_cidrs, "10.0.0.0/8");
        let saved = form.validate(&[], &keys).unwrap();
        assert_eq!(saved.routed_domains, ["padded.example", "nas.example"]);
        assert_eq!(saved.routed_cidrs, ["10.0.0.0/8"]);

        // A server with no lists empties the fields, and says so.
        form.routes_fetch = RoutesFetch::Fetching(8);
        form.routes_fetched(8, Ok(ServerRoutes::default()));
        assert_eq!(
            (form.routed_domains.as_str(), form.routed_cidrs.as_str()),
            ("", "")
        );
        assert!(
            matches!(&form.routes_fetch, RoutesFetch::Filled(said) if said.contains("nothing beyond itself"))
        );

        // A failure keeps what was typed.
        let mut form = valid_form();
        let typed = (form.routed_domains.clone(), form.routed_cidrs.clone());
        form.routes_fetch = RoutesFetch::Fetching(9);
        form.routes_fetched(9, Err("unreachable".into()));
        assert_eq!(
            (form.routed_domains.clone(), form.routed_cidrs.clone()),
            typed
        );
        assert_eq!(form.routes_fetch, RoutesFetch::Failed("unreachable".into()));

        // An answer to another request, or after the form was pointed at
        // another server, changes nothing.
        let mut form = valid_form();
        form.routes_fetch = RoutesFetch::Fetching(11);
        form.routes_fetched(10, Ok(routes()));
        assert_eq!(form.routes_fetch, RoutesFetch::Fetching(11));
        form.server_changed();
        form.routes_fetched(11, Ok(routes()));
        assert_eq!(form.routes_fetch, RoutesFetch::Idle);
        assert_eq!(
            (form.routed_domains.clone(), form.routed_cidrs.clone()),
            typed
        );

        // Nor does one that arrives after a routed field was edited by hand:
        // it would replace what was typed while it was on its way.
        form.routes_fetch = RoutesFetch::Fetching(12);
        form.routed_cidrs = "172.16.0.0/12".into();
        form.routes_edited();
        form.routes_fetched(12, Ok(routes()));
        assert_eq!(form.routes_fetch, RoutesFetch::Idle);
        assert_eq!(form.routed_cidrs, "172.16.0.0/12");
        // An edit with nothing in flight leaves the last outcome standing.
        form.routes_fetch = RoutesFetch::Failed("unreachable".into());
        form.routes_edited();
        assert_eq!(form.routes_fetch, RoutesFetch::Failed("unreachable".into()));
    }

    /// A server takes any text as an exact domain. An entry the form's
    /// comma-separated fields would read back as something else — two rules,
    /// a trimmed one, none — is not filled in, in either list.
    #[test]
    fn a_fetched_entry_that_is_not_one_rule_fills_nothing() {
        let keys = test_keys();
        for (domains, cidrs) in [
            (
                vec!["ok.example", "db.example, api.example"],
                vec!["10.0.0.0/8"],
            ),
            (vec!["ok.example"], vec!["10.0.0.0/8,192.168.0.0/16"]),
            (vec![","], vec![]),
        ] {
            let mut form = valid_form();
            let typed = (form.routed_domains.clone(), form.routed_cidrs.clone());
            form.routes_fetch = RoutesFetch::Fetching(1);
            form.routes_fetched(
                1,
                Ok(ServerRoutes {
                    routed_domains: domains.iter().map(|d| d.to_string()).collect(),
                    routed_cidrs: cidrs.iter().map(|c| c.to_string()).collect(),
                }),
            );
            assert!(
                matches!(&form.routes_fetch, RoutesFetch::Failed(said) if said.contains("one rule")),
                "{domains:?} {cidrs:?}: {:?}",
                form.routes_fetch
            );
            assert_eq!(
                (form.routed_domains.clone(), form.routed_cidrs.clone()),
                typed
            );
            // What saves is still what was typed, not half of the server's entry.
            assert_eq!(
                form.validate(&[], &keys).unwrap().routed_cidrs,
                ["10.0.0.0/8"]
            );
        }
    }

    /// A destination is checked against the others, with the core's own
    /// table: one host, one server and one owner per rule.
    #[test]
    fn destinations_must_fit_together() {
        let keys = test_keys();
        let mut existing = existing_destination("p1");
        existing.routed_domains = vec!["*.corp.example".into()];
        existing.routed_cidrs = vec!["10.0.0.0/8".into()];
        let existing = [existing];
        let fresh = || DestinationForm {
            routed_domains: String::new(),
            routed_cidrs: String::new(),
            ..valid_form()
        };
        assert!(fresh().validate(&existing, &keys).is_ok());

        // Another destination's name, in any case…
        let mut form = fresh();
        form.name = " P1 ".into();
        assert!(
            form.validate(&existing, &keys)
                .unwrap_err()
                .contains("more than once")
        );
        // …or its server, however the id is typed…
        let mut form = fresh();
        form.server_node_id = format!("  {}\t", node_id("p1"));
        let err = form.validate(&existing, &keys).unwrap_err();
        assert!(err.contains("\"p1\" already reaches this server"), "{err}");
        // …or one of its rules.
        let mut form = fresh();
        form.routed_cidrs = "10.0.0.0/8".into();
        assert!(
            form.validate(&existing, &keys)
                .unwrap_err()
                .contains("both route")
        );
        // A narrower rule inside another destination's is fine: it wins.
        let mut form = fresh();
        form.routed_domains = "db.corp.example".into();
        form.routed_cidrs = "10.1.0.0/16".into();
        assert!(form.validate(&existing, &keys).is_ok());

        // None of it applies to the destination being edited itself.
        let mut form = DestinationForm::edit(&existing[0]);
        form.routed_domains = "*.corp.example, extra.example".into();
        let edited = form
            .validate(&existing, &keys)
            .expect("own name, server and rules");
        assert_eq!(edited.id, "p1");
    }

    #[test]
    fn key_form_validates() {
        let keys = test_keys();
        let secret = flextunnel_core::auth::ClientKey::generate()
            .expect("system RNG unavailable")
            .secret_str();

        let form = KeyForm {
            editing_id: None,
            name: "  home   nas ".into(),
            secret: format!(" {secret} "),
        };
        let key = form.validate(&keys).expect("valid");
        assert_eq!(key.name, "home nas");
        assert_eq!(key.secret, secret);
        assert!(!key.id.is_empty());
        assert_eq!(
            Some(key.public_key_id.clone()),
            form.public_key_id(),
            "stored public key ID matches the derived one"
        );

        // Empty name, empty secret, unparsable secret.
        let mut bad = KeyForm {
            editing_id: None,
            name: String::new(),
            secret: secret.clone(),
        };
        assert!(bad.validate(&keys).is_err());
        bad.name = "ok".into();
        bad.secret = String::new();
        assert!(bad.validate(&keys).is_err());
        bad.secret = "not-a-key".into();
        assert!(bad.validate(&keys).is_err());

        // Duplicate name…
        let mut dup = KeyForm {
            editing_id: None,
            name: "work laptop".into(),
            secret: secret.clone(),
        };
        assert!(dup.validate(&keys).is_err());
        // …unless it is the key being edited.
        dup.editing_id = Some("k1".into());
        let edited = dup.validate(&keys).expect("editing the same key");
        assert_eq!(edited.id, "k1");

        // The same keypair under a second name is an accidental re-add.
        let mut existing_pair = keys.clone();
        existing_pair.push(
            KeyForm {
                editing_id: None,
                name: "first".into(),
                secret: secret.clone(),
            }
            .validate(&keys)
            .unwrap(),
        );
        let readd = KeyForm {
            editing_id: None,
            name: "second".into(),
            secret,
        };
        assert!(readd.validate(&existing_pair).is_err());
    }

    fn valid_server_form() -> ServerForm {
        ServerForm {
            routed_domains: " *.internal ,, example.com ".into(),
            routed_cidrs: "10.0.0.0/8".into(),
            ..ServerForm::add()
        }
    }

    fn client_key() -> String {
        let key = flextunnel_core::auth::ClientKey::generate().unwrap();
        flextunnel_core::auth::public_key_id(&key.public_key())
    }

    #[test]
    fn server_setup_generates_an_identity_and_starts_without_clients() {
        let form = valid_server_form();
        let server = form.validate(None).expect("valid");
        let (secret, endpoint_id) = form.identity.as_ref().unwrap().resolve().unwrap();
        assert_eq!((server.secret, server.endpoint_id), (secret, endpoint_id));
        // Its authentication key comes with it: the secret, and the
        // fingerprint of that very key for clients to pin.
        let auth_key =
            flextunnel_core::auth::server_key_from_secret_str(&server.auth_secret).unwrap();
        assert_eq!(auth_key.fingerprint().to_string(), server.fingerprint);
        assert_eq!(
            form.validate(None).unwrap().fingerprint,
            server.fingerprint,
            "one form, one key"
        );
        assert_eq!(server.routed_domains, ["*.internal", "example.com"]);
        assert_eq!(server.routed_cidrs, ["10.0.0.0/8"]);
        assert!(
            server.authorized_clients.is_empty(),
            "clients come after setup"
        );
        assert_ne!(
            ServerForm::add().validate(None).unwrap().endpoint_id,
            ServerForm::add().validate(None).unwrap().endpoint_id,
            "every setup generates its own identity"
        );
        assert_ne!(
            ServerForm::add().validate(None).unwrap().fingerprint,
            ServerForm::add().validate(None).unwrap().fingerprint,
            "and its own authentication key"
        );
    }

    #[test]
    fn a_server_key_is_generated_or_imported() {
        let mut key = ServerKeyChoice::new();
        let (secret, before) = key.resolve().unwrap();
        assert_eq!(key.resolve().unwrap().1, before, "stable until rolled");
        key.regenerate();
        assert_ne!(
            key.resolve().unwrap().1,
            before,
            "a new key, a new fingerprint"
        );

        // An imported key gives the fingerprint it had where it came from.
        let mut importing = ServerKeyChoice::importing();
        assert!(importing.resolve().is_err(), "nothing pasted yet");
        importing.import = Some(format!(" {secret}\n"));
        assert_eq!(importing.resolve().unwrap(), (secret, before));
        importing.import = Some("not a key".into());
        assert!(
            importing
                .resolve()
                .unwrap_err()
                .contains("Invalid authentication key")
        );
    }

    #[test]
    fn server_setup_regenerates_its_identity() {
        let mut identity = IdentityChoice::new();
        let (_, before) = identity.resolve().unwrap();
        identity.regenerate();
        let (_, after) = identity.resolve().unwrap();
        assert_ne!(
            before, after,
            "a regenerated identity gives a new endpoint id"
        );
    }

    #[test]
    fn server_setup_imports_an_existing_identity() {
        let existing = valid_server_form().validate(None).unwrap();
        let mut form = valid_server_form();
        let identity = form.identity.as_mut().unwrap();
        identity.import = Some(String::new());
        assert!(form.validate(None).is_err(), "nothing pasted yet");
        form.identity.as_mut().unwrap().import = Some(format!(" {} ", existing.secret));
        let imported = form.validate(None).expect("valid");
        assert_eq!(imported.endpoint_id, existing.endpoint_id);
        assert_eq!(imported.secret, existing.secret);
        form.identity.as_mut().unwrap().import = Some("not base64!".into());
        assert!(form.validate(None).is_err());
    }

    #[test]
    fn server_settings_keep_the_identity_and_clients() {
        let mut current = valid_server_form().validate(None).unwrap();
        current.authorized_clients.push(AuthorizedClient {
            name: "laptop".into(),
            public_key_id: client_key(),
        });
        let mut form = ServerForm::edit(&current);
        assert!(form.identity.is_none());
        form.routed_domains = String::new();
        form.routed_cidrs = " , ".into();
        let edited = form
            .validate(Some(&current))
            .expect("an empty tunnel set is fine");
        assert!(edited.routed_domains.is_empty() && edited.routed_cidrs.is_empty());
        assert_eq!(edited.secret, current.secret);
        assert_eq!(
            (&edited.auth_secret, &edited.fingerprint),
            (&current.auth_secret, &current.fingerprint)
        );
        assert_eq!(edited.authorized_clients, current.authorized_clients);
        assert!(form.validate(None).is_err(), "server deleted meanwhile");
    }

    #[test]
    fn server_form_rejects_bad_input() {
        let mut form = valid_server_form();
        form.routed_cidrs = "10.0.0.0/33".into();
        assert!(form.validate(None).is_err(), "bad CIDR");

        let mut form = valid_server_form();
        form.relay_auth_token = "psk".into();
        assert!(form.validate(None).is_err(), "token without relays");

        let mut form = valid_server_form();
        form.relay_urls = "not a url, https://relay.example".into();
        assert!(
            form.validate(None).is_err(),
            "a relay URL that doesn't parse"
        );
        form.relay_urls = "https://relay.example".into();
        assert!(form.validate(None).is_ok(), "one custom relay");
        form.relay_urls = "https://a.relay.example, https://b.relay.example".into();
        assert!(form.validate(None).is_ok());
    }

    /// QUIC address discovery is stored as ticked for custom relays, and as
    /// on with the default ones, where the tick is not shown.
    #[test]
    fn server_form_stores_quic_addr_discovery_for_custom_relays() {
        let mut form = valid_server_form();
        form.relay_urls = "https://relay.example".into();
        assert!(form.validate(None).unwrap().relay_quic_addr_discovery);
        form.relay_quic_addr_discovery = false;
        let server = form.validate(None).unwrap();
        assert!(!server.relay_quic_addr_discovery);
        assert!(!ServerForm::edit(&server).relay_quic_addr_discovery);
        form.relay_urls = String::new();
        assert!(form.validate(None).unwrap().relay_quic_addr_discovery);
    }

    /// The direct-paths form gives back what it was opened on, takes a list
    /// of networks and addresses, and refuses what is neither.
    #[test]
    fn direct_paths_form_validates_its_networks() {
        let fresh = DirectPathsForm::edit(&DirectPathSettings::default());
        assert!(fresh.exclude_vpn_paths && fresh.exclude_direct_paths.is_empty());
        assert_eq!(fresh.validate().unwrap(), DirectPathSettings::default());

        let form = DirectPathsForm {
            exclude_vpn_paths: false,
            exclude_direct_paths: " 10.147.0.0/16 , fd7a::1,".into(),
        };
        let settings = form.validate().unwrap();
        assert!(!settings.exclude_vpn_paths);
        assert_eq!(settings.exclude_direct_paths, ["10.147.0.0/16", "fd7a::1"]);
        assert_eq!(
            DirectPathsForm::edit(&settings).exclude_direct_paths,
            "10.147.0.0/16, fd7a::1"
        );

        let bad = DirectPathsForm {
            exclude_vpn_paths: true,
            exclude_direct_paths: "zt0".into(),
        };
        let message = bad.validate().unwrap_err();
        assert!(message.contains("\"zt0\""), "{message}");
    }

    /// The server form stores its direct paths, and does not save a network
    /// that is not one.
    #[test]
    fn server_form_stores_its_direct_paths() {
        let mut form = valid_server_form();
        assert_eq!(
            form.validate(None).unwrap().direct_paths,
            DirectPathSettings::default()
        );
        form.direct_paths.exclude_vpn_paths = false;
        form.direct_paths.exclude_direct_paths = "10.147.0.0/16".into();
        let server = form.validate(None).unwrap();
        assert!(!server.direct_paths.exclude_vpn_paths);
        assert_eq!(server.direct_paths.exclude_direct_paths, ["10.147.0.0/16"]);
        let reopened = ServerForm::edit(&server);
        assert!(!reopened.direct_paths.exclude_vpn_paths);
        assert_eq!(reopened.direct_paths.exclude_direct_paths, "10.147.0.0/16");
        form.direct_paths.exclude_direct_paths = "zt0".into();
        assert!(form.validate(None).is_err());
    }

    #[test]
    fn client_form_validates() {
        let key = client_key();
        let form = ClientForm {
            name: "  work   laptop ".into(),
            public_key_id: format!(" {key} "),
            ..ClientForm::default()
        };
        let client = form.validate(&[]).expect("valid");
        assert_eq!(client.name, "work laptop");
        assert_eq!(client.public_key_id, key);

        assert!(
            ClientForm {
                name: " ".into(),
                ..ClientForm::default()
            }
            .validate(&[])
            .is_err()
        );
        let no_key = ClientForm {
            name: "phone".into(),
            ..ClientForm::default()
        };
        assert!(no_key.validate(&[]).is_err());
        let bad_key = ClientForm {
            name: "phone".into(),
            public_key_id: "mldsa87-id:nope".into(),
            ..ClientForm::default()
        };
        assert!(bad_key.validate(&[]).is_err());
        // The full public key and the server fingerprint are refused where
        // the public key ID belongs.
        let other = flextunnel_core::auth::ClientKey::generate().unwrap();
        for wrong in [
            other.public_str(),
            other.public_key().fingerprint().to_string(),
        ] {
            let form = ClientForm {
                name: "phone".into(),
                public_key_id: wrong,
                ..ClientForm::default()
            };
            assert!(form.validate(&[]).is_err());
        }

        let existing = [client];
        let same_name = ClientForm {
            name: "work laptop".into(),
            public_key_id: client_key(),
            ..ClientForm::default()
        };
        assert!(same_name.validate(&existing).is_err(), "duplicate name");
        let same_key = ClientForm {
            name: "phone".into(),
            public_key_id: key.clone(),
            ..ClientForm::default()
        };
        assert!(same_key.validate(&existing).is_err(), "duplicate key");
    }

    #[test]
    fn pasting_an_authorized_clients_entry_names_the_client() {
        let key = client_key();
        let mut form = ClientForm::default();
        form.set_public_key_id(format!(" {key}  alice   laptop "));
        assert_eq!(
            (form.name.as_str(), form.public_key_id.as_str()),
            ("alice laptop", key.as_str())
        );

        // A name already typed wins over the comment.
        let mut named = ClientForm::default();
        named.set_name("phone".into());
        named.set_public_key_id(format!("{key} alice laptop"));
        assert_eq!(
            (named.name.as_str(), named.public_key_id.as_str()),
            ("phone", key.as_str())
        );
        assert!(named.validate(&[]).is_ok());
    }

    #[test]
    fn a_pasted_name_does_not_outlive_its_key() {
        let (alice, bob) = (client_key(), client_key());
        let pasted = |form: &ClientForm| (form.name.clone(), form.public_key_id.clone());

        // Another entry pasted over the first brings its own name.
        let mut form = ClientForm::default();
        form.set_public_key_id(format!("{alice} alice laptop"));
        form.set_public_key_id(format!("{bob} bob phone"));
        assert_eq!(pasted(&form), ("bob phone".into(), bob.clone()));

        // A public key ID with no comment has no name to bring: the first
        // entry's is dropped, and the form asks for one.
        let mut form = ClientForm::default();
        form.set_public_key_id(format!("{alice} alice laptop"));
        form.set_public_key_id(bob.clone());
        assert_eq!(pasted(&form), (String::new(), bob.clone()));
        assert!(form.validate(&[]).is_err());

        // Whitespace around the same public key ID changes nothing.
        let mut form = ClientForm::default();
        form.set_public_key_id(format!("{alice} alice laptop"));
        form.set_public_key_id(format!("{alice} "));
        assert_eq!(form.name, "alice laptop");

        // A pasted name that was then edited is a typed one, and stays.
        let mut form = ClientForm::default();
        form.set_public_key_id(format!("{alice} alice laptop"));
        form.set_name("alice's laptop".into());
        form.set_public_key_id(format!("{bob} bob phone"));
        assert_eq!(pasted(&form), ("alice's laptop".into(), bob.clone()));
        form.set_public_key_id(alice.clone());
        assert_eq!(pasted(&form), ("alice's laptop".into(), alice));

        // A typed name cleared again leaves the next entry free to name the
        // client.
        let mut form = ClientForm::default();
        form.set_name("phone".into());
        form.set_name(String::new());
        form.set_public_key_id(format!("{bob} bob phone"));
        assert_eq!(pasted(&form), ("bob phone".into(), bob));
    }

    /// A two-click action takes two clicks that are each meant: the second
    /// half of a double click lands on the button it just armed, and is not
    /// one.
    #[test]
    fn a_two_click_action_is_not_confirmed_by_a_double_click() {
        let start = Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        let mut armed = None;

        assert!(!confirm_click(&mut armed, Confirm::DeleteServer, at(0)));
        // The other half of the double click: still armed, nothing done.
        assert!(!confirm_click(&mut armed, Confirm::DeleteServer, at(150)));
        assert!(armed.is_some());
        // A click that is meant confirms, and disarms.
        assert!(confirm_click(&mut armed, Confirm::DeleteServer, at(900)));
        assert!(armed.is_none());

        // One is armed at a time: a click on another action arms that one,
        // and what was armed before needs its two clicks again.
        let (a, b) = (
            Confirm::DeleteKey("a".into()),
            Confirm::DeleteKey("b".into()),
        );
        assert!(!confirm_click(&mut armed, a.clone(), at(2000)));
        assert!(!confirm_click(&mut armed, b.clone(), at(3000)));
        assert!(!confirm_click(&mut armed, a.clone(), at(4000)));
        assert!(confirm_click(&mut armed, a, at(5000)));
        assert!(!confirm_click(&mut armed, b, at(6000)));
    }

    /// Only a notice that something was done goes away by itself, and not
    /// before it can be read.
    #[test]
    fn a_notice_stays_as_long_as_it_takes() {
        let secs = Duration::from_secs;
        let copied = Notice::new(NoticeKind::Done, "Copied.");
        assert!(!copied.expired(secs(3)));
        assert!(copied.expired(secs(4)));

        let long = Notice::new(NoticeKind::Done, "x".repeat(100));
        assert!(!long.expired(secs(8)));
        assert!(long.expired(secs(9)));
        // Twelve seconds at most, however long it is.
        let longest = Notice::new(NoticeKind::Done, "x".repeat(1000));
        assert!(!longest.expired(secs(11)));
        assert!(longest.expired(secs(12)));

        for kind in [NoticeKind::Note, NoticeKind::Failed] {
            assert!(!Notice::new(kind, "x").expired(secs(3600)));
        }
    }

    /// The question a held discard asks stands for one action: a dismissed
    /// warning, or a form typed on, leaves no click armed behind it.
    #[test]
    fn a_discard_asked_about_is_withdrawn_by_anything_else_the_user_does() {
        // Not by what merely happens, and not by the clicks it holds back.
        for kept in [
            Message::Tick,
            Message::Select(Selection::Client),
            Message::AddDestination,
            Message::SetUpServer,
            Message::TrayMenu(tray::MENU_SET_UP_SERVER.to_string()),
        ] {
            assert!(kept.keeps_discard_question(), "{kept:?}");
        }
        for withdraws in [
            Message::DismissNotice,
            Message::Escape,
            Message::DestinationNameChanged("n".into()),
            Message::ServerRoutedDomainsChanged("d".into()),
            Message::CopyText("x".into()),
            Message::DestinationFormCancel,
            Message::WindowClosed(window::Id::unique()),
            Message::TrayMenu(tray::MENU_TOGGLE_CLIENT.to_string()),
        ] {
            assert!(!withdraws.keeps_discard_question(), "{withdraws:?}");
        }
    }

    /// A form to add a destination is blank until something is entered, and
    /// a destination form has something to lose once it differs from what it
    /// opened with.
    #[test]
    fn a_destination_form_knows_what_was_entered() {
        let fresh = DestinationForm::default();
        assert!(fresh.is_blank());
        assert!(!fresh.is_dirty(&[]));

        let typed = DestinationForm {
            name: "n".into(),
            ..DestinationForm::default()
        };
        assert!(!typed.is_blank());
        assert!(typed.is_dirty(&[]));

        // Opening the add-key form enters nothing; typing into it does.
        let mut adding_key = DestinationForm {
            new_key: Some(KeyForm::default()),
            ..DestinationForm::default()
        };
        assert!(adding_key.is_blank());
        assert!(!adding_key.is_dirty(&[]));
        adding_key.new_key = Some(KeyForm {
            name: "laptop".into(),
            ..KeyForm::default()
        });
        assert!(adding_key.is_dirty(&[]));

        // An edit form opens with its destination's settings: never blank,
        // and with nothing to lose until one is changed — or changed back.
        let saved = [existing_destination("a")];
        let mut editing = DestinationForm::edit(&saved[0]);
        assert!(!editing.is_blank());
        assert!(!editing.is_dirty(&saved));
        editing.routed_cidrs = "10.0.0.0/8".into();
        assert!(editing.is_dirty(&saved));
        editing.routed_cidrs.clear();
        assert!(!editing.is_dirty(&saved));
        editing.relay_quic_addr_discovery = false;
        assert!(editing.is_dirty(&saved));
    }

    /// The server's settings form has something to lose once it differs
    /// from the server; its setup form never does.
    #[test]
    fn a_server_form_knows_what_was_changed() {
        let current = valid_server_form().validate(None).unwrap();
        assert!(!ServerForm::add().is_dirty(None));
        assert!(!valid_server_form().is_dirty(None));

        let mut form = ServerForm::edit(&current);
        assert!(!form.is_dirty(Some(&current)));
        form.relay_urls = "https://relay.example".into();
        assert!(form.is_dirty(Some(&current)));
        form.relay_urls.clear();
        form.direct_paths.exclude_vpn_paths = !form.direct_paths.exclude_vpn_paths;
        assert!(form.is_dirty(Some(&current)));
    }

    /// A form to add a forward is blank until something is entered.
    #[test]
    fn a_forward_form_knows_what_was_entered() {
        let mut form = ForwardForm::add();
        assert!(form.is_blank());
        // The Enabled tick is not something entered.
        form.enabled = false;
        assert!(form.is_blank());
        form.local_port = "8".into();
        assert!(!form.is_blank());
        assert!(!ForwardForm::edit(&existing_forward("f", 8080)).is_blank());
    }
}
