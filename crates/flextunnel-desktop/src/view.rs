//! Widget tree for the sidebar (the client and its destinations, then the
//! server) + detail-pane window, rendered from
//! [`App`] state — all pure functions of `&App`, every mutation flows back
//! through a [`Message`]. The look (cards, pills, ghost buttons, sidebar rows)
//! comes from the design system in [`crate::style`].

use crate::app::{
    self, App, ClientForm, Confirm, DestinationForm, DestinationLive, DirectPathsForm, ForwardForm,
    IdentityChoice, KeyChoice, KeyForm, LogFilter, Message, Notice, NoticeKind, ProxyForm, Role,
    RoutesFetch, Selection, ServerForm, ServerKeyChoice, StoreReset, format_duration,
};
use crate::config::{
    self, AuthKey, AuthorizedClient, Destination, DirectPathSettings, ServerConfig,
};
use crate::server_session::ServerPhase;
use crate::style::{self, AMBER, GRAY, GREEN, RED};
use crate::tray::clients_connected;
use crate::tunnel::ClientPhase;
use flextunnel_core::flexaccess_iroh::local_network::LocalNetworkStatus;
use flextunnel_core::forwards::{ForwardState, ForwardStatus, PortForward};
use flextunnel_core::proxy::routed_set::Coverage;
use flextunnel_core::proxy::signaling::Target;
use flextunnel_core::proxy::{DestinationState, Route, RouteTable, reserved};
use flextunnel_core::transport::paths::{ConnPathKind, ConnectionSnapshot, CustomRelayStatus};
use iced::widget::{
    Column, button, center, checkbox, column, container, mouse_area, opaque, pick_list, row,
    scrollable, space, stack, text, text_input, toggler, tooltip,
};
use iced::{Bottom, Center, Color, Element, Fill, Font};
use std::net::SocketAddr;

/// One destination's routing input: `(name, routed domains, routed CIDRs)`.
type RouteKey = (String, Vec<String>, Vec<String>);

/// The forwards' advisory routing table — which destination carries each, if
/// any — rebuilt only when a destination's name or routes change.
#[derive(Default)]
pub struct RoutedCache {
    /// What the table was built from, per destination; `None` before the
    /// first build.
    built_from: Option<Vec<RouteKey>>,
    /// `None` when the destinations do not make a valid table: the client
    /// then cannot start, and no badge is shown.
    pub table: Option<RouteTable>,
    /// Why they do not, when they do not.
    pub error: Option<String>,
}

/// Rebuild the advisory routing table over `destinations` only when their
/// names or routes changed.
pub fn refresh_routed_cache<'a, I>(cache: &mut RoutedCache, destinations: I)
where
    I: IntoIterator<Item = &'a Destination>,
    I::IntoIter: Clone,
{
    let destinations = destinations.into_iter();
    let fresh = cache.built_from.as_ref().is_some_and(|built| {
        built.len() == destinations.clone().count()
            && built
                .iter()
                .zip(destinations.clone())
                .all(|((name, domains, cidrs), d)| {
                    *name == d.name && *domains == d.routed_domains && *cidrs == d.routed_cidrs
                })
    });
    if !fresh {
        let table = config::route_table_of(destinations.clone())
            .inspect_err(|e| log::debug!("Routes unusable for the forward badges: {e}"));
        (cache.table, cache.error) = match table {
            Ok(table) => (Some(table), None),
            Err(e) => (None, Some(e)),
        };
        cache.built_from = Some(
            destinations
                .map(|d| {
                    (
                        d.name.clone(),
                        d.routed_domains.clone(),
                        d.routed_cidrs.clone(),
                    )
                })
                .collect(),
        );
    }
}

/// Everything is tunneled only when a destination routes all three kinds of
/// target: every hostname (`*`), every IPv4 address and every IPv6 address.
/// Each rule covers its own kind alone — `0.0.0.0/0` says nothing about a
/// hostname or an IPv6 address.
fn is_full_tunnel(domains: &[String], cidrs: &[String]) -> bool {
    domains.iter().any(|d| d == "*")
        && cidrs.iter().any(|c| c == "0.0.0.0/0")
        && cidrs.iter().any(|c| c == "::/0")
}

/// The name of the destination that carries a forward, by the client's
/// routing: `Some(None)` when none does, `None` when unknown (no badge).
/// Mirrors the core's routing decision — a destination's loopback name, or a
/// host on its routed lists — and matters more for a forward than for the proxy: a
/// forward never connects directly, so one whose host nothing routes can only
/// fail.
pub fn forward_route<'a>(
    table: Option<&'a RouteTable>,
    forward: &PortForward,
) -> Option<Option<&'a str>> {
    let table = table?;
    let target = Target::Domain(forward.remote_host.clone(), forward.remote_port);
    Some(match table.route(&target) {
        Route::Tunnel { dest, .. } => table.names().nth(dest),
        _ => None,
    })
}

/// What a forward's row says about its route: the one in effect — by the
/// running client's table when there is one, else by the saved destinations,
/// which are what a start will use — and, when the running client routes it
/// differently than the saved destinations would, what the save being
/// applied changes it to. A saved route is never shown as the one a running
/// forward takes.
fn forward_route_labels<'a>(
    running: Option<Option<&'a str>>,
    saved: Option<Option<&'a str>>,
) -> (Option<Option<&'a str>>, Option<String>) {
    let Some(running) = running else {
        return (saved, None);
    };
    let applying = saved
        .filter(|saved| *saved != running)
        .map(|saved| match saved {
            Some(name) => format!("applying: via {name}"),
            None => "applying: no route".to_string(),
        });
    (Some(running), applying)
}

/// Live state pill for a forward row: gray "stopped", amber "starting…",
/// green "listening (· N)", red "failed" (the reason shows under the route).
fn forward_pill(
    forward: &PortForward,
    status: Option<&ForwardStatus>,
    phase: ClientPhase,
) -> (String, Color) {
    if !forward.enabled {
        return ("stopped".into(), GRAY);
    }
    match status {
        Some(status) => match &status.state {
            ForwardState::Starting => ("starting…".into(), AMBER),
            ForwardState::Listening if status.active > 0 => {
                (format!("listening · {}", status.active), GREEN)
            }
            ForwardState::Listening => ("listening".into(), GREEN),
            ForwardState::Failed(_) => ("failed".into(), RED),
        },
        // No status = no running session for this forward. The client's
        // banner explains the not-running case in one place.
        None => match phase {
            ClientPhase::Starting | ClientPhase::Running => ("starting…".into(), AMBER),
            _ => ("stopped".into(), GRAY),
        },
    }
}

fn client_phase_color(phase: ClientPhase) -> Color {
    match phase {
        ClientPhase::Stopped => GRAY,
        ClientPhase::Starting | ClientPhase::Stopping => AMBER,
        ClientPhase::Running => GREEN,
        ClientPhase::Failed => RED,
    }
}

fn client_phase_label(phase: ClientPhase) -> &'static str {
    match phase {
        ClientPhase::Stopped => "stopped",
        ClientPhase::Starting => "starting…",
        ClientPhase::Running => "running",
        ClientPhase::Stopping => "stopping…",
        ClientPhase::Failed => "failed",
    }
}

/// A destination's state word and color. Idle is the resting state of a
/// destination nobody is using — gray, not a fault — unless its last attempt
/// failed: the core rests it all the same once nothing is waiting (a refused
/// key, after its retry delay), and that must not read as healthy.
fn destination_state(live: &DestinationLive<'_>) -> (&'static str, Color) {
    match live {
        DestinationLive::Stopped => ("client off", GRAY),
        DestinationLive::Applying => ("applying…", AMBER),
        DestinationLive::NotApplied(_) => ("not applied", RED),
        DestinationLive::Live(status) => match status.state {
            DestinationState::Idle if status.last_error.is_some() => ("last attempt failed", AMBER),
            DestinationState::Idle => ("idle", GRAY),
            DestinationState::Connecting => ("connecting…", AMBER),
            DestinationState::Connected => ("connected", GREEN),
            DestinationState::Backoff => ("retrying…", AMBER),
            DestinationState::Failed => ("refused", RED),
        },
    }
}

fn server_phase_color(phase: ServerPhase) -> Color {
    match phase {
        ServerPhase::Stopped => GRAY,
        ServerPhase::Starting | ServerPhase::Stopping => AMBER,
        ServerPhase::Running => GREEN,
        ServerPhase::Failed => RED,
    }
}

fn server_phase_label(phase: ServerPhase) -> &'static str {
    match phase {
        ServerPhase::Stopped => "stopped",
        ServerPhase::Starting => "starting…",
        ServerPhase::Running => "running",
        ServerPhase::Stopping => "stopping…",
        ServerPhase::Failed => "failed",
    }
}

/// Whether a full-pane form (destination or server) replaces the detail pane,
/// so no sidebar row reads as selected.
fn form_open(app: &App) -> bool {
    app.destination_form.is_some() || app.server_form.is_some()
}

pub fn root(app: &App) -> Element<'_, Message> {
    let base: Element<'_, Message> = row![sidebar(app), detail_pane(app)].into();
    // A reset warning is answered with one of its buttons, so it sits above
    // everything and its backdrop does nothing.
    if let Some((role, reset)) = app.resets.warning() {
        let failure = app.reset_error.as_deref();
        return modal(base, store_reset_modal(role, reset, failure), None);
    }
    match &app.conn_path_modal {
        Some(snapshot) => modal(
            base,
            conn_path_modal(snapshot),
            Some(Message::DismissConnPath),
        ),
        None => base,
    }
}

/// Overlay `content`, centered on a dimmed backdrop, as a stack layer above
/// `base` — so it never touches `base`'s layout. Clicking the backdrop sends
/// `dismiss`, if any; the content card swallows its own clicks.
fn modal<'a>(
    base: impl Into<Element<'a, Message>>,
    content: impl Into<Element<'a, Message>>,
    dismiss: Option<Message>,
) -> Element<'a, Message> {
    let backdrop = mouse_area(center(opaque(content)).style(|_theme| {
        container::Style {
            background: Some(
                Color {
                    a: 0.7,
                    ..Color::BLACK
                }
                .into(),
            ),
            ..container::Style::default()
        }
    }));
    let backdrop = match dismiss {
        Some(message) => backdrop.on_press(message),
        None => backdrop,
    };
    stack![base.into(), opaque(backdrop)].into()
}

/// A role's store reset warning (see [`Resets`](crate::app::Resets)): what
/// could not be read and why, then quit with it left on disk, start that role
/// fresh without it, or put the warning away with the role locked. The other
/// role's settings are in a file of their own, which no answer writes.
/// `failure` is why starting fresh did not work, when
/// it was tried: the warning stays, to try again.
fn store_reset_modal<'a>(
    role: Role,
    reset: &'a StoreReset,
    failure: Option<&'a str>,
) -> Element<'a, Message> {
    // The role's secrets, its file, what it runs with when that did not
    // load, what starting fresh deletes then, and the role left alone.
    let (whose, secrets, file, running_with, deletes, other) = match role {
        Role::Client => (
            "client",
            "The auth-key secrets and the destinations' relay auth tokens",
            "client.json",
            "The client is running with none: no destinations, keys or forwards.",
            "every destination, key and forward",
            "server's",
        ),
        Role::Server => (
            "server",
            "The server's identity key, authentication key and relay auth token",
            "server.json",
            "There is no server set up meanwhile.",
            "the server, with its identity and its authorized clients",
            "client's",
        ),
    };
    let empty = format!("{secrets} will all be empty and must be re-entered.");
    let (title, why, keep, lost) = match reset {
        StoreReset::Version(version) => (
            format!("Saved {whose} secrets can't be read"),
            format!(
                "The {whose}'s secrets were saved by format version {version}, which this \
                 version stores differently. {empty}"
            ),
            "the version of flextunnel that saved them can still read them, for example to \
             export the keys first."
                .to_string(),
            "deletes them".to_string(),
        ),
        StoreReset::Unsealable => (
            format!("Saved {whose} secrets can't be read"),
            format!(
                "The {whose}'s secrets are sealed in {file} under a master key kept in the \
                 system keychain (\"Flextunnel Safe Storage\"), and the key there does not \
                 open them: the file may be damaged, or the key may no longer be the one \
                 that sealed them. {empty}"
            ),
            "if the keychain entry was deleted or replaced, they open again once the \
             original entry is restored, for example from a backup."
                .to_string(),
            "deletes them".to_string(),
        ),
        StoreReset::Unreadable(error) => (
            format!("Saved {whose} settings can't be read"),
            format!("flextunnel couldn't load the {whose}'s settings: {error}. {running_with}"),
            format!(
                "fix the cause (for example, correct {file}, or allow flextunnel to read its \
                 \"Flextunnel Safe Storage\" keychain entry) and open flextunnel again."
            ),
            format!("replaces them with empty settings, deleting {deletes}"),
        ),
    };
    let card = column![
        text(title).size(15).font(semibold()),
        text(why).size(12),
        text(format!(
            "Quit now to leave them on disk untouched — {keep} Starting fresh {lost} for \
             good. Not now leaves them untouched as well, with the {whose} locked until \
             you decide. The {other} settings are kept in every case."
        ))
        .size(12)
        .color(AMBER),
        failure.map(|error| {
            text(format!(
                "Starting fresh didn't work, and nothing was changed: {error}"
            ))
            .size(12)
            .color(RED)
        }),
        row![
            // The answer that deletes is not the one the eye lands on: it
            // is marked as what it is, and the two that keep everything
            // look like the buttons they are.
            button(
                text(if failure.is_some() {
                    "Try again"
                } else {
                    "Start fresh"
                })
                .size(12)
            )
            .padding([5, 14])
            .style(style::outlined_danger)
            .on_press(Message::StoreResetContinue(role)),
            space().width(Fill),
            button(text("Quit").size(12))
                .padding([5, 14])
                .style(style::outlined)
                .on_press(Message::StoreResetQuit),
            button(text("Not now").size(12))
                .padding([5, 14])
                .style(style::primary)
                .on_press(Message::StoreResetLater(role)),
        ]
        .spacing(8)
        .align_y(Center),
    ]
    .spacing(10);
    container(card)
        .padding([16, 18])
        .max_width(480)
        .style(style::card)
        .into()
}

/// The connection-path modal card: a point-in-time snapshot of how the client
/// reaches a destination's server, each path dotted by transport (direct/relay) with the
/// active one pilled — mirrors `ezvpn client status`.
fn conn_path_modal(snapshot: &ConnectionSnapshot) -> Element<'_, Message> {
    let mut card = column![
        row![
            text("Connection path").size(15).font(semibold()),
            space().width(Fill),
            button(text("Close").size(12))
                .padding([3, 10])
                .style(style::ghost)
                .on_press(Message::DismissConnPath),
        ]
        .align_y(Center),
        text("Snapshot taken just now — how the client reaches this server.")
            .size(11)
            .style(style::dim_text),
    ]
    .spacing(10);

    if snapshot.paths.is_empty() {
        card = card.push(
            text("No path available — close this and try again in a moment.")
                .size(12)
                .style(style::dim_text),
        );
    } else {
        for path in &snapshot.paths {
            let color = match path.kind {
                ConnPathKind::Direct => GREEN,
                ConnPathKind::Relay => AMBER,
                ConnPathKind::Other => GRAY,
            };
            let mut r = row![dot(color, 7.0), mono(path.display.clone())]
                .spacing(8)
                .align_y(Center);
            if path.selected {
                r = r.push(pill("active".to_string(), GREEN));
            }
            card = card.push(r);
        }
    }

    // Custom-relay health, from an on-demand /healthz probe. Empty with the
    // default iroh relays. /healthz is unauthenticated — it confirms the relay
    // is up, not that a relay auth token is accepted.
    if !snapshot.custom_relays.is_empty() {
        card = card.push(
            text("Custom relays")
                .size(12)
                .font(semibold())
                .style(style::dim_text),
        );
        for relay in &snapshot.custom_relays {
            card = card.push(custom_relay_row(relay));
        }
    }

    container(card)
        .padding([16, 18])
        .max_width(480)
        .style(style::card)
        .into()
}

/// One custom relay's health row: its URL plus a colored status derived from the
/// on-demand `/healthz` probe — `working` is `Some(true)` (up), `Some(false)`
/// (down, with the error), or `None` (the check could not run).
fn custom_relay_row(relay: &CustomRelayStatus) -> Element<'_, Message> {
    let (color, status) = match relay.working {
        Some(true) => (GREEN, "Reachable".to_string()),
        Some(false) => (
            RED,
            relay
                .error
                .clone()
                .map(|e| format!("Unreachable — {e}"))
                .unwrap_or_else(|| "Unreachable".to_string()),
        ),
        None => (GRAY, "Status unavailable".to_string()),
    };
    column![
        row![dot(color, 7.0), mono(relay.url.clone())]
            .spacing(8)
            .align_y(Center),
        text(status).size(11).color(color),
    ]
    .spacing(3)
    .into()
}

// ---------------------------------------------------------------------------
// Sidebar

fn sidebar(app: &App) -> Element<'_, Message> {
    // The client — its one row, then the destinations it reaches — and the
    // server: one per user, so a single slot rather than a list: its row, or
    // the way to set it up. Neither role is required; each is set up here
    // whenever wanted.
    let mut list = column![section_label("CLIENT"), sidebar_client_row(app)].spacing(2);
    list = list.push(space().height(10));
    list = list.push(
        row![
            section_label("DESTINATIONS"),
            space().width(Fill),
            hint(
                button(text("+").size(14).font(semibold()))
                    .padding([1, 9])
                    .style(style::tinted)
                    .on_press(Message::AddDestination),
                "Add a destination",
            ),
        ]
        .align_y(Center),
    );
    for destination in &app.client.destinations {
        list = list.push(sidebar_destination_row(app, destination));
    }
    if app.client.destinations.is_empty() {
        list = list.push(
            container(
                text("No destinations yet.")
                    .size(11)
                    .style(style::note_text),
            )
            .padding([4, 10]),
        );
    }
    list = list.push(space().height(10));
    list = list.push(section_label("SERVER"));
    // Unset, the slot leads to the server's welcome, and stays selected
    // through the setup form it opens.
    let welcome_selected = app.server_form.is_some()
        || (app.selection == Selection::Server && app.destination_form.is_none());
    list = list.push(match &app.server {
        Some(server) => sidebar_server_row(app, server),
        None => button(text("Set up server…").size(13).style(style::dim_text))
            .padding([6, 10])
            .width(Fill)
            .style(style::sidebar_row(welcome_selected))
            .on_press(Message::SetUpServer)
            .into(),
    });

    let keys_selected = app.selection == Selection::Keys && !form_open(app);
    let keys_row = button(text("Keys").size(13))
        .padding([6, 10])
        .width(Fill)
        .style(style::sidebar_row(keys_selected))
        .on_press(Message::Select(Selection::Keys));

    let logs_selected = app.selection == Selection::Logs && !form_open(app);
    let logs_row = button(text("Logs").size(13))
        .padding([6, 10])
        .width(Fill)
        .style(style::sidebar_row(logs_selected))
        .on_press(Message::Select(Selection::Logs));

    // Destinations and forwards, to move them to another computer.
    let exportable = !app.client.destinations.is_empty() || !app.client.forwards.is_empty();
    let io_row = row![
        hint(
            button(text("Export…").size(11))
                .padding([3, 10])
                .style(style::ghost)
                .on_press_maybe(exportable.then_some(Message::ExportClient)),
            "Save the destinations and port forwards to a file, without keys or relay tokens",
        ),
        hint(
            button(text("Import…").size(11))
                .padding([3, 10])
                .style(style::ghost)
                .on_press(Message::ImportClient),
            "Add the destinations and port forwards of an exported file",
        ),
    ]
    .spacing(4);

    let footer = column![
        keys_row,
        logs_row,
        io_row,
        text(format!(
            "v{}",
            flextunnel_core::proxy::signaling::VERSION_WITH_PROTOCOL
        ))
        .size(10)
        .style(style::note_text),
    ]
    .spacing(6);

    container(column![scrollable(list).height(Fill).spacing(4), footer].spacing(10))
        .padding([14, 12])
        .width(210)
        .height(Fill)
        .style(style::sidebar)
        .into()
}

/// The client's state word and color for its hero and sidebar row: a disabled
/// client that has stopped reads as "disabled", not "stopped".
fn client_state(app: &App) -> (&'static str, Color) {
    let phase = app.client_snapshot.phase;
    if !app.client.enabled && phase == ClientPhase::Stopped {
        ("disabled", GRAY)
    } else {
        (client_phase_label(phase), client_phase_color(phase))
    }
}

/// The client's one-line state for the sidebar: running with how many
/// destinations are connected, what it is waiting for, or its phase.
fn client_row_status(app: &App) -> String {
    let snapshot = &app.client_snapshot;
    match snapshot.phase {
        ClientPhase::Running => {
            let connected = snapshot
                .destinations
                .iter()
                .filter(|d| d.state == DestinationState::Connected)
                .count();
            match connected {
                0 => "running · none connected".into(),
                n => format!("running · {n} connected"),
            }
        }
        ClientPhase::Stopped if app.client.enabled && app.client.destinations.is_empty() => {
            "needs a destination".into()
        }
        _ => client_state(app).0.into(),
    }
}

fn sidebar_client_row(app: &App) -> Element<'_, Message> {
    let selected = app.selection == Selection::Client && !form_open(app);
    let running = app.client_snapshot.phase == ClientPhase::Running;
    let content = column![
        row![
            dot(client_state(app).1, 8.0),
            text("Proxy & forwards").size(13).font(semibold()),
        ]
        .spacing(7)
        .align_y(Center),
        row![
            space().width(15),
            text(client_row_status(app)).size(11).style(if running {
                |_: &iced::Theme| iced::widget::text::Style { color: Some(GREEN) }
            } else {
                style::note_text
            }),
        ],
    ]
    .spacing(3);
    button(content)
        .padding([7, 10])
        .width(Fill)
        .style(style::sidebar_row(selected))
        .on_press(Message::Select(Selection::Client))
        .into()
}

fn sidebar_destination_row<'a>(app: &'a App, destination: &'a Destination) -> Element<'a, Message> {
    let live = app.destination_live(destination);
    let (label, color) = destination_state(&live);
    let selected =
        app.selection == Selection::Destination(destination.id.clone()) && !form_open(app);
    let mut status = label.to_string();
    if let DestinationLive::Live(live) = &live
        && live.open_streams > 0
    {
        status.push_str(&format!(" · {} open", live.open_streams));
    }
    let content = column![
        row![
            dot(color, 8.0),
            text(destination.name.as_str()).size(13).font(semibold()),
        ]
        .spacing(7)
        .align_y(Center),
        row![
            space().width(15),
            text(status).size(11).style(if color == GREEN {
                |_: &iced::Theme| iced::widget::text::Style { color: Some(GREEN) }
            } else {
                style::note_text
            }),
        ],
    ]
    .spacing(3);
    button(content)
        .padding([7, 10])
        .width(Fill)
        .style(style::sidebar_row(selected))
        .on_press(Message::Select(Selection::Destination(
            destination.id.clone(),
        )))
        .into()
}

/// The server's one-line state for the sidebar: running with how many
/// clients, what it is waiting for, or its phase.
fn server_row_status(app: &App, server: &ServerConfig) -> String {
    let snapshot = &app.server_snapshot;
    match snapshot.phase {
        ServerPhase::Stopped if !server.enabled => "disabled".into(),
        ServerPhase::Running if server.authorized_clients.is_empty() => {
            "running · needs a client".into()
        }
        ServerPhase::Running => match snapshot.connected_clients.len() {
            0 => "running · no clients".into(),
            n => format!("running · {n} connected"),
        },
        phase => server_phase_label(phase).into(),
    }
}

fn sidebar_server_row<'a>(app: &'a App, server: &'a ServerConfig) -> Element<'a, Message> {
    let snapshot = &app.server_snapshot;
    let selected = app.selection == Selection::Server && !form_open(app);
    let content = column![
        row![
            dot(
                if server.enabled {
                    server_phase_color(snapshot.phase)
                } else {
                    GRAY
                },
                8.0,
            ),
            text("This computer").size(13).font(semibold()),
        ]
        .spacing(7)
        .align_y(Center),
        row![
            space().width(15),
            text(server_row_status(app, server)).size(11).style(
                if snapshot.phase == ServerPhase::Running {
                    |_: &iced::Theme| iced::widget::text::Style { color: Some(GREEN) }
                } else {
                    style::note_text
                }
            ),
        ],
    ]
    .spacing(3);
    button(content)
        .padding([7, 10])
        .width(Fill)
        .style(style::sidebar_row(selected))
        .on_press(Message::Select(Selection::Server))
        .into()
}

// ---------------------------------------------------------------------------
// Detail pane

fn detail_pane(app: &App) -> Element<'_, Message> {
    // Which role the pane is about to show, if either: a locked one shows
    // its notice in place of anything that could change it.
    let role = if app.destination_form.is_some() {
        Some(Role::Client)
    } else if app.server_form.is_some() {
        Some(Role::Server)
    } else {
        match &app.selection {
            Selection::Client | Selection::Keys | Selection::Destination(_) => Some(Role::Client),
            Selection::Server => Some(Role::Server),
            Selection::Empty | Selection::Logs => None,
        }
    };
    let content: Element<'_, Message> =
        if let Some(role) = role.filter(|role| app.resets.locked(*role)) {
            locked_pane(role)
        } else if let Some(form) = &app.destination_form {
            destination_form_view(app, form)
        } else if let Some(form) = &app.server_form {
            server_form_view(app, form)
        } else {
            match &app.selection {
                Selection::Empty => empty_state(),
                Selection::Client => client_detail(app),
                Selection::Keys => keys_pane(app),
                Selection::Logs => logs_pane(app),
                Selection::Destination(id) => match app.client.destination(id) {
                    Some(destination) => destination_detail(app, destination),
                    None => empty_state(),
                },
                Selection::Server => match &app.server {
                    Some(server) => server_detail(app, server),
                    None => server_welcome(),
                },
            }
        };
    // A full-pane form keeps its buttons at the bottom of the pane: the
    // notice goes over what scrolls, not over them.
    let lift = if form_open(app) && role.is_none_or(|role| !app.resets.locked(role)) {
        FORM_FOOTER_HEIGHT
    } else {
        0.0
    };
    // The notice's layer comes and goes over a stack that is always there:
    // a pane that became a stack's when a notice came up would be built
    // anew, scrolled back to its top and with no field focused.
    let mut layers = stack![container(content).padding(16).width(Fill).height(Fill)];
    if let Some(notice) = &app.notice {
        layers = layers.push(notice_bar(notice, lift));
    }
    layers.into()
}

/// The notice, as a layer over the bottom of the detail pane, `lift` above
/// its edge: seen wherever the pane is scrolled to, and moving nothing under
/// the cursor when it comes or goes. Its bar takes the clicks that land on
/// it; around it they reach the pane.
fn notice_bar(notice: &Notice, lift: f32) -> Element<'_, Message> {
    let color = match notice.kind {
        NoticeKind::Done => GREEN,
        NoticeKind::Note => AMBER,
        NoticeKind::Failed => RED,
    };
    let bar = container(
        row![
            dot(color, 8.0),
            text(notice.text.as_str()).size(12).width(Fill),
            button(text("Dismiss").size(11))
                .padding([2, 8])
                .style(style::ghost)
                .on_press(Message::DismissNotice),
        ]
        .spacing(10)
        .align_y(Center),
    )
    .padding([9, 12])
    .max_width(520)
    .style(style::toast(color));
    container(opaque(bar))
        .padding(iced::Padding::new(16.0).bottom(16.0 + lift))
        .width(Fill)
        .height(Fill)
        .align_x(Center)
        .align_y(Bottom)
        .into()
}

/// A locked role's pane (see [`Resets`](crate::app::Resets)): its saved
/// settings were not read whole and wait on disk for the user's choice, so
/// nothing of it is shown to change; the button brings the warning back.
fn locked_pane(role: Role) -> Element<'static, Message> {
    let (title, body) = match role {
        Role::Client => (
            "The client's saved settings are waiting on your choice",
            "They could not be read whole, and are left on disk untouched. Until you choose \
             what becomes of them, the client stays off and its destinations, keys and \
             forwards can't be changed. The server is not affected.",
        ),
        Role::Server => (
            "The server's saved settings are waiting on your choice",
            "They could not be read whole, and are left on disk untouched. Until you choose \
             what becomes of them, the server stays off and can't be changed. The client \
             is not affected.",
        ),
    };
    container(
        column![
            text(title).size(14).font(semibold()),
            text(body).size(12).style(style::dim_text),
            button(text("Review…").size(12))
                .padding([5, 14])
                .style(style::primary)
                .on_press(Message::StoreResetReview(role)),
        ]
        .spacing(10)
        .max_width(420),
    )
    .width(Fill)
    .height(Fill)
    .align_x(Center)
    .align_y(Center)
    .into()
}

/// Nothing (or nothing existing) selected: point at the sidebar, where both
/// roles are set up — without offering either as the one to pick.
fn empty_state() -> Element<'static, Message> {
    container(
        column![
            text("Nothing selected").size(14).font(semibold()),
            text(
                "Use + next to Destinations to reach a flextunnel server elsewhere, or \
                 Set up server… to let your other devices reach this computer. Use \
                 either one, or both.",
            )
            .size(12)
            .style(style::dim_text),
        ]
        .spacing(8)
        .max_width(420),
    )
    .width(Fill)
    .height(Fill)
    .align_x(Center)
    .align_y(Center)
    .into()
}

/// A tinted one-line banner: a dot, a message, and optionally a button.
fn banner<'a>(
    color: Color,
    message: impl text::IntoFragment<'a>,
    action: Option<(&'static str, Message)>,
) -> Element<'a, Message> {
    // The message fills what the button leaves, so a long one wraps beside
    // the button instead of squeezing it.
    let mut r = row![dot(color, 8.0), text(message).size(12).width(Fill)]
        .spacing(8)
        .align_y(Center);
    if let Some((label, message)) = action {
        r = r.push(
            button(text(label).size(11).font(semibold()))
                .padding([3, 10])
                .style(style::tinted)
                .on_press(message),
        );
    }
    container(r)
        .padding([9, 12])
        .width(Fill)
        .style(style::banner(color))
        .into()
}

/// The banner for Local Network access turned off for this app (macOS), on
/// the client's and the server's pane while their session runs: peers on the
/// local network are then neither found over mDNS nor reached directly, and
/// nothing else says so. Every other state of the local network is the log's
/// (see [`crate::app::App::local_network`]).
fn local_network_banner(app: &App) -> Option<Element<'_, Message>> {
    matches!(app.local_network, Some(LocalNetworkStatus::AccessDenied)).then(|| {
        banner(
            AMBER,
            "Local Network access is off for flextunnel, so peers on this network are \
             neither discovered nor reached directly; relays and other direct paths still \
             work. Allow it in Privacy & Security > Local Network.",
            Some(("Open Settings", Message::OpenLocalNetworkSettings)),
        )
    })
}

/// The client pane: its on/off switch and state, the proxy front-ends, and
/// the port forwards. Where it goes is the destinations' business.
fn client_detail(app: &App) -> Element<'_, Message> {
    let client = &app.client;
    let snapshot = &app.client_snapshot;
    let running = snapshot.phase == ClientPhase::Running;

    let (label, color) = client_state(app);
    let mut hero = row![
        dot(color, 12.0),
        text("Client").size(20).font(semibold()),
        pill(label.to_string(), color),
    ]
    .spacing(10)
    .align_y(Center);
    if let Some(since) = snapshot.running_since {
        hero = hero.push(
            text(format!("for {}", format_duration(since.elapsed())))
                .size(13)
                .style(style::dim_text),
        );
    }
    hero = hero.push(space().width(Fill));
    // The client's only on/off control, persisted: enabled, it runs (and
    // starts with the app); disabled, it stays stopped across launches. Not
    // switchable while its endpoints are still closing.
    let mut switch = toggler(client.enabled)
        .label("Enabled")
        .text_size(13)
        .size(20)
        .style(style::switch);
    if snapshot.phase != ClientPhase::Stopping {
        switch = switch.on_toggle(Message::SetClientEnabled);
    }
    hero = hero.push(switch);

    let mut col = column![hero].spacing(12);
    if let Some(error) = &snapshot.last_error {
        col = col.push(text(error.as_str()).size(12).color(RED));
    }
    if client.enabled && snapshot.phase == ClientPhase::Failed {
        col = col.push(
            text("Change what failed, or switch it off and on again to retry.")
                .size(12)
                .style(style::dim_text),
        );
    }
    // The routes' check comes from the saved table's cache, which every
    // message brings up to date: a redraw builds no table. A running client
    // is not given settings that cannot start: it runs on as it was. A
    // destination that cannot be used does not stop the others: the client
    // runs without it.
    let blocker = client
        .enabled
        .then(|| client.start_blocker_with(&app.keys, || app.routed_cache.error.clone()))
        .flatten();
    if let Some(blocker) = blocker {
        let blocker = if running {
            format!("{blocker} The client runs on meanwhile.")
        } else {
            blocker
        };
        let add = client
            .destinations
            .is_empty()
            .then_some(("Add destination", Message::AddDestination));
        col = col.push(banner(AMBER, blocker, add));
    } else if client.enabled
        && let Some((destination, why)) = client.held_blocker(&app.keys)
    {
        // That it is refused is said once the running session holds this
        // very destination: until then (a session that failed, or has yet to
        // take in an import) the client may not be routing it at all.
        let held = running
            && (app.client_snapshot.spec.as_ref())
                .is_some_and(|spec| spec.held.contains(destination));
        let why = if held {
            format!(
                "{why} The client runs with the other destinations meanwhile, refusing what \
                 this one routes."
            )
        } else {
            why
        };
        col = col.push(banner(AMBER, why, None));
    }
    if running && let Some(banner) = local_network_banner(app) {
        col = col.push(banner);
    }
    if running {
        col = col.push(
            text(
                "Listening. Each destination is connected when something is first sent to \
                 it, and disconnected again after five minutes without use.",
            )
            .size(12)
            .style(style::dim_text),
        );
    }

    // PROXIES card (or its form). An open form's Edit would start it over,
    // dropping what was typed, so it is off meanwhile.
    col = col.push(
        row![
            section_label("PROXIES"),
            space().width(Fill),
            button(text("Edit").size(12))
                .padding([3, 10])
                .style(style::ghost)
                .on_press_maybe(app.proxy_form.is_none().then_some(Message::EditProxies)),
        ]
        .align_y(Center),
    );
    if let Some(form) = &app.proxy_form {
        col = col.push(proxy_form_view(app, form));
    } else {
        let loopback = |port: u16| SocketAddr::from(([127, 0, 0, 1], port)).to_string();
        // Where the client listens while it runs — a refused port change
        // leaves it on the old port — and otherwise where it will.
        let (socks_port, http_port) = match snapshot.spec.as_deref().filter(|_| running) {
            Some(spec) => (spec.socks_port, spec.http_port),
            None => (client.socks_port, client.http_port),
        };
        let mut info = column![].spacing(8);
        info = info.push(match socks_port.map(loopback) {
            Some(addr) => {
                let copy = Some(format!("socks5h://{addr}"));
                info_row("SOCKS5 proxy", addr, copy)
            }
            None => info_row("SOCKS5 proxy", "off".into(), None),
        });
        info = info.push(match http_port.map(loopback) {
            Some(addr) => {
                let copy = Some(format!("http://{addr}"));
                info_row("HTTP proxy", addr, copy)
            }
            None => info_row("HTTP proxy", "off".into(), None),
        });
        if socks_port.is_some() || http_port.is_some() {
            // The client's own status page lives under the reserved name,
            // answered locally through either proxy — surface it so it is
            // discoverable (and copyable).
            let page = format!("http://{}/", reserved::STATUS_HOST);
            info = info.push(info_row("Status page", page.clone(), Some(page)));
        }
        col = col.push(
            container(info)
                .padding([12, 14])
                .width(Fill)
                .style(style::card),
        );
        col = col.push(
            text(
                "Point a proxy-aware app at either one. A request for a destination's \
                 <name>.localhost.flextunnel.internal or one of its routes goes through that \
                 destination; anything else connects \
                 directly from this computer.",
            )
            .size(11)
            .style(style::note_text),
        );
    }

    // DIRECT PATHS card (or its form)
    col = col.push(
        row![
            section_label("DIRECT PATHS"),
            space().width(Fill),
            button(text("Edit").size(12))
                .padding([3, 10])
                .style(style::ghost)
                .on_press_maybe(
                    (app.direct_paths_form.is_none()).then_some(Message::EditDirectPaths)
                ),
        ]
        .align_y(Center),
    );
    if let Some(form) = &app.direct_paths_form {
        col = col.push(direct_paths_form_view(form));
    } else {
        col = col.push(
            container(direct_paths_info(&client.direct_paths))
                .padding([12, 14])
                .width(Fill)
                .style(style::card),
        );
    }

    // PORT FORWARDS
    col = col.push(
        row![
            section_label(if client.forwards.is_empty() {
                "PORT FORWARDS".to_string()
            } else {
                format!("PORT FORWARDS · {}", client.forwards.len())
            }),
            space().width(Fill),
            button(text("+ Add").size(12).font(semibold()))
                .padding([4, 12])
                .style(style::tinted)
                .on_press_maybe(app.forward_form.is_none().then_some(Message::AddForward)),
        ]
        .align_y(Center),
    );
    if !client.forwards.is_empty()
        && !matches!(snapshot.phase, ClientPhase::Starting | ClientPhase::Running)
    {
        col = col.push(banner(
            GRAY,
            "The client is not running — forwards are inactive until it is.",
            None,
        ));
    }

    // Inline add/edit form — one at a time; an inline card fits the window
    // better than a separate one. A new forward's leads the list; an edited
    // one's stands where that forward's card was.
    let editing = app.forward_form.as_ref().and_then(|form| form.editing_id());
    if let Some(form) = app.forward_form.as_ref().filter(|form| !form.is_edit()) {
        col = col.push(forward_form_view(app, form));
    }

    if client.forwards.is_empty() {
        col = col.push(
            container(
                text("No port forwards yet. Add one to expose a remote service on localhost.")
                    .size(12)
                    .style(style::dim_text),
            )
            .padding(24)
            .width(Fill)
            .align_x(Center)
            .style(style::card),
        );
    } else {
        for forward in &client.forwards {
            col = col.push(match &app.forward_form {
                Some(form) if editing == Some(forward.id.as_str()) => forward_form_view(app, form),
                _ => forward_card(app, forward),
            });
        }
        col = col.push(
            text(
                "Forwards listen on localhost only (127.0.0.1 and ::1) and always go \
                 through a destination, never directly — so the remote host must be a \
                 destination's <name>.localhost.flextunnel.internal or one of its routes. That server rejects targets \
                 outside its tunnel set.",
            )
            .size(11)
            .style(style::note_text),
        );
    }

    scrollable(col.padding([0, 4]))
        .height(Fill)
        .spacing(4)
        .into()
}

/// The client pane's direct-paths form.
fn direct_paths_form_view(form: &DirectPathsForm) -> Element<'_, Message> {
    let validated = form.validate();
    let mut col = column![].spacing(10).extend(direct_paths_rows(
        form,
        Message::ExcludeVpnPathsToggled,
        Message::ExcludeDirectPathsChanged,
        Message::DirectPathsFormSave,
    ));
    col = col.push(
        text(
            "A destination whose server is on the same VPN as this computer is otherwise \
             reached through that VPN, tunnel inside tunnel. Kept off it, the connection \
             takes another direct path, or the relay when there is none.",
        )
        .size(11)
        .style(style::note_text),
    );
    if let Err(message) = &validated {
        col = col.push(text(message.clone()).size(12).color(AMBER));
    }
    col = col.push(
        row![
            button(text("Save").size(13).font(semibold()))
                .padding([6, 16])
                .style(style::primary)
                .on_press_maybe(validated.is_ok().then_some(Message::DirectPathsFormSave)),
            button(text("Cancel").size(13))
                .padding([6, 16])
                .style(style::outlined)
                .on_press(Message::DirectPathsFormCancel),
        ]
        .spacing(8),
    );
    container(col)
        .padding([12, 14])
        .width(Fill)
        .style(style::card)
        .into()
}

fn proxy_form_view<'a>(app: &'a App, form: &'a ProxyForm) -> Element<'a, Message> {
    let mut socks = row![
        checkbox(form.socks_enabled)
            .label("Enabled")
            .text_size(13)
            .on_toggle(Message::SocksEnabledToggled)
            .style(style::check)
    ]
    .spacing(10)
    .align_y(Center);
    if form.socks_enabled {
        socks = socks.push(text("port").size(12).style(style::dim_text));
        socks = socks.push(
            input("1–65535", &form.socks_port, Message::SocksPortChanged)
                .on_submit(Message::ProxyFormSave)
                .width(90),
        );
    }
    let mut http = row![
        checkbox(form.http_enabled)
            .label("Enabled")
            .text_size(13)
            .on_toggle(Message::HttpEnabledToggled)
            .style(style::check)
    ]
    .spacing(10)
    .align_y(Center);
    if form.http_enabled {
        http = http.push(text("port").size(12).style(style::dim_text));
        http = http.push(
            input("1–65535", &form.http_port, Message::HttpPortChanged)
                .on_submit(Message::ProxyFormSave)
                .width(90),
        );
    }

    let validated = form.validate(&app.client, app.routed_cache.table.as_ref());
    let mut col = column![
        form_row("SOCKS5 proxy", socks),
        form_row("HTTP proxy", http)
    ]
    .spacing(10);
    if let Err(message) = &validated {
        col = col.push(text(message.clone()).size(12).color(AMBER));
    }
    col = col.push(
        row![
            button(text("Save").size(13).font(semibold()))
                .padding([6, 16])
                .style(style::primary)
                .on_press_maybe(validated.is_ok().then_some(Message::ProxyFormSave)),
            button(text("Cancel").size(13))
                .padding([6, 16])
                .style(style::outlined)
                .on_press(Message::ProxyFormCancel),
        ]
        .spacing(8),
    );
    container(col)
        .padding([12, 14])
        .width(Fill)
        .style(style::card)
        .into()
}

fn forward_form_view<'a>(app: &'a App, form: &'a ForwardForm) -> Element<'a, Message> {
    let validated = form.validate(&app.client, app.routed_cache.table.as_ref());
    let collision = form.port_collision(&app.client, app.routed_cache.table.as_ref());

    let mut col = column![
        text(if form.is_edit() {
            "Edit forward"
        } else {
            "Add forward"
        })
        .size(13)
        .font(semibold()),
        form_row(
            "Label",
            input("optional", &form.label, Message::FormLabelChanged)
                .id(app::FIELD_FORWARD_LABEL)
                .on_submit(Message::FormSave),
        ),
        form_row(
            "Local port",
            input("1–65535", &form.local_port, Message::FormLocalPortChanged)
                .on_submit(Message::FormSave)
                .width(90),
        ),
    ]
    .spacing(10);
    // At its field, and before the rest is filled in: the services of several
    // destinations tend to want the same local port.
    if let Some(collision) = &collision {
        let mut taken = row![
            text(collision.message.clone())
                .size(12)
                .color(AMBER)
                .width(Fill)
        ]
        .spacing(10)
        .align_y(Center);
        if let Some(port) = collision.free_port {
            taken = taken.push(
                button(text(format!("Use {port}")).size(12))
                    .padding([4, 10])
                    .style(style::outlined)
                    .on_press(Message::FormLocalPortChanged(port.to_string())),
            );
        }
        col = col.push(form_row("", taken));
    }
    col = col.push(form_row(
        "Remote host",
        input(
            "<name>.localhost.flextunnel.internal, or a route",
            &form.remote_host,
            Message::FormRemoteHostChanged,
        )
        .on_submit(Message::FormSave),
    ));
    // A destination's loopback name is long and easy to mistype: offer each
    // destination by its name, the part that tells them apart, and fill the
    // field above with its loopback name.
    let choices: Vec<DestinationChoice> = app
        .client
        .destinations
        .iter()
        .map(|d| DestinationChoice::new(&d.name))
        .collect();
    if !choices.is_empty() {
        let selected = choices
            .iter()
            .find(|c| {
                reserved::loopback_host(&c.name).eq_ignore_ascii_case(form.remote_host.trim())
            })
            .cloned();
        col = col.push(form_row(
            "",
            pick_list(choices, selected.clone(), |c: DestinationChoice| {
                Message::FormRemoteHostChanged(reserved::loopback_host(&c.name))
            })
            .placeholder("or a destination's own loopback…")
            .text_size(12)
            .padding([3, 8])
            .style(style::picker)
            .menu_style(style::picker_menu),
        ));
        // A shortened entry can look like another: the picked one in full.
        if let Some(picked) = selected.filter(|c| c.label != c.name) {
            col = col.push(form_row(
                "",
                text(picked.name)
                    .size(11)
                    .font(Font::MONOSPACE)
                    .style(style::dim_text)
                    .wrapping(iced::widget::text::Wrapping::Glyph)
                    .width(Fill),
            ));
        }
    }
    col = col.extend([
        form_row(
            "Remote port",
            input("1–65535", &form.remote_port, Message::FormRemotePortChanged)
                .on_submit(Message::FormSave)
                .width(90),
        ),
        form_row(
            "Enabled",
            checkbox(form.enabled)
                .on_toggle(Message::FormEnabledToggled)
                .style(style::check),
        ),
    ]);

    // Only nag once something was typed — a fresh form just opened — and not
    // about a taken port, which its field already says.
    if let Err(message) = &validated
        && !form.is_blank()
        && collision.is_none()
    {
        col = col.push(text(message.clone()).size(12).color(AMBER));
    }
    col = col.push(
        row![
            button(text("Save").size(13).font(semibold()))
                .padding([6, 16])
                .style(style::primary)
                .on_press_maybe(validated.is_ok().then_some(Message::FormSave)),
            button(text("Cancel").size(13))
                .padding([6, 16])
                .style(style::outlined)
                .on_press(Message::FormCancel),
        ]
        .spacing(8),
    );

    container(col)
        .padding([12, 14])
        .width(Fill)
        .style(style::card)
        .into()
}

/// A forward form picker entry: a destination, its name shortened in the
/// middle to fit the picker at the narrowest window, keeping both ends — a
/// name can be 63 characters, about twice what fits.
#[derive(Clone, PartialEq, Eq)]
struct DestinationChoice {
    name: String,
    label: String,
}

impl DestinationChoice {
    fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            label: truncate_middle(name, 36),
        }
    }
}

impl std::fmt::Display for DestinationChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

fn forward_card<'a>(app: &'a App, forward: &'a PortForward) -> Element<'a, Message> {
    let snapshot = &app.client_snapshot;
    let status = snapshot.forwards.iter().find(|s| s.id == forward.id);
    let (pill_text, pill_color) = forward_pill(forward, status, snapshot.phase);

    // The name stays prominent even while stopped — the pill and the switch
    // carry the state.
    let name = text(forward.display_name()).size(14).font(semibold());

    let mut title = row![name, pill(pill_text, pill_color)]
        .spacing(8)
        .align_y(Center);
    // Which destination carries it — or the problem: nothing does. A running
    // client carries it by the destinations it started with, which a save
    // just now has not reached yet.
    let running = app
        .running_route_table()
        .and_then(|table| forward_route(Some(table), forward));
    let saved = forward_route(app.routed_cache.table.as_ref(), forward);
    let (route, applying) = forward_route_labels(running, saved);
    // A running route to a held destination carries nothing: it is refused.
    let held = |name: &str| {
        running.is_some()
            && (app.client_snapshot.spec.as_ref())
                .is_some_and(|spec| spec.held.iter().any(|d| d.name.eq_ignore_ascii_case(name)))
    };
    match route {
        Some(Some(name)) if held(name) => {
            title = title.push(pill(format!("refused: {name} held"), AMBER));
        }
        Some(Some(name)) => {
            title = title.push(text(format!("via {name}")).size(11).style(style::dim_text));
        }
        Some(None) => title = title.push(pill("no route".to_string(), AMBER)),
        None => {}
    }
    if let Some(applying) = applying {
        title = title.push(text(applying).size(11).color(AMBER));
    }

    let forward_id = forward.id.clone();
    let controls = row![
        button(text("Edit").size(12))
            .padding([4, 10])
            .style(style::ghost)
            .on_press(Message::EditForward(forward.id.clone())),
        button(
            text(
                if app.confirming(&Confirm::DeleteForward(forward.id.clone())) {
                    "Click again to delete"
                } else {
                    "Delete…"
                }
            )
            .size(12)
        )
        .padding([4, 10])
        .style(style::ghost_danger)
        .on_press(Message::DeleteForward(forward.id.clone())),
        // Desired state, but not a plain checkbox: enabling attempts the
        // setup now, and a setup failure snaps the switch back off (see
        // disable_failed_forwards).
        toggler(forward.enabled)
            .on_toggle(move |enabled| Message::ToggleForward(forward_id.clone(), enabled))
            .size(20)
            .style(style::switch),
    ]
    .spacing(4)
    .align_y(Center);

    let route = arrow_copy_row(forward.local_endpoint(), forward.remote_endpoint(), true);

    // The controls share the name's line, and the route under it has the
    // card's whole width: a destination's loopback name fits on one line.
    // The name has what the controls leave, however long it is.
    let header = row![title.width(Fill), controls]
        .spacing(12)
        .align_y(Center);
    let mut info = column![header, route].spacing(5).width(Fill);
    // A live bind failure (before the switch snaps back off), then the
    // retained reason after the auto-disable, then per-connection errors.
    if let Some(ForwardState::Failed(reason)) = status.map(|s| &s.state) {
        info = info.push(text(reason.clone()).size(11).color(RED));
    }
    if let Some(reason) = app.forward_errors.get(&forward.id) {
        info = info.push(text(reason.as_str()).size(11).color(RED));
    }
    if forward.enabled
        && let Some(error) = status.and_then(|s| s.last_conn_error.as_deref())
    {
        info = info.push(text(error).size(11).color(AMBER));
    }

    container(info)
        .padding([12, 14])
        .width(Fill)
        .style(style::card)
        .into()
}

/// One destination's pane: how it stands right now, the server behind its
/// name, and what is sent through it.
fn destination_detail<'a>(app: &'a App, destination: &'a Destination) -> Element<'a, Message> {
    let live = app.destination_live(destination);
    let (label, color) = destination_state(&live);
    let status = match &live {
        DestinationLive::Live(status) => Some(*status),
        _ => None,
    };

    let mut hero = row![
        dot(color, 12.0),
        text(destination.name.as_str()).size(20).font(semibold()),
        pill(label.to_string(), color),
    ]
    .spacing(10)
    .align_y(Center);
    if let Some(since) = status.and_then(|s| s.connected_since) {
        hero = hero.push(
            text(format!("for {}", format_duration(since.elapsed())))
                .size(13)
                .style(style::dim_text),
        );
    }

    let mut col = column![hero].spacing(12);
    match &live {
        DestinationLive::Stopped => {
            let why = if app.client.enabled {
                "The client is not running, so nothing reaches this destination — see \
                 Proxy & forwards."
            } else {
                "The client is disabled, so nothing reaches this destination — enable it \
                 under Proxy & forwards."
            };
            col = col.push(text(why).size(12).style(style::dim_text));
        }
        DestinationLive::Applying => {}
        DestinationLive::NotApplied(reason) => {
            col = col.push(text(reason.clone()).size(12).color(RED));
            // A refusal is promised only once the session holds it; until
            // then a held destination's apply is still on its way.
            let held = (app.client_snapshot.spec.as_ref())
                .is_some_and(|spec| spec.held.contains(destination));
            let meanwhile = if held {
                Some(
                    "Until then the client refuses what it routes, rather than connect it directly.",
                )
            } else if config::destination_blocker(destination, &app.keys).is_none() {
                Some("The client runs on with its previous settings for it until then.")
            } else {
                None
            };
            if let Some(meanwhile) = meanwhile {
                col = col.push(text(meanwhile).size(12).style(style::dim_text));
            }
        }
        DestinationLive::Live(status) => {
            if let Some(error) = &status.last_error {
                let color = if status.state == DestinationState::Failed {
                    RED
                } else {
                    AMBER
                };
                col = col.push(text(error.as_str()).size(12).color(color));
            }
            let explain = match status.state {
                DestinationState::Idle if status.last_error.is_some() => Some(
                    "Not connected: the last attempt failed. It is tried again when \
                     something next needs it.",
                ),
                DestinationState::Idle => {
                    Some("Not connected right now — it connects when something is sent to it.")
                }
                DestinationState::Backoff => {
                    Some("The last attempt failed — retrying while something is waiting for it.")
                }
                DestinationState::Failed => Some(
                    "Authentication failed. The server must authorize the auth key's public \
                     half below, and must prove the key with the fingerprint below. It is \
                     tried again when something next needs it.",
                ),
                DestinationState::Connecting | DestinationState::Connected => None,
            };
            if let Some(explain) = explain {
                col = col.push(text(explain).size(12).style(style::dim_text));
            }
        }
    }

    // DESTINATION card
    let node_id = destination.server_node_id.clone();
    let copy_node = (!node_id.is_empty()).then(|| node_id.clone());
    let mut info = column![
        info_row(
            "Name",
            destination.name.clone(),
            Some(destination.name.clone())
        ),
        // The full id never fits (and iced has no ellipsis overflow); both
        // ends stay visible for eyeballing, Copy carries the whole thing.
        info_row("Server node id", truncate_middle(&node_id, 22), copy_node),
        // The fingerprint of the key the server has to prove, as its
        // operator gave it.
        if destination.server_fingerprint.is_empty() {
            info_row(
                "Server key",
                "no fingerprint entered — edit to enter it".into(),
                None,
            )
        } else {
            info_row(
                "Server key",
                truncate_middle(&destination.server_fingerprint, 30),
                Some(destination.server_fingerprint.clone()),
            )
        },
    ]
    .spacing(8);
    // The key's public key ID is not a secret — always shown unmasked so it
    // can be copied into the server's authorized-clients file. (The secret
    // never appears anywhere in the UI.)
    info = info.push(
        match config::find_key(&app.keys, &destination.auth_key_id) {
            Some(key) => info_row(
                "Auth key",
                format!("{} ({})", key.name, truncate_middle(&key.public_key_id, 14)),
                Some(key.public_key_id.clone()),
            ),
            None => info_row("Auth key", "none picked — edit to pick one".into(), None),
        },
    );
    let relays = relays_line(
        &destination.relay_urls,
        destination.relay_quic_addr_discovery,
    );
    info = info.push(info_row("Relays", relays, None));
    if let Some(status) = status
        && status.state == DestinationState::Connected
    {
        info = info.push(info_row(
            "Open streams",
            status.open_streams.to_string(),
            None,
        ));
    }
    let mut header = row![section_label("DESTINATION"), space().width(Fill)].align_y(Center);
    if status.is_some_and(|s| s.state == DestinationState::Connected) {
        // A one-shot readout of the live iroh path, shown in a dismissable
        // modal overlay (see `App::conn_path_modal`) — a point-in-time check
        // rather than a live field.
        header = header.push(
            button(text("Connection path").size(12))
                .padding([3, 10])
                .style(style::ghost)
                .on_press(Message::ShowConnPath),
        );
    }
    header = header.push(
        button(text("Edit").size(12))
            .padding([3, 10])
            .style(style::ghost)
            .on_press(Message::EditDestination(destination.id.clone())),
    );
    col = col.push(header);
    col = col.push(
        container(info)
            .padding([12, 14])
            .width(Fill)
            .style(style::card),
    );

    col = col.push(section_label("ROUTING"));
    col = col.push(
        container(routes_section(app, destination))
            .padding([12, 14])
            .width(Fill)
            .style(style::card),
    );
    col = col.push(
        text(
            "The server enforces its own tunnel set, so list a route here only if the \
             server allows it too. Where two destinations overlap, the more specific rule \
             wins.",
        )
        .size(11)
        .style(style::note_text),
    );

    // Delete, tucked at the very bottom behind a two-click confirm.
    let confirming = app.confirming(&Confirm::DeleteDestination(destination.id.clone()));
    col = col.push(space().height(8));
    col = col.push(
        row![
            button(
                text(if confirming {
                    "Click again to delete this destination"
                } else {
                    "Delete destination…"
                })
                .size(12)
            )
            .padding([4, 12])
            .style(style::ghost_danger)
            .on_press(Message::DeleteDestination(destination.id.clone()))
        ]
        .align_y(Center),
    );

    scrollable(col.padding([0, 4]))
        .height(Fill)
        .spacing(4)
        .into()
}

fn routes_section<'a>(app: &'a App, destination: &'a Destination) -> Element<'a, Message> {
    let mut col = column![].spacing(3);
    // Each rule with what its server said of it on the latest connection;
    // nothing is shown for a destination not connected yet.
    let status = match app.destination_live(destination) {
        DestinationLive::Live(status) => Some(status),
        _ => None,
    };
    // The destination's loopback name is the server itself, unless the
    // server turned its implicit loopback off.
    col = col.push(text("This server's own loopback, on any port:").size(12));
    let badge = config::loopback_refused(status)
        .then(|| text("server: not allowed").size(11).color(RED).into());
    col = col.push(route_row(reserved::loopback_host(&destination.name), badge));

    col = col.push(space().height(8));
    let (domains, cidrs) = (&destination.routed_domains, &destination.routed_cidrs);
    if is_full_tunnel(domains, cidrs) {
        col = col.push(
            text("Every hostname and address no other destination routes more specifically:")
                .size(12),
        );
    } else if domains.is_empty() && cidrs.is_empty() {
        col = col.push(text("Nothing else is sent through this server.").size(12));
    } else {
        col = col.push(
            text(format!(
                "{} domain(s), {} CIDR(s) also sent through this server:",
                domains.len(),
                cidrs.len()
            ))
            .size(12),
        );
    }
    let rules = domains
        .iter()
        .map(|r| (r, false))
        .chain(cidrs.iter().map(|r| (r, true)));
    for (rule, cidr) in rules {
        let badge = config::server_coverage(status, rule, cidr).and_then(|coverage| {
            let color = match coverage {
                Coverage::Full => return None,
                Coverage::Partial => AMBER,
                Coverage::None => RED,
            };
            Some(
                text(format!("server: {}", coverage.as_str()))
                    .size(11)
                    .color(color)
                    .into(),
            )
        });
        col = col.push(route_row(rule.clone(), badge));
    }
    if let Some(status) = status {
        let earlier = "The marks above are from an earlier connection.";
        let message = match (&status.server_routes, status.server_routes_error.as_deref()) {
            (Some(_), _) if status.server_routes_pending => {
                Some(format!("Reading the server's routes again. {earlier}"))
            }
            // A read in progress after none succeeded: not yet a failure.
            (None, _) if status.server_routes_pending => {
                Some("Reading the server's routes…".to_string())
            }
            (Some(_), Some(error)) => Some(format!(
                "Could not read the server's routes again: {error}. {earlier}"
            )),
            (None, Some(error)) => Some(format!("Could not read the server's routes: {error}")),
            (_, None) => None,
        };
        if let Some(message) = message {
            col = col.push(text(message).size(11).style(style::note_text));
        }
    }

    // Where another destination's rules nest with these.
    let index = app
        .client
        .destinations
        .iter()
        .position(|d| d.id == destination.id);
    if let (Some(table), Some(index)) = (app.routed_cache.table.as_ref(), index) {
        let lines = config::overlap_lines(table, index);
        if !lines.is_empty() {
            col = col.push(space().height(8));
            col = col.push(text("Overlaps with other destinations (the most specific rule that matches a target takes it):").size(12));
            for line in lines {
                col = col.push(text(line).size(11).style(style::dim_text));
            }
        }
    }

    // The server's own status page — its tunnel set and host aliases — is
    // fetched through the client's status endpoint, so it
    // needs a proxy to ask through. Opening it connects the destination.
    if app.client.socks_port.is_some() || app.client.http_port.is_some() {
        col = col.push(space().height(8));
        col = col.push(text("The server's status page, through the client's proxy:").size(12));
        col = col.push(route_row(
            format!(
                "http://{}/servers/{}/",
                reserved::STATUS_HOST,
                destination.name
            ),
            None,
        ));
    }
    col.into()
}

// ---------------------------------------------------------------------------
// Destination form

fn destination_form_view<'a>(app: &'a App, form: &'a DestinationForm) -> Element<'a, Message> {
    let validated = form.validate(&app.client.destinations, &app.keys);

    // The server, the key it lets in, what goes through it, how it is
    // reached: each part needs only the ones above it — "Fetch from server"
    // asks with the server's id, its key's fingerprint and the auth key.
    let mut card = column![
        form_group("SERVER"),
        // The name this server goes by:
        // `<name>.localhost.flextunnel.internal:<port>` reaches the server's
        // own loopback.
        form_row(
            "Name",
            input(
                "one DNS label for this server, e.g. nas",
                &form.name,
                Message::DestinationNameChanged
            )
            .id(app::FIELD_DESTINATION_NAME)
            .on_submit(Message::DestinationFormSave),
        ),
        form_hint(
            "The name is yours for this server, one DNS label unique among the destinations \
             (letters, digits and hyphens): <name>.localhost.flextunnel.internal:<port> \
             through the proxy, or as a forward's remote host, reaches that port on the \
             server machine itself, unless that server turns its implicit loopback off.",
        ),
        form_row(
            "Server node id",
            input(
                "the server's endpoint id",
                &form.server_node_id,
                Message::ServerNodeIdChanged
            )
            .on_submit(Message::DestinationFormSave),
        ),
        form_row(
            "Server key",
            input(
                "SHA384:… — the key fingerprint the server shows",
                &form.server_fingerprint,
                Message::ServerFingerprintChanged
            )
            .on_submit(Message::DestinationFormSave),
        ),
        form_group("AUTH KEY"),
    ]
    .spacing(10);
    if let Some(new_key) = &form.new_key {
        // The Keys pane's add-key form replaces the picker and public-key rows
        // while open, so the form shows exactly one key flow at a time: paste
        // an existing key's secret, or generate one; Save adds it to the
        // shared list and picks it, Cancel returns to the picker.
        card = card.push(key_form_view(app, new_key));
    } else {
        // Keys are shared across destinations: pick one from the list
        // (managed in the Keys pane), or add one right here with "Add key…"
        // — imported or generated, as in the Keys pane.
        let choices: Vec<KeyChoice> = app
            .keys
            .iter()
            .map(|k| KeyChoice {
                id: k.id.clone(),
                name: k.name.clone(),
            })
            .collect();
        let selected = choices.iter().find(|c| c.id == form.auth_key_id).cloned();
        card = card.push(form_row(
            "Auth key",
            row![
                pick_list(choices, selected, Message::AuthKeyPicked)
                    .placeholder(if app.keys.is_empty() {
                        "no keys yet"
                    } else {
                        "pick a key"
                    })
                    .text_size(13)
                    .padding([6, 10])
                    .width(240)
                    .style(style::picker)
                    .menu_style(style::picker_menu),
                button(text("Add key…").size(12))
                    .padding([4, 10])
                    .style(style::outlined)
                    .on_press(Message::DestinationAddKey),
            ]
            .spacing(8)
            .align_y(Center),
        ));
        if let Some(key) = config::find_key(&app.keys, &form.auth_key_id) {
            card = card.push(form_row(
                "Public key ID",
                row![
                    text(truncate_middle(&key.public_key_id, 30))
                        .size(12)
                        .font(Font::MONOSPACE),
                    copy_button(key.public_key_id.clone()),
                ]
                .spacing(8)
                .align_y(Center),
            ));
        }
    }
    card = card.extend([
        form_hint(
            "Auth keys are shared — any number of destinations can pick the same one (manage \
             them in the Keys pane). The server must authorize the key by its public key ID: \
             on a flextunnel desktop server under Authorized clients, on a CLI server in its \
             authorized-clients file.",
        ),
        form_group("ROUTES"),
        form_row(
            "Routed domains",
            input(
                "comma-separated, optional — e.g. *.corp.example",
                &form.routed_domains,
                Message::DestinationRoutedDomainsChanged,
            )
            .on_submit(Message::DestinationFormSave),
        ),
        form_row(
            "Routed CIDRs",
            input(
                "comma-separated, optional — e.g. 10.0.0.0/8",
                &form.routed_cidrs,
                Message::DestinationRoutedCidrsChanged,
            )
            .on_submit(Message::DestinationFormSave),
        ),
        routes_fetch_row(app, form),
    ]);
    // Where these routes nest with another destination's — worth seeing
    // before saving, above all after a fill from the server.
    for line in form.overlaps(&app.client.destinations) {
        card = card.push(form_row(
            "",
            text(line).size(11).style(style::dim_text).width(Fill),
        ));
    }
    card = card.extend([
        form_group("RELAYS"),
        form_row(
            "Relay URLs",
            input(
                "comma-separated, optional — two or more for failover",
                &form.relay_urls,
                Message::RelayUrlsChanged,
            )
            .on_submit(Message::DestinationFormSave),
        ),
        form_row(
            "Relay auth token",
            input(
                "optional, custom https:// or wss:// relays, or http:// on localhost",
                &form.relay_auth_token,
                Message::RelayAuthTokenChanged,
            )
            .on_submit(Message::DestinationFormSave)
            .secure(true),
        ),
    ]);
    if crate::app::names_relays(&form.relay_urls) {
        card = card.push(quic_addr_discovery_row(
            form.relay_quic_addr_discovery,
            Message::RelayQuicAddrDiscoveryToggled,
        ));
    }

    // Why Save is off, beside it: what the form still lacks — said only once
    // something was entered, not to a fresh form just opened — or the key
    // form above, whose own Save comes first.
    let status = match &validated {
        _ if form.new_key.is_some() => Some(
            text("Save or cancel the key above first.")
                .size(12)
                .style(style::note_text),
        ),
        Err(message) if !form.is_blank() => Some(text(message.clone()).size(12).color(AMBER)),
        _ => None,
    };
    let footer = form_footer(
        "Save",
        // Not while the inline key form is open: this Save would close the
        // form and drop the key being added.
        (validated.is_ok() && form.new_key.is_none()).then_some(Message::DestinationFormSave),
        Message::DestinationFormCancel,
        status,
    );

    let col = column![
        section_label(if form.is_edit() {
            "EDIT DESTINATION"
        } else {
            "NEW DESTINATION"
        }),
        container(card)
            .padding([12, 14])
            .width(Fill)
            .style(style::card),
    ]
    .spacing(10);
    pane_form(col, footer)
}

/// Under the routed fields: the button that fills them with what the server
/// itself routes, and where that fetch stands. The server enforces its own
/// lists, so its answer is what this destination can usefully send it.
fn routes_fetch_row<'a>(app: &'a App, form: &'a DestinationForm) -> Element<'a, Message> {
    // What asking takes: the server's id and a key, with relays that parse.
    let askable = form
        .routes_query(&app.keys, &app.client.direct_paths)
        .map(|_| ());
    let fetching = matches!(form.routes_fetch, RoutesFetch::Fetching(_));
    let status = match (&form.routes_fetch, &askable) {
        (RoutesFetch::Fetching(_), _) => text("Asking the server…").style(style::dim_text),
        (RoutesFetch::Filled(filled), _) => text(filled.as_str()).style(style::dim_text),
        (RoutesFetch::Failed(reason), _) => text(reason.as_str()).color(AMBER),
        (RoutesFetch::Idle, Err(missing)) => text(missing.clone()).style(style::note_text),
        (RoutesFetch::Idle, Ok(())) => {
            text("Fills the two fields above with what the server routes.").style(style::note_text)
        }
    };
    form_row(
        "",
        row![
            button(text("Fetch from server").size(12))
                .padding([4, 10])
                .style(style::outlined)
                .on_press_maybe(
                    (!fetching && askable.is_ok()).then_some(Message::FetchServerRoutes)
                ),
            status.size(12).width(Fill),
        ]
        .spacing(8)
        .align_y(Center),
    )
}

// ---------------------------------------------------------------------------
// Server

/// No server yet: what one is for and how setup goes, then the way in.
fn server_welcome() -> Element<'static, Message> {
    let step = |n: &'static str, title: &'static str, body: &'static str| {
        row![
            container(text(n).size(12).font(semibold()))
                .width(24)
                .height(24)
                .align_x(Center)
                .align_y(Center)
                .style(style::step),
            column![
                text(title).size(13).font(semibold()),
                text(body).size(12).style(style::dim_text),
            ]
            .spacing(2),
        ]
        .spacing(12)
    };
    let steps = column![
        step(
            "1",
            "An identity",
            "This computer gets a permanent endpoint id — the address clients enter when \
             adding a destination. Its key is sealed in server.json under a master \
             key kept in the system keychain.",
        ),
        step(
            "2",
            "Authorized clients",
            "Only the devices you authorize can connect: each has an auth key (in the \
             flextunnel app: Keys), whose public key ID you add here. The server runs \
             from the start and refuses everyone until then.",
        ),
        step(
            "3",
            "What clients reach",
            "This computer's localhost (on by default; untick Loopback in the server \
             settings to turn it off). Optionally more — domains or networks reachable \
             from here (the tunnel set), changeable any time.",
        ),
    ]
    .spacing(14);
    let col = column![
        text("Run a server on this computer")
            .size(20)
            .font(semibold()),
        text(
            "Let your other devices — a laptop, a phone — reach this computer, and the \
             network it is on, from anywhere. Nothing to open on your router: devices \
             connect directly when they can, through a relay when they can't.",
        )
        .size(13),
        space().height(4),
        section_label("HOW IT WORKS"),
        container(steps)
            .padding([14, 16])
            .width(Fill)
            .style(style::card),
        space().height(4),
        button(text("Set up server").size(13).font(semibold()))
            .padding([7, 20])
            .style(style::primary)
            .on_press(Message::BeginServerSetup),
    ]
    .spacing(10)
    .max_width(560);
    scrollable(container(col).center_x(Fill).padding([8, 4]))
        .height(Fill)
        .spacing(4)
        .into()
}

fn server_detail<'a>(app: &'a App, server: &'a ServerConfig) -> Element<'a, Message> {
    let snapshot = &app.server_snapshot;
    let running = snapshot.phase == ServerPhase::Running;

    // A disabled server that has stopped reads as "disabled", not "stopped".
    let disabled = !server.enabled && snapshot.phase == ServerPhase::Stopped;
    let (label, color) = if disabled {
        ("disabled", GRAY)
    } else {
        (
            server_phase_label(snapshot.phase),
            server_phase_color(snapshot.phase),
        )
    };
    let mut hero = row![
        dot(color, 12.0),
        text("Server").size(20).font(semibold()),
        pill(label.to_string(), color),
    ]
    .spacing(10)
    .align_y(Center);
    if let Some(since) = snapshot.running_since {
        hero = hero.push(
            text(format!(
                "for {} · {}",
                format_duration(since.elapsed()),
                clients_connected(snapshot.connected_clients.len())
            ))
            .size(13)
            .style(style::dim_text),
        );
    }
    hero = hero.push(space().width(Fill));
    // The server's only on/off control, persisted: enabled, it runs (and
    // starts with the app); disabled, it stays stopped across launches. Not
    // switchable while the endpoint is still closing.
    let mut switch = toggler(server.enabled)
        .label("Enabled")
        .text_size(13)
        .size(20)
        .style(style::switch);
    if snapshot.phase != ServerPhase::Stopping {
        switch = switch.on_toggle(Message::SetServerEnabled);
    }
    hero = hero.push(switch);

    let mut col = column![hero].spacing(12);
    if let Some(error) = &snapshot.last_error {
        col = col.push(text(error.as_str()).size(12).color(RED));
    }
    if server.enabled && snapshot.phase == ServerPhase::Failed {
        col = col.push(
            text("Switch it off and on again to retry.")
                .size(12)
                .style(style::dim_text),
        );
    }
    if let Some(blocker) = server.start_blocker()
        && !running
        && server.enabled
    {
        col = col.push(
            container(
                row![dot(AMBER, 8.0), text(blocker).size(12)]
                    .spacing(8)
                    .align_y(Center),
            )
            .padding([9, 12])
            .width(Fill)
            .style(style::banner(AMBER)),
        );
    }
    if running && let Some(banner) = local_network_banner(app) {
        col = col.push(banner);
    }

    // The endpoint id is what clients need, so it leads: in full (it is
    // public), selectable, with a prominent Copy — and with it the identity
    // behind it, exported or replaced right here.
    col = col.push(section_label("ENDPOINT ID"));
    col = col.push(
        container(endpoint_card(app, server))
            .padding([12, 14])
            .width(Fill)
            .style(style::card),
    );

    // The other half of what clients need: the fingerprint of the key this
    // server proves to them.
    col = col.push(section_label("KEY FINGERPRINT"));
    col = col.push(
        container(server_key_card(app, server))
            .padding([12, 14])
            .width(Fill)
            .style(style::card),
    );

    col = col.push(
        row![
            section_label(if server.authorized_clients.is_empty() {
                "AUTHORIZED CLIENTS".to_string()
            } else {
                format!("AUTHORIZED CLIENTS · {}", server.authorized_clients.len())
            }),
            space().width(Fill),
            // Off while its form is open: it would start the form over.
            button(text("+ Authorize client").size(12).font(semibold()))
                .padding([4, 12])
                .style(style::tinted)
                .on_press_maybe(
                    app.client_form
                        .is_none()
                        .then_some(Message::AuthorizeClient)
                ),
        ]
        .align_y(Center),
    );
    if let Some(form) = &app.client_form {
        col = col.push(client_form_view(server, form));
    }
    if server.authorized_clients.is_empty() {
        if app.client_form.is_none() {
            col = col.push(
                container(
                    text(
                        "No clients yet. Each device that will connect has an auth key \
                         (in the flextunnel app: Keys); add its public key ID here.",
                    )
                    .size(12)
                    .style(style::dim_text),
                )
                .padding(24)
                .width(Fill)
                .align_x(Center)
                .style(style::card),
            );
        }
    } else {
        let mut clients = column![].spacing(10);
        for client in &server.authorized_clients {
            let connected = snapshot.connected_clients.contains(&client.public_key_id);
            clients = clients.push(authorized_client_row(app, client, running, connected));
        }
        col = col.push(
            container(clients)
                .padding([12, 14])
                .width(Fill)
                .style(style::card),
        );
    }

    col = col.push(
        row![
            section_label("TUNNEL SET & RELAYS"),
            space().width(Fill),
            button(text("Edit").size(12))
                .padding([3, 10])
                .style(style::ghost)
                .on_press(Message::EditServer),
        ]
        .align_y(Center),
    );
    let mut tunnel = column![].spacing(6);
    if !server.routed_domains.is_empty() {
        tunnel = tunnel.push(indented_label("routed domains:"));
        for domain in &server.routed_domains {
            tunnel = tunnel.push(indented_item(domain));
        }
    }
    if !server.routed_cidrs.is_empty() {
        tunnel = tunnel.push(indented_label("routed CIDRs:"));
        for cidr in &server.routed_cidrs {
            tunnel = tunnel.push(indented_item(cidr));
        }
    }
    tunnel = tunnel.push(indented_label(
        "always reachable by clients (<name> is each client's name for this server):",
    ));
    if server.allow_implicit_loopback {
        tunnel = tunnel.push(indented_note_item(
            "<name>.localhost.flextunnel.internal",
            "this machine's localhost, on any port",
        ));
    }
    tunnel = tunnel.push(indented_note_item(
        "http://flextunnel.internal/servers/<name>/",
        "this server's status page, through a proxy the client has enabled",
    ));
    if !server.allow_implicit_loopback {
        tunnel = tunnel.push(indented_label(
            "<name>.localhost.flextunnel.internal is off (localhost the tunnel set names stays reachable)",
        ));
    }
    if server.routes_nothing() {
        tunnel = tunnel.push(text(NOTHING_ROUTED).size(12).color(AMBER));
    }
    let relays = relays_line(&server.relay_urls, server.relay_quic_addr_discovery);
    tunnel = tunnel.push(space().height(4));
    tunnel = tunnel.push(info_row("Relays", relays, None));
    tunnel = tunnel.push(direct_paths_info(&server.direct_paths));
    col = col.push(
        container(tunnel)
            .padding([12, 14])
            .width(Fill)
            .style(style::card),
    );

    col = col.push(
        text(
            "The tunnel set is enforced here. Clients route by their own lists, so a \
             client must list a route itself to send it to this server.",
        )
        .size(11)
        .style(style::note_text),
    );

    let confirming = app.confirming(&Confirm::DeleteServer);
    col = col.push(space().height(8));
    col = col.push(
        row![
            button(
                text(if confirming {
                    "Click again to delete this server and its identity"
                } else {
                    "Delete server…"
                })
                .size(12)
            )
            .padding([4, 12])
            .style(style::ghost_danger)
            .on_press(Message::DeleteServer)
        ]
        .align_y(Center),
    );

    scrollable(col.padding([0, 4]))
        .height(Fill)
        .spacing(4)
        .into()
}

/// One authorized client: a live dot while the server runs (green once the
/// client is connected), its name and public key ID, Copy and a two-click
/// Remove.
fn authorized_client_row<'a>(
    app: &'a App,
    client: &'a AuthorizedClient,
    running: bool,
    connected: bool,
) -> Element<'a, Message> {
    let confirming = app.confirming(&Confirm::RemoveClient(client.public_key_id.clone()));
    let mut title = row![
        dot(if connected { GREEN } else { GRAY }, 8.0),
        text(client.name.as_str()).size(13).font(semibold()),
    ]
    .spacing(8)
    .align_y(Center);
    if running {
        title = title.push(if connected {
            pill("connected", GREEN)
        } else {
            text("not connected")
                .size(11)
                .style(style::note_text)
                .into()
        });
    }
    // One of the app's own client keys among the authorized clients is
    // marked as such.
    if let Some(key) = app
        .keys
        .iter()
        .find(|k| k.public_key_id == client.public_key_id)
    {
        title = title.push(
            text(format!("my key \"{}\"", key.name))
                .size(11)
                .style(style::note_text),
        );
    }
    row![
        column![
            title,
            row![
                space().width(16),
                text(truncate_middle(&client.public_key_id, 40))
                    .size(11)
                    .font(Font::MONOSPACE)
                    .style(style::dim_text),
            ],
        ]
        .spacing(3)
        .width(Fill),
        copy_button(client.public_key_id.clone()),
        button(
            text(if confirming {
                "Click again to remove"
            } else {
                "Remove…"
            })
            .size(12)
        )
        .padding([3, 10])
        .style(style::ghost_danger)
        .on_press(Message::RemoveClient(client.public_key_id.clone())),
    ]
    .spacing(6)
    .align_y(Center)
    .into()
}

fn client_form_view<'a>(server: &'a ServerConfig, form: &'a ClientForm) -> Element<'a, Message> {
    let validated = form.validate(&server.authorized_clients);
    let mut col = column![
        text("Authorize a client").size(13).font(semibold()),
        form_row(
            "Public key ID",
            input(
                "mldsa87-id:…",
                &form.public_key_id,
                Message::ClientPublicKeyIdChanged
            )
            .id(app::FIELD_CLIENT_KEY_ID)
            .on_submit(Message::ClientFormSave),
        ),
        form_row(
            "Name",
            input("e.g. alice laptop", &form.name, Message::ClientNameChanged)
                .on_submit(Message::ClientFormSave)
        ),
    ]
    .spacing(10);
    col = col.push(
        text(
            "Only the public key ID of the client's auth key is needed — never its \
             secret. The flextunnel app shows it under Keys; `flexaccess-keys show-client-key` \
             prints it, and a line of an authorized-clients file can be pasted as is.",
        )
        .size(11)
        .style(style::note_text),
    );
    // Only nag once something was typed — a fresh form just opened.
    if let Err(message) = &validated
        && !(form.name.is_empty() && form.public_key_id.is_empty())
    {
        col = col.push(text(message.clone()).size(12).color(AMBER));
    }
    col = col.push(
        row![
            button(text("Authorize").size(13).font(semibold()))
                .padding([6, 16])
                .style(style::primary)
                .on_press_maybe(validated.is_ok().then_some(Message::ClientFormSave)),
            button(text("Cancel").size(13))
                .padding([6, 16])
                .style(style::outlined)
                .on_press(Message::ClientFormCancel),
        ]
        .spacing(8),
    );
    container(col)
        .padding([12, 14])
        .width(Fill)
        .style(style::card)
        .into()
}

/// The endpoint id in full, then the identity behind it: the secret, never
/// shown, which can be copied out (two clicks) to move the server, or
/// replaced — a new endpoint id, so clients must be told — through
/// [`identity_form_view`], opened in place.
fn endpoint_card<'a>(app: &'a App, server: &'a ServerConfig) -> Element<'a, Message> {
    let mut col = column![
        endpoint_field(&server.endpoint_id),
        text(
            "Share this with your clients: they enter it as the server node id when \
             adding a destination. It is public — the identity key behind it is sealed in \
             server.json under a master key kept in the system keychain, and never \
             shown.",
        )
        .size(11)
        .style(style::note_text),
    ]
    .spacing(10);
    if let Some(identity) = &app.identity_form {
        col = col.push(space().height(2));
        col = col.push(identity_form_view(server, identity));
        return col.into();
    }
    // A lost key leaves two ways on, side by side: import it (from an export,
    // or the other computer it was moved from) to keep this endpoint id, or
    // start over with a new identity when it is gone for good.
    if server.secret.is_empty() {
        col = col.push(
            container(
                column![
                    text("The identity key is missing from the keychain")
                        .size(12)
                        .font(semibold()),
                    text(
                        "Import it, if you exported it, to keep this endpoint id. Otherwise \
                         generate a new identity: every client must then switch to the new \
                         endpoint id.",
                    )
                    .size(12),
                    row![
                        button(text("Import key…").size(12).font(semibold()))
                            .padding([4, 12])
                            .style(style::tinted)
                            .on_press(Message::ReplaceIdentity(true)),
                        button(text("Generate new identity…").size(12))
                            .padding([4, 12])
                            .style(style::outlined)
                            .on_press(Message::ReplaceIdentity(false)),
                    ]
                    .spacing(8),
                ]
                .spacing(8),
            )
            .padding([10, 12])
            .width(Fill)
            .style(style::banner(AMBER)),
        );
        return col.into();
    }
    let exporting = app.confirming(&Confirm::ExportServerSecret);
    col = col.push(
        row![
            button(text("Replace identity…").size(12))
                .padding([4, 12])
                .style(style::outlined)
                .on_press(Message::ReplaceIdentity(false)),
            button(
                text(if exporting {
                    "Click again to copy the key"
                } else {
                    "Export key…"
                })
                .size(12)
            )
            .padding([4, 12])
            .style(style::outlined)
            .on_press(Message::ExportServerSecret),
        ]
        .spacing(8),
    );
    col.into()
}

/// The fingerprint of the server's authentication key in full, then the key
/// behind it: the secret, never shown, which can be copied out (two clicks)
/// to move the server, or replaced — a new fingerprint, so clients must be
/// told — through [`server_key_form_view`], opened in place.
fn server_key_card<'a>(app: &'a App, server: &'a ServerConfig) -> Element<'a, Message> {
    let mut col = column![].spacing(10);
    if !server.fingerprint.is_empty() {
        col = col.push(fingerprint_field(&server.fingerprint));
        col = col.push(
            text(
                "Share this with your clients too: they enter it as the server key when \
                 adding a destination, and connect only to a server that proves the key \
                 behind it. It is public — the key is sealed in server.json like the \
                 identity key, and never shown.",
            )
            .size(11)
            .style(style::note_text),
        );
    }
    if let Some(key) = &app.server_key_form {
        col = col.push(space().height(2));
        col = col.push(server_key_form_view(server, key));
        return col.into();
    }
    // No key: one never made for this server, or lost from the keychain.
    // Import it (from an export, or the computer the server was moved from)
    // to keep the fingerprint clients pinned, or make a new one.
    if server.auth_secret.is_empty() {
        let lost = !server.fingerprint.is_empty();
        col = col.push(
            container(
                column![
                    text(if lost {
                        "The authentication key is missing from the keychain"
                    } else {
                        "This server has no authentication key"
                    })
                    .size(12)
                    .font(semibold()),
                    text(if lost {
                        "Import it, if you exported it, to keep this fingerprint. Otherwise \
                         generate a new key: every client must then enter the new \
                         fingerprint."
                    } else {
                        "Generate one, or import the key of a server moved here. Clients \
                         enter its fingerprint next to the endpoint id."
                    })
                    .size(12),
                    row![
                        button(text("Import key…").size(12).font(semibold()))
                            .padding([4, 12])
                            .style(style::tinted)
                            .on_press(Message::ReplaceServerKey(true)),
                        button(text("Generate new key…").size(12))
                            .padding([4, 12])
                            .style(style::outlined)
                            .on_press(Message::ReplaceServerKey(false)),
                    ]
                    .spacing(8),
                ]
                .spacing(8),
            )
            .padding([10, 12])
            .width(Fill)
            .style(style::banner(AMBER)),
        );
        return col.into();
    }
    let exporting = app.confirming(&Confirm::ExportServerAuthSecret);
    col = col.push(
        row![
            button(text("Replace key…").size(12))
                .padding([4, 12])
                .style(style::outlined)
                .on_press(Message::ReplaceServerKey(false)),
            button(
                text(if exporting {
                    "Click again to copy the key"
                } else {
                    "Export key…"
                })
                .size(12)
            )
            .padding([4, 12])
            .style(style::outlined)
            .on_press(Message::ExportServerAuthSecret),
        ]
        .spacing(8),
    );
    col.into()
}

/// The authentication key form: a generated key (only its fingerprint shown,
/// with Regenerate to roll another) or a pasted one.
fn server_key_form_view<'a>(
    server: &'a ServerConfig,
    key: &'a ServerKeyChoice,
) -> Element<'a, Message> {
    let resolved = key.resolve();
    let mut col = column![
        text(
            match (server.auth_secret.is_empty(), key.import.is_some()) {
                (true, true) => "Import the authentication key",
                (true, false) => "A new authentication key",
                (false, _) => "Replace the authentication key",
            }
        )
        .size(13)
        .font(semibold()),
        form_row(
            "Key",
            segmented(
                ("New key", Message::ServerKeyImportToggled(false)),
                ("Import existing key", Message::ServerKeyImportToggled(true)),
                key.import.is_some(),
            ),
        ),
    ]
    .spacing(10);
    if let Some(secret) = &key.import {
        col = col.push(form_row(
            "Authentication key",
            input("mldsa87-sec:…", secret, Message::ServerKeySecretChanged)
                .secure(true)
                .width(280),
        ));
    }
    match &resolved {
        Ok((_, fingerprint)) => {
            // Its own full-width line, so the whole fingerprint fits;
            // Regenerate goes under it, not beside it, for the same reason.
            let mut field = column![
                text("Key fingerprint").size(12).style(style::dim_text),
                fingerprint_field(fingerprint)
            ]
            .spacing(6);
            if key.import.is_none() {
                field = field.push(
                    button(text("Regenerate").size(12))
                        .padding([5, 14])
                        .style(style::outlined)
                        .on_press(Message::ServerKeyRegenerate),
                );
            }
            col = col.push(field);
            if *fingerprint == server.fingerprint {
                col = col.push(
                    text("Same fingerprint as now — clients need no change.")
                        .size(12)
                        .color(GREEN),
                );
            } else if !server.fingerprint.is_empty() {
                col = col.push(
                    container(
                        text(
                            "This changes the key fingerprint. Clients connect only to a \
                             server that proves the key they pinned, so every client must \
                             enter the new fingerprint; until then they refuse this server.",
                        )
                        .size(12),
                    )
                    .padding([9, 12])
                    .width(Fill)
                    .style(style::banner(AMBER)),
                );
            }
        }
        Err(message) => {
            if key.import.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                col = col.push(text(message.clone()).size(12).color(AMBER));
            }
        }
    }
    col = col.push(
        row![
            button(text("Save key").size(13).font(semibold()))
                .padding([6, 16])
                .style(style::primary)
                .on_press_maybe(resolved.is_ok().then_some(Message::ServerKeyFormSave)),
            button(text("Cancel").size(13))
                .padding([6, 16])
                .style(style::outlined)
                .on_press(Message::ServerKeyFormCancel),
        ]
        .spacing(8),
    );
    col.into()
}

/// An endpoint id in full, in a read-only field — iced text can't be
/// selected, so this is what lets it be selected and copied by hand — with a
/// Copy button.
fn endpoint_field<'a>(endpoint_id: &str) -> Element<'a, Message> {
    copy_field(endpoint_id, 12)
}

/// A key fingerprint in full, as [`endpoint_field`] shows an endpoint id: it
/// is seven characters longer, so set a size smaller to fit the same card.
fn fingerprint_field<'a>(fingerprint: &str) -> Element<'a, Message> {
    copy_field(fingerprint, 11)
}

fn copy_field<'a>(value: &str, size: u32) -> Element<'a, Message> {
    row![
        text_input("", value)
            .on_input(|_| Message::ReadOnlyEdited)
            .font(Font::MONOSPACE)
            .size(size)
            .padding([6, 10])
            .style(style::input)
            .width(Fill),
        button(text("Copy").size(12).font(semibold()))
            .padding([5, 14])
            .style(style::tinted)
            .on_press(Message::CopyText(value.to_owned())),
    ]
    .spacing(10)
    .align_y(Center)
    .into()
}

/// Two side-by-side choices, the picked one tinted.
fn segmented<'a>(
    left: (&'static str, Message),
    right: (&'static str, Message),
    right_picked: bool,
) -> Element<'a, Message> {
    let segment = |(label, message): (&'static str, Message), picked: bool| {
        button(text(label).size(12))
            .padding([4, 12])
            .style(if picked { style::tinted } else { style::ghost })
            .on_press(message)
    };
    row![segment(left, !right_picked), segment(right, right_picked)]
        .spacing(4)
        .into()
}

/// The identity picker shared by setup and replace: a generated key (only its
/// endpoint id shown, with Regenerate to roll another) or a pasted one.
fn identity_picker<'a>(
    identity: &'a IdentityChoice,
    on_toggle: fn(bool) -> Message,
    on_secret: fn(String) -> Message,
    on_regenerate: Message,
) -> Column<'a, Message> {
    let mut col = column![form_row(
        "Identity",
        segmented(
            ("New identity", on_toggle(false)),
            ("Import existing key", on_toggle(true)),
            identity.import.is_some(),
        ),
    )]
    .spacing(10);
    if let Some(secret) = &identity.import {
        col = col.push(form_row(
            "Identity key",
            input("paste the key (base64)", secret, on_secret)
                .secure(true)
                .width(280),
        ));
    }
    match identity.resolve() {
        Ok((_, endpoint_id)) => {
            // Its own full-width line, so all 64 characters fit.
            let mut field = row![endpoint_field(&endpoint_id)]
                .spacing(8)
                .align_y(Center);
            if identity.import.is_none() {
                field = field.push(
                    button(text("Regenerate").size(12))
                        .padding([5, 14])
                        .style(style::outlined)
                        .on_press(on_regenerate),
                );
            }
            col = col.push(
                column![text("Endpoint id").size(12).style(style::dim_text), field].spacing(6),
            );
        }
        Err(message) => {
            if identity
                .import
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            {
                col = col.push(text(message).size(12).color(AMBER));
            }
        }
    }
    col
}

fn identity_form_view<'a>(
    server: &'a ServerConfig,
    identity: &'a IdentityChoice,
) -> Element<'a, Message> {
    let resolved = identity.resolve();
    let mut col = column![
        text(
            match (server.secret.is_empty(), identity.import.is_some()) {
                (true, true) => "Restore the identity key",
                (true, false) => "Start over with a new identity",
                (false, _) => "Replace identity",
            }
        )
        .size(13)
        .font(semibold()),
        identity_picker(
            identity,
            Message::IdentityImportToggled,
            Message::IdentitySecretChanged,
            Message::IdentityRegenerate,
        ),
    ]
    .spacing(10);
    match &resolved {
        Ok((_, endpoint_id)) if *endpoint_id == server.endpoint_id => {
            col = col.push(
                text("Same endpoint id as now — clients need no change.")
                    .size(12)
                    .color(GREEN),
            );
        }
        Ok(_) => {
            col = col.push(
                container(
                    text(
                        "This changes the endpoint id. Clients connect by endpoint id, so \
                         every client must be updated to the new one; until then they \
                         cannot reach this server.",
                    )
                    .size(12),
                )
                .padding([9, 12])
                .width(Fill)
                .style(style::banner(AMBER)),
            );
        }
        Err(_) => {}
    }
    col = col.push(
        row![
            button(text("Save identity").size(13).font(semibold()))
                .padding([6, 16])
                .style(style::primary)
                .on_press_maybe(resolved.is_ok().then_some(Message::IdentityFormSave)),
            button(text("Cancel").size(13))
                .padding([6, 16])
                .style(style::outlined)
                .on_press(Message::IdentityFormCancel),
        ]
        .spacing(8),
    );
    col.into()
}

fn server_form_view<'a>(app: &'a App, form: &'a ServerForm) -> Element<'a, Message> {
    // Setup or settings, by whether the server has an identity yet.
    let (label, card, note, footer) = match &form.identity {
        Some(identity) => (
            "SET UP SERVER",
            server_setup_card(identity),
            Some(
                "The identity is the server's permanent address: clients connect to its \
                 endpoint id. Next you authorize the clients; the tunnel set and relays \
                 can be changed any time.",
            ),
            form_footer(
                "Create server",
                (identity.resolve().is_ok()).then_some(Message::ServerFormSave),
                Message::ServerFormCancel,
                None,
            ),
        ),
        // The settings form's notes stand by the fields they explain.
        None => {
            let (card, footer) = server_settings_card(app, form);
            ("TUNNEL SET & RELAYS", card, None, footer)
        }
    };
    let mut col = column![
        section_label(label),
        container(card)
            .padding([12, 14])
            .width(Fill)
            .style(style::card),
    ]
    .spacing(10);
    if let Some(note) = note {
        col = col.push(text(note).size(11).style(style::note_text));
    }
    pane_form(col, footer)
}

/// Setup: the identity alone — a new one, or one imported to move a server
/// here. Create server is in the form's footer.
fn server_setup_card<'a>(identity: &'a IdentityChoice) -> Element<'a, Message> {
    let card = column![
        identity_picker(
            identity,
            Message::ServerImportToggled,
            Message::ServerImportSecretChanged,
            Message::ServerRegenerateIdentity,
        ),
        text(if identity.import.is_some() {
            "Moving a server here: paste the identity key exported from the other \
             computer (or the secret line of a `flextunnel generate-iroh-key` file), so \
             its clients keep their endpoint id. Then stop the old server, and import \
             its authentication key under Key fingerprint, so its clients keep that \
             too."
        } else {
            "A new identity for this computer, with a new authentication key to prove \
             to its clients. Both are sealed in server.json under a master key kept \
             in the system keychain."
        })
        .size(11)
        .style(style::note_text),
    ]
    .spacing(10);
    card.into()
}

/// The existing server's tunnel set, relays and direct paths, and the form's
/// footer: Save, with what stands in its way or what it will do.
fn server_settings_card<'a>(
    app: &'a App,
    form: &'a ServerForm,
) -> (Element<'a, Message>, Element<'a, Message>) {
    let validated = form.validate(app.server.as_ref());
    let mut card = column![
        form_group("TUNNEL SET"),
        form_row(
            "Loopback",
            checkbox(form.allow_implicit_loopback)
                .label(
                    "clients may reach this computer's localhost, on any port, at \
                     <name>.localhost.flextunnel.internal",
                )
                .text_size(13)
                .width(Fill)
                .on_toggle(Message::ServerAllowImplicitLoopbackToggled)
                .style(style::check),
        ),
        form_row(
            "Routed domains",
            input(
                "optional, comma-separated, e.g. *.internal — * for all",
                &form.routed_domains,
                Message::ServerRoutedDomainsChanged,
            )
            .on_submit(Message::ServerFormSave),
        ),
        form_row(
            "Routed CIDRs",
            input(
                "optional, comma-separated, e.g. 10.0.0.0/8 — 0.0.0.0/0, ::/0 for all",
                &form.routed_cidrs,
                Message::ServerRoutedCidrsChanged,
            )
            .on_submit(Message::ServerFormSave),
        ),
        form_hint(
            "The tunnel set decides what else clients may reach through this server; \
             both lists are optional. This server's status page \
             (http://flextunnel.internal/servers/<name>/, <name> being the client's name \
             for this server, through a proxy the client has enabled) is always \
             reachable, and so is this machine's localhost while Loopback is ticked. A \
             client must list a route itself to send it here. Clients are authorized on \
             the server pane.",
        ),
        form_group("RELAYS"),
        form_row(
            "Relay URLs",
            input(
                "comma-separated, optional",
                &form.relay_urls,
                Message::ServerRelayUrlsChanged,
            )
            .on_submit(Message::ServerFormSave),
        ),
        form_row(
            "Relay auth token",
            input(
                "optional, custom https:// or wss:// relays, or http:// on localhost",
                &form.relay_auth_token,
                Message::ServerRelayAuthTokenChanged,
            )
            .on_submit(Message::ServerFormSave)
            .secure(true),
        ),
    ]
    .spacing(10);
    if crate::app::names_relays(&form.relay_urls) {
        card = card.push(quic_addr_discovery_row(
            form.relay_quic_addr_discovery,
            Message::ServerRelayQuicAddrDiscoveryToggled,
        ));
    }
    card = card.push(form_group("DIRECT PATHS"));
    card = card.extend(direct_paths_rows(
        &form.direct_paths,
        Message::ServerExcludeVpnPathsToggled,
        Message::ServerExcludeDirectPathsChanged,
        Message::ServerFormSave,
    ));
    let status = match &validated {
        Err(message) => Some(text(message.clone()).size(12).color(AMBER)),
        Ok(server) => {
            // Said before the save, not after it: a running server takes its
            // settings only at start.
            let up = matches!(
                app.server_snapshot.phase,
                ServerPhase::Starting | ServerPhase::Running
            );
            let restarts = up && app.server.as_ref() != Some(server);
            const RESTARTS: &str = "Saving restarts the server: its clients reconnect.";
            // Allowed, but worth a look before saving — with the restart
            // notice too when both apply.
            match (server.routes_nothing(), restarts) {
                (true, true) => Some(
                    text(format!("{NOTHING_ROUTED} {RESTARTS}"))
                        .size(12)
                        .color(AMBER),
                ),
                (true, false) => Some(text(NOTHING_ROUTED).size(12).color(AMBER)),
                (false, true) => Some(text(RESTARTS).size(12).style(style::note_text)),
                (false, false) => None,
            }
        }
    };
    let footer = form_footer(
        "Save",
        validated.is_ok().then_some(Message::ServerFormSave),
        Message::ServerFormCancel,
        status,
    );
    (card.into(), footer)
}

// ---------------------------------------------------------------------------
// Keys pane

fn keys_pane(app: &App) -> Element<'_, Message> {
    let header = row![
        section_label(if app.keys.is_empty() {
            "AUTH KEYS".to_string()
        } else {
            format!("AUTH KEYS · {}", app.keys.len())
        }),
        space().width(Fill),
        // Off while a key's form is open: it would start the form over.
        button(text("+ Add key").size(12).font(semibold()))
            .padding([4, 12])
            .style(style::tinted)
            .on_press_maybe(app.key_form.is_none().then_some(Message::AddKey)),
    ]
    .align_y(Center);

    let mut col = column![header].spacing(12);
    // A new key's form leads the list; an edited key's stands where that
    // key's card was.
    if let Some(form) = app.key_form.as_ref().filter(|form| !form.is_edit()) {
        col = col.push(key_form_view(app, form));
    }

    if app.keys.is_empty() {
        col = col.push(
            container(
                text(
                    "No auth keys yet. Add one to authenticate with — any number of \
                      destinations can share the same key.",
                )
                .size(12)
                .style(style::dim_text),
            )
            .padding(24)
            .width(Fill)
            .align_x(Center)
            .style(style::card),
        );
    }
    for key in &app.keys {
        col = col.push(match &app.key_form {
            Some(form) if form.editing_id() == Some(key.id.as_str()) => key_form_view(app, form),
            _ => key_card(app, key),
        });
    }
    col = col.push(
        text(
            "These are this computer's client keys, for its destinations. Secret halves live \
              in the system keychain; names and public key IDs in a local file. Each server \
              a key connects to must authorize it.",
        )
        .size(11)
        .style(style::note_text),
    );

    scrollable(col.padding([0, 4]))
        .height(Fill)
        .spacing(4)
        .into()
}

fn key_card<'a>(app: &'a App, key: &'a AuthKey) -> Element<'a, Message> {
    let users: Vec<&str> = app
        .client
        .destinations
        .iter()
        .filter(|d| d.auth_key_id == key.id)
        .map(|d| d.name.as_str())
        .collect();
    let confirming = app.confirming(&Confirm::DeleteKey(key.id.clone()));
    let exporting = app.confirming(&Confirm::ExportKey(key.id.clone()));

    let header = row![
        text(key.name.as_str()).size(14).font(semibold()),
        space().width(Fill),
        button(text("Edit").size(12))
            .padding([3, 10])
            .style(style::ghost)
            .on_press(Message::EditKey(key.id.clone())),
        // Disabled while the secret is missing from the keychain — the amber
        // line below already says why.
        button(
            text(if exporting {
                "Click again to copy secret"
            } else {
                "Export…"
            })
            .size(12)
        )
        .padding([3, 10])
        .style(style::ghost)
        .on_press_maybe((!key.secret.is_empty()).then(|| Message::ExportKey(key.id.clone())),),
        button(
            text(if confirming {
                "Click again to delete"
            } else {
                "Delete…"
            })
            .size(12)
        )
        .padding([3, 10])
        .style(style::ghost_danger)
        .on_press(Message::DeleteKey(key.id.clone())),
    ]
    .spacing(6)
    .align_y(Center);

    let mut card = column![
        header,
        info_row(
            "Public key ID",
            truncate_middle(&key.public_key_id, 30),
            Some(key.public_key_id.clone()),
        ),
    ]
    .spacing(8);
    if key.secret.is_empty() {
        card = card.push(
            text("Secret missing from the keychain — edit this key to re-enter it.")
                .size(12)
                .color(AMBER),
        );
    }
    card = card.push(
        text(if users.is_empty() {
            "Not used by any destination.".to_string()
        } else {
            format!("Used by: {}", users.join(", "))
        })
        .size(11)
        .style(style::note_text),
    );

    container(card)
        .padding([12, 14])
        .width(Fill)
        .style(style::card)
        .into()
}

fn key_form_view<'a>(app: &'a App, form: &'a KeyForm) -> Element<'a, Message> {
    let validated = form.validate(&app.keys);

    // The secret stays masked; the derived public key ID below is not a
    // secret and is always shown unmasked (it's what goes in the server's
    // authorized-clients file).
    let secret = row![
        input("mldsa87-sec:…", &form.secret, Message::KeySecretChanged)
            .on_submit(Message::KeyFormSave)
            .secure(true)
            .width(240),
        button(text("Generate").size(12))
            .padding([4, 10])
            .style(style::outlined)
            .on_press(Message::KeyGenerateSecret),
    ]
    .spacing(8)
    .align_y(Center);

    let mut col = column![
        text(if form.is_edit() {
            "Edit key"
        } else {
            "Add key"
        })
        .size(13)
        .font(semibold()),
        form_row(
            "Name",
            input("e.g. work laptop", &form.name, Message::KeyNameChanged)
                .id(app::FIELD_KEY_NAME)
                .on_submit(Message::KeyFormSave)
        ),
        form_row("Secret key", secret),
    ]
    .spacing(10);
    if !form.is_edit() {
        // Importing is the common case: the key is usually one a server
        // already authorizes.
        col = col.push(form_row(
            "",
            text(
                "Paste an existing key's secret (another flextunnel app's Export…, or a \
                 `flexaccess-keys generate-client-key` file's mldsa87-sec: line), or Generate \
                 a new one.",
            )
            .size(11)
            .style(style::note_text)
            .width(Fill),
        ));
    }
    // The validated key already carries the derived public key ID; deriving it
    // again is only needed when validation failed for another reason (e.g. a
    // name clash) but the secret itself parses.
    let public_key_id = match &validated {
        Ok(key) => Some(key.public_key_id.clone()),
        Err(_) => form.public_key_id(),
    };
    if let Some(public_key_id) = public_key_id {
        col = col.push(form_row(
            "Public key ID",
            row![
                text(truncate_middle(&public_key_id, 30))
                    .size(12)
                    .font(Font::MONOSPACE),
                copy_button(public_key_id),
            ]
            .spacing(8)
            .align_y(Center),
        ));
    }

    // Only nag once something was typed — a fresh form just opened.
    if let Err(message) = &validated
        && !(form.name.is_empty() && form.secret.is_empty())
    {
        col = col.push(text(message.clone()).size(12).color(AMBER));
    }
    // An edit that puts another secret under the key's name — a paste, or
    // Generate — makes it another key, which no server knows yet.
    let saved = (form.editing_id()).and_then(|id| config::find_key(&app.keys, id));
    if let (Some(saved), Ok(key)) = (saved, &validated)
        && key.public_key_id != saved.public_key_id
    {
        col = col.push(
            container(
                text(
                    "This is another key than the one saved: its public key ID changes. \
                     Every server this key connects to must authorize the new ID; until \
                     then they refuse it.",
                )
                .size(12),
            )
            .padding([9, 12])
            .width(Fill)
            .style(style::banner(AMBER)),
        );
    }
    col = col.push(
        row![
            button(text("Save").size(13).font(semibold()))
                .padding([6, 16])
                .style(style::primary)
                .on_press_maybe(validated.is_ok().then_some(Message::KeyFormSave)),
            button(text("Cancel").size(13))
                .padding([6, 16])
                .style(style::outlined)
                .on_press(Message::KeyFormCancel),
        ]
        .spacing(8)
        .align_y(Center),
    );

    container(col)
        .padding([12, 14])
        .width(Fill)
        .style(style::card)
        .into()
}

// ---------------------------------------------------------------------------
// Logs

fn logs_pane(app: &App) -> Element<'_, Message> {
    let mut filter_options = vec![LogFilter::All, LogFilter::Client];
    if app.server.is_some() {
        filter_options.push(LogFilter::Server);
    }
    let selected = app.log_filter;

    let header = row![
        section_label("LOGS".to_string()),
        space().width(Fill),
        pick_list(filter_options, Some(selected), Message::LogFilterChanged)
            .text_size(12)
            .padding([3, 8])
            .style(style::picker)
            .menu_style(style::picker_menu),
        button(text("Open folder").size(12))
            .padding([4, 10])
            .style(style::ghost)
            .on_press(Message::OpenLogFolder),
        button(text("Copy all").size(12))
            .padding([4, 10])
            .style(style::ghost)
            .on_press(Message::CopyLogs),
    ]
    .spacing(4)
    .align_y(Center);

    let log = scrollable(
        text(app.log_text.as_str())
            .size(11)
            .font(Font::MONOSPACE)
            .width(Fill),
    )
    .direction(scrollable::Direction::Vertical(
        scrollable::Scrollbar::new().spacing(4),
    ))
    .anchor_bottom()
    .width(Fill)
    .height(Fill);

    column![
        header,
        container(log)
            .padding([8, 10])
            .width(Fill)
            .height(Fill)
            .style(style::card),
    ]
    .spacing(10)
    .into()
}

// ---------------------------------------------------------------------------
// Shared bits

fn info_row(label: &'static str, value: String, copy: Option<String>) -> Element<'static, Message> {
    let display = if value.is_empty() {
        "—".into()
    } else {
        value
    };
    let mut r = row![
        text(label).size(12).style(style::dim_text).width(110),
        text(display).size(12).font(Font::MONOSPACE),
    ]
    .spacing(10)
    .align_y(Center);
    if let Some(copy) = copy {
        r = r.push(space().width(Fill));
        r = r.push(copy_button(copy));
    }
    r.into()
}

/// What a control with a terse label does, shown beside it while the pointer
/// rests on it.
fn hint<'a>(content: impl Into<Element<'a, Message>>, says: &'static str) -> Element<'a, Message> {
    tooltip(
        content,
        container(text(says).size(11))
            .padding([5, 9])
            .max_width(260)
            .style(style::tooltip),
        tooltip::Position::Top,
    )
    .gap(4)
    .into()
}

/// Small quiet "Copy" button feeding `Message::CopyText` — iced `text` isn't
/// selectable, so this is the only way to lift a value out of the UI.
fn copy_button(value: String) -> Element<'static, Message> {
    button(text("Copy").size(11))
        .padding([2, 8])
        .style(style::ghost)
        .on_press(Message::CopyText(value))
        .into()
}

/// A `left → right` entry with its own Copy button on each side — used for host
/// aliases (alias / server-resolved target) and port forwards (local / remote
/// endpoint), where either side may be the value you want. `dim` renders the
/// values in the secondary text color (the forward route under its bold name).
fn arrow_copy_row<'a>(left: String, right: String, dim: bool) -> Element<'a, Message> {
    let cell = |value: String| -> Element<'static, Message> {
        let t = text(value).size(12).font(Font::MONOSPACE);
        if dim {
            t.style(style::dim_text).into()
        } else {
            t.into()
        }
    };
    // The right side takes the room that is left and wraps in it, so that a
    // long one (a destination's loopback name) never pushes its own Copy
    // button out of the row.
    let mut right_cell = text(right.clone())
        .size(12)
        .font(Font::MONOSPACE)
        .wrapping(iced::widget::text::Wrapping::Glyph)
        .width(Fill);
    if dim {
        right_cell = right_cell.style(style::dim_text);
    }
    row![
        cell(left.clone()),
        copy_button(left),
        cell("→".into()),
        right_cell,
        copy_button(right),
    ]
    .spacing(8)
    .align_y(Center)
    .into()
}

/// A dimmed sub-label indented under a route entry (e.g. "routed domains:").
fn indented_label<'a>(label: &'static str) -> Element<'a, Message> {
    row![
        space().width(16),
        text(label).size(12).style(style::dim_text)
    ]
    .spacing(6)
    .align_y(Center)
    .into()
}

/// A monospace list item indented under a sub-label (rendered as "- value").
fn indented_item<'a>(value: &str) -> Element<'a, Message> {
    row![space().width(32), mono(format!("- {value}"))]
        .spacing(6)
        .align_y(Center)
        .into()
}

/// An [`indented_item`] followed by a dimmed note saying what it is for.
fn indented_note_item<'a>(value: &str, note: &'static str) -> Element<'a, Message> {
    row![
        space().width(32),
        mono(format!("- {value}")),
        text(format!("— {note}")).size(12).style(style::dim_text),
    ]
    .spacing(6)
    .align_y(Center)
    .into()
}

/// A monospace routing entry with a right-aligned Copy button. `trailing` is an
/// optional badge shown before the button.
fn route_row<'a>(value: String, trailing: Option<Element<'a, Message>>) -> Element<'a, Message> {
    let mut r = row![mono(value.clone())].spacing(8).align_y(Center);
    if let Some(trailing) = trailing {
        r = r.push(trailing);
    }
    r = r.push(space().width(Fill));
    r = r.push(copy_button(value));
    r.into()
}

/// What a pane says of its relays: the custom URLs, with a word when QUIC
/// address discovery is off for them, or that they are the default ones.
fn relays_line(relay_urls: &[String], quic_addr_discovery: bool) -> String {
    if relay_urls.is_empty() {
        "default".to_string()
    } else if quic_addr_discovery {
        relay_urls.join(", ")
    } else {
        format!("{} (no QUIC address discovery)", relay_urls.join(", "))
    }
}

/// What a pane says of the direct paths its role keeps off.
fn direct_paths_info(settings: &DirectPathSettings) -> Element<'static, Message> {
    let vpn = if settings.exclude_vpn_paths {
        "kept off"
    } else {
        "allowed"
    };
    let mut info = column![info_row("VPN paths", vpn.into(), None)].spacing(8);
    if !settings.exclude_direct_paths.is_empty() {
        info = info.push(info_row(
            "Excluded",
            settings.exclude_direct_paths.join(", "),
            None,
        ));
    }
    info.into()
}

/// A form's two rows for the direct paths to keep off: the VPN tick and the
/// networks named on top of it.
fn direct_paths_rows<'a>(
    form: &'a DirectPathsForm,
    on_toggle: fn(bool) -> Message,
    on_networks: fn(String) -> Message,
    on_submit: Message,
) -> [Element<'a, Message>; 2] {
    [
        form_row(
            "VPN paths",
            checkbox(form.exclude_vpn_paths)
                .label(
                    "keep connections off this computer's other VPNs (WireGuard, Tailscale \
                     and the like) — untick when a peer is reachable only through one",
                )
                .text_size(13)
                .width(Fill)
                .on_toggle(on_toggle)
                .style(style::check),
        ),
        form_row(
            "Excluded",
            input(
                "optional networks to keep off too, e.g. 10.147.0.0/16 for ZeroTier",
                &form.exclude_direct_paths,
                on_networks,
            )
            .on_submit(on_submit),
        ),
    ]
}

/// The relay forms' tick for whether the custom relays serve QUIC address
/// discovery, shown while the form has relay URLs.
fn quic_addr_discovery_row<'a>(
    ticked: bool,
    on_toggle: fn(bool) -> Message,
) -> Element<'a, Message> {
    form_row(
        "QUIC discovery",
        checkbox(ticked)
            .label(
                "relays serve QUIC address discovery — untick behind a Cloudflare Tunnel \
                 or another HTTP-only front",
            )
            .text_size(13)
            .width(Fill)
            .on_toggle(on_toggle)
            .style(style::check),
    )
}

/// How tall a full-pane form's footer is, with the gap over it: the notice is
/// drawn that much higher while one is open, clear of its buttons.
const FORM_FOOTER_HEIGHT: f32 = 44.0;

/// A form that takes the whole detail pane: its fields scroll, and its
/// footer stays under them — Save is in reach however long the form is and
/// however small the window.
fn pane_form<'a>(
    fields: Column<'a, Message>,
    footer: Element<'a, Message>,
) -> Element<'a, Message> {
    column![
        scrollable(fields.padding([0, 4])).height(Fill).spacing(4),
        container(footer)
            .height(FORM_FOOTER_HEIGHT)
            .padding([0, 4])
            .align_y(Bottom),
    ]
    .into()
}

/// A full-pane form's footer: its save button — off while `save` is `None`
/// — and Cancel, then `status`: why the save is off, or what it will do.
fn form_footer<'a>(
    save_label: &'static str,
    save: Option<Message>,
    cancel: Message,
    status: Option<iced::widget::Text<'a>>,
) -> Element<'a, Message> {
    let mut footer = row![
        button(text(save_label).size(13).font(semibold()))
            .padding([6, 16])
            .style(style::primary)
            .on_press_maybe(save),
        button(text("Cancel").size(13))
            .padding([6, 16])
            .style(style::outlined)
            .on_press(cancel),
    ]
    .spacing(8)
    .align_y(Center);
    if let Some(status) = status {
        footer = footer.push(status.width(Fill));
    }
    footer.into()
}

/// A caption over a group of a form's rows, in forms long enough to need
/// their parts told apart.
fn form_group<'a>(label: &'static str) -> Element<'a, Message> {
    container(section_label(label)).padding([4, 0]).into()
}

/// The warning for a server that routes nothing (see
/// [`ServerConfig::routes_nothing`](crate::config::ServerConfig::routes_nothing)).
const NOTHING_ROUTED: &str = "Nothing is routed: with the loopback off and the tunnel set empty, clients reach only this server's status page.";

/// A note under the row it explains, in line with the fields.
fn form_hint<'a>(hint: &'static str) -> Element<'a, Message> {
    form_row("", text(hint).size(11).style(style::note_text).width(Fill))
}

fn form_row<'a>(
    label: &'static str,
    input: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    row![
        text(label).size(12).style(style::dim_text).width(100),
        input.into(),
    ]
    .spacing(10)
    .align_y(Center)
    .into()
}

fn input<'a>(
    placeholder: &'a str,
    value: &'a str,
    on_input: fn(String) -> Message,
) -> iced::widget::TextInput<'a, Message> {
    text_input(placeholder, value)
        .on_input(on_input)
        .size(13)
        .padding([6, 10])
        .style(style::input)
}

/// Shorten to `max` characters by replacing the middle with an ellipsis.
/// Counted and cut in characters, so any text is safe — a hand-edited id
/// with something other than ASCII in it included.
fn truncate_middle(s: &str, max: usize) -> String {
    let len = s.chars().count();
    if len <= max {
        return s.into();
    }
    let keep = max.saturating_sub(1) / 2;
    let head: String = s.chars().take(keep).collect();
    let tail: String = s.chars().skip(len - keep).collect();
    format!("{head}…{tail}")
}

fn section_label(label: impl Into<String>) -> Element<'static, Message> {
    text(label.into())
        .size(11)
        .font(semibold())
        .style(style::dim_text)
        .into()
}

fn mono<'a>(fragment: impl text::IntoFragment<'a>) -> Element<'a, Message> {
    text(fragment).size(12).font(Font::MONOSPACE).into()
}

/// Small tinted pill badge (forward state, phase).
fn pill(label: impl Into<String>, color: Color) -> Element<'static, Message> {
    container(text(label.into()).size(11).font(semibold()).color(color))
        .padding([2, 8])
        .style(style::pill(color))
        .into()
}

/// Small filled status dot, vertically centered against the row text.
fn dot(color: Color, size: f32) -> Element<'static, Message> {
    container(space())
        .width(size)
        .height(size)
        .style(style::dot(color))
        .into()
}

fn semibold() -> Font {
    Font {
        weight: iced::font::Weight::Semibold,
        ..Font::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientSettings;

    #[test]
    fn destination_choices_keep_both_ends() {
        // The longest names, alike but for the last character, stay apart.
        let stem = "a".repeat(62);
        let (one, two) = (
            DestinationChoice::new(&format!("{stem}1")),
            DestinationChoice::new(&format!("{stem}2")),
        );
        assert!(one.label.chars().count() <= 36);
        assert_ne!(one.label, two.label);
        assert_eq!(DestinationChoice::new("nas").label, "nas");
    }

    #[test]
    fn middle_truncation() {
        assert_eq!(truncate_middle("short", 22), "short");
        let id = "feedfacefeedfacefeedfacefeedface";
        let shown = truncate_middle(id, 22);
        assert_eq!(shown, "feedfacefe…cefeedface");
        assert!(shown.chars().count() <= 22);
    }

    /// Cuts fall between characters, never inside one: text with multibyte
    /// characters at the cut — either side of it — is shortened, not a panic.
    #[test]
    fn middle_truncation_keeps_characters_whole() {
        // Two bytes each, so a cut at byte 3 would land inside the second.
        let id = "ééééééééé";
        assert_eq!(truncate_middle(id, 7), "ééé…ééé");
        assert_eq!(truncate_middle(id, 9), id, "nine characters fit in nine");
        // The character on each side of the cut is a wide one.
        assert_eq!(truncate_middle("ab日本語cdefg日本h", 7), "ab日…日本h");
        assert_eq!(truncate_middle("日本語", 2), "…");
        assert_eq!(truncate_middle("", 0), "");
    }

    #[test]
    fn full_tunnel_derivation() {
        let strings = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(
            !is_full_tunnel(&[], &[]),
            "no routes: only the loopback name is tunneled"
        );
        assert!(!is_full_tunnel(&strings(&["example.com"]), &[]));
        // Each catch-all covers its own kind of target only.
        assert!(
            !is_full_tunnel(&strings(&["example.com", "*"]), &[]),
            "hostnames alone"
        );
        assert!(
            !is_full_tunnel(&strings(&["example.com"]), &strings(&["0.0.0.0/0"])),
            "IPv4 alone"
        );
        assert!(
            !is_full_tunnel(&strings(&["*"]), &strings(&["0.0.0.0/0"])),
            "no IPv6"
        );
        assert!(is_full_tunnel(
            &strings(&["*"]),
            &strings(&["10.0.0.0/8", "0.0.0.0/0", "::/0"])
        ));
    }

    /// A forward's row shows the route in use; the saved one is only ever
    /// shown as what the save being applied brings, never as the running
    /// client's.
    #[test]
    fn a_forward_shows_the_running_route_and_the_pending_one() {
        let (a, b) = (Some(Some("a")), Some(Some("b")));
        // Not running: the saved destinations are what a start will use.
        assert_eq!(forward_route_labels(None, a), (a, None));
        assert_eq!(forward_route_labels(None, Some(None)), (Some(None), None));
        assert_eq!(
            forward_route_labels(None, None),
            (None, None),
            "no valid table: no badge"
        );
        // Running with the saved settings: one route, nothing pending.
        assert_eq!(forward_route_labels(a, a), (a, None));
        // Running on the settings from before a save: the running route, and
        // the change being applied.
        assert_eq!(
            forward_route_labels(a, b),
            (a, Some("applying: via b".to_string()))
        );
        assert_eq!(
            forward_route_labels(a, Some(None)),
            (a, Some("applying: no route".to_string()))
        );
        assert_eq!(
            forward_route_labels(Some(None), b),
            (Some(None), Some("applying: via b".to_string()))
        );
        // The saved destinations no longer make a table: only what runs.
        assert_eq!(forward_route_labels(a, None), (a, None));
    }

    #[test]
    fn a_forward_names_the_destination_that_carries_it() {
        let spec = |host, domains: &'static [String], cidrs: &'static [String]| {
            flextunnel_core::proxy::RouteSpec {
                name: host,
                routed_domains: domains,
                routed_cidrs: cidrs,
            }
        };
        let corp: &'static [String] = Box::leak(Box::new(["*.corp.example".to_string()]));
        let ten: &'static [String] = Box::leak(Box::new(["10.0.0.0/8".to_string()]));
        let table = RouteTable::new(&[spec("nas", corp, &[]), spec("lab", &[], ten)]).unwrap();
        let forward = |host: &str| PortForward {
            id: "f".into(),
            label: String::new(),
            local_port: 5432,
            remote_host: host.into(),
            remote_port: 5432,
            enabled: true,
        };
        for (host, via) in [
            ("nas.localhost.flextunnel.internal", "nas"),
            ("db.corp.example", "nas"),
            ("lab.localhost.flextunnel.internal", "lab"),
            ("10.1.2.3", "lab"),
        ] {
            assert_eq!(
                forward_route(Some(&table), &forward(host)),
                Some(Some(via)),
                "{host}"
            );
        }
        for unrouted in ["example.org", "192.168.1.1", "localhost", "nas"] {
            assert_eq!(
                forward_route(Some(&table), &forward(unrouted)),
                Some(None),
                "{unrouted}"
            );
        }
        // Routes that do not validate: no verdict, no badge.
        assert_eq!(
            forward_route(None, &forward("nas.localhost.flextunnel.internal")),
            None
        );
    }

    /// A destination that rests after a failed attempt (a refused key, once
    /// its retry delay has passed) is idle to the core, but not healthy.
    #[test]
    fn an_idle_destination_shows_its_failed_attempt() {
        let status = |state, last_error: Option<&str>| flextunnel_core::proxy::DestinationStatus {
            name: "nas".into(),
            server_node_id: String::new(),
            state,
            connected_since: None,
            open_streams: 0,
            waiting: 0,
            client_node_id: None,
            failed_attempts: 0,
            next_attempt_at: None,
            last_error: last_error.map(String::from),
            routed_domains: Vec::new(),
            routed_cidrs: Vec::new(),
            relay_urls: Vec::new(),
            server_routes: None,
            server_routes_error: None,
            server_coverage: Default::default(),
            server_routes_pending: false,
        };
        let word = |status: &flextunnel_core::proxy::DestinationStatus| {
            destination_state(&DestinationLive::Live(status))
        };
        assert_eq!(word(&status(DestinationState::Idle, None)), ("idle", GRAY));
        assert_eq!(
            word(&status(
                DestinationState::Idle,
                Some("Authentication failed")
            )),
            ("last attempt failed", AMBER)
        );
        assert_eq!(
            word(&status(
                DestinationState::Failed,
                Some("Authentication failed")
            )),
            ("refused", RED)
        );
        // A connection keeps no error; the word is the state's own.
        assert_eq!(
            word(&status(DestinationState::Connected, None)),
            ("connected", GREEN)
        );
        assert_eq!(
            destination_state(&DestinationLive::Stopped),
            ("client off", GRAY)
        );
        assert_eq!(
            destination_state(&DestinationLive::Applying),
            ("applying…", AMBER)
        );
        assert_eq!(
            destination_state(&DestinationLive::NotApplied("no key".into())),
            ("not applied", RED)
        );
    }

    #[test]
    fn the_route_cache_rebuilds_only_on_a_routing_change() {
        let destination = |host: &str, domains: &[&str]| Destination {
            id: host.into(),
            name: host.into(),
            server_node_id: format!("node-{host}"),
            server_fingerprint: crate::config::TEST_FINGERPRINT.into(),
            routed_domains: domains.iter().map(|d| d.to_string()).collect(),
            routed_cidrs: Vec::new(),
            auth_key_id: String::new(),
            relay_urls: Vec::new(),
            relay_auth_token: None,
            relay_quic_addr_discovery: true,
        };
        let mut client = ClientSettings {
            destinations: vec![destination("nas", &["*.corp.example"])],
            ..ClientSettings::default()
        };
        let mut cache = RoutedCache::default();
        refresh_routed_cache(&mut cache, &client.destinations);
        assert_eq!(cache.table.as_ref().unwrap().names().count(), 1);

        // Not a routing change: the table is kept as it is.
        client.destinations[0].auth_key_id = "k".into();
        client.socks_port = None;
        let before = cache.built_from.clone();
        refresh_routed_cache(&mut cache, &client.destinations);
        assert_eq!(cache.built_from, before);

        client.destinations.push(destination("lab", &[]));
        refresh_routed_cache(&mut cache, &client.destinations);
        assert_eq!(cache.table.as_ref().unwrap().names().count(), 2);

        // Two destinations claiming one rule: no table, so no badges.
        client.destinations[1].routed_domains = vec!["*.corp.example".into()];
        refresh_routed_cache(&mut cache, &client.destinations);
        assert!(cache.table.is_none());
    }
}
