//! `flextunnel client status`: a one-shot report on a running client, read over
//! its control socket (see `ipc.rs`). It holds what `client control` shows: the
//! client's listeners, its destinations with their state, and its port
//! forwards. For each connected destination it adds the connection's paths
//! (direct or relay, and which one is in use) and the health of its custom
//! relays. `--json` prints it as one JSON document for scripts. Asking never
//! makes a destination connect.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::instance;
use crate::ipc::{DestState, IpcClient, Request, Response, StatusSnapshot, WireConnSnapshot};
use crate::tui;

/// Most conn-path requests in flight at once, each on its own socket.
const MAX_CONN_PATH_ASKS: usize = 8;

/// A running client's status and the connections of its connected
/// destinations, keyed by destination name.
pub struct Report {
    pub snapshot: StatusSnapshot,
    pub connections: BTreeMap<String, WireConnSnapshot>,
}

/// The `--json` document of a running client: `"state": "running"`, the
/// status snapshot's fields, and `connections` (only connected destinations
/// have an entry; see [`fetch`]).
#[derive(Serialize)]
struct JsonReport<'a> {
    state: &'static str,
    #[serde(flatten)]
    snapshot: &'a StatusSnapshot,
    connections: &'a BTreeMap<String, WireConnSnapshot>,
}

/// The `--json` document when nothing listens on the client's control socket.
#[derive(Serialize)]
struct JsonNotRunning<'a> {
    state: &'static str,
    name: &'a str,
}

pub fn run(config_path: Option<PathBuf>, name: Option<String>, json: bool) -> Result<()> {
    let located = instance::locate(config_path, name)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let report = rt.block_on(async {
        match IpcClient::connect(&located.name).await? {
            Some(client) => fetch(&located.name, client).await.map(Some),
            None => Ok(None),
        }
    })?;

    match (report, json) {
        (Some(report), true) => print_json(&JsonReport {
            state: "running",
            snapshot: &report.snapshot,
            connections: &report.connections,
        }),
        (Some(report), false) => {
            print!("{}", tui::plain_report(&report));
            Ok(())
        }
        (None, true) => print_json(&JsonNotRunning {
            state: "not_running",
            name: &located.name,
        }),
        (None, false) => {
            println!("{}", located.not_running());
            Ok(())
        }
    }
}

/// The status snapshot, then the connection of each destination it shows
/// connected. Each of those is asked for on its own connection, up to
/// [`MAX_CONN_PATH_ASKS`] at once: the session answers each after probing that
/// destination's custom relays, which can take a few seconds, so the wait is
/// one probe per batch rather than one per destination, with no more sockets
/// open than the batch.
///
/// A destination that disconnected between the two answers has no paths left;
/// it gets no `connections` entry, rather than one saying it is not connected
/// next to a state that says it is.
async fn fetch(name: &str, mut client: IpcClient) -> Result<Report> {
    let snapshot = match client.request(&Request::Status).await? {
        Response::Status(snapshot) => *snapshot,
        Response::Error { message } => bail!("{message}"),
        other => bail!("unexpected response to a status request: {other:?}"),
    };
    let permits = Arc::new(Semaphore::new(MAX_CONN_PATH_ASKS));
    let mut asks = JoinSet::new();
    for d in &snapshot.destinations {
        if d.state != DestState::Connected {
            continue;
        }
        let (instance, destination) = (name.to_string(), d.name.clone());
        let permits = Arc::clone(&permits);
        asks.spawn(async move {
            let _permit = permits.acquire_owned().await?;
            let Some(mut client) = IpcClient::connect(&instance).await? else {
                bail!("The client stopped while its status was read");
            };
            let request = Request::ConnPath {
                name: destination.clone(),
            };
            match client.request(&request).await? {
                Response::ConnPath(connection) => Ok((destination, connection)),
                Response::Error { message } => bail!("{destination}: {message}"),
                other => bail!("unexpected response to a conn-path request: {other:?}"),
            }
        });
    }
    let mut connections = BTreeMap::new();
    while let Some(answer) = asks.join_next().await {
        let (destination, connection) = answer.context("A conn-path request failed")??;
        if !connection.paths.is_empty() {
            connections.insert(destination, connection);
        }
    }
    Ok(Report {
        snapshot,
        connections,
    })
}

fn print_json(value: &impl Serialize) -> Result<()> {
    let text = serde_json::to_string_pretty(value).context("Failed to serialize the status")?;
    println!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{DestinationRow, WireConnPath};

    #[test]
    fn json_report_nests_connections_by_destination() {
        let snapshot = StatusSnapshot {
            name: "work".into(),
            socks_addr: Some("127.0.0.1:1080".parse().unwrap()),
            http_addr: None,
            status_page_host: "flextunnel.internal".into(),
            idle_timeout_secs: None,
            destinations: vec![DestinationRow {
                name: "m1".into(),
                server_node_id: "serverid".into(),
                state: DestState::Connected,
                connected_secs: Some(5),
                open_streams: 1,
                waiting: 0,
                client_node_id: Some("clientid".into()),
                failed_attempts: 0,
                next_attempt_secs: None,
                last_error: None,
                routed_domains: Vec::new(),
                routed_cidrs: Vec::new(),
                relay_urls: Vec::new(),
            }],
            forwards: Vec::new(),
        };
        let connections = BTreeMap::from([(
            "m1".to_string(),
            WireConnSnapshot {
                paths: vec![WireConnPath {
                    kind: "direct".into(),
                    display: "Direct 192.0.2.1:5000".into(),
                    selected: true,
                }],
                custom_relays: Vec::new(),
            },
        )]);
        let value = serde_json::to_value(JsonReport {
            state: "running",
            snapshot: &snapshot,
            connections: &connections,
        })
        .unwrap();
        assert_eq!(value["state"], "running");
        assert_eq!(value["name"], "work");
        assert_eq!(value["socks_addr"], "127.0.0.1:1080");
        assert_eq!(value["destinations"][0]["state"], "connected");
        let path = &value["connections"]["m1"]["paths"][0];
        assert_eq!(path["kind"], "direct");
        assert_eq!(path["selected"], true);

        let value = serde_json::to_value(JsonNotRunning {
            state: "not_running",
            name: "work",
        })
        .unwrap();
        assert_eq!(
            value,
            serde_json::json!({"state": "not_running", "name": "work"})
        );
    }
}
