//! flextunnel server: accepts authenticated iroh connections and, per SOCKS5
//! bi-stream, resolves DNS and connects to the target from its own network,
//! then pipes bytes. Runs entirely in userspace — no root, no TUN device.

use crate::auth::Admission;
use crate::blocklist::{self, BlockList};
use crate::error::{ProxyError, ProxyResult};
use crate::proxy::signaling::{self, ControlMsg, HelloResponse, StreamRequest, Target};
use crate::proxy::status_page::{self, ServerStatusTemplate};
use crate::proxy::{RoutedSet, dial, reserved};
use crate::transport::LIVENESS_WINDOW;
use flexaccess_iroh::flexaccess_keys::PublicKey;
use iroh::endpoint::{Connection, Incoming, RecvStream, SendStream};
use iroh::{Endpoint, EndpointId};
use rand::RngExt;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Notify, Semaphore};

/// Deadline for the auth handshake once a connection opens, up to this
/// server's verdict on the client: the client's `AuthInit`, its `Hello` after
/// this server's proof, and the look for its key among the clients this
/// server admits. Heartbeats only start after the handshake, so without this
/// a peer that never opens the handshake stream, or never answers the proof,
/// would hold the task until the QUIC idle timeout, or indefinitely if it
/// keeps the connection alive itself; and so would every peer, while an
/// expiring-clients store does not answer.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Cap on concurrent connection handlers. A flood of inbound connections would
/// otherwise spawn unbounded handler tasks; once this many are live the accept
/// loop waits for a slot (backpressure) instead of spawning more. Per-connection
/// SOCKS5 streams are separately bounded by the QUIC transport's bidi-stream
/// limit, so this single cap is enough to bound overall task growth.
const MAX_CONCURRENT_CONNECTIONS: usize = 1024;

/// QUIC close code used when the server tears a connection down for a
/// duplicate-id conflict (distinct from the auth-failure code `1`).
const CLOSE_DUPLICATE: u32 = 2;

/// QUIC close code used when the server ends a connection because its
/// client's authorization expired, or was removed, while it was connected.
const CLOSE_EXPIRED: u32 = 3;

/// QUIC close code used when the server ends a connection whose heartbeat it
/// lost: the control stream closed, or went quiet for the liveness window.
const CLOSE_HEARTBEAT_LOST: u32 = 5;

/// How long past a connected client's date the store may take over the last
/// look at it, the one that sees a renewal. A store that has not answered by
/// then is not waited on: the date it last gave stands.
const EXPIRY_ANSWER_WAIT: Duration = Duration::from_secs(1);

/// How often a connected client's expiry is read again before it is due, so
/// that a removal or an earlier date reaches a connection this soon.
const EXPIRY_RECHECK: Duration = Duration::from_secs(60);

/// What a client that proved its key is told when that key's authorization
/// has expired.
const REJECT_EXPIRED: &str = "client authorization expired";

/// How long a server that has blocked itself gives its answer to the client
/// that reported the duplicate, the write and its time to leave together,
/// before it stops without it.
const SELF_BLOCK_REPLY_DEADLINE: Duration = Duration::from_secs(2);

/// Monotonic per-connection sequence, assigned to each accepted connection so
/// the registry can key entries by connection instance (not just by node id or
/// nonce). This lets a benign same-process reconnect overlap keep two distinct
/// registry entries whose RAII guards clean up independently.
static NEXT_CONN_SEQ: AtomicU64 = AtomicU64::new(0);

/// One live connection tracked in the [`ProxyServer`] registry.
struct ConnEntry {
    /// The client process's instance nonce (from its `Hello`).
    nonce: u128,
    /// Last time a heartbeat refreshed this entry — its liveness.
    last_seen: Instant,
    /// Handle to the connection, so a confirmed duplicate can be torn down.
    connection: Connection,
    /// The public key ID (`mldsa87-id:...`) of the key the client
    /// authenticated with. Lets an embedding app show which of its authorized
    /// clients are connected.
    client_key: String,
}

/// `EndpointId → (conn_seq → entry)`. Two live entries under one node id with
/// *different* nonces are a confirmed duplicate client.
type Registry = HashMap<EndpointId, HashMap<u64, ConnEntry>>;

/// What [`ProxyServer::verify_client_auth`] made of a client's `Hello`.
enum ClientAuth {
    /// The client proved a key this server admits, until `until` where its
    /// authorization expires.
    Admitted {
        key: PublicKey,
        until: Option<SystemTime>,
    },
    /// The client proved a key whose authorization has expired.
    Expired,
    /// Anything else: a key this server does not know, or one not proven.
    Refused,
}

/// RAII cleanup for a registered connection: removes its registry entry on
/// *every* handler exit path (normal, error, panic-abort), so a dropped
/// connection never leaves a stale entry that would falsely look like a live
/// duplicate.
struct ConnGuard {
    registry: Arc<Mutex<Registry>>,
    remote_id: EndpointId,
    conn_seq: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = self.registry.lock()
            && let Some(per) = reg.get_mut(&self.remote_id)
        {
            per.remove(&self.conn_seq);
            if per.is_empty() {
                reg.remove(&self.remote_id);
            }
        }
    }
}

pub struct ProxyServer {
    /// This server's own iroh `EndpointId` (persistent identity), used for the
    /// duplicate-server self-block record.
    own_id: EndpointId,
    /// Random per-process nonce, sent in every `HelloResponse`. Stable for this
    /// process; a client sees it change (and reappear) only across distinct
    /// server instances that share this identity — how a duplicate server is
    /// detected client-side.
    server_instance_nonce: u128,
    /// This server's authentication key, which it proves to every client
    /// before the client says anything about itself.
    server_key: crate::auth::ServerKey,
    /// The clients this server admits: its authorized-clients file as loaded
    /// at startup, its expiring-clients store as it stands at each check, or
    /// in quick mode the one client whose public key ID was entered.
    authorized_clients: crate::auth::AuthorizedClients,
    /// Host aliases rewritten before connecting. Keys are lowercased and may be an
    /// exact host or a `*.suffix` wildcard; see [`resolve_alias`]/[`apply_alias`].
    host_aliases: HashMap<String, String>,
    /// Whether a client's `<name>.localhost.flextunnel.internal` reaches this
    /// machine's own loopback (`allow_implicit_loopback`): routed and aliased
    /// like any domain (see [`ProxyServer::new`]), and let past the reserved
    /// namespace's refusal.
    allow_implicit_loopback: bool,
    /// Destinations routed through the tunnel, enforced here as a whitelist: a
    /// request for a target not on the set is rejected (the client routes by
    /// its own lists; this is the server's say — see [`RoutedSet`]).
    routed_set: RoutedSet,
    /// Raw routed-set rules, shown verbatim on the status page.
    routed_domains: Vec<String>,
    routed_cidrs: Vec<String>,
    /// Live-connection registry for duplicate-client detection.
    registry: Arc<Mutex<Registry>>,
    /// Persistent duplicate-id blocklist (shared, synced to disk on mutation).
    blocklist: Arc<Mutex<BlockList>>,
    /// Tripped when the server must stop itself (duplicate-server self-block);
    /// wakes the accept loop in [`run`](Self::run).
    shutdown: Arc<Notify>,
    /// Notified once on the first successful client connection (quick-mode idle
    /// timer cancellation); `None` for a normal server.
    first_client: Option<Arc<Notify>>,
}

/// Inputs for [`ProxyServer::new`], grouped into a struct so the many
/// same-typed collections can't be swapped positionally.
pub(crate) struct ProxyServerParams {
    pub own_id: EndpointId,
    pub server_key: crate::auth::ServerKey,
    pub authorized_clients: crate::auth::AuthorizedClients,
    pub host_aliases: HashMap<String, String>,
    /// Whether the implicit loopback is routed (see [`ProxyServer::new`]).
    pub allow_implicit_loopback: bool,
    pub routed_set: RoutedSet,
    pub routed_domains: Vec<String>,
    pub routed_cidrs: Vec<String>,
    pub blocklist: BlockList,
    /// Fired once when the first client successfully connects. `server start
    /// --quick` uses it to cancel its "exit if idle" grace timer; `None` for a
    /// normal server.
    pub first_client: Option<Arc<Notify>>,
}

impl ProxyServer {
    pub(crate) fn new(params: ProxyServerParams) -> Arc<Self> {
        let ProxyServerParams {
            mut host_aliases,
            allow_implicit_loopback,
            mut routed_set,
            mut routed_domains,
            ..
        } = params;
        // The implicit loopback is a routed domain like any other, aliased to
        // this machine's localhost (dialed dual-stack), so the status page
        // lists both as they are.
        if allow_implicit_loopback {
            let route = reserved::IMPLICIT_LOOPBACK_ROUTE.to_string();
            routed_set = routed_set.with_implicit_loopback();
            routed_domains.insert(0, route.clone());
            host_aliases.insert(route, "localhost".to_string());
        }
        Arc::new(Self {
            own_id: params.own_id,
            server_instance_nonce: rand::rng().random(),
            server_key: params.server_key,
            authorized_clients: params.authorized_clients,
            host_aliases,
            allow_implicit_loopback,
            routed_set,
            routed_domains,
            routed_cidrs: params.routed_cidrs,
            registry: Arc::new(Mutex::new(Registry::new())),
            blocklist: Arc::new(Mutex::new(params.blocklist)),
            shutdown: Arc::new(Notify::new()),
            first_client: params.first_client,
        })
    }

    /// The configured host aliases as `(alias, target)` pairs, sorted for
    /// stable output. Shown on the status page.
    fn sorted_host_aliases(&self) -> Vec<(String, String)> {
        let mut host_aliases: Vec<(String, String)> = self
            .host_aliases
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        host_aliases.sort();
        host_aliases
    }

    /// The distinct public key IDs (`mldsa87-id:...`) of the clients
    /// connected right now, sorted. A passive read of the duplicate-detection
    /// registry, which holds exactly the authenticated live connections.
    pub fn connected_client_keys(&self) -> Vec<String> {
        let reg = self.registry.lock().expect("registry lock");
        let keys: std::collections::BTreeSet<&str> = reg
            .values()
            .flat_map(HashMap::values)
            .map(|e| e.client_key.as_str())
            .collect();
        keys.into_iter().map(str::to_owned).collect()
    }

    /// Snapshot the live routing config into the status-page template. Secrets
    /// are never included; the blocklist is exposed as counts only.
    fn build_status_template(&self) -> ServerStatusTemplate {
        let bl = self.blocklist.lock().expect("blocklist lock");
        ServerStatusTemplate {
            version: env!("CARGO_PKG_VERSION"),
            protocol: super::signaling::PROTOCOL_VERSION,
            node_id: self.own_id.to_string(),
            routed_domains: self.routed_domains.clone(),
            routed_cidrs: self.routed_cidrs.clone(),
            host_aliases: self.sorted_host_aliases(),
            blocklist_path: bl.path().display().to_string(),
            blocked_client_count: bl.blocked_client_count(),
            conflicted_server_count: bl.conflicted_server_count(),
        }
    }

    /// Accept connections until the endpoint closes or the server self-blocks.
    pub async fn run(self: Arc<Self>, endpoint: &Endpoint) -> ProxyResult<()> {
        let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        loop {
            // Acquire a slot before accepting so a flood of connections applies
            // backpressure here rather than spawning unbounded handlers.
            // `acquire_owned` only errors if the semaphore is closed, which never
            // happens (it lives for this loop).
            let permit = conn_limit
                .clone()
                .acquire_owned()
                .await
                .expect("connection semaphore is never closed");
            tokio::select! {
                incoming = endpoint.accept() => match incoming {
                    Some(incoming) => {
                        let server = self.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = server.handle_connection(incoming).await {
                                log::debug!("Connection ended: {e}");
                            }
                        });
                    }
                    None => {
                        log::info!("Endpoint closed, shutting down");
                        return Ok(());
                    }
                },
                _ = self.shutdown.notified() => {
                    log::error!(
                        "Stopping: this server id was detected as a duplicate. \
                         Its id has been recorded in the blocklist and future starts \
                         with it will be refused until the conflict is resolved."
                    );
                    // Report a failure exit, not a clean shutdown, so a
                    // supervisor/monitor can see this was a fault (duplicate id),
                    // not a graceful stop.
                    return Err(ProxyError::DuplicateServerId(
                        "server id detected as a duplicate; recorded in the blocklist and stopping"
                            .into(),
                    ));
                }
            }
        }
    }

    /// Record this server's own id as conflicted (duplicate server detected)
    /// and persist the blocklist. The caller trips the shutdown that makes
    /// [`run`](Self::run) exit, once the client that reported it has its
    /// answer.
    fn self_block(&self, reason: &str) {
        {
            let mut bl = self.blocklist.lock().expect("blocklist lock");
            if bl.add_conflicted_server(&self.own_id.to_string(), reason)
                && let Err(e) = persist_blocklist(&bl)
            {
                // The durable record is what makes the startup guard refuse a
                // restart; without it a restart of this id will NOT be
                // auto-refused, so spell out the manual action.
                log::error!(
                    "Detected a duplicate server id but could NOT persist the self-block record \
                     to {}: {e}. A restart of this server id will not be auto-refused — stop the \
                     duplicate server manually.",
                    bl.path().display()
                );
            }
        }
        log::error!("Duplicate server id detected: {reason}");
    }

    /// Record a confirmed duplicate client id and persist the blocklist.
    fn block_client(&self, id: &EndpointId, reason: &str) {
        let mut bl = self.blocklist.lock().expect("blocklist lock");
        if bl.add_blocked_client(&id.to_string(), reason)
            && let Err(e) = persist_blocklist(&bl)
        {
            // Runtime rejection already works from the in-memory block; the disk
            // write is an audit record (ephemeral client ids never recur), so a
            // failure here is non-fatal — just surface it.
            log::error!(
                "Blocked duplicate client {id} in memory but could not persist the audit record \
                 to {}: {e}",
                bl.path().display()
            );
        }
    }

    /// Whether a client node id is currently blocked (in-memory check).
    fn is_client_blocked(&self, id: &EndpointId) -> bool {
        self.blocklist
            .lock()
            .expect("blocklist lock")
            .is_client_blocked(&id.to_string())
    }

    /// Atomically register a live connection, or report a confirmed duplicate.
    ///
    /// Returns `Ok(())` after inserting the entry, or `Err(conns)` with the
    /// other live connections for this node id whose nonce differs — a confirmed
    /// duplicate client. The whole check-and-insert runs under one lock so two
    /// simultaneous first-connections can't both slip through.
    fn try_register(
        &self,
        remote_id: EndpointId,
        conn_seq: u64,
        nonce: u128,
        connection: Connection,
        client_key: String,
    ) -> Result<(), Vec<Connection>> {
        let mut reg = self.registry.lock().expect("registry lock");
        let now = Instant::now();
        let per = reg.entry(remote_id).or_default();
        let dups: Vec<Connection> = per
            .values()
            .filter(|e| e.nonce != nonce && now.duration_since(e.last_seen) < LIVENESS_WINDOW)
            .map(|e| e.connection.clone())
            .collect();
        if !dups.is_empty() {
            return Err(dups);
        }
        per.insert(
            conn_seq,
            ConnEntry {
                nonce,
                last_seen: now,
                connection,
                client_key,
            },
        );
        Ok(())
    }

    /// Verify a client's credential on `connection`: the presented public key
    /// must be one this server admits, and the signature must prove it on this
    /// very connection. Failures are logged (with the reason) but the wire
    /// rejection stays generic — except for a client that proved a key whose
    /// authorization expired, which is told so: its holder is the one who can
    /// ask for a renewal.
    async fn verify_client_auth(
        &self,
        hello: &signaling::Hello,
        connection: &Connection,
    ) -> ClientAuth {
        let remote_id = connection.remote_id();
        let public = match hello.public_key.parse::<PublicKey>() {
            Ok(public) => public,
            Err(e) => {
                log::warn!("Client {remote_id} sent an invalid public key: {e}");
                return ClientAuth::Refused;
            }
        };
        let admission = self.authorized_clients.admission(&public).await;
        if admission == Admission::Unknown {
            log::warn!(
                "Client {remote_id} presented a key this server does not authorize: {}",
                crate::auth::public_key_id(&public)
            );
            return ClientAuth::Refused;
        }
        if !crate::auth::verify_client_proof(&public, connection, &hello.signature) {
            log::warn!("Client {remote_id} sent an invalid auth signature");
            return ClientAuth::Refused;
        }
        match admission {
            Admission::Admitted { until } => ClientAuth::Admitted { key: public, until },
            Admission::Expired { at } => {
                let ago = SystemTime::now().duration_since(at).unwrap_or_default();
                log::warn!(
                    "Client {remote_id} presented a key whose authorization expired {} ago: {}",
                    super::client_status::human_duration(ago.as_secs()),
                    crate::auth::public_key_id(&public)
                );
                ClientAuth::Expired
            }
            Admission::Unknown => ClientAuth::Refused,
        }
    }

    /// Authenticate a connection, then serve its multiplexed SOCKS5 streams and
    /// its heartbeat control stream.
    async fn handle_connection(self: Arc<Self>, incoming: Incoming) -> ProxyResult<()> {
        let connection = incoming
            .await
            .map_err(|e| ProxyError::Signaling(format!("Failed to accept connection: {e}")))?;
        let remote_id = connection.remote_id();
        let conn_seq = NEXT_CONN_SEQ.fetch_add(1, Ordering::Relaxed);
        log::info!("New connection from {remote_id}");

        // Log the selected path (relay/direct) and any later switch, for the
        // lifetime of this connection. Guard is dropped when `handle_connection`
        // returns.
        let _path_watcher = crate::transport::paths::watch_connection_paths(&connection);

        // Control stream: the handshake. Kept open afterwards for heartbeats,
        // so the send/recv halves flow through to the heartbeat loop. Bounded
        // so a peer that opens the connection but never sends its part can't
        // hang us.
        //
        // The server proves itself first: the client's `AuthInit` says only
        // which protocol it speaks, and it sends its `Hello` — its key, its
        // proof and what it has to say about itself — only once this proof
        // matched the fingerprint it pinned.
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        let (mut send, recv, data) = tokio::time::timeout_at(deadline, async {
            let (mut send, mut recv) = connection.accept_bi().await.map_err(|e| {
                ProxyError::Signaling(format!("Failed to accept handshake stream: {e}"))
            })?;
            let init = signaling::read_message(&mut recv, signaling::MAX_HANDSHAKE_SIZE).await?;
            signaling::decode_auth_init(&init)?;

            let signature =
                crate::auth::sign_server_proof(&self.server_key, &connection).map_err(|e| {
                    ProxyError::Signaling(format!("Failed to prove the server key: {e:#}"))
                })?;
            let proof = signaling::ServerProof::new(self.server_key.public_str(), signature);
            signaling::write_message(&mut send, &signaling::encode_server_proof(&proof)?).await?;
            send.flush().await?;

            let data = signaling::read_message(&mut recv, signaling::MAX_HANDSHAKE_SIZE).await?;
            Ok::<(SendStream, RecvStream, Vec<u8>), ProxyError>((send, recv, data))
        })
        .await
        .map_err(|_| ProxyError::Signaling("timed out waiting for client handshake".into()))??;

        let hello = signaling::decode_hello(&data)?;

        // Authenticate first: only a validated, non-blocklisted peer may influence
        // server behavior — including the duplicate-server self-block below. The
        // ALPN is not a credential, so without the signature gate an
        // unauthenticated peer could trip self-block + shutdown.
        //
        // The look for the client's key is the one wait in this, on a store
        // that may be slow to answer, and any peer can start it. It has what
        // is left of the handshake's time, and ends with the connection, so
        // that the handler and its place among the server's connections are
        // given back either way.
        let auth = tokio::select! {
            auth = self.verify_client_auth(&hello, &connection) => auth,
            _ = tokio::time::sleep_until(deadline) => {
                log::warn!("Rejecting {remote_id}: the look for its key did not finish in time");
                connection.close(1u32.into(), b"handshake timed out");
                return Err(ProxyError::Signaling(
                    "timed out looking the client up".into(),
                ));
            }
            closed = connection.closed() => {
                return Err(ProxyError::ConnectionLost(format!(
                    "closed during the handshake: {closed}"
                )));
            }
        };
        let blocked = self.is_client_blocked(&remote_id);
        let (client_key, authorized_until) = match auth {
            ClientAuth::Admitted { key, until } if !blocked => (key, until),
            refused => {
                let reason = if blocked {
                    log::warn!("Rejecting {remote_id}: node id is blocklisted (duplicate id)");
                    "node id is blocklisted (duplicate id previously detected)"
                } else if matches!(refused, ClientAuth::Expired) {
                    log::warn!("Rejecting {remote_id}: {REJECT_EXPIRED}");
                    REJECT_EXPIRED
                } else {
                    log::warn!("Rejecting {remote_id}: public-key authentication failed");
                    "public-key authentication failed"
                };
                let resp = HelloResponse::rejected(self.server_instance_nonce, reason);
                signaling::write_message(&mut send, &signaling::encode_hello_response(&resp)?)
                    .await?;
                let _ = send.finish();
                // Give the client a brief moment to read the rejection response,
                // then close gracefully with the reason (an abrupt drop would
                // surface on the client as a generic "connection lost"). Bounded
                // so a non-reading client can never stall this path.
                tokio::time::sleep(Duration::from_millis(200)).await;
                connection.close(1u32.into(), b"authentication rejected");
                return Err(ProxyError::AuthenticationFailed(format!(
                    "client {remote_id} rejected: {reason}"
                )));
            }
        };

        // Duplicate-server advisory (only reachable once authenticated): a trusted
        // client observed a pattern indicating another server shares this
        // identity. It is an observation, not a command — the server decides, and
        // self-blocks. Honors "at least one active client with the updated protocol".
        if hello.duplicate_server_observed {
            let reason = format!("client {remote_id} reported a duplicate-server pattern");
            self.self_block(&reason);
            let resp = HelloResponse::rejected(
                self.server_instance_nonce,
                "server is stopping: duplicate server id detected",
            );
            let reply = signaling::encode_hello_response(&resp);
            if let Ok(reply) = &reply {
                // Under a deadline: the write waits for flow-control credit
                // from the client, and a server that has blocked itself must
                // not go on accepting connections for want of it.
                let _ = tokio::time::timeout(SELF_BLOCK_REPLY_DEADLINE, async {
                    let _ = signaling::write_message(&mut send, reply).await;
                    let _ = send.finish();
                    tokio::time::sleep(Duration::from_millis(200)).await;
                })
                .await;
            }
            connection.close(CLOSE_DUPLICATE.into(), b"duplicate server id");
            // Stop only now, and whatever became of the reply. `run`
            // returning has the endpoint closed, and with it this connection:
            // tripped before the reply was written, that close could overtake
            // the reply and the client would see a closed connection in place
            // of the reason.
            self.shutdown.notify_one();
            reply?;
            return Ok(());
        }

        // Duplicate-client detection: register this connection, or find a
        // concurrently-live connection for the same node id with a *different*
        // instance nonce — a confirmed duplicate (a benign same-process reconnect
        // reuses the same nonce and is not flagged).
        let _guard = match self.try_register(
            remote_id,
            conn_seq,
            hello.client_instance_nonce,
            connection.clone(),
            crate::auth::public_key_id(&client_key),
        ) {
            Ok(()) => ConnGuard {
                registry: self.registry.clone(),
                remote_id,
                conn_seq,
            },
            Err(dups) => {
                log::warn!(
                    "Duplicate client id {remote_id} ({} other live connection(s)); blocklisting",
                    dups.len()
                );
                self.block_client(
                    &remote_id,
                    "duplicate client id (concurrent live connections)",
                );
                // Tear down the other live connections sharing this id, then
                // reject and close this one.
                for c in dups {
                    c.close(CLOSE_DUPLICATE.into(), b"duplicate client id");
                }
                let resp = HelloResponse::rejected(
                    self.server_instance_nonce,
                    "duplicate client id detected",
                );
                let _ =
                    signaling::write_message(&mut send, &signaling::encode_hello_response(&resp)?)
                        .await;
                let _ = send.finish();
                tokio::time::sleep(Duration::from_millis(200)).await;
                connection.close(CLOSE_DUPLICATE.into(), b"duplicate client id");
                return Err(ProxyError::AuthenticationFailed(format!(
                    "duplicate client id {remote_id}"
                )));
            }
        };

        // Accept, with our server nonce. The control stream is NOT finished —
        // it stays open for heartbeats.
        let resp = HelloResponse::accepted(self.server_instance_nonce);
        signaling::write_message(&mut send, &signaling::encode_hello_response(&resp)?).await?;
        send.flush().await?;
        log::info!("Client {remote_id} authenticated");

        // Cancel the quick-mode idle-exit timer on the first client to connect
        // (harmless no-op for a normal server; `notify_one` is idempotent).
        if let Some(notify) = &self.first_client {
            notify.notify_one();
        }

        // Serve SOCKS5 streams and the heartbeat concurrently until either ends
        // (connection closed, or heartbeat liveness lost) or the client's
        // authorization does. `_guard` cleans the registry on return via Drop.
        let socks = self.serve_socks(&connection, remote_id);
        let heartbeat =
            server_heartbeat_loop(send, recv, self.registry.clone(), remote_id, conn_seq);
        let expiry = self.authorized_clients.until_expired(
            &client_key,
            authorized_until,
            EXPIRY_RECHECK,
            EXPIRY_ANSWER_WAIT,
        );
        tokio::select! {
            r = socks => r,
            r = heartbeat => {
                // Without its heartbeat a connection is over, and is closed
                // as one. Its tunnel streams are tasks of their own that hold
                // it open: left alone they would go on relaying, off the
                // registry and with nothing watching the client's date.
                connection.close(CLOSE_HEARTBEAT_LOST.into(), b"heartbeat lost");
                r
            }
            ended = expiry => {
                log::info!(
                    "Closing the connection from {remote_id}: {}",
                    match ended {
                        Admission::Expired { .. } => "its client's authorization expired",
                        _ => "its client is no longer authorized",
                    }
                );
                connection.close(CLOSE_EXPIRED.into(), b"authorization expired");
                Ok(())
            }
        }
    }

    /// Accept and dispatch SOCKS5 bi-streams until the connection closes.
    async fn serve_socks(
        self: &Arc<Self>,
        connection: &Connection,
        remote_id: EndpointId,
    ) -> ProxyResult<()> {
        loop {
            match connection.accept_bi().await {
                Ok((send, recv)) => {
                    let server = Arc::clone(self);
                    tokio::spawn(async move {
                        if let Err(e) = handle_socks_stream(send, recv, &server).await {
                            log::debug!("SOCKS5 stream ended: {e}");
                        }
                    });
                }
                Err(e) => {
                    log::info!("Connection from {remote_id} closed: {e}");
                    return Ok(());
                }
            }
        }
    }
}

/// Server-side heartbeat loop over the retained control stream: reply
/// `HeartbeatAck` to each `Heartbeat` and refresh the liveness of the
/// connection's entry (`remote_id`, `conn_seq`) in the duplicate-detection
/// registry. A heartbeat gap beyond [`LIVENESS_WINDOW`] (or a stream error)
/// ends the loop, which tears the connection handler down.
async fn server_heartbeat_loop(
    mut send: SendStream,
    mut recv: RecvStream,
    registry: Arc<Mutex<Registry>>,
    remote_id: EndpointId,
    conn_seq: u64,
) -> ProxyResult<()> {
    loop {
        let data = match tokio::time::timeout(
            LIVENESS_WINDOW,
            signaling::read_message(&mut recv, signaling::MAX_CONTROL_MSG_SIZE),
        )
        .await
        {
            Ok(Ok(data)) => data,
            Ok(Err(e)) => {
                return Err(ProxyError::ConnectionLost(format!(
                    "control stream closed: {e}"
                )));
            }
            Err(_) => {
                return Err(ProxyError::ConnectionLost(
                    "heartbeat liveness window elapsed".into(),
                ));
            }
        };
        match signaling::decode_control(&data)? {
            ControlMsg::Heartbeat { seq } => {
                if let Ok(mut reg) = registry.lock()
                    && let Some(entry) = reg.get_mut(&remote_id).and_then(|p| p.get_mut(&conn_seq))
                {
                    entry.last_seen = Instant::now();
                }
                let ack = ControlMsg::HeartbeatAck { seq };
                signaling::write_message(&mut send, &signaling::encode_control(&ack)?).await?;
                send.flush().await?;
            }
            // A client only ever sends heartbeats; the server is the sole sender
            // of acks. Receiving one means a broken/mismatched peer — reject it as
            // a protocol error so it can't hold the connection open (resetting the
            // read timeout) without refreshing registry liveness.
            other @ ControlMsg::HeartbeatAck { .. } => {
                return Err(ProxyError::ConnectionLost(format!(
                    "unexpected control message from client: {other:?}"
                )));
            }
        }
    }
}

/// Serialize + atomically persist the blocklist, returning any failure so the
/// caller can react with the right consequence (in-memory state is already
/// updated regardless). Call this **while holding the blocklist lock** so writes
/// are serialized within the process (no reordering or lost updates between
/// concurrent detections); `write_atomic` additionally uses a unique temp file
/// so it is safe against a second process writing the same path.
fn persist_blocklist(bl: &BlockList) -> io::Result<()> {
    let json = bl.to_json()?;
    blocklist::write_atomic(bl.path(), &json)
}

/// Rewrite a requested target through the server's host-alias map.
///
/// Only domain targets are aliased (literal IPs are already concrete). A domain
/// whose lowercased name matches an alias key is replaced by the alias value
/// (an IP or another hostname on the server's network), keeping the requested
/// port; the value is then resolved + connected like any other domain.
fn apply_alias(target: Target, aliases: &HashMap<String, String>) -> Target {
    if let Target::Domain(host, port) = &target
        && let Some(mapped) = resolve_alias(aliases, host)
    {
        log::debug!("Aliasing host {host} -> {mapped}");
        return Target::Domain(mapped.to_string(), *port);
    }
    target
}

/// Resolve a requested `host` against the `[host_aliases]` map, whose keys are
/// exact lowercased hostnames or `*.suffix` wildcards (subdomains only — the
/// bare apex is excluded, matching the routed-set `*.` semantics). An exact key
/// always wins over any wildcard; among competing wildcards the most specific
/// (longest suffix) wins. Returns the matched value (a rewrite target). Keys
/// are validated at config resolution, so a bare `*` and malformed patterns
/// never reach here.
fn resolve_alias<'a>(map: &'a HashMap<String, String>, host: &str) -> Option<&'a str> {
    // The same name the routed set just matched: without the DNS root dot.
    let host = crate::proxy::routed_set::routing_key(host).to_ascii_lowercase();
    if let Some(value) = map.get(&host) {
        return Some(value.as_str());
    }
    // No exact hit: fall back to the most specific `*.suffix` wildcard. A key
    // `*.web.internal` matches `foo.web.internal` (and deeper) but not the apex
    // `web.internal`, and not a sibling like `evil-web.internal`.
    map.iter()
        .filter_map(|(key, value)| {
            let suffix = key.strip_prefix("*.")?;
            host.ends_with(&format!(".{suffix}"))
                .then_some((suffix.len(), value.as_str()))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, value)| value)
}

/// Handle one stream from a client: read the request, then serve it — the
/// server's own loopback or status page, or, for everything else, resolve +
/// connect from the server's own network and pipe bytes.
async fn handle_socks_stream(
    send: SendStream,
    mut recv: RecvStream,
    server: &Arc<ProxyServer>,
) -> io::Result<()> {
    let requested = match signaling::read_request(&mut recv).await? {
        // An address in domain form is that address, as the routed set reads
        // it: from here on it is an IP, past the aliases and the resolver.
        StreamRequest::Connect(target) => target.into_numeric(),
        StreamRequest::Status => return serve_status(send, recv, server).await,
    };

    // The reserved `flextunnel.internal` namespace belongs to the client, which
    // answers it locally and never sends it — but for a destination's loopback
    // name, while this server serves its implicit loopback. Refuse the rest
    // here before the routed set, so no `routed_domains = ["*"]` can capture
    // it and hand a name flextunnel owns to the server's resolver.
    if let Target::Domain(host, _) = &requested
        && reserved::is_reserved_host(host)
        && !(server.allow_implicit_loopback && reserved::loopback_name(host).is_some())
    {
        log::warn!("Tunnel request for reserved name {host} rejected");
        return reject_not_allowed(send).await;
    }

    // Enforce the routed set as a whitelist on the requested target (before
    // aliasing). The client routes by its own configured lists, which
    // this server never sees, so a request for anything off-list means the two
    // sides disagree (or an untrusted client). Reject with the SOCKS5 "not
    // allowed by ruleset" code.
    if !server.routed_set.allows(&requested) {
        log::warn!("Tunnel request rejected by routed-set whitelist");
        log::debug!("Rejected {requested:?}: not in routed-set whitelist");
        return reject_not_allowed(send).await;
    }

    let target = apply_alias(requested, &server.host_aliases);
    log::debug!("Stream target: {target:?}");
    dial::connect_and_pipe(send, recv, &target).await
}

/// Answer a stream with "connection not allowed by ruleset".
async fn reject_not_allowed(mut send: SendStream) -> io::Result<()> {
    signaling::write_reply(&mut send, signaling::REP_NOT_ALLOWED).await?;
    send.flush().await
}

/// Serve the status page: the success reply byte, then an HTTP response to the
/// HTTP request the client wrote after its [`StreamRequest::Status`] header
/// (its path and `Accept` pick HTML, text or JSON).
async fn serve_status(
    mut send: SendStream,
    mut recv: RecvStream,
    server: &Arc<ProxyServer>,
) -> io::Result<()> {
    log::debug!("Serving the server status page");
    status_page::write_tunnel_success(&mut send).await?;
    let head = status_page::read_request_head(&mut recv).await;
    let (status_line, content_type, body) = match status_page::parse_status_request(&head) {
        Some(request) => {
            let format = status_page::status_format_for(&request.path, request.accept);
            status_page::render_status(&server.build_status_template(), format)
        }
        None => (
            "400 Bad Request",
            status_page::CONTENT_TYPE_TEXT,
            "not an HTTP request\n".to_string(),
        ),
    };
    status_page::write_http_payload(&mut send, status_line, content_type, &body).await?;
    let _ = send.finish();

    // Drain the peer's request instead of dropping `recv` immediately: an
    // abrupt drop sends STOP_SENDING, which can truncate the response as the
    // client relays it. We sent `Connection: close`, so the peer closes after
    // reading the response, giving us EOF. Bounded by both a byte cap and one
    // deadline for the whole drain, so a peer that never closes — sending
    // nothing, or a byte now and then — can't pin the task.
    let deadline = tokio::time::Instant::now() + status_page::REQUEST_READ_TIMEOUT;
    let mut buf = [0u8; 4096];
    let mut drained = 0usize;
    while drained < status_page::REQUEST_HEAD_LIMIT {
        match tokio::time::timeout_at(deadline, recv.read(&mut buf)).await {
            Ok(Ok(Some(n))) => drained += n,
            // EOF, read error, or the deadline: stop draining.
            Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aliases() -> HashMap<String, String> {
        // Keys are lowercased at config-resolution time (see `resolve_server`).
        HashMap::from([
            ("server.internal".to_string(), "127.0.0.1".to_string()),
            ("node2.internal".to_string(), "192.168.1.50".to_string()),
        ])
    }

    #[test]
    fn alias_rewrites_host_keeps_port() {
        let got = apply_alias(Target::Domain("server.internal".into(), 8000), &aliases());
        assert_eq!(got, Target::Domain("127.0.0.1".into(), 8000));
    }

    #[test]
    fn alias_to_internal_host() {
        let got = apply_alias(Target::Domain("node2.internal".into(), 22), &aliases());
        assert_eq!(got, Target::Domain("192.168.1.50".into(), 22));
    }

    #[test]
    fn alias_match_is_case_insensitive() {
        let got = apply_alias(Target::Domain("Server.Internal".into(), 80), &aliases());
        assert_eq!(got, Target::Domain("127.0.0.1".into(), 80));
    }

    #[test]
    fn alias_match_ignores_the_root_dot() {
        let got = apply_alias(Target::Domain("server.internal.".into(), 80), &aliases());
        assert_eq!(got, Target::Domain("127.0.0.1".into(), 80));
    }

    #[test]
    fn non_alias_domain_passes_through() {
        let got = apply_alias(Target::Domain("example.com".into(), 443), &aliases());
        assert_eq!(got, Target::Domain("example.com".into(), 443));
    }

    #[test]
    fn ip_target_is_never_aliased() {
        let t = Target::Ip("127.0.0.1:8000".parse().unwrap());
        assert_eq!(apply_alias(t.clone(), &aliases()), t);
    }

    fn wildcard_aliases() -> HashMap<String, String> {
        HashMap::from([
            ("*.web.internal".to_string(), "10.0.0.1".to_string()),
            // A more specific wildcard nested under the broader one.
            ("*.api.web.internal".to_string(), "10.0.0.2".to_string()),
            // An exact host that shadows the `*.web.internal` wildcard for one name.
            ("special.web.internal".to_string(), "10.0.0.9".to_string()),
        ])
    }

    #[test]
    fn wildcard_matches_subdomain() {
        assert_eq!(
            resolve_alias(&wildcard_aliases(), "foo.web.internal"),
            Some("10.0.0.1")
        );
        // Deeper subdomains match the broad wildcard too (when no closer one wins).
        assert_eq!(
            resolve_alias(&wildcard_aliases(), "a.b.web.internal"),
            Some("10.0.0.1")
        );
    }

    #[test]
    fn wildcard_does_not_match_apex_or_sibling() {
        // `*.web.internal` excludes the bare apex...
        assert_eq!(resolve_alias(&wildcard_aliases(), "web.internal"), None);
        // ...and a sibling that only shares a label suffix, not a dot boundary.
        assert_eq!(
            resolve_alias(&wildcard_aliases(), "evil-web.internal"),
            None
        );
    }

    #[test]
    fn exact_key_beats_wildcard() {
        // `special.web.internal` has an exact entry; it must win over `*.web.internal`.
        assert_eq!(
            resolve_alias(&wildcard_aliases(), "special.web.internal"),
            Some("10.0.0.9")
        );
    }

    #[test]
    fn most_specific_wildcard_wins() {
        // `x.api.web.internal` matches both `*.web.internal` and `*.api.web.internal`;
        // the longer (more specific) suffix wins regardless of map iteration order.
        assert_eq!(
            resolve_alias(&wildcard_aliases(), "x.api.web.internal"),
            Some("10.0.0.2")
        );
    }

    #[test]
    fn wildcard_match_is_case_insensitive() {
        assert_eq!(
            resolve_alias(&wildcard_aliases(), "Foo.Web.Internal"),
            Some("10.0.0.1")
        );
    }

    #[test]
    fn wildcard_alias_rewrites_through_apply_alias() {
        let got = apply_alias(
            Target::Domain("db.web.internal".into(), 5432),
            &wildcard_aliases(),
        );
        assert_eq!(got, Target::Domain("10.0.0.1".into(), 5432));
    }
}
