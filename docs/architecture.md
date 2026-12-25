# Architecture

flextunnel carries TCP connections over iroh QUIC streams. A client names its
servers as *destinations* and routes each request by its own table: a
target a destination routes goes through that destination's server, and
anything else connects from the client. Port forwards and `client nc` always go
through a destination. Tunneled hostnames are resolved from the server's
network. Neither role needs a TUN device or admin/root.

The connection to a server is made on demand — on the first request for its
destination — and closed when it has gone unused.

## High-level flow

```
local app ──SOCKS5/HTTP──► flextunnel client                    flextunnel server
                      (optional SOCKS5/HTTP listeners)           (no root, no TUN)
                          │  route table: target → destination       │
                          │                                          │
                          │   per destination, opened on first use:  │
                          │   one iroh QUIC Connection               │
                          │   (fixed ALPN + TLS 1.3, ML-KEM-1024)    │
                          │                                          │
                          ├── control bi-stream ───────────────────►│  prove server key,
                          │      AuthInit / ServerProof /            │  verify client key
                          │      Hello / HelloResponse, heartbeats   │
                          │                                          │
   per routed request ────┼── data bi-stream #1 ───────────────────►│  resolve DNS, TcpStream::connect
                          │      [request hdr][reply][raw bytes]     │      ───► target host:port
                          ├── data bi-stream #2 ───────────────────►│           (server's network)
                          └── data bi-stream #N ───────────────────►│
                          └── unrouted targets: direct connect from client
```

All streams to one server multiplex over a **single** QUIC `Connection`; a
client holds one such connection per destination in use, each on its own
endpoint. The control stream authenticates once; each subsequent data bi-stream
carries one proxied TCP connection or accepted port-forward connection. Direct
connections never touch a server.

## Module map

Core paths below are relative to `crates/flextunnel-core/src/`.

| Module | Responsibility |
| --- | --- |
| `app.rs`, `config.rs` | Runtime options, TOML parsing, CLI/file/default merging and validation |
| `server.rs` | Shared CLI/desktop server preparation, per-identity lock, endpoint binding and serving |
| `auth.rs`, `secret.rs` | Flextunnel auth context, the two session proofs, which clients a server admits (for good, or each until a date through the `ExpiringClients` hook) and identity-key commands; key parsing and the proof primitives come from `flexaccess-iroh` (which re-exports `flexaccess-keys`) |
| `blocklist.rs`, `error.rs` | Persisted duplicate-id records and recoverable/permanent errors |
| `transport/mod.rs` | Flextunnel ALPN, QUIC tuning and heartbeat timing |
| `transport/endpoint.rs` | Server endpoint setup and rebuildable `ClientEndpoint`, using the shared endpoint builder; the direct paths kept off (`DirectPaths`) |
| `transport/paths.rs` | Direct/relay path snapshots and on-demand relay health checks |
| `proxy/signaling.rs` | Handshakes, control frames, stream-request codec and reply codes |
| `proxy/client.rs` | Local proxy listeners, request routing, the `TunnelDialer` for forwards and `nc`, heartbeats |
| `proxy/route_table.rs` | The client's routing table: target → destination, with load-time validation |
| `proxy/destination.rs` | One destination: its endpoint, lazy connection, idle close and retry policy |
| `proxy/client_status.rs` | The client's `flextunnel.internal` status endpoint and its per-server proxy |
| `proxy/socks5.rs`, `proxy/http.rs` | Local proxy protocol parsing and replies |
| `proxy/routed_set.rs` | Domain/CIDR matching on client and server |
| `proxy/server.rs`, `proxy/dial.rs` | Connection handling, routed-set checks and outbound TCP connections |
| `proxy/splice.rs` | The splice of a tunnel stream with a local stream, for forwards and the server's targets |
| `proxy/server_routes.rs` | One-shot read of a server's routed set, for setting up a destination |
| `proxy/reserved.rs`, `proxy/status_page.rs` | The reserved `flextunnel.internal` namespace; the server status page and shared HTTP plumbing |
| `forwards.rs`, `proxy/forward.rs` | Forward definitions and loopback forward listeners |

`crates/flextunnel-cli/src/` holds command dispatch, client supervision, IPC,
the read-only terminal panel, and the expiring-clients database, the server's
control channel over it and the `server clients` commands that use that channel
(`clients_db.rs`, `server_control.rs`, `server_clients.rs`). `flextunnel-desktop` embeds core directly;
`flextunnel-ffi` exposes it to the iOS app.

## Connection lifecycle

### 1. ALPN and TLS
Clients connect with the fixed constant `flextunnel/1` (`transport::ALPN`),
quick-mode clients included. The ALPN is a protocol-negotiation label sent
**unencrypted** in the TLS/QUIC handshake, not a secret: it carries no
credential. Access control is the auth handshake below.

Every endpoint is built with the shared crate's TLS provider
(`flexaccess_iroh::crypto::crypto_provider`, on aws-lc-rs): TLS 1.3 with an
ML-KEM-1024 key exchange, which a server requires of every connection it
accepts. What each algorithm protects, and what stays classical (iroh's
Ed25519 endpoint ids, which route and authenticate nothing here), is in the
shared [cryptography inventory](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md).

### 2. Auth handshake (control stream)
The protocol version is `PROTOCOL_VERSION = N`. It is the only compatibility
check between peers — release numbers are never compared, so any two releases
on the same protocol version interoperate, and a peer on another one is turned
away before authentication. The number is written once, and the user-facing
version string is built from it (`VERSION_WITH_PROTOCOL`, `X.Y.Z (protocol N)`),
which `flextunnel --version`, the startup log and the desktop app show.
The C FFI exposes it as `flextunnel_protocol_version()` and JNI as
`FlextunnelNative.protocolVersion()`, for the mobile apps to show next to the
core version.

Authentication is mutual and runs on the first bi-stream, which the client
opens. Each side holds an ML-DSA-87 key in the
[flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys) format, and
the server proves its own first:

1. the client sends `AuthInit { version }`, which says nothing about it;
2. the server replies `ServerProof { version, public_key, signature }`;
3. the client checks that `public_key` has the fingerprint its destination
   pins (`server_fingerprint`) and that `signature` verifies, and otherwise
   closes the connection (code 4) having sent nothing further;
4. the client sends
   `Hello { version, public_key, signature, client_instance_nonce, duplicate_server_observed }`;
5. the server checks that `signature` verifies under `public_key` and that the
   key is one it admits — its public key ID is in the authorized-clients file,
   or has a date still ahead in the expiring-clients database (see
   [Clients that expire](#clients-that-expire)), or in quick mode is the one
   that was entered — and replies
   `HelloResponse { version, accepted, reject_reason, server_instance_nonce }`.

All four are length-prefixed JSON via `signaling::write_message` /
`read_message` (4-byte big-endian length + payload, capped at
`MAX_HANDSHAKE_SIZE` = 64 KiB; a key and its signature come to about 9.7 KB).
Each signature is over keying material exported from this connection's TLS
session, under a label of its own for each direction and flextunnel's context
(`auth::AUTH_CONTEXT`), and is accepted only on an ML-KEM-1024 session: a
proof captured on one connection verifies on no other, in neither role, and a
relaying impostor between the two has a different session with each. The
primitives are the shared crate's (`flexaccess_iroh::auth`); the
[cryptography inventory](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md)
has the details. Everything after the handshake (duplicate detection,
heartbeats, data streams) is the same in quick mode, whose two keys are made
for the session and never stored. The response carries no routing: each side
configures its own (see [Routing](#routing-client)). On rejection the server
closes the connection gracefully (with a short drain) carrying the reason.

#### Clients that expire

A CLI server is in one of two modes, chosen by which of two settings it has;
`config::resolve_server` refuses both together, wherever each was set, so
that a client is never admitted for good by a file left behind in an expiring
setup:

- `authorized_clients_file`: the clients of the file, loaded at startup and
  admitted until the file changes and the server restarts.
- `expiring_clients_db` (beta: the commands, the control channel and the
  database's schema may still change between releases, and the help, the
  startup log, `server.toml.example` and the user guide say so): every client
  is admitted until its own date. The dates live in a SQLite database that
  the server process creates and opens, and nothing else does. It creates one only where there is no file, or a
  file with nothing in it; any other file has to be this database already
  (its `application_id` and `user_version`, and its table), and one that is
  another application's, another version's or damaged is refused by name and
  left as it was. Each client's date is `NOT NULL`: this mode has no
  client that never expires. A row is a public key ID, a date and an optional
  name, nothing else. The name is one DNS label in lowercase, the rule a
  destination's name follows, checked by the server and again by the table
  itself (a `CHECK` constraint), so that a name in the file stays usable
  wherever a later version puts it.

`flextunnel server clients` (`add`, `set-expiry`, `list`, `remove`) changes the
clients by asking the running server, over a control channel that only a
server in this mode serves (`flextunnel-cli/src/server_control.rs`): a Unix
domain socket, `~/.config/flextunnel/server-<instance key>.sock`, or a Windows
named pipe, `\\.\pipe\flextunnel-server-<instance key>-<user SID>`, open to
the server's own user and to no one else, carrying JSON Lines like the
client's control channel (the two share their transport, `local_socket.rs`).
The instance key is the one in the name of the server's lock file, the start
of its EndpointId, and a command names its server by that EndpointId
(`--server`), so a command reaches the clients of the server it names or
reaches nothing: it reads no config and opens no database. The server makes
the dates, from its own clock. `add` is asked for a duration counted from
then (`--for`) or for a date (`--until`). `set-expiry` is asked for a change
to the date the client has, later or earlier (`--by +7d`, `--by -12h`), or
for a date (`--until`); the server reads the client's date and replaces it in
one transaction, and counts time added to a date that has passed from its
clock instead, so that `+7d` gives an expired client seven days. No date is
set more than `MAX_AUTHORIZATION` (30 days) from now, so that a mistyped one
cannot authorize a client for long; the limit is fixed. `add` sets a date
ahead and no other. `set-expiry` also sets one that has passed, by a change
or as the date itself, and nothing limits how far back, short of 1970, the
earliest date the database stores: that expires the client and leaves it
listed, to be given a date again, where `remove` forgets it. It logs every
client added, given a new date and removed. `list` is
asked for a page at a time (`--limit`, 100 unless told and 1000 at most, past
the first `--offset`), of all the clients or of those that have expired or
have not on the server's clock (`--expired`, `--not-expired`), and answered
with the page and the count of the clients of that kind: the list has no size it stops at, so neither the server nor a
command ever holds it whole, and a page always fits one line of the channel.
A page and its count are read off an index in the list's order
(`clients_expiry`), without a pass over the table or a sort: the listing
shares the database connection with the server's checks of a client's date,
which a long listing must not hold up. Reads are the common case here, and
the index costs only the rare add, renew and remove. A page still holds the
connection while it is read, for a time that grows with the list: about
50 ms at 250,000 clients and 170 ms at a million, against the second a
connected client's check is waited on and the ten of a handshake.
A server
with an authorized-clients file serves no such channel and starts as it
always did.

The core knows only a hook, `auth::ExpiringClients` (a client's public key ID
→ the date its authorization ends, or none), behind
`AuthorizedClients::Expiring`; the database and the channel are the CLI's
(`flextunnel-cli/src/clients_db.rs`), so the desktop and mobile builds carry
no SQLite. The desktop app's server has only the first mode.

The server asks the store, never a copy of it:

- **at the handshake**, so a client added or given a date ahead is admitted at
  once. A client that proved a key whose date has passed is told `client
  authorization expired` in `reject_reason`; a key the store does not hold,
  or one not proven, gets the same answer as on any server.
- **while a client is connected**, at its date and every `EXPIRY_RECHECK`
  (60 s) before then (`AuthorizedClients::until_expired`). When the date has
  passed, or the client is gone from the store, the server closes the
  connection with code 3; a later date set before the date keeps it. A client
  removed, or whose date is moved earlier than the one it connected under
  (into the past as well), is so dropped within `EXPIRY_RECHECK` of the
  change rather than at once.

A store that cannot be read admits nobody at the handshake, and leaves a
connected client until the last date it gave. So does one that is slow to
answer: the look made at a client's date, which is the one that sees a date
moved late, is waited on for `EXPIRY_ANSWER_WAIT` (1 s) and no longer. Dates
are compared with the server's own clock.

Nothing about this is on the wire or in the client: any client connects to
such a server as to any other. Dropped at its date, it reconnects, is
refused with the reason — a permanent failure, which its status shows — and
tries again at its retry time, so it comes back by itself once given a date
ahead.
Nothing in the messages is secret, so they derive `Debug` plainly.

The `*_instance_nonce` fields are random per-process ids (distinct from the iroh
node id) that drive duplicate-id detection (see below); `duplicate_server_observed`
is a client advisory. The handshake bi-stream stays open after the exchange to
carry heartbeats (§6).

The server bounds accepting/reading the client `Hello` with a 10s timeout, and
the client bounds its whole side of the exchange — opening the stream, sending
the `Hello`, waiting for the `HelloResponse` — with the same timeout
(`HANDSHAKE_TIMEOUT` in `client.rs` / `server.rs`), so a peer that connects but
never speaks is dropped promptly instead of holding a task until the 180s QUIC
idle timeout (heartbeats only start after the handshake).

### 3. Per-request data streams
For each local request routed to a destination, the client opens a new
bi-stream on that destination's connection and writes a compact request header,
reads a two-byte reply header, then pipes raw bytes:

```
Request (client→server):  [ver=1][kind]…
    connect   0x01 IPv4 → 4 bytes + [port:u16 BE]
              0x03 DOMAIN → [len:u8][host] + [port:u16 BE]
              0x04 IPv6 → 16 bytes + [port:u16 BE]
    status    0x11                     the server's status page
Reply   (server→client):  [ver=1][rep]      then raw bytes both ways
```

The connect kinds reuse the SOCKS5 address types; `signaling::StreamRequest`
is the enum behind both. A destination's loopback name is sent as a domain
connect like any other. `rep` values are deliberately equal to RFC 1928
SOCKS5 reply codes (`REP_SUCCESS=0x00`, `REP_HOST_UNREACHABLE=0x04`, …), so the
client forwards the server's reply byte straight into its SOCKS5 reply to the
local app with no translation table. The header is parsed with `read_exact`
(the kind fixes the length; domains ≤ 255 bytes).

### 4. Server-side resolve + connect
The server reads the `StreamRequest`. **Status** is served outside the
routed-set whitelist and host aliases: it answers the HTTP request that follows
with the server status page.

A **connect** request is checked against the routed set before a host alias is
applied; a name in the reserved `flextunnel.internal` namespace is refused
before that check, so no `routed_domains = ["*"]` can capture it (the client
answers that namespace itself and never sends it). The one exception is a
destination's loopback name, `<name>.localhost.flextunnel.internal`, while
`allow_implicit_loopback` is on (the default): `ProxyServer::new` then adds
`*.localhost.flextunnel.internal` to the routed set and a host alias from it
to `localhost`, so the name is routed and aliased like any domain, and the
status page lists both. The server then applies any
alias and dials locally. Hostnames are resolved through the server's system
resolver, and the server tries the resolved addresses in
turn until one accepts. Loopback targets try both IPv4 and IPv6; other literal
IPs are dialed as given. DNS and TCP connection share a 10s timeout in
`proxy/dial.rs`. Connect failures map to SOCKS5 reply codes through
`signaling::map_io_err`.

### 5. Byte piping
A port forward on the client and every target connection on the server splice
the stream with their `TcpStream` in `proxy/splice.rs`, which runs the two
directions independently and copies as little as it can: a read from the socket
is handed to the QUIC stream as an owned chunk (`write_chunk`), in a buffer
that grows to 64 KiB while reads fill it and shrinks back as they come back
short (a stream that falls silent mid-transfer keeps it until it reads again), and
the stream's received chunks go to the socket as they arrived, up to 64 in one
vectored write (`read_many_chunks`). The client's proxy front-ends (SOCKS5,
HTTP) join the halves with `tokio::io::join` and run
`tokio::io::copy_bidirectional` instead. Either way a half-close crosses the
tunnel (EOF on one side → the stream's FIN → `shutdown` on the other), and
per-stream errors stay per-stream — the shared QUIC `Connection` is never
closed for a single failed proxied connection.

`client nc` adds a hop: the running client hands the tunnel to the `nc`
process over its control socket (`crates/flextunnel-cli/src/ipc.rs`), in
frames of up to 64 KiB toward the target and unframed, 64 KiB at a time,
toward `nc`'s stdout.

Two transport settings (`transport/mod.rs`) are there for a single bulk
stream. A stream carries at most one flow-control window per round trip, which
with iroh's 1.25 MB is 100 Mbit/s at 100 ms; but the window is also what a
stream buffers when its reader is slower than the path, and credit once
granted cannot be taken back. So every stream starts with 1.25 MB and the noq
fork widens the ones whose reader keeps up: each time half a window was read
within two round trips (of 5 ms at least) the window doubles, up to 8 MiB. What a connection's
streams hold beyond their starting windows comes out of one 64 MiB budget,
returned as streams end, and a stream it has nothing left for keeps the
window it has. This is in the transport, so it holds for every stream alike:
forwards, `client nc`, proxied requests, the control stream. The iOS client
is the exception: the system kills it for the memory it holds, and a window
that grew stays grown when its reader stalls, so its windows stay at 1.25 MB
until a device has been measured.
And loss detection tolerates reordering — 256 packets, two round trips —
because a sender on a multi-queue NIC reorders its own packets (the kernel
picks the transmit queue by CPU, and the sending task moves between runtime
threads), which the QUIC defaults read as loss.

Three things under the splice set how fast it runs, and
[benchmarks.md](benchmarks.md) has what the result measures. The transport stack is
forks of iroh, noq and netwatch carrying the changes ezvpn's do, patched in by
the workspace manifest: netwatch sends to a busy peer on a connected UDP
socket, which on Linux keeps the connection's packets on one transmit queue
(the cause of the reordering above) and on Apple platforms skips a
per-datagram connect in the kernel; noq packs up to 32 datagrams into one
send, and grows each stream's window as above; iroh keeps a transmit the
socket could not take instead of counting it sent. The runtime of the CLI, of the desktop app's server and of the iOS
library has two worker threads (`app::RUNTIME_WORKER_THREADS`) rather than
one per core (the desktop app's client has one): a connection's streams share one lock, so one
connection gains nothing from more threads and loses to the wakeups between
them, and it is connections that spread over workers. And the UDP socket
buffers are whatever the kernel grants, which on Linux is 208 KB unless
[the limit is raised](benchmarks.md#linux-raise-the-udp-buffer-limit).

### 6. Heartbeat & liveness (control stream)

The client sends `ControlMsg::Heartbeat { seq }`; the server replies with
`HeartbeatAck { seq }`. Frames use the length-prefixed control codec with a
16 KiB cap. They check liveness; what keeps the connection and its NAT
mappings alive is iroh, which pings the connection and each of its paths every
5s from both ends.

Client heartbeats run every 10s in the foreground and every 60s when an
embedding app reports background mode. The client's acknowledgement timeout is
three intervals plus 3s: 33s or 183s respectively. The server always allows
183s between heartbeats because it does not know the client's current cadence.
The QUIC idle timeout is 180s and can close a silent connection sooner.

Heartbeats refresh the server's duplicate-detection registry. A missing
heartbeat or acknowledgement ends the connection; the client then follows its
[connection policy](#connection-policy-client). The server closes a connection
whose heartbeat it lost (code 5), its control stream closed or silent for the
window: the tunnel streams open on it would otherwise hold it open and go on
relaying, off the registry and past an expiring client's date. Heartbeats and iroh's pings run
only while a connection is up, so an idle destination sends nothing at all.

## Duplicate-id detection

A guard rail against *accidental misconfiguration* (not an adversary defense —
see the security model). Both roles carry a random per-process **instance nonce**
that is distinct from the iroh node id, exchanged in the handshake.

**Duplicate client (server-side).** Client identity is ephemeral, so independent
processes normally have different node ids. The server keeps a
registry keyed by client node id, and within it by connection, refreshed by the
heartbeat. Two live connections for one node id with **different** instance nonces
are a confirmed duplicate (a benign same-process reconnect reuses the *same*
nonce and is ignored). On confirmation the server tears down the offending
connections and records the node id in the persisted blocklist (`blocklist.rs`);
a blocklisted node id is rejected up-front. Because ephemeral ids never recur,
the persisted client entry is largely an audit record.

**Duplicate server (self-block).** Server identity is persistent, so two servers
sharing one secret key is a plausible misconfiguration. This detector needs
both to be reachable by the same client; it cannot observe two instances on
isolated networks. Each server emits a stable `server_instance_nonce`; a restart yields a
fresh nonce that never reappears, whereas a client bouncing between two concurrent
same-id servers sees a previously-seen nonce **reappear** after a different one.
The client keeps this nonce history per destination, for the life of the
process (idle periods included). On that reappearance it latches an advisory
(`duplicate_server_observed`) into its next `Hello` to that server — a
non-privileged observation, not a command. The server,
on receiving it from any active client, records its **own** `EndpointId` in the
blocklist and shuts down; on the next start it refuses to run while its id is
listed. Detection is best-effort and delayed (it needs client churn to observe
both instances); prompt, robust detection would require a signaling server. See
[`duplicate-detection-roadmap.md`](./duplicate-detection-roadmap.md).

The blocklist is a JSON file at the fixed path
`~/.config/flextunnel/blocklist.json`. It is deliberately not configurable:
relocating this guard rail would let it be bypassed. It is written atomically
(temp + rename) and loaded at startup.

## Concurrency model

The server accepts up to 1024 concurrent QUIC connections and spawns a task
per data stream. The authorized clients are loaded at startup; the expiring
clients are read from their database at every check (see
[Clients that expire](#clients-that-expire)).

The client runs its local listeners independently of its destinations, so they
stay bound whatever any connection is doing. Each destination is managed by its
own future inside `ProxyClient::run`. Each proxy listener allows 256 active
handlers, with at most 64 requests held while a destination connects — up to
8 of them set aside for each destination, the rest shared, so retries toward a
server that is down cannot use up the holds an idle destination needs for its
first request. At
capacity, accepting pauses; excess holds are refused (the destination is still
asked to connect). Each forward has its own 128-connection cap, within which
its connections are held the same way.

## Routing (client)

`proxy/route_table.rs` holds the client's table, built and validated in
`ProxyClient::new` from the configured destinations. An embedder that edits
them while the client runs (the desktop app) hands the new list to
`ProxyClient::reconfigure`, which validates it the same way and swaps in a new
table: a destination left unchanged keeps its connection, while a changed or
removed one is closed (a changed one connects afresh on its next use). It
can also take *held* destinations: names and routes the embedder cannot
serve yet (one still waiting for its auth key), routed like the others but
refused, so their targets never connect directly meanwhile. Each request
routes by the table it started with. `RouteTable::route` maps a target
to one of:

1. a destination's loopback, for its `<name>.localhost.flextunnel.internal`
   (sent as a connect for that name);
2. the client's own status endpoint (`flextunnel.internal`), or a 404 for
   any other `*.flextunnel.internal` name — including a
   `*.localhost.flextunnel.internal` no destination has;
3. a destination, for the most specific routed-set match across all of them —
   exact domain, then the longest `*.suffix`, then `*`; longest prefix for IPs
   (`RoutedSet::specificity`);
4. direct.

Validation rejects what precedence cannot resolve: a duplicate name
(case-insensitive), the same rule on two destinations, a rule in the reserved
namespace, and a name that is not one DNS label (`validate_destination_name`:
letters, digits and inner hyphens, at most 63, and no reserved `ab--` label
such as `xn--`, which browsers refuse unless it is valid IDNA). A name is only a label, never a
host: everything the table answers without a rule lives under the reserved
`flextunnel.internal` namespace, so no configured name shadows a real host. `ProxyClient::new` additionally rejects two destinations for one
server.

What precedence does resolve is recorded too: `RouteTable::overlaps` lists
every rule of one destination strictly inside another's (`Rule::contains` —
zones and networks nest or are apart, so containment is the whole test). A
loopback name is reserved, so no rule covers it and it never overlaps. The
client logs them
at startup; the status endpoint shows them against `RouteTable::rows`, the
table in the order a target is tried.

Each time a destination connects (`Destination::run`), a task reads the
server's routed set off its JSON status page over the new connection — a
stream of its own, not a lease, so it neither keeps the connection from idling
nor outlives it — and keeps the answer in the destination's status past the
connection. `RoutedSet::coverage` then grades each client rule against it:
`Full` (one server rule contains it, or for a network, server networks tile
it), `Partial` (some server rule lies inside it), or `None`. A rule not graded
`Full` is logged when the server's answer changes, since the server refuses
what is sent under it.

The proxy listeners act on all four outcomes. The `TunnelDialer` used by port
forwards and `nc` accepts only the tunnel outcomes: an unrouted target is an
error there, never a direct connection.

The table is the client's configuration alone; nothing fills it from a server.
What a server routes can be read, though, to set a destination up to match:
`proxy::fetch_server_routes` takes a server id, a client key and a relay
config, and makes one connection of its own — endpoint, dial, auth handshake,
a status stream for `/status.json`, close — returning the two lists from the
server's status page. While a server serves the implicit loopback, its page
lists it first among `routed_domains` as `*.localhost.flextunnel.internal`.
The per-connection read above keeps it and grades the destination's loopback
name by it like any rule (`allowed` with it, `not allowed` without); this one
drops it, as does the coverage
grading, since no routed set may hold it and a destination reaches it by its
loopback name anyway. It is a single attempt outside any `ProxyClient`, so it
works before the destination exists. The request runs on a thread and runtime
of its own that outlive the answer: the endpoint's close comes after it, and
neither holds the answer back nor is cut short once the caller has it. The
closes the endpoint's creation stopped waiting for — a relay probe's, or the
endpoint's own when it never came online — are waited for there as well
(`flexaccess_iroh::endpoint::PendingCloses`). The desktop app's destination form
(*Fetch from server*) and the FFI (`flextunnel_fetch_server_routes`) offer the
result for the user to save; the wire protocol is unchanged.

## Connection policy (client)

`proxy/destination.rs` gives each destination a small state machine, driven by
`Destination::run`:

```
           a request arrives                  authenticated
  Idle ───────────────────────▶ Dialing ───────────────────────▶ Connected
   ▲                              │  ▲                              │
   │ nobody is waiting            │  │ retry time reached,          │ dropped
   │                              ▼  │ someone still waiting        │
   ├────────────────────────── Backoff ◀────────────────────────────┤
   │                                                                │
   └──────── no stream open for the idle timeout ───────────────────┘
```

**Demand.** A request calls `Destination::acquire`, which registers it as a
waiter and holds it for up to 45s (`TUNNEL_RECOVERY_HOLD`) until the connection
is published; the request then keeps a lease for as long as its stream is open.
The link, the waiter count and the stream count live in one `watch` value, so
leasing the connection and the idle check closing it cannot interleave. A
waiter is what makes the destination dial; `kick` asks for one attempt with
nobody waiting (used when a request could not be held, and by embedders that
want an attempt up front).

**Endpoint.** A destination's endpoint exists only while the destination is in
use: built on the first dial with `create_client_endpoint` (bind, relay probe
beside it, online wait), closed when the destination goes idle. A dial after an
idle close instead uses `bind_client_endpoint`, with neither the probe nor the
wait, and dials the paths the closed connection had; the address lookup goes on
beside them, for a server that has moved since. The paths are used for one dial,
and a connection that was lost leaves none. An endpoint is built
in a detached task so that tearing the client down mid-build never drops a
bound endpoint; `ProxyClient::close` waits for a build in flight, closes what
it produced, and then waits for the relay probes that close stopped. Every
endpoint gets a new ephemeral id, a quick session's included: a client is known
by its auth key, never by its endpoint id.

**Failures.** `ConnectionLost`, `Network` and `Signaling` errors — including a
failed first attempt and an endpoint that could not be built — are recoverable:
the destination backs off (1s doubling to 60s plus up to 500ms jitter) and
tries again **if a request is still waiting**. The connect attempt can take
another 30s and the auth handshake another 10s; the 60s cap is a delay between
attempts, not a guarantee of one attempt per minute. With nobody waiting the
destination goes idle and the next request redials, after whatever remains of
the backoff — the outage's attempt count and retry time survive idle periods,
so a down server is probed at most once per step however requests arrive.
`AuthenticationFailed` is permanent for the moment: the link becomes `Failed`
and requests fail at once until the retry time, instead of each waiting out a
doomed dial. No destination error ends `ProxyClient::run`.

**Rebuild.** While an endpoint is kept across attempts (requests keep waiting),
the third consecutive failure rebuilds it through `ClientEndpoint::rebuild`.
Further rebuilds during that outage are at least 30 minutes apart; other
retries call `Endpoint::network_change()`. The old endpoint is closed
gracefully, with a bounded wait before leaving shutdown in the background. The
rebuild skips the relay probe, so it returns to the full configured relay set,
and it tolerates the online-wait failing, so a partial outage never blocks
recovery. It is rate-limited because it repairs only the endpoint: a rebuilt
endpoint that still cannot connect has ruled that out. A successful connection
resets the rebuild schedule. This is why endpoints are per destination: a
rebuild for one unreachable server must not sever the connections to the
others, and relay settings are endpoint-wide.

**Idle.** A connection with no waiter and no lease for the client's idle
timeout is closed, and the endpoint with it. While an embedding app reports
background mode the timeout is 60s (`BACKGROUND_IDLE_TIMEOUT`) if it is longer
otherwise, counted from the last use: an open connection is never quiet (iroh's
pings every 5s, the relay's own about every 15s, a NAT probe every 20-26s), and
on cellular each send keeps the radio up for some 10s more. A connection with a
stream open stays, however quiet the stream is. With no idle timeout it stays
until it drops, in the background too. A destination marked `keep_connected` (quick mode) is always
wanted: it dials at start, is never idle, and retries for as long as the client
runs.

Embedders can report network availability and background state. No-path
reports park every destination's attempts until a path returns. A returning
path or a foreground transition resets the delay for an immediate attempt.

Status displays read each destination's state, uptime, open streams, waiting
requests, failed attempts, last error and next attempt time through
`ProxyClient::status`, which never causes a connection.

## Direct paths kept off

An iroh endpoint offers every address of its machine as a direct-path
candidate, the address of a VPN included. When a client and a server are on
the same VPN (a WireGuard mesh, Tailscale), the path through it works and
often has the lowest round trip, so the connection would run inside that VPN:
its overhead and MTU, and its relay if it uses one. `DirectPaths` in
`transport/endpoint.rs` keeps each endpoint off such paths. It carries the two
settings, `exclude_vpn_paths` (on unless set to `false`) and
`exclude_direct_paths` (networks named by hand), and every endpoint is built
with it: the server's, each destination's, a rebuilt one, and the one-shot
endpoint that reads a server's routes.

The mechanism is in the forks, since it has to act before a path exists:

- **netwatch** says which interfaces are layer-3 tunnels
  (`Interface::is_tunnel`). Linux and Android: the point-to-point flag, a
  tunnel or PPP link type, or a type without a link-layer header (all an XFRM
  interface of IPsec shows), leaving out the mobile-data and CLAT interfaces.
  Apple: the `utun`, `ipsec`, `ppp` and `tun` names. Windows: the tunnel, PPP
  and vendor-virtual (Wintun) adapter types.
- **iroh** (`socket/path_exclusion.rs`, set by `Builder::exclude_direct_paths`)
  applies the exclusion in three places. An excluded local address is not among
  the endpoint's direct addresses, so it is neither published nor offered for
  hole punching. An excluded remote address is not sent to before a path
  exists. An open path that is excluded is never selected, does not count as
  the direct path a connection wants, and is closed by the client once the
  connection has its selected path; the selected path is looked at again on a
  network change and on the periodic check, so a VPN that comes up later is
  left too.
- **noq** leaves excluded remote addresses out of NAT traversal on both sides
  (`EndpointConfig::nat_traversal_skip`): a client does not probe them, a
  server does not probe them when a client reaches out, and a client does not
  answer an off-path probe from one with a probe of its own. The rule is asked
  again when a queued probe is sent and before a path is opened from a probe's
  answer, for a route that a VPN took in between.

A path is through a tunnel interface when its local address is that
interface's; for an address not yet sent to, it is the source address the OS
would pick for it, which covers a remote behind a VPN's subnet route. One
tunnel interface is always left alone: the one the default route goes through
(asked of the OS the same way, every five seconds). With a full-tunnel VPN, or
a PPPoE uplink, everything leaves through that interface, the relay connection
included, and there is nothing to prefer.

Each endpoint applies its own settings and keeps only itself off a path: it
does not offer, probe or select it. It does not keep the other end off it, so
the two ends are meant to be set alike, which the defaults are for a VPN both
run with a tunnel interface. Where they differ:

- A path the client alone excludes stays closed, since it is the client that
  opens paths and closes them.
- A path the server alone excludes can still be opened by the client: the
  server answers the client's probes as any other, and upstream iroh leaves
  the closing of paths to the client, so that the two ends cannot each close a
  different path and lose the last one. The client then sends on that path
  while the server sends on the relay. This is a client with
  `exclude_vpn_paths = false`, a network named in the server's
  `exclude_direct_paths` only, or a client that cannot see the VPN (behind a
  router that carries it, or with one of the interfaces below), which needs
  the network in its own `exclude_direct_paths`.

The relay is never excluded. A connection whose only direct path is excluded
stays on the relay, which is what a peer reachable only through the VPN gets
until `exclude_vpn_paths` is turned off for it, on both ends. The data path is
not involved: nothing is checked per packet.

Two kinds of VPN the detection does not see, both of them what
`exclude_direct_paths` is for:

- One with an Ethernet-like interface (ZeroTier, OpenVPN in tap mode), which
  nothing tells from a network card.
- One whose tunnel interface has no address of its own, such as an unnumbered
  XFRM interface of route-based IPsec on Linux. A path is told by its local
  address, and a path routed through such an interface carries the address of
  another one, the LAN's as a rule. Telling it would take a lookup of the
  route's outgoing interface for every path, which is not done. The network to
  name is the one on the far side of the VPN.

## Relay failover (server, custom relays)

`RunningServer::serve` in `crates/flextunnel-core/src/server.rs` runs
`ProxyServer::run` alongside `flexaccess-iroh`'s `fail_over_home_relay`. The CLI
and desktop use this same server lifecycle.

Relay configuration, startup probes, discovery, authentication tokens and
in-place home-relay failover belong to the shared crate. See
[flexaccess-iroh docs](https://github.com/flexaccessdev/flexaccess-iroh/tree/main/docs),
including its [relay-failover design](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relay-failover.md).
The client's endpoint rebuild described above is implemented in flextunnel.

Callers close endpoints after serving stops, including error and cancellation
paths: a server with `RunningServer::close().await`, a client with
`ProxyClient::close().await`, which closes the endpoint of every destination in
use. Both then wait for the startup relay probes' own endpoints to close
(`flexaccess_iroh::endpoint::PendingCloses`): the probe runs beside the
endpoint and may still be going when a stop follows a start closely. Dropping
an endpoint without closing it
tears down iroh's relay tasks ungracefully, a `JoinSet` panic that aborts the
process under the release profile's `panic = "abort"`.

## Security model & trust boundaries

Servers and admitted clients are trusted. Flextunnel provides encrypted access
to the server's network; it is not a multi-tenant isolation layer. Routed-set
checks enforce the configured routing policy, while duplicate-id detection
catches accidental identity reuse.

- Server and client authenticate each other with ML-DSA-87 signatures bound to
  the connection's TLS session (ML-KEM-1024 key exchange) under flextunnel's
  auth context: the server proves the key whose fingerprint the client pins,
  before the client sends anything about itself, and the client a key the
  server authorizes. Key encoding and files use
  [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys). No
  authentication rests on iroh's Ed25519 endpoint ids, which only say where to
  dial.
- Quick mode is the same exchange with keys made for the session: at the
  prompts the client's user enters the client key's public key ID on the
  server, and the server's user hands back the server key's fingerprint.
  The ALPN label selects the protocol and carries no credential.
- Every admitted client can reach the server's status page and, unless the
  server sets `allow_implicit_loopback = false`, its own loopback services (at
  a destination's `<name>.localhost.flextunnel.internal`), whatever the
  configured routed set says.
  Authorize keys accordingly.
- A server only ever sees the targets a client chose to send it. The client's
  routes are local configuration and are never transmitted. The server's
  routed set is its own whitelist; every admitted client can read it, with the
  host aliases, on the server's status page.
- Proxy listeners are unauthenticated and bind only to `127.0.0.1`;
  forwards bind `127.0.0.1` and `::1`. Local callers share the
  authenticated client's access.
- QUIC/TLS encrypts payloads end to end. Relay/discovery services can observe
  connection metadata.

## Reference constants

| Constant | Value | Where |
|---|---|---|
| `QUIC_IDLE_TIMEOUT` | 180s | `transport/mod.rs` |
| `QUIC_INITIAL_MTU` | 1452 | `transport/mod.rs` |
| `STREAM_RECEIVE_WINDOW` / `STREAM_RECEIVE_WINDOW_MAX` (a stream's window: at first / at most) | 1.25 MB / 8 MiB (iOS: 1.25 MB) | `transport/mod.rs` |
| `STREAM_WINDOW_BUDGET` (window beyond the first, per connection) | 64 MiB | `transport/mod.rs` |
| `SEND_WINDOW` (unacknowledged data, per connection) | 16 MiB | `transport/mod.rs` |
| `REORDERING_PACKET_THRESHOLD` / `REORDERING_TIME_THRESHOLD` (QUIC loss detection) | 256 packets / 2 × RTT | `transport/mod.rs` |
| `READ_MIN` / `READ_MAX` / `MAX_CHUNKS` (stream splice) | 8 KiB / 64 KiB / 64 | `proxy/splice.rs` |
| `HEARTBEAT_INTERVAL` / `HEARTBEAT_INTERVAL_IDLE` | 10s / 60s | `transport/mod.rs` |
| `liveness_window(interval)` / server `LIVENESS_WINDOW` | 3 × interval + 3s / 183s | `transport/mod.rs` |
| `REBUILD_CLOSE_TIMEOUT` (client endpoint rebuild, old endpoint close) | 5s | `transport/endpoint.rs` |
| `IDLE_CLOSE_TIMEOUT` (idle destination, endpoint close) | 5s | `proxy/destination.rs` |
| `DEFAULT_IDLE_TIMEOUT` (unused connection kept) | 300s | `config.rs` |
| `BACKGROUND_IDLE_TIMEOUT` (the same, app in the background) | 60s at most | `transport/mod.rs` |
| `CONNECT_TIMEOUT` (client server connect) | 30s | `proxy/client.rs` |
| `HANDSHAKE_TIMEOUT` | 10s | `proxy/client.rs`, `proxy/server.rs` |
| `REQUEST_READ_TIMEOUT` / `REQUEST_HEAD_LIMIT` (status requests) | 5s / 64 KiB | `proxy/status_page.rs` |
| `LOCAL_HANDSHAKE_TIMEOUT` | 10s | `proxy/client.rs` |
| `TUNNEL_OPEN_TIMEOUT` | 30s | `proxy/client.rs` |
| `CONNECT_TIMEOUT` (server dial) | 10s | `proxy/dial.rs` |
| `MAX_CONCURRENT_CONNECTIONS` | 1024 | `proxy/server.rs` |
| `EXPIRY_RECHECK` (a connected client's expiry, read again) | 60s | `proxy/server.rs` |
| `EXPIRY_ANSWER_WAIT` (the store's answer, past a connected client's date) | 1s | `proxy/server.rs` |
| `MAX_AUTHORIZATION` (an expiring client's date, from now) | 30 days at most | `config.rs` |
| retry backoff | 1s → 60s + ≤500ms jitter | `proxy/client.rs` |
| `REBUILD_ENDPOINT_ATTEMPTS` / `REBUILD_ENDPOINT_MIN_INTERVAL` (client endpoint rebuild) | After 3 failures, then ≥30 min apart | `proxy/client.rs` |
| `MAX_ACTIVE_LOCAL_CONNS` / `MAX_HELD_CONNS` (per proxy listener) | 256 / 64 | `proxy/client.rs` |
| `TUNNEL_RECOVERY_HOLD` | 45s | `proxy/client.rs` |
| `MAX_HANDSHAKE_SIZE` | 64 KiB | `proxy/signaling.rs` |
| `MAX_CONTROL_MSG_SIZE` | 16 KiB | `proxy/signaling.rs` |
| `MAX_HTTP_HEADER` | 64 KiB | `proxy/http.rs` |
| `PROTOCOL_VERSION` | 16 | `proxy/signaling.rs` |
| auth key encoding | ML-DSA-87, base64url (2592-byte public keys, 4627-byte signatures); public key IDs `mldsa87-id:`, server fingerprints `SHA384:`; a private token and a public key ID end in a 4-byte checksum | flexaccess-keys, flexaccess-iroh `auth` |
| `ALPN` | `flextunnel/1` | `transport/mod.rs` |

## Relation to ezvpn

flextunnel reuses ezvpn's iroh transport and
secret-key identity, but replaces the IP-over-QUIC-datagrams + TUN data path
(which needs root) with SOCKS5/HTTP proxy front-ends over reliable QUIC streams
(which don't). See the project `README.md` for the user-facing comparison.
