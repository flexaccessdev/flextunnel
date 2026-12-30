# flextunnel

A TCP tunnel over QUIC with optional local SOCKS5/HTTP proxies and port
forwards. A client names the servers it can reach as **destinations** —
`machine1` is one server, `machine2` another — and a request for a
destination goes through that **server**, which resolves DNS and connects
from its own network. Requests for anything else connect directly from the
client. Port forwards and `flextunnel client nc` always go through a
destination.

This lets you reach hosts that are only reachable from a server's side — the
server's own `localhost`, a private network behind it, or names that only
resolve via its DNS — without a VPN. Because it uses ordinary userspace sockets
(no TUN device), **neither the client nor the server needs admin/root**.

Connections are **made on demand**: the client connects to a server when
something is first sent to it, and closes the connection again once it has gone
unused for a while. A client configured with twenty destinations holds no
connection until one is used.

Transport, NAT traversal, relay fallback, and TLS 1.3 encryption are provided by
[iroh](https://www.iroh.computer/): the client dials each server by its
`EndpointId`, so a server needs no public inbound port or port forwarding.
Connections are **post-quantum resistant**: an ML-KEM-1024 key exchange protects
the traffic end to end, direct or relayed, and both ends authenticate with
ML-DSA-87 keys (see [Security model](#security-model) and
[what post-quantum covers](https://flexaccess.dev/post-quantum)).

```
local app ──SOCKS5/HTTP──► flextunnel client (optional listeners, e.g. 127.0.0.1:1080 / :8081)
                          │  routes each request by its own table:
                          │    machine1.localhost.flextunnel.internal, *.corp.example ─► server 1
                          │    machine2.localhost.flextunnel.internal, 10.0.0.0/8     ─► server 2
                          │    anything else                                          ─► direct, from the client
                          │
                          │  per server, opened on first use and closed when idle:
                          │  one iroh QUIC connection (fixed ALPN + auth handshake)
                          │  ├─ control stream:  Hello / HelloResponse, then heartbeats
                          │  └─ N data streams:  [request header][reply][raw bytes]
                          ▼
                      flextunnel server  (no root, no TUN)
                          │  per stream: resolve DNS ─► TcpStream::connect
                          ▼
                      target host:port  (reachable from the SERVER's network)
```

## Scope

- **SOCKS5 `CONNECT` only.** No UDP `ASSOCIATE`, no `BIND`. The optional HTTP
  proxy supports HTTP `CONNECT` plus absolute-URI plain-HTTP forwarding.
- The local SOCKS5 and HTTP proxy listeners are **unauthenticated**, and each is
  disabled unless explicitly configured. Any local user or process that can reach
  them can use the tunnel, so they **bind `127.0.0.1` only** (you configure just
  the port, like the desktop client) and flextunnel assumes a **trusted,
  single-user host**. The client keypair authenticates the client *process* to
  the server; it does **not** authenticate local callers of the proxy
  front-ends, and is no substitute for OS-level access control on a shared
  machine.

## Security model

flextunnel lets a set of **trusted clients** reach resources on the **server's**
side of the network. Both ends are run by the same trusted party: whoever runs
the server decides which client keys it authorizes. It is **not** a multi-tenant
service and assumes the peers it admits are trusted. An authorized client can
reach any targets the server's `routed_domains` and `routed_cidrs` allow, and
the server's loopback unless `allow_implicit_loopback = false`. The server
checks the requested name before applying any host alias or resolving it.
Authorize keys accordingly, and use host-level controls to restrict which
addresses the server itself can reach. It addresses on-path attackers with
encryption and per-client keypairs, and catches accidental misconfiguration
(e.g. duplicate-id detection catching two clients or servers started with the
same identity — an operator guard rail, not an adversary defense).

Connections are post-quantum resistant: TLS 1.3 with an ML-KEM-1024 key
exchange, and ML-DSA-87 keypairs in the shared
[flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys) format
(`flexaccess-keys generate-client-key` and `generate-server-key`) that
authenticate both sides, each with a
signature bound to the connection's TLS session, so a captured handshake
proves nothing on another connection:

- **Server keypair** — the server proves its key first. A client pins the
  key's fingerprint (`server_fingerprint`, which the server logs at startup)
  and sends nothing about itself to a server that does not prove it.
- **Client keypair** — the client then proves its own key, and the server
  accepts it only if the key's public key ID is in its authorized-clients
  file (one line per client, in the style of ssh's `authorized_keys`).

Neither secret ever leaves its machine. The algorithms, and what remains
classical, are in the shared
[cryptography inventory](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md).

(A `--quick` session is the same exchange with keys made for the session and
never stored: the server shows its endpoint ID and key fingerprint and the
client its public key ID, each entered at the other side's prompt.)

The QUIC ALPN is a fixed protocol identifier (`flextunnel/1`), not a secret: it
ensures both peers speak the flextunnel protocol but provides no access control
on its own.

Clients and servers are compatible when they speak the same wire protocol
version, not when they run the same release: the handshake compares only that
number, so different releases on one protocol version work together.
`flextunnel --version` prints it (`flextunnel X.Y.Z (protocol N)`), and so do
the startup log and the desktop app's footer; the iOS and Android apps read it
from the core library. In the source it is `PROTOCOL_VERSION` in
`crates/flextunnel-core/src/proxy/signaling.rs`. There is no compatibility
across protocol versions; a release that bumps it needs every client and server
it talks to upgraded too.

All payload is end-to-end encrypted by QUIC/TLS 1.3.

## Install

flextunnel comes as a desktop app, mobile apps, a CLI and a container image.
Any client works with any server that speaks the same
[protocol version](#security-model).

| Platform | Get | Runs as | Install steps |
| --- | --- | --- | --- |
| macOS (Apple silicon) | [Desktop app `.dmg`](https://github.com/flexaccessdev/flextunnel/releases/latest/download/flextunnel-desktop-macos-arm64.dmg) | client and server | [Desktop guide](https://flexaccess.dev/flextunnel/desktop#install-macos) |
| Windows (64-bit) | [Desktop app `.msi`](https://github.com/flexaccessdev/flextunnel/releases/latest/download/flextunnel-desktop-windows-amd64.msi) | client and server | [Desktop guide](https://flexaccess.dev/flextunnel/desktop#install-windows) |
| iPhone and iPad | [Unsigned `.ipa`](https://github.com/flexaccessdev/flextunnel-ios/releases) (alpha) | client | [iOS guide](https://flexaccess.dev/flextunnel/ios#install) |
| Android | [Unsigned `.apk`](https://github.com/flexaccessdev/flextunnel-android/releases) (alpha) | client | [Android guide](https://flexaccess.dev/flextunnel/android#install) |
| Linux, macOS, Windows | [CLI](#cli) | client and server | [CLI guide](https://flexaccess.dev/flextunnel/cli#install) |
| Containers | `ghcr.io/flexaccessdev/flextunnel` | client and server | [Server](https://flexaccess.dev/flextunnel/server#container), [client](https://flexaccess.dev/flextunnel/from-containers) |

The macOS app is signed and notarized. The Windows installer is unsigned, so
Windows warns about a copy downloaded with a browser; the desktop guide shows
how to avoid that. The mobile apps have to be signed with your own key or Apple
developer team before they install.

The CLI binaries, and the core libraries the mobile apps link, are on the
[Releases](https://github.com/flexaccessdev/flextunnel/releases) page with the
desktop installers.

### CLI

On Linux and macOS, for your user only (`~/.local/bin`, no root):

```sh
curl -sSL https://flexaccessdev.github.io/flextunnel/install.sh | bash
```

On Windows, system-wide, from an elevated PowerShell:

```powershell
irm https://flexaccessdev.github.io/flextunnel/install.ps1 | iex
```

The scripts verify the binary's SHA-256 checksum. Their options (prereleases, a
pinned tag, download only) and the supported targets are in the
[CLI guide](https://flexaccess.dev/flextunnel/cli#install).

## Documentation

User guides live on flexaccess.dev:

- [Get started with the CLI](https://flexaccess.dev/flextunnel/cli) — the
  client on Linux, macOS and Windows: install, its key, destinations,
  `--quick`, the status pages, `client control` and `client status`, and
  running a client under systemd.
- [Set up a server on Linux](https://flexaccess.dev/flextunnel/server) — keys,
  authorized clients, the server config, systemd or a container, and relays.
  On macOS and Windows, the desktop app runs the server.
- [Configuration and routing](https://flexaccess.dev/flextunnel/config) — every
  command, flag and config key; routing, host aliases, port forwards, relays,
  the connection lifecycle, and the Linux UDP buffer limit.
- [Use the proxy from your apps](https://flexaccess.dev/flextunnel/proxy) —
  `curl`, `git`, `kubectl`, browsers, HTTP-proxy-only tools, `ssh`, `socat`
  adapters and custom bind addresses.
- [The macOS and Windows app (client and server)](https://flexaccess.dev/flextunnel/desktop),
  [the iOS app](https://flexaccess.dev/flextunnel/ios) and
  [the Android app](https://flexaccess.dev/flextunnel/android).

The annotated [`client.toml.example`](client.toml.example) and
[`server.toml.example`](server.toml.example) list every config key.

## Build from source

```sh
cargo build --release
# binary: target/release/flextunnel
```

Requires a recent Rust toolchain (edition 2024). A bare `cargo build --release`
uses the workspace's default members and builds the CLI, but not
the iOS static library or the Android shared library. To cross-build the CLI
for Linux amd64 + arm64 via Docker, use `./build-linux.sh`.

The Android app's `libflextunnel.so` comes from `./build-android.sh` (cargo-ndk
and an Android NDK), which builds only the ABI of the host's own CPU:
arm64-v8a on an Apple-silicon Mac, x86_64 on an x86_64 Linux or Mac. From a
machine of the other kind, `ci/unix/remote.sh -H macvm run ./build-android.sh
release` builds the working tree on macvm, and `ci/unix/remote.sh -H macvm
fetch dist/android/jniLibs/arm64-v8a dist/android/jniLibs/arm64-v8a` brings it
back.

The desktop app is built with `cargo build --release -p flextunnel-desktop`
(macOS and Windows only); bundling and packaging are in
[its README](crates/flextunnel-desktop/README.md).

## Development docs

- [flexaccess-iroh docs](https://github.com/flexaccessdev/flexaccess-iroh/tree/main/docs) —
  the iroh transport layer shared with [tunnel-rs](https://github.com/flexaccessdev/tunnel-rs)
  and [ezvpn](https://github.com/flexaccessdev/ezvpn):
  [relays and address lookup](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relays-and-address-lookup.md)
  (default vs custom relays, relay hints, the per-relay startup probe, relay auth
  tokens). Running your own relay is on the website:
  [Self-host a relay](https://flexaccess.dev/relays/self-hosting).
- [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys) — the
  app-independent ML-DSA-87 key format and tooling shared with tunnel-rs: the
  `mldsa87-sec:` / `mldsa87-pub:` tokens, `mldsa87-id:` public key IDs and
  `SHA384:` server fingerprints, key files, authorized-clients files
  ([key-format specification](https://github.com/flexaccessdev/flexaccess-keys/blob/main/docs/key-format.md)),
  and the client and server key CLI. flextunnel uses the same
  crate, through flexaccess-iroh, for parsing and verification and adds only
  its own authentication context.
- [`docs/architecture.md`](docs/architecture.md) — how it works: connection
  lifecycle (fixed ALPN, auth handshake, per-stream protocol), module map,
  concurrency model, the client's per-destination connection policy, security
  boundaries, and reference constants.
- [`docs/local-ci.md`](docs/local-ci.md) — clippy and tests on all three host
  platforms via `ci/all.sh`; Linux/macOS run natively on the current host and
  the other platforms use SSH. Also releasing without GitHub Actions, with
  `scripts/publish-release.sh`.
- [`docs/macos-signing.md`](docs/macos-signing.md) — signing and notarizing the
  macOS app, locally and in the release workflow.
- [`docs/benchmarks.md`](docs/benchmarks.md) — what a forward or `client nc`
  carries, what limits it, the Linux UDP buffer limit worth raising, and the
  measurements of the current version against an earlier one.
- [`docs/roadmap.md`](docs/roadmap.md) — the roadmap: an index of the topic
  roadmaps, and the items under consideration that have no document of their
  own (dynamic configuration, for when uptime matters).
- [`docs/http-proxy-roadmap.md`](docs/http-proxy-roadmap.md) — remaining HTTP
  proxy work.
- [`docs/quick-mode-roadmap.md`](docs/quick-mode-roadmap.md) — scriptable
  quick mode, for non-interactive use.
- [`crates/flextunnel-desktop/README.md`](crates/flextunnel-desktop/README.md)
  — working on the desktop app: building, packaging and its layout.

## How it relates to ezvpn

flextunnel and [**ezvpn**](https://github.com/flexaccessdev/ezvpn) are two
layers of one platform: ezvpn the network layer, flextunnel the app layer, and
they run side by side. They share the transport and the authentication, both
from [flexaccess-iroh](https://github.com/flexaccessdev/flexaccess-iroh): the
same iroh transport with its relays, relay failover and address lookup, and the
same mutual, session-bound ML-DSA-87 handshake over [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys)
keys, each with its own domain-separation context and ALPN.

They differ in what they carry. ezvpn creates a TUN device, which its CLI needs
root for, and sends IP packets in unreliable QUIC datagrams, so a whole subnet
is reachable from every app. flextunnel exposes SOCKS5/HTTP proxy listeners and
port forwards, runs with ordinary user privileges, and carries TCP connections
in reliable QUIC streams. It isn't a VPN, so it runs next to ezvpn or another
VPN. See [flexaccess.dev](https://flexaccess.dev/) for how the two combine.

## License

MIT — see [LICENSE](LICENSE).
