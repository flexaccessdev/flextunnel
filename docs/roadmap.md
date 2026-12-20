# Roadmap

Possible extensions, not implemented features. Each topic with a document of
its own is listed in the index; this file holds the items that have no
document of their own.

## Index

- [HTTP proxy](http-proxy-roadmap.md): the remaining HTTP proxy work. HTTP
  proxy support is implemented on the client side; the wire protocol and
  server stay front-end-agnostic.
- [Duplicate-id detection](duplicate-detection-roadmap.md): non-ephemeral
  client ids and their pitfalls, a signaling-server path for prompt
  duplicate-server detection, and client-side acknowledgement and flagging
  of duplicates.
- [Scriptable quick mode](quick-mode-roadmap.md): `--quick` on both sides
  with no terminal: inputs as flags and stdin, JSON-lines output, and a
  lifecycle a script can drive.
- [Client blocking mode](#client-blocking-mode): refusing targets that no
  destination routes instead of connecting them directly.
- [Loopback refusal in the mobile apps](#loopback-refusal-in-the-mobile-apps):
  marking a destination whose server turned its implicit loopback off, as the
  desktop app does.
- [Under consideration](#under-consideration): items not yet planned.
  - [Dynamic configuration](#dynamic-configuration)

## Client blocking mode

Today the proxy listeners **always direct-connect** a target that no
destination routes (split-tunneling), and this is the same for the desktop
and iOS clients (they share the same core). A future client option — likely
`routed_mode = "block" | "direct"` (default `"direct"`) — will let a client
instead **refuse** such a connection, returning a SOCKS5 error to the local
app rather than falling back to a direct connection. This is aimed mainly at
the desktop client, where blocking unrouted traffic can be preferable to
letting it leak out directly; the iOS client keeps defaulting to
direct-connect. (A server's `0x02` rejection of a target off its own routed
set is a separate, server-side control and is unaffected.)

## Loopback refusal in the mobile apps

A destination's `<name>.localhost.flextunnel.internal` reaches its server's
loopback only while the server serves its implicit loopback
(`allow_implicit_loopback`, on by default). The client recognizes the name
either way, so with the setting off the server refuses it. The desktop app
shows this: its routes section marks the loopback name "server: not allowed"
when the server's latest status lists no implicit loopback
(`config::loopback_refused`, from `ServerRoutes::implicit_loopback`).

The iOS and Android apps only say it in words ("unless the server turns its
loopback off") in the destination editor, the status sheet and the forwarding
screen. To mark it as the desktop app does, they need the server's answer
during a session, not only in the editor:

- **What they have.** Each asks a server for its routes once, from the
  destination editor's fetch button (`flextunnel_fetch_server_routes`). That
  answer is `ServerRoutes::importable`: the core takes
  `IMPLICIT_LOOPBACK_ROUTE` out of it, so it can fill a destination's fields,
  and the flag goes with it.
- **What it takes.** A session already reads each server's routes, loopback
  included (`DestinationStatus::server_routes`, which the desktop app uses),
  but the FFI's session status (`flextunnel_status`,
  `FlextunnelNative.status`) leaves them out. It would carry whether the
  server serves its loopback. Then a badge on the loopback row of the iOS
  status sheet and forwarding screen and of the Android home screen's
  destination row, worded like the desktop's.
- **The site.** Refresh the mockups in
  `../flexaccess.dev/src/guides/flextunnel/ios-mockups.tsx` and
  `android-mockups.tsx` when the labels change.

## Under consideration

### Dynamic configuration

#### Today: apply on save

The desktop app applies a saved change at once, as described in
[its README](../crates/flextunnel-desktop/README.md); for the client's routing
table, see [the architecture guide](architecture.md#routing-client). This is a
convenience: it saves people from changing a setting and forgetting to
restart. A change restarts only the part it touches:

- a server change restarts the server, never the client;
- a destination's change reconnects that destination, never the others or
  the server;
- a proxy port change rebinds that port, never the other.

The touched part may blip briefly. For example, a request held for a
destination that a save removes, or a request whose handshake straddles the
save, can fail. A reconfigure does not account for this exactly:

- each routing table gets a fresh hold budget, so for up to
  `TUNNEL_RECOVERY_HOLD` after a save, held requests can exceed
  `MAX_HELD_CONNS`;
- a close cut short by the session's runtime shutting down is not resumed.

Holding requests exists for reconnecting after a dropped link, not for
reconfiguring.

#### Later: configuration for when uptime matters

When a deployment needs changes to land without even a brief blip, the
configuration could graduate to a dynamic source, such as a database-backed
config that clients and servers watch. Changes would then apply as a
continuous stream rather than as saves. That design would need:

- **Exact accounting across reconfigures.** Requests held under an old
  routing table count against the same caps as the new one, and each kept
  destination keeps its share of the hold budget.
- **Closes that always finish.** A close cut short is resumed by the next
  one, even on another runtime, so a removed destination never keeps its
  sockets.
- **Routing at request time.** A request routes by the table current when it
  is read, not when it was accepted.
- **Servers reconfigured in place.** Server settings such as allowlists and
  routed lists change without restarting the server, keeping its clients
  connected.

The branch `desktop-apply-on-save` explored the first three on top of apply on
save. It has a hold ledger shared across routings, resumable closes in
`ClientEndpoint`, and listener routing taken after the handshake. Its iroh
change, a later `Endpoint::close` finishing one that was cut short, is on the
iroh fork's `flextunnel-1.5.0-apply-on-save` branch. That branch is a starting
point, not a design: it grew one review finding at a time, so a real design
should begin from the invariants above.
