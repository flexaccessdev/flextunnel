# Roadmap: scriptable quick mode

`client start --quick` and `server start --quick` set up a throwaway tunnel
with no key files and no config. Today they need a person at both terminals.
This roadmap is for running them from a script (a CI job, a test harness or an
ssh one-liner) with nothing typed. These are possible extensions, not
implemented features.

## Today

- **Order of the exchange.** The client starts first and prints the public key
  ID of a key made for the session. The server prompts for that key ID, then
  prints its EndpointId and key fingerprint. The client prompts for those two
  and for its proxy ports.
- **Terminals.** Both sides refuse a stdin that is not a terminal, so a piped
  run fails fast instead of hanging on a prompt.
- **The client panel.** The client runs the control panel in its own terminal,
  with no stderr logger, and quitting the panel disconnects. It has no control
  socket and takes no lock, so any number of quick sessions can run, and
  `client control`, `client status` and `client nc` never reach one.
- **The server.** It exits if no client connects within five minutes, and once
  one has, it runs until it is killed.

What stays the same in scripted use: nothing is persisted, each side makes its
keys for the session, the server proves its key first, it admits the one
client key it was given, and there is no lock.

## Inputs without prompts

- **Server:** `--client-key <mldsa87-id:…>` admits that key and skips the
  prompt.
- **Client:** a headless run takes the server's EndpointId and fingerprint
  from one JSON line on stdin, read after it prints its own key ID. Flags
  cannot carry them, because the server only exists after it has been given
  the client's key, which the client prints once it is already running. Its
  proxy ports come from `--socks-port` and `--http-port`, and a port not given
  is off rather than prompted for. Port `0` binds any free port, which a
  script running several sessions needs; the chosen port is reported (see
  below).
- **Nothing secret crosses.** A key ID, an EndpointId and a fingerprint are
  all public, so passing them on argv or stdin leaks nothing. The fingerprint
  still has to reach the client over a channel the script trusts (an ssh
  session's stdout, say), just as it must when typed: it is what the server's
  key is checked against.

## Machine-readable output

With `--json`, each side writes one JSON object per line on stdout, and logs
go to stderr:

| Side | Event | Fields |
| --- | --- | --- |
| client | `client_key` | `public_key_id` |
| server | `ready` | `endpoint_id`, `fingerprint` |
| client | `listening` | `socks_addr`, `http_addr` (bound addresses, so port `0` is resolved) |
| client | `connected` / `disconnected` | the path in use (direct or relay); for a disconnect, the reason |
| both | `exit` | `reason` (for example, the key was rejected, or the wait ran out) |

The schema would be documented next to the `status.json` fields in the user
guide ([The JSON fields](https://flexaccess.dev/flextunnel/cli#status-json)).
The client's `status.json` page, reached through its own proxy, already works
for a session that has a proxy port.

## Lifecycle

- **Ending a client.** A headless client runs until SIGINT/SIGTERM or until
  its stdin closes. Stdin closing is the headless form of quitting the panel,
  so a coprocess ends when its script does.
- **Exit codes.** A client that never connected, or whose key the server
  rejected, exits nonzero. An optional `--connect-timeout <secs>` bounds the
  wait for the first connection.
- **The server's wait.** The five-minute wait for the first client becomes
  `--wait-secs`. A new `--exit-after-client` stops the server once its one
  client has been gone for longer than a grace period, so a scripted server
  does not outlive its session.

## Sketch

```sh
coproc CLIENT { flextunnel client start --quick --headless --json --socks-port 0; }
key=$(head -n1 <&"${CLIENT[0]}" | jq -r .public_key_id)
ssh host flextunnel server start --quick --json --client-key "$key" --exit-after-client \
  | jq -c --unbuffered 'select(.event == "ready") | {server_id: .endpoint_id, server_fingerprint: .fingerprint}' \
  >&"${CLIENT[1]}" &
# read the client's `listening` and `connected` lines, then use the SOCKS port
```

## Out of scope

- **Persisted keys or config.** A setup that outlives a session is what the
  regular `client start` and `server start` are for.
- **A control socket or named quick sessions.** Either would bring back the
  instance names that "one client per user" removed, and the limit with them.
  A quick session reports through its JSON lines instead.

## Under consideration

- **Server first, one-time token.** The server would start first and print
  its EndpointId, its fingerprint and a one-time enrollment token. The client
  would take all three as flags, make its key, and prove the token once to
  have that key admitted. A plain pipeline (`ssh host … | flextunnel client
  start --quick …`) would then do, with no coprocess. It is a protocol change
  (the token rides the handshake once) and needs its own design for replay
  and for the token's lifetime.
- **`--headless` or no terminal.** Headless could be an explicit flag or be
  inferred when stdin is not a terminal. Today a non-terminal stdin is an
  error that catches a mistaken pipe, so an explicit flag keeps that.
- **Windows.** A coprocess's stdin EOF works the same way there, but signals
  map to Ctrl-C/Ctrl-Break. The `exit` event and exit codes have to match
  across platforms.
