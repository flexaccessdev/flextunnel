# Status JSON reference

The client's status pages are described in the user guide:
[Status pages](https://flexaccess.dev/flextunnel/cli#status-pages). This is
the field reference for the JSON variants, for scripts.

## Client: `http://flextunnel.internal/status.json`

```sh
curl -sS -x socks5h://127.0.0.1:1080 http://flextunnel.internal/status.json
curl -sS -x http://127.0.0.1:8081 http://flextunnel.internal/status.json
```

Top level: `version` (the release), `protocol` (the protocol version, which a
server must match to connect), `socks_listen`, `http_listen`,
`idle_timeout_secs`, the routing table under `routes`, and one entry per destination under
`destinations`.

Each `routes` entry:

| Field | Meaning |
|---|---|
| `rule` | The rule as configured. |
| `kind` | `loopback`, `exact`, `wildcard`, `catch-all` or `network`. |
| `destination` | The destination the rule sends to. |
| `server` | Whether that destination's server routes it too: `loopback`, `allowed`, `partly allowed`, `not allowed`, `unchecked` (destination not used yet) or `held` (an embedder such as the desktop app holds the destination until it can set it up; the client refuses what it matches rather than connect it directly). |
| `server_last_known` | `server` comes from an earlier read: the latest is still running or failed. |
| `within` | Other destinations' broader rules this one lies inside, as a list of `{rule, destination}`. |
| `narrower` | Other destinations' narrower rules that lie inside this one, as a list of `{rule, destination}`. |

Each `destinations` entry: `name`, `loopback_host`, `server_node_id`, `state`
(`idle`, `connecting`, `connected`, `backoff` or `failed`), `connected_secs`,
`open_streams`, `waiting`, `client_node_id`, `failed_attempts`,
`next_attempt_secs`, `last_error`, `routed_domains`, `routed_cidrs`,
`relay_urls`, `server_routes` (the server's `routed_domains` and
`routed_cidrs` as read on its latest connection, `null` before one),
`server_routes_error`, `server_routes_pending` (a connection is reading them
again), and `server_status`.

A destination reads its server's lists each time it connects, so its rules
show as `unchecked` until its first use.

## Server: `http://flextunnel.internal/servers/<name>/status.json`

Fetching it connects to that server if it is not connected.

```sh
curl -sS -x socks5h://127.0.0.1:1080 http://flextunnel.internal/servers/machine1/status.json
```

Fields: `version`, `protocol`, `server_node_id`, `routed_domains`, `routed_cidrs`,
`host_aliases`, and duplicate-id blocklist counts under
`duplicate_id_blocklist`.
