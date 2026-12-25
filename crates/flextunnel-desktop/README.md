# flextunnel-desktop

The native desktop app for [flextunnel](../..) — a system-tray app for **macOS
and Windows** with two roles of equal weight, either one optional: a
**client** of any number of flextunnel servers elsewhere (destinations,
connected on demand, behind a local SOCKS5/HTTP proxy and port forwards), and
this computer's own **server**, run in-process. Nothing ever needs a terminal.

**Using the app** — install, keys, destinations, the proxies and forwards, the
server role, the tray, logs and where settings live — is covered by the user
guide at <https://flexaccess.dev/flextunnel/desktop> (install:
[#install](https://flexaccess.dev/flextunnel/desktop#install)). This README is
for working on the app.

It embeds [`flextunnel-core`](../flextunnel-core) directly (no FFI layer) and is
built on [iced](https://iced.rs/)'s daemon runtime: the process lives in the
menu bar / system tray and keeps running with no window open, so closing the
window loses nothing — the tray owns the lifecycle and re-opens it on demand.

## Build from source

macOS and Windows only — the crate depends on platform keychain and tray
backends, its dependencies are gated to those targets, and its `build.rs`
refuses any other target. It is kept out of the workspace default members so a
server-side `cargo build` on Linux never touches it. Build it explicitly:

```sh
cargo build --release -p flextunnel-desktop
# binary: target/release/flextunnel-desktop
# locally built binaries aren't quarantined — no Gatekeeper/SmartScreen workaround needed
```

That produces the bare executable, **not** an app bundle — on macOS it will show
a Dock icon instead of running as a pure menu-bar app because it has no
`Info.plist`. For the proper bundle, build it the way CI does with
[`cargo-packager`](https://github.com/crabnebula-dev/cargo-packager) (macOS
`.app`/`.dmg`, Windows `.msi`):

```sh
cargo install cargo-packager        # or: cargo binstall cargo-packager
cargo packager --release -p flextunnel-desktop --formats app   # or wix
# bundle: target/release/flextunnel.app
```

The macOS `.dmg` comes from [`build-macos-dmg.sh`](../../build-macos-dmg.sh)
at the repo root (needs `brew install create-dmg`), which signs and notarizes
that `.app` ([`docs/macos-signing.md`](../../docs/macos-signing.md); pass
`--unsigned` to build without an Apple Developer account), wraps it and gives the mounted volume [`icons/dmg-volume.icns`](icons/dmg-volume.icns) — a
drive with the app icon on it. Regenerate that icon with
`uv run icons/make-dmg-volume-icon.py` after changing the app icon.

Requires a recent Rust toolchain (edition 2024).

## Settings store for development

The app keeps its settings in the `flextunnel` folder of the platform's local
data directory, one file per role, so that a file that can't be read costs the
other role nothing:

| File | Holds |
| --- | --- |
| `client.json` | the auth keys and the client: its proxy ports, destinations and forwards |
| `server.json` | the server: its identity, authorized clients and tunnel set |
| `app.json` | whether the first-launch login-item registration has happened |

A change to one role writes that role's file only. Each role's secrets ride
in its own file — the auth-key secrets and the destinations' relay auth
tokens in `client.json`, the server's identity key, authentication key and
relay auth token in `server.json` — sealed (AES-256-GCM) under a random
master key held in the system keychain ("Flextunnel Safe Storage"), with a
sealed-format version per role. Two environment variables change that for
development and tests:

- **`FLEXTUNNEL_DEV_CONFIG`** (`1` for the `dev` folder inside the settings
  folder, or an explicit directory path) keeps the same three files there with
  their secrets in plaintext, so an unsigned rebuild loop doesn't trigger the
  keychain access prompt on every launch. **Never set it for a real install**
  — the secrets are stored unencrypted.
- **`FLEXTUNNEL_KEYCHAIN=mock`** keeps the real sealed store but holds its
  master key in an in-memory keychain instead of the system one, so an e2e or
  QA run never blocks on a keychain prompt (macOS asks again after every
  unsigned rebuild). The key is gone when the app quits, so the run uses a
  `mock` folder of its own inside the settings folder, emptied at every start;
  the real keychain and settings files are never touched. Any other value is
  refused, and it can't be combined with `FLEXTUNNEL_DEV_CONFIG`.

Keys saved by v0.0.128 or earlier are not read or converted: an auth key and
a public key ID now end in a checksum, and a public key ID starts with
`mldsa87-id:`. Both roles' sealed-format versions changed with that, so a role
that has saved secrets opens locked, on its "can't be read" warning (see
Settings store under [Recovery](#recovery)), and the client keys and the
authorized clients saved under `mldsa87-sha384:` IDs are left out. Generate
the client keys and the server's authentication key again, and authorize each
client by its new public key ID. The server's identity key is unchanged: quit
at the warning, export it with the version that saved it, and import it after
starting fresh to keep the endpoint id.

Settings saved by v0.0.126 or earlier, in one `profiles.json`, are not read or
converted: the app starts with empty settings and leaves that file where it
is. As on any first launch, it registers itself to start at login, unless the
system's own settings have that switched off; a switch-off made from the
app's tray menu is not remembered across that update.

A dev store (either variable) never touches the login item, so a debug or test
binary neither registers itself to start at login nor re-points a real
install's login item at itself.

## Recovery

What a user does when the server's identity or authentication key is lost, or
a role's settings file can't be read (the *Replace…*, *Export key…* and
*Import key…* actions, and the locked role's **Quit**, **Not now** and
**Start fresh**), is in the user guide:
[Recovery](https://flexaccess.dev/flextunnel/desktop#recovery). Keep it in
step with the views in `view.rs` and `app.rs`.

## How it fits together

```
src/main.rs     entry point; boots the iced daemon and the tray
   app.rs       the daemon state machine (sidebar + detail pane + tray glue)
   view.rs      the window UI (sidebar, client + destination + server panes, modals)
   tray.rs      system-tray icon + client/server status menu
   server_session.rs  the in-process server: one session, connected clients
   autostart.rs login-item registration (LaunchAgent / Run key)
   tunnel.rs    background controller: the client session + the server session
   config.rs    settings persistence (a file per role + the keychain master key)
   icon.rs      tray glyph rendered at runtime
   style.rs     iced theme
   logging.rs   log ring + file, lines attributed to client or server
```

The login item is a LaunchAgent plist in `~/Library/LaunchAgents` on macOS and
a `HKCU\…\CurrentVersion\Run` value on Windows.

For the tunnel protocol, transport, and security model, see the
[flextunnel README](../../README.md).
