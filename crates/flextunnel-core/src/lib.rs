//! flextunnel
//!
//! A SOCKS5/HTTP-proxy- and port-forward-over-QUIC split tunnel via iroh P2P
//! connections. A client names several servers as *destinations* and may run
//! local SOCKS5/HTTP proxy listeners and loopback forwards; a routed target is
//! a reliable QUIC bi-stream to its destination's server — connected on first
//! use, closed when idle — which resolves DNS and connects from its own
//! network. Uses a fixed ALPN for
//! protocol selection, ML-DSA-87 keypairs for authentication in both
//! directions (a server key each client pins, client keys the server
//! authorizes), and TLS 1.3/QUIC with an ML-KEM-1024 key exchange for
//! encryption. Neither side needs admin/root (no TUN device).
//!
//! This is the reusable core library, consumed by the `flextunnel` CLI binary
//! (`flextunnel-cli`), the desktop app (`flextunnel-desktop`), and the iOS C FFI
//! staticlib (`flextunnel-ffi`).

// Re-exported so downstream crates (CLI, desktop) can name iroh types (e.g.
// `EndpointId`) without declaring their own iroh dependency, which would risk
// a version skew against the one the core is built with.
pub use iroh;

// Same for the shared iroh transport crate (relay config and probe, endpoint
// building, the server's in-place home-relay failover, the ML-KEM-1024 TLS
// provider) that `transport` builds on, and the shared FlexAccess key crate
// (`mldsa87-sec:` / `mldsa87-pub:` tokens, `mldsa87-sha384:` authorized-keys
// entries and `SHA384:` server fingerprints, key files, authorized-keys
// parsing) that `auth` builds on: the version the transport crate signs and
// verifies with, through its re-export.
pub use flexaccess_iroh;
pub use flexaccess_iroh::flexaccess_keys;

pub mod app;
pub mod auth;
pub mod blocklist;
pub mod config;
pub mod error;
pub mod forwards;
pub mod lock;
pub mod proxy;
pub mod secret;
pub mod server;
pub mod transport;
