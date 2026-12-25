//! flextunnel authentication: flexaccess-iroh's mutual, session-bound
//! ML-DSA-87 transcript under flextunnel's own domain-separation context.
//!
//! The transcript — each side signing its connection's TLS exporter output,
//! on ML-KEM-1024 sessions only — is the shared [`flexaccess_iroh::auth`] one,
//! and the key format and files (`mldsa87-sec:` / `mldsa87-pub:` tokens, a
//! public key's SHA-384 as a `mldsa87-id:` public key ID or a `SHA384:`
//! server fingerprint, authorized-clients files) are
//! [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys)'. A
//! private token and a public key ID each end in a checksum, so a mistyped
//! one is refused where it is read: by the loaders and parsers here. This
//! module owns only what makes it flextunnel's: the context, the key-file
//! loaders, and which clients a server admits ([`AuthorizedClients`]), for
//! good or each until a date ([`ExpiringClients`]).
//!
//! On every connection the server proves its key first. The client checks
//! that proof against the fingerprint it pinned for the server before it sends
//! anything else, then proves its own key, which the server must find among
//! its authorized clients. Neither proof rests on iroh's Ed25519 endpoint ids,
//! which only route.
//!
//! Quick mode runs the same exchange with a keypair each side makes for the
//! session: the server admits the one client whose public key ID was entered
//! on it, and the client pins the fingerprint the server shows.
//!
//! Generate a client's key with `flexaccess-keys generate-client-key` and a
//! server's with `generate-server-key`; a client key's public key ID is
//! `flexaccess-keys show-client-key`, a server key's fingerprint
//! `flexaccess-keys show-server-key`.

use anyhow::{Context, Result};
use flexaccess_iroh::auth::{verify_client_session_signature, verify_server_session_signature};
use flexaccess_iroh::flexaccess_keys::{self, PublicKey};
use iroh::endpoint::Connection;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::Semaphore;

pub use flexaccess_iroh::auth::{AuthError, ClientKey, ServerKey};
pub use flexaccess_iroh::flexaccess_keys::{AuthorizedClient, Fingerprint, PublicKeyId};

/// flextunnel's domain-separation context for both proofs, so a proof made
/// for another FlexAccess application sharing the key format and transcript
/// never passes here.
const AUTH_CONTEXT: &[u8] = b"flextunnel-auth-v1";

/// Clients whose authorization ends at a date, in a store the embedder keeps
/// and may change while the server runs: the server asks it at each handshake
/// and again while a client stays connected, so a renewal or a removal made
/// there takes effect with no restart.
pub trait ExpiringClients: Send + Sync + std::fmt::Debug {
    /// When the authorization of the client `id` names ends, or `None` for a
    /// client the store does not hold. Called on a blocking thread, by no
    /// more than [`MAX_STORE_LOOKUPS`] of them at once.
    fn expires_at(&self, id: &PublicKeyId) -> Result<Option<SystemTime>>;
}

/// How many lookups an expiring-clients store is asked at once. A lookup
/// takes the store a moment, so these are never all in use while it answers;
/// while it does not, they are all that is left with it. A lookup that its
/// asker gave up on (a handshake past its deadline, a connection closed) is
/// still the store's to finish, on a thread of the pool that name resolution
/// shares: without a limit, what a stuck store has outstanding would grow
/// with every connection that came and went meanwhile.
pub const MAX_STORE_LOOKUPS: usize = 16;

/// The clients a server admits. flexaccess-keys has a type of the same name
/// for the list alone, held here by path as [`Self::List`]. A server is in
/// one mode: its clients either never expire ([`Self::List`]) or all do
/// ([`Self::Expiring`]).
#[derive(Clone, Debug)]
pub enum AuthorizedClients {
    /// The clients of an authorized-clients file.
    List(flexaccess_keys::AuthorizedClients),
    /// Quick mode: the one client this entry names, entered on the server for
    /// the session.
    One(AuthorizedClient),
    /// The clients of an expiring-clients store, each admitted until its own
    /// date. Made by [`Self::expiring`].
    Expiring {
        store: Arc<dyn ExpiringClients>,
        /// The lookups the store may be asked at once
        /// ([`MAX_STORE_LOOKUPS`]).
        lookups: Arc<Semaphore>,
    },
}

/// What a server makes of a client's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// One of the server's clients, until `until` where its authorization
    /// expires.
    Admitted { until: Option<SystemTime> },
    /// Not a client of this server.
    Unknown,
    /// A client of this server whose authorization ended at `at`.
    Expired { at: SystemTime },
}

impl AuthorizedClients {
    /// The clients of the expiring-clients store `store`.
    pub fn expiring(store: Arc<dyn ExpiringClients>) -> Self {
        Self::Expiring {
            store,
            lookups: Arc::new(Semaphore::new(MAX_STORE_LOOKUPS)),
        }
    }

    /// Whether `public` is a key this server admits right now. That its
    /// holder is on the connection is [`verify_client_proof`]'s to say.
    ///
    /// An expiring-clients store that cannot be read admits nobody.
    pub async fn admission(&self, public: &PublicKey) -> Admission {
        let listed = |listed: bool| match listed {
            true => Admission::Admitted { until: None },
            false => Admission::Unknown,
        };
        match self {
            Self::List(clients) => listed(clients.contains(public)),
            Self::One(client) => listed(client.id().matches(public)),
            Self::Expiring { store, lookups } => {
                match expires_at(store, lookups, public.id()).await {
                    Ok(None) => Admission::Unknown,
                    Ok(Some(at)) if at <= SystemTime::now() => Admission::Expired { at },
                    Ok(Some(until)) => Admission::Admitted { until: Some(until) },
                    Err(e) => {
                        log::error!(
                            "Could not read the expiring clients, so none is admitted: {e:#}"
                        );
                        Admission::Unknown
                    }
                }
            }
        }
    }

    /// Wait for the authorization of a client admitted until `until` to end,
    /// and say how it did: [`Admission::Expired`], or [`Admission::Unknown`]
    /// for a client removed from the store. Never returns for a client whose
    /// authorization does not expire.
    ///
    /// The store is asked again at `until`, and every `recheck` before then,
    /// so the wait follows a renewal and ends soon after a removal or an
    /// earlier date. While the store cannot be read the last date it gave
    /// stands: a busy store drops nobody, and extends nobody either. Nor
    /// does one that is slow to answer: no answer is waited for longer than
    /// `answer_wait` past that date, which is the time the look made at the
    /// date itself has to see a renewal.
    pub async fn until_expired(
        &self,
        public: &PublicKey,
        until: Option<SystemTime>,
        recheck: Duration,
        answer_wait: Duration,
    ) -> Admission {
        let (Self::Expiring { store, lookups }, Some(mut until)) = (self, until) else {
            return std::future::pending().await;
        };
        let id = public.id();
        let left = |until: SystemTime| {
            until
                .duration_since(SystemTime::now())
                .unwrap_or(Duration::ZERO)
        };
        loop {
            tokio::time::sleep(left(until).min(recheck)).await;
            let lookup = expires_at(store, lookups, id);
            let answer = tokio::time::timeout(left(until) + answer_wait, lookup)
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer by the client's date")));
            match answer {
                Ok(None) => return Admission::Unknown,
                Ok(Some(at)) if at <= SystemTime::now() => return Admission::Expired { at },
                Ok(Some(renewed)) => until = renewed,
                Err(e) if until <= SystemTime::now() => {
                    log::warn!("Could not read the expiring clients: {e:#}");
                    return Admission::Expired { at: until };
                }
                Err(e) => log::warn!("Could not read the expiring clients: {e:#}"),
            }
        }
    }
}

/// Ask `store` for a client's date, off the async threads: a store is a file
/// or a database, and may wait on another process that is writing it.
///
/// One of `lookups` is held from before the store is asked until it has
/// answered, whether or not the answer is still waited for. A caller that
/// gives up while waiting for one leaves nothing behind.
async fn expires_at(
    store: &Arc<dyn ExpiringClients>,
    lookups: &Arc<Semaphore>,
    id: PublicKeyId,
) -> Result<Option<SystemTime>> {
    let lookup = lookups.clone().acquire_owned().await;
    let lookup = lookup.context("The expiring-clients lookups are closed")?;
    let store = store.clone();
    tokio::task::spawn_blocking(move || {
        let _lookup = lookup;
        store.expires_at(&id)
    })
    .await
    .context("The expiring-clients lookup did not finish")?
}

/// The server's proof for `conn`, sent with its public key before anything
/// else on the connection.
pub fn sign_server_proof(key: &ServerKey, conn: &Connection) -> Result<String> {
    Ok(key.sign_session(AUTH_CONTEXT, conn)?)
}

/// Whether the server's `public_key` token is the key `pinned` names and
/// `signature` proves it on `conn`. A malformed key is simply `false`, and so
/// is any proof on a session that is not ML-KEM-1024.
pub fn verify_server_proof(
    pinned: &Fingerprint,
    conn: &Connection,
    public_key: &str,
    signature: &str,
) -> bool {
    public_key.parse::<PublicKey>().is_ok_and(|public_key| {
        verify_server_session_signature(pinned, &public_key, AUTH_CONTEXT, conn, signature)
    })
}

/// The client's proof for `conn`. Send it only once [`verify_server_proof`]
/// passed.
pub fn sign_client_proof(key: &ClientKey, conn: &Connection) -> Result<String> {
    Ok(key.sign_session(AUTH_CONTEXT, conn)?)
}

/// Whether `signature` proves `public` on `conn`. Whether `public` is a key
/// the server admits is [`AuthorizedClients::admission`]. `false` on a session
/// that is not ML-KEM-1024.
pub fn verify_client_proof(public: &PublicKey, conn: &Connection, signature: &str) -> bool {
    verify_client_session_signature(public, AUTH_CONTEXT, conn, signature)
}

/// Generate a fresh server authentication key: quick mode's, made for one
/// session and never stored. A regular server's comes from its key file.
/// Fails only when the system RNG is unavailable.
pub fn generate_server_key() -> Result<ServerKey> {
    let private = flexaccess_keys::PrivateKey::generate()
        .map_err(anyhow::Error::from)
        .context("Failed to generate a server authentication keypair")?;
    Ok(private.into())
}

/// Parse a server authentication key from its secret token
/// (`mldsa87-sec:...`): for a store that keeps the key as text, as the desktop
/// app's sealed store does. A CLI server's comes from its key file.
pub fn server_key_from_secret_str(secret: &str) -> Result<ServerKey> {
    let private = secret
        .trim()
        .parse::<flexaccess_keys::PrivateKey>()
        .map_err(anyhow::Error::from)
        .context("Invalid authentication private key")?;
    Ok(private.into())
}

/// Parse the fingerprint of a server's authentication key, which a client pins
/// (`SHA384:...`, as a server logs its own at startup and `flexaccess-keys
/// show-server-key` prints it).
pub fn parse_fingerprint(fingerprint: &str) -> Result<Fingerprint> {
    fingerprint
        .trim()
        .parse()
        .map_err(anyhow::Error::from)
        .context("Invalid key fingerprint")
}

/// Load a client secret key from a shared-format key file (a bare
/// `mldsa87-sec:...` token, or the token preceded by `#` header lines).
pub fn load_client_key_from_file(path: &Path) -> Result<ClientKey> {
    let private = flexaccess_keys::load_private_key(path).map_err(anyhow::Error::from)?;
    Ok(private.into())
}

/// Load a server's authentication key from a shared-format key file, the same
/// format a client's has.
pub fn load_server_key_from_file(path: &Path) -> Result<ServerKey> {
    let private = flexaccess_keys::load_private_key(path).map_err(anyhow::Error::from)?;
    Ok(private.into())
}

/// Load the server's authorized-clients file (the shared format: one
/// `mldsa87-id:...` public key ID per line, optional trailing comment,
/// `#` lines and blank lines ignored).
pub fn load_authorized_clients(path: &Path) -> Result<flexaccess_keys::AuthorizedClients> {
    flexaccess_keys::load_authorized_clients(path).map_err(anyhow::Error::from)
}

/// The public key ID (`mldsa87-id:...`) of `public`: what a client's
/// owner adds to the server's authorized-clients file to have it admitted, as
/// `flexaccess-keys show-client-key` prints it.
pub fn public_key_id(public: &PublicKey) -> String {
    public.id().to_string()
}

/// Parse one authorized-clients entry, a line of an authorized-clients file:
/// a public key ID (`mldsa87-id:...`), optionally followed by a comment
/// naming the client.
pub fn parse_authorized_client(entry: &str) -> Result<AuthorizedClient> {
    let entry = entry.trim();
    anyhow::ensure!(
        !entry.contains(['\n', '\r']),
        "An authorized-clients entry is one line"
    );
    let clients =
        flexaccess_keys::parse_authorized_clients(entry, "entry").map_err(anyhow::Error::from)?;
    clients.iter().next().with_context(|| {
        format!(
            "No public key ID: expected {}...",
            flexaccess_keys::PUBLIC_KEY_ID_PREFIX
        )
    })
}

/// An [`ExpiringClients`] store for tests: dates held in memory, set and
/// removed as a test goes, and unreadable on demand.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    #[derive(Debug, Default)]
    pub(crate) struct MemoryClients {
        dates: Mutex<HashMap<PublicKeyId, SystemTime>>,
        unreadable: AtomicBool,
        delay: Mutex<Duration>,
        asked: AtomicUsize,
        held: Mutex<bool>,
        released: Condvar,
    }

    /// While this lives, the store it is of answers no lookup: see
    /// [`MemoryClients::hold`].
    pub(crate) struct Held(Arc<MemoryClients>);

    impl Drop for Held {
        fn drop(&mut self) {
            *self.0.held.lock().unwrap_or_else(|e| e.into_inner()) = false;
            self.0.released.notify_all();
        }
    }

    impl MemoryClients {
        /// Authorize, or renew, `key`'s client until `expires_at`.
        pub(crate) fn set(&self, key: &ClientKey, expires_at: SystemTime) {
            let mut dates = self.dates.lock().unwrap();
            dates.insert(key.public_key().id(), expires_at);
        }

        pub(crate) fn remove(&self, key: &ClientKey) {
            self.dates.lock().unwrap().remove(&key.public_key().id());
        }

        /// Make every lookup fail from here on, or succeed again.
        pub(crate) fn set_unreadable(&self, unreadable: bool) {
            self.unreadable.store(unreadable, Ordering::Relaxed);
        }

        /// Keep every lookup from answering, those under way and those to
        /// come, until what this returns is dropped: a store that does not
        /// answer, for as long as a test says and no longer than the test.
        pub(crate) fn hold(self: &Arc<Self>) -> Held {
            *self.held.lock().unwrap() = true;
            Held(self.clone())
        }

        /// How many lookups the store has been asked for.
        pub(crate) fn asked(&self) -> usize {
            self.asked.load(Ordering::Relaxed)
        }

        /// Make every lookup take `delay` to answer from here on.
        pub(crate) fn set_delay(&self, delay: Duration) {
            *self.delay.lock().unwrap() = delay;
        }
    }

    impl ExpiringClients for MemoryClients {
        fn expires_at(&self, id: &PublicKeyId) -> Result<Option<SystemTime>> {
            self.asked.fetch_add(1, Ordering::Relaxed);
            let mut held = self.held.lock().unwrap();
            while *held {
                held = self.released.wait(held).unwrap();
            }
            drop(held);
            let delay = *self.delay.lock().unwrap();
            std::thread::sleep(delay);
            anyhow::ensure!(
                !self.unreadable.load(Ordering::Relaxed),
                "the test store is unreadable"
            );
            Ok(self.dates.lock().unwrap().get(id).copied())
        }
    }

    /// A date `ms` milliseconds from now.
    pub(crate) fn in_ms(ms: u64) -> SystemTime {
        SystemTime::now() + Duration::from_millis(ms)
    }

    /// A date `ms` milliseconds ago.
    pub(crate) fn ms_ago(ms: u64) -> SystemTime {
        SystemTime::now() - Duration::from_millis(ms)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{MemoryClients, in_ms, ms_ago};
    use super::*;
    use iroh::RelayMode;
    use iroh::endpoint::{Endpoint, presets};
    use std::io::Write;
    use tempfile::NamedTempFile;

    const ALPN: &[u8] = b"flextunnel/test/auth/0";

    /// How long past a date the tests' watchers wait for the store's answer.
    const ANSWER_WAIT: Duration = Duration::from_millis(100);

    fn server_key() -> ServerKey {
        generate_server_key().unwrap()
    }

    async fn endpoint() -> Endpoint {
        Endpoint::builder(presets::Empty)
            .relay_mode(RelayMode::Disabled)
            .crypto_provider(flexaccess_iroh::crypto::crypto_provider())
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// A connection from `client` to `server`, as both ends see it.
    async fn connect(client: &Endpoint, server: &Endpoint) -> (Connection, Connection) {
        let accepting = server.clone();
        let accept = tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let dialed = client.connect(server.addr(), ALPN).await.unwrap();
        (dialed, accept.await.unwrap())
    }

    #[test]
    fn key_files_load_through_the_shared_format() {
        let private = flexaccess_keys::PrivateKey::generate().unwrap();
        let key = ClientKey::from(private.clone());
        // A key file: the key's public key ID on a line above its private token.
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "{}", private.public_key().id()).unwrap();
        writeln!(file, "{}", private.to_token()).unwrap();
        assert_eq!(
            load_client_key_from_file(file.path()).unwrap().public_str(),
            key.public_str()
        );
        // A server's key file is the same file.
        assert_eq!(
            load_server_key_from_file(file.path()).unwrap().public_str(),
            key.public_str()
        );

        let mut authorized = NamedTempFile::new().unwrap();
        let id = public_key_id(&key.public_key());
        writeln!(authorized, "# clients\n{id} alice laptop").unwrap();
        let clients = load_authorized_clients(authorized.path()).unwrap();
        assert!(clients.contains(&key.public_key()));
        assert_eq!(clients.comment(&key.public_key()), Some("alice laptop"));

        // A secret key, a full public key or a server fingerprint pasted into
        // the authorized-clients file is rejected.
        for wrong_line in [
            key.secret_str(),
            key.public_str(),
            key.public_key().fingerprint().to_string(),
        ] {
            let mut wrong = NamedTempFile::new().unwrap();
            writeln!(wrong, "{wrong_line}").unwrap();
            assert!(load_authorized_clients(wrong.path()).is_err());
        }
    }

    #[test]
    fn one_authorized_client_entry_parses_with_its_comment() {
        let key = ClientKey::generate().unwrap();
        let id = public_key_id(&key.public_key());
        assert!(id.starts_with(flexaccess_keys::PUBLIC_KEY_ID_PREFIX));

        let parsed = parse_authorized_client(&format!("  {id}  alice laptop \n")).unwrap();
        assert!(parsed.id().matches(&key.public_key()));
        assert_eq!(parsed.comment(), "alice laptop");
        assert_eq!(parse_authorized_client(&id).unwrap().to_string(), id);

        for bad in [
            String::new(),
            "# only a comment".to_string(),
            format!("{id}\n{id}"),
            key.public_str(),
            key.public_key().fingerprint().to_string(),
        ] {
            assert!(parse_authorized_client(&bad).is_err(), "{bad:.40}");
        }
    }

    /// `token` with the first character after its prefix replaced by another.
    fn mistyped(token: &str) -> String {
        let at = token.find(':').unwrap() + 1;
        let wrong = if token[at..].starts_with('A') {
            'B'
        } else {
            'A'
        };
        format!("{}{wrong}{}", &token[..at], &token[at + 1..])
    }

    /// A private key or a public key ID with one character mistyped is
    /// refused by whatever reads it, with an error that says so and never
    /// repeats a private key.
    #[test]
    fn a_mistyped_key_or_public_key_id_is_refused_where_it_is_read() {
        let key = ClientKey::generate().unwrap();
        let id = public_key_id(&key.public_key());
        let (bad_secret, bad_id) = (mistyped(&key.secret_str()), mistyped(&id));
        let refusal = |error: anyhow::Error| {
            let error = format!("{error:#}");
            assert!(error.contains("checksum does not match"), "{error}");
            assert!(!error.contains(&bad_secret), "{error}");
            error
        };

        refusal(ClientKey::from_secret_str(&bad_secret).unwrap_err().into());
        refusal(server_key_from_secret_str(&bad_secret).unwrap_err());
        let mut key_file = NamedTempFile::new().unwrap();
        writeln!(key_file, "{bad_secret}").unwrap();
        refusal(load_client_key_from_file(key_file.path()).unwrap_err());
        refusal(load_server_key_from_file(key_file.path()).unwrap_err());

        refusal(parse_authorized_client(&format!("{bad_id} alice laptop")).unwrap_err());
        let mut authorized = NamedTempFile::new().unwrap();
        writeln!(authorized, "{id} alice laptop\n{bad_id} bob desktop").unwrap();
        let error = refusal(load_authorized_clients(authorized.path()).unwrap_err());
        assert!(error.contains(":2"), "{error}");
    }

    #[test]
    fn fingerprints_parse_as_the_keys_tool_prints_them() {
        let key = server_key();
        let printed = key.fingerprint().to_string();
        assert!(printed.starts_with(flexaccess_keys::FINGERPRINT_PREFIX));
        let parsed = parse_fingerprint(&format!("  {printed}\n")).unwrap();
        assert!(parsed.matches(&key.public_key()));

        // Not a fingerprint: another hash, a public key, the key's public
        // key ID, an endpoint id.
        assert!(parse_fingerprint("SHA256:abc").is_err());
        assert!(parse_fingerprint(&key.public_str()).is_err());
        assert!(parse_fingerprint(&public_key_id(&key.public_key())).is_err());
        assert!(parse_fingerprint(&iroh::SecretKey::generate().public().to_string()).is_err());
    }

    #[tokio::test]
    async fn a_server_admits_its_list_of_clients_or_the_one_entered() {
        let alice = ClientKey::generate().unwrap();
        let mallory = ClientKey::generate().unwrap();
        let alice_id = public_key_id(&alice.public_key());

        let list = AuthorizedClients::List(
            flexaccess_keys::parse_authorized_client_entries(
                std::slice::from_ref(&alice_id),
                "test",
            )
            .unwrap(),
        );
        let for_good = Admission::Admitted { until: None };
        assert_eq!(list.admission(&alice.public_key()).await, for_good);
        assert_eq!(
            list.admission(&mallory.public_key()).await,
            Admission::Unknown
        );

        let quick = AuthorizedClients::One(parse_authorized_client(&alice_id).unwrap());
        assert_eq!(quick.admission(&alice.public_key()).await, for_good);
        assert_eq!(
            quick.admission(&mallory.public_key()).await,
            Admission::Unknown
        );
    }

    /// A server whose clients expire admits each until its own date, and
    /// knows an expired client from one it never had.
    #[tokio::test]
    async fn an_expiring_store_admits_each_client_until_its_date() {
        let (current, expired, stranger) = (
            ClientKey::generate().unwrap(),
            ClientKey::generate().unwrap(),
            ClientKey::generate().unwrap(),
        );
        let store = Arc::new(MemoryClients::default());
        let (until, at) = (in_ms(60_000), ms_ago(60_000));
        store.set(&current, until);
        store.set(&expired, at);
        let clients = AuthorizedClients::expiring(store.clone());

        assert_eq!(
            clients.admission(&current.public_key()).await,
            Admission::Admitted { until: Some(until) }
        );
        assert_eq!(
            clients.admission(&expired.public_key()).await,
            Admission::Expired { at }
        );
        assert_eq!(
            clients.admission(&stranger.public_key()).await,
            Admission::Unknown
        );

        // A renewal is seen at the next check, and so is a removal.
        let renewed = in_ms(60_000);
        store.set(&expired, renewed);
        assert_eq!(
            clients.admission(&expired.public_key()).await,
            Admission::Admitted {
                until: Some(renewed)
            }
        );
        store.remove(&current);
        assert_eq!(
            clients.admission(&current.public_key()).await,
            Admission::Unknown
        );

        // A store that cannot be read admits nobody.
        store.set_unreadable(true);
        assert_eq!(
            clients.admission(&expired.public_key()).await,
            Admission::Unknown
        );
    }

    /// How long `until_expired` takes to say a client's authorization ended,
    /// and what it says, within a deadline no case here comes near.
    async fn expiry_of(
        clients: &AuthorizedClients,
        key: &ClientKey,
        until: SystemTime,
        recheck: Duration,
    ) -> (Admission, Duration) {
        let started = std::time::Instant::now();
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            clients.until_expired(&key.public_key(), Some(until), recheck, ANSWER_WAIT),
        )
        .await
        .expect("the authorization ends");
        (ended, started.elapsed())
    }

    const LONG: Duration = Duration::from_secs(3600);

    #[tokio::test]
    async fn a_connected_clients_wait_ends_at_its_date() {
        let key = ClientKey::generate().unwrap();
        let store = Arc::new(MemoryClients::default());
        let until = in_ms(300);
        store.set(&key, until);
        let clients = AuthorizedClients::expiring(store);

        let (ended, took) = expiry_of(&clients, &key, until, LONG).await;
        assert_eq!(ended, Admission::Expired { at: until });
        assert!(took >= Duration::from_millis(250), "ended early: {took:?}");
    }

    #[tokio::test]
    async fn a_connected_clients_wait_follows_a_renewal() {
        let key = ClientKey::generate().unwrap();
        let store = Arc::new(MemoryClients::default());
        let (until, renewed) = (in_ms(200), in_ms(700));
        store.set(&key, until);
        let clients = AuthorizedClients::expiring(store.clone());

        // Renewed before the first date: the wait runs on to the second.
        store.set(&key, renewed);
        let (ended, took) = expiry_of(&clients, &key, until, LONG).await;
        assert_eq!(ended, Admission::Expired { at: renewed });
        assert!(took >= Duration::from_millis(650), "ended early: {took:?}");
    }

    /// A removal, or an earlier date, reaches a connected client at the next
    /// recheck, long before the date it was admitted until.
    #[tokio::test]
    async fn a_connected_clients_wait_ends_soon_after_a_removal_or_an_earlier_date() {
        let recheck = Duration::from_millis(50);
        let key = ClientKey::generate().unwrap();
        let store = Arc::new(MemoryClients::default());
        let until = SystemTime::now() + LONG;
        store.set(&key, until);
        let clients = AuthorizedClients::expiring(store.clone());

        store.remove(&key);
        let (ended, took) = expiry_of(&clients, &key, until, recheck).await;
        assert_eq!(ended, Admission::Unknown);
        assert!(took < Duration::from_secs(5), "ended late: {took:?}");

        let earlier = ms_ago(1_000);
        store.set(&key, earlier);
        let (ended, took) = expiry_of(&clients, &key, until, recheck).await;
        assert_eq!(ended, Admission::Expired { at: earlier });
        assert!(took < Duration::from_secs(5), "ended late: {took:?}");
    }

    /// While the store cannot be read, the last date it gave stands: the
    /// client is neither dropped at the first failed recheck nor kept past
    /// that date.
    #[tokio::test]
    async fn an_unreadable_store_neither_drops_nor_extends_a_connected_client() {
        let key = ClientKey::generate().unwrap();
        let store = Arc::new(MemoryClients::default());
        let until = in_ms(400);
        store.set(&key, until);
        store.set_unreadable(true);
        let clients = AuthorizedClients::expiring(store);

        let (ended, took) = expiry_of(&clients, &key, until, Duration::from_millis(50)).await;
        assert_eq!(ended, Admission::Expired { at: until });
        assert!(took >= Duration::from_millis(350), "ended early: {took:?}");
    }

    /// A store that is slow to answer holds a client no longer than the
    /// answer's wait past its date, and one that answers within it has its
    /// renewal seen.
    #[tokio::test]
    async fn a_slow_store_does_not_extend_a_connected_client() {
        let key = ClientKey::generate().unwrap();
        let store = Arc::new(MemoryClients::default());
        let until = in_ms(300);
        store.set(&key, until);
        store.set_delay(Duration::from_millis(1_500));
        let clients = AuthorizedClients::expiring(store.clone());

        let (ended, took) = expiry_of(&clients, &key, until, Duration::from_millis(1_000)).await;
        assert_eq!(ended, Admission::Expired { at: until });
        assert!(took >= Duration::from_millis(250), "ended early: {took:?}");
        assert!(took < Duration::from_millis(900), "kept on: {took:?}");

        // Renewed in its last moments, and read at the date by a store that
        // answers within the wait.
        let (until, renewed) = (in_ms(200), in_ms(600));
        store.set(&key, renewed);
        store.set_delay(ANSWER_WAIT / 2);
        let (ended, took) = expiry_of(&clients, &key, until, Duration::from_millis(1_000)).await;
        assert_eq!(ended, Admission::Expired { at: renewed });
        assert!(took >= Duration::from_millis(550), "ended early: {took:?}");
    }

    /// A lookup that is given up on — its handshake timed out, its connection
    /// closed — is still the store's to finish. So a store is asked only so
    /// many at once, and those that would be next are given up with nothing
    /// left behind: what a store that does not answer has outstanding does
    /// not grow with the connections that come and go meanwhile.
    #[tokio::test]
    async fn a_store_is_asked_only_so_many_lookups_at_once() {
        const ASKERS: usize = 100;
        let key = ClientKey::generate().unwrap();
        let store = Arc::new(MemoryClients::default());
        store.set(&key, in_ms(3_600_000));
        let clients = AuthorizedClients::expiring(store.clone());

        // A store that answers nothing until it is let go: no step below
        // goes by how long a lookup or a thread takes.
        let held = store.hold();
        let mut askers = tokio::task::JoinSet::new();
        for _ in 0..ASKERS {
            let (clients, public) = (clients.clone(), key.public_key());
            askers.spawn(async move { clients.admission(&public).await });
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while store.asked() < MAX_STORE_LOOKUPS {
            assert!(
                std::time::Instant::now() < deadline,
                "the store was asked {} lookups",
                store.asked()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // The rest wait their turn, and the store has none of them however
        // long they do. (This wait is only the time a server with no limit
        // would take to ask the store for them too.)
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(store.asked(), MAX_STORE_LOOKUPS);

        // Every asker gives up: those the store has are still its to
        // finish, and the others leave nothing behind.
        askers.shutdown().await;
        assert_eq!(store.asked(), MAX_STORE_LOOKUPS);

        // One more waits for the store to be done with what it was left.
        let public = key.public_key();
        let mut next = std::pin::pin!(clients.admission(&public));
        let waited = tokio::time::timeout(Duration::from_millis(100), &mut next).await;
        assert!(
            waited.is_err(),
            "the store still has all it is asked at once"
        );
        assert_eq!(store.asked(), MAX_STORE_LOOKUPS);

        // Let go, the store finishes them and is asked again as ever.
        drop(held);
        let admitted = tokio::time::timeout(Duration::from_secs(30), next)
            .await
            .expect("the store is asked again once it answers");
        assert!(
            matches!(admitted, Admission::Admitted { .. }),
            "{admitted:?}"
        );
        assert_eq!(store.asked(), MAX_STORE_LOOKUPS + 1);
    }

    /// A client whose authorization does not expire is never waited out, in
    /// any mode.
    #[tokio::test]
    async fn a_client_admitted_for_good_is_never_waited_out() {
        let key = ClientKey::generate().unwrap();
        let id = public_key_id(&key.public_key());
        let recheck = Duration::from_millis(10);
        let never = |clients: AuthorizedClients, until: Option<SystemTime>| {
            let public = key.public_key();
            async move {
                let wait = clients.until_expired(&public, until, recheck, ANSWER_WAIT);
                let waited = tokio::time::timeout(Duration::from_millis(200), wait).await;
                assert!(waited.is_err(), "the wait must not end");
            }
        };
        never(
            AuthorizedClients::List(
                flexaccess_keys::parse_authorized_client_entries(std::slice::from_ref(&id), "test")
                    .unwrap(),
            ),
            None,
        )
        .await;
        never(
            AuthorizedClients::One(parse_authorized_client(&id).unwrap()),
            None,
        )
        .await;
    }

    /// Over a real connection: both proofs verify on it, each in its own
    /// direction only, and under flextunnel's context only.
    #[tokio::test]
    async fn proofs_verify_both_ways_under_flextunnels_context() {
        let client = endpoint().await;
        let server = endpoint().await;
        let server_key = server_key();
        let client_key = ClientKey::generate().unwrap();
        let (dialed, accepted) = connect(&client, &server).await;

        let server_proof = sign_server_proof(&server_key, &accepted).unwrap();
        assert!(verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &server_key.public_str(),
            &server_proof
        ));
        let client_proof = sign_client_proof(&client_key, &dialed).unwrap();
        assert!(verify_client_proof(
            &client_key.public_key(),
            &accepted,
            &client_proof
        ));

        // A server proof is no client proof, even for the same key.
        assert!(!verify_client_proof(
            &server_key.public_key(),
            &accepted,
            &server_proof
        ));

        // The same keys and session signed under another application's
        // context (ezvpn shares the key format and transcript) prove nothing
        // to flextunnel.
        let foreign = server_key
            .sign_session(b"ezvpn-auth-v1", &accepted)
            .unwrap();
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &server_key.public_str(),
            &foreign
        ));
        let foreign = client_key.sign_session(b"ezvpn-auth-v1", &dialed).unwrap();
        assert!(!verify_client_proof(
            &client_key.public_key(),
            &accepted,
            &foreign
        ));

        client.close().await;
        server.close().await;
    }

    /// A server proving a key other than the pinned one, a malformed key, and
    /// a proof made for another connection all fail.
    #[tokio::test]
    async fn a_server_proof_fails_under_another_pin_or_on_another_connection() {
        let client = endpoint().await;
        let server = endpoint().await;
        let server_key = server_key();
        let impostor = self::server_key();
        let (dialed, accepted) = connect(&client, &server).await;

        let impostor_proof = sign_server_proof(&impostor, &accepted).unwrap();
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            &impostor.public_str(),
            &impostor_proof
        ));
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &dialed,
            "mldsa87-pub:!!!",
            &impostor_proof
        ));

        let proof = sign_server_proof(&server_key, &accepted).unwrap();
        let (other_dialed, _other_accepted) = connect(&client, &server).await;
        assert!(!verify_server_proof(
            &server_key.fingerprint(),
            &other_dialed,
            &server_key.public_str(),
            &proof
        ));

        client.close().await;
        server.close().await;
    }
}
