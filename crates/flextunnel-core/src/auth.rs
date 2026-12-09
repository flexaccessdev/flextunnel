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
//! loaders, and which clients a server admits ([`AuthorizedClients`]).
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

pub use flexaccess_iroh::auth::{AuthError, ClientKey, ServerKey};
pub use flexaccess_iroh::flexaccess_keys::{AuthorizedClient, Fingerprint, PublicKeyId};

/// flextunnel's domain-separation context for both proofs, so a proof made
/// for another FlexAccess application sharing the key format and transcript
/// never passes here.
const AUTH_CONTEXT: &[u8] = b"flextunnel-auth-v1";

/// The clients a server admits. flexaccess-keys has a type of the same name
/// for the list alone, held here by path as [`Self::List`].
#[derive(Clone, Debug)]
pub enum AuthorizedClients {
    /// The clients of an authorized-clients file.
    List(flexaccess_keys::AuthorizedClients),
    /// Quick mode: the one client this entry names, entered on the server for
    /// the session.
    One(AuthorizedClient),
}

impl AuthorizedClients {
    /// Whether `public` is a key this server admits. That its holder is on
    /// the connection is [`verify_client_proof`]'s to say.
    pub fn admits(&self, public: &PublicKey) -> bool {
        match self {
            Self::List(clients) => clients.contains(public),
            Self::One(client) => client.id().matches(public),
        }
    }

    /// Whether no client at all is admitted: an empty authorized-clients file.
    pub fn is_empty(&self) -> bool {
        match self {
            Self::List(clients) => clients.is_empty(),
            Self::One(_) => false,
        }
    }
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
/// the server admits is [`AuthorizedClients::admits`]. `false` on a session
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

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::RelayMode;
    use iroh::endpoint::{Endpoint, presets};
    use std::io::Write;
    use tempfile::NamedTempFile;

    const ALPN: &[u8] = b"flextunnel/test/auth/0";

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

    #[test]
    fn a_server_admits_its_list_of_clients_or_the_one_entered() {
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
        assert!(list.admits(&alice.public_key()));
        assert!(!list.admits(&mallory.public_key()));
        assert!(!list.is_empty());
        assert!(AuthorizedClients::List(Default::default()).is_empty());

        let quick = AuthorizedClients::One(parse_authorized_client(&alice_id).unwrap());
        assert!(quick.admits(&alice.public_key()));
        assert!(!quick.admits(&mallory.public_key()));
        assert!(!quick.is_empty());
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
