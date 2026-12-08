//! flextunnel authentication: flexaccess-iroh's mutual, session-bound
//! ML-DSA-87 transcript under flextunnel's own domain-separation context.
//!
//! The transcript — each side signing its connection's TLS exporter output,
//! on ML-KEM-1024 sessions only — is the shared [`flexaccess_iroh::auth`] one,
//! and the key format and files (`mldsa87-sec:` / `mldsa87-pub:` tokens, a
//! public key's SHA-384 as a `mldsa87-sha384:` authorized-keys entry or a
//! `SHA384:` server fingerprint, authorized-keys documents) are
//! [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys)'. This
//! module owns only what makes it flextunnel's: the context, the key-file
//! loaders, and which client keys a server admits ([`AuthorizedClients`]).
//!
//! On every connection the server proves its key first. The client checks
//! that proof against the fingerprint it pinned for the server before it sends
//! anything else, then proves its own key, which the server must find among
//! the keys it admits. Neither proof rests on iroh's Ed25519 endpoint ids,
//! which only route.
//!
//! Quick mode runs the same exchange with a keypair each side makes for the
//! session: the server admits the one client key whose authorized-keys entry
//! was entered on it, and the client pins the fingerprint the server shows.
//!
//! Generate keys with `flexaccess-keys generate-auth-key`; a key's
//! authorized-keys entry is `flexaccess-keys show-auth-key`, its fingerprint
//! `flexaccess-keys show-auth-key --fingerprint`.

use anyhow::{Context, Result};
use flexaccess_iroh::auth::{verify_client_session_signature, verify_server_session_signature};
use flexaccess_iroh::flexaccess_keys::{self, PublicKey};
use iroh::endpoint::Connection;
use std::path::Path;

pub use flexaccess_iroh::auth::{AuthorizedKeys, ClientKey, ServerKey};
pub use flexaccess_iroh::flexaccess_keys::{AuthorizedKey, Fingerprint};

/// flextunnel's domain-separation context for both proofs, so a proof made
/// for another FlexAccess application sharing the key format and transcript
/// never passes here.
const AUTH_CONTEXT: &[u8] = b"flextunnel-auth-v1";

/// The client keys a server admits.
#[derive(Clone, Debug)]
pub enum AuthorizedClients {
    /// The keys of an authorized-keys document.
    Keys(AuthorizedKeys),
    /// Quick mode: the one key this authorized-keys entry names, entered on
    /// the server for the session.
    Entry(AuthorizedKey),
}

impl AuthorizedClients {
    /// Whether `public` is a key this server admits. That its holder is on
    /// the connection is [`verify_client_proof`]'s to say.
    pub fn admits(&self, public: &PublicKey) -> bool {
        match self {
            Self::Keys(keys) => keys.contains(public),
            Self::Entry(entry) => entry.fingerprint().matches(public),
        }
    }

    /// Whether no key at all is admitted: an empty authorized-keys document.
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Keys(keys) => keys.is_empty(),
            Self::Entry(_) => false,
        }
    }
}

/// The server's proof for `conn`, sent with its public key before anything
/// else on the connection.
pub fn sign_server_proof(key: &ServerKey, conn: &Connection) -> Result<String> {
    key.sign_session(AUTH_CONTEXT, conn)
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
    key.sign_session(AUTH_CONTEXT, conn)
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
/// show-auth-key --fingerprint` prints it).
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

/// Load the server's authorized client keys (shared authorized-keys document:
/// one `mldsa87-sha384:...` entry per line, optional trailing comment, `#`
/// lines and blank lines ignored).
pub fn load_authorized_keys(path: &Path) -> Result<AuthorizedKeys> {
    flexaccess_keys::load_authorized_keys(path).map_err(anyhow::Error::from)
}

/// The authorized-keys entry (`mldsa87-sha384:...`, no comment) that admits
/// `public` on a server: what a client's owner adds to the server's
/// authorized keys, as `flexaccess-keys show-auth-key` prints it.
pub fn authorized_key_entry(public: &PublicKey) -> String {
    AuthorizedKey::from(public.fingerprint()).to_string()
}

/// Parse one authorized-keys entry, a line of an authorized-keys document:
/// `mldsa87-sha384:...`, optionally followed by a comment naming the key.
pub fn parse_authorized_key(entry: &str) -> Result<AuthorizedKey> {
    let entry = entry.trim();
    anyhow::ensure!(
        !entry.contains(['\n', '\r']),
        "An authorized-keys entry is one line"
    );
    let keys =
        flexaccess_keys::parse_authorized_keys(entry, "entry").map_err(anyhow::Error::from)?;
    keys.iter().next().with_context(|| {
        format!(
            "No authorized-keys entry: expected {}...",
            flexaccess_keys::AUTHORIZED_KEY_PREFIX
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
        let mut file = NamedTempFile::new().unwrap();
        write!(
            file,
            "{}",
            private.to_key_file(std::time::SystemTime::now())
        )
        .unwrap();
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
        let entry = authorized_key_entry(&key.public_key());
        writeln!(authorized, "# clients\n{entry} alice laptop").unwrap();
        let keys = load_authorized_keys(authorized.path()).unwrap();
        assert!(keys.contains(&key.public_key()));
        assert_eq!(keys.comment(&key.public_key()), Some("alice laptop"));

        // A secret key, a full public key or a server fingerprint pasted into
        // the authorized-keys file is rejected.
        for wrong_line in [
            key.secret_str(),
            key.public_str(),
            key.public_key().fingerprint().to_string(),
        ] {
            let mut wrong = NamedTempFile::new().unwrap();
            writeln!(wrong, "{wrong_line}").unwrap();
            assert!(load_authorized_keys(wrong.path()).is_err());
        }
    }

    #[test]
    fn one_authorized_key_entry_parses_with_its_comment() {
        let key = ClientKey::generate().unwrap();
        let entry = authorized_key_entry(&key.public_key());
        assert!(entry.starts_with(flexaccess_keys::AUTHORIZED_KEY_PREFIX));

        let parsed = parse_authorized_key(&format!("  {entry}  alice laptop \n")).unwrap();
        assert!(parsed.fingerprint().matches(&key.public_key()));
        assert_eq!(parsed.comment(), "alice laptop");
        assert_eq!(parse_authorized_key(&entry).unwrap().to_string(), entry);

        for bad in [
            String::new(),
            "# only a comment".to_string(),
            format!("{entry}\n{entry}"),
            key.public_str(),
            key.public_key().fingerprint().to_string(),
        ] {
            assert!(parse_authorized_key(&bad).is_err(), "{bad:.40}");
        }
    }

    #[test]
    fn fingerprints_parse_as_the_keys_tool_prints_them() {
        let key = server_key();
        let printed = key.fingerprint().to_string();
        assert!(printed.starts_with(flexaccess_keys::FINGERPRINT_PREFIX));
        let parsed = parse_fingerprint(&format!("  {printed}\n")).unwrap();
        assert!(parsed.matches(&key.public_key()));

        // Not a fingerprint: another hash, a public key, the key's
        // authorized-keys entry, an endpoint id.
        assert!(parse_fingerprint("SHA256:abc").is_err());
        assert!(parse_fingerprint(&key.public_str()).is_err());
        assert!(parse_fingerprint(&authorized_key_entry(&key.public_key())).is_err());
        assert!(parse_fingerprint(&iroh::SecretKey::generate().public().to_string()).is_err());
    }

    #[test]
    fn a_server_admits_its_authorized_keys_or_the_one_entry() {
        let alice = ClientKey::generate().unwrap();
        let mallory = ClientKey::generate().unwrap();
        let alice_entry = authorized_key_entry(&alice.public_key());

        let keys = AuthorizedClients::Keys(
            flexaccess_keys::parse_authorized_key_entries(
                std::slice::from_ref(&alice_entry),
                "test",
            )
            .unwrap(),
        );
        assert!(keys.admits(&alice.public_key()));
        assert!(!keys.admits(&mallory.public_key()));
        assert!(!keys.is_empty());
        assert!(AuthorizedClients::Keys(AuthorizedKeys::default()).is_empty());

        let quick = AuthorizedClients::Entry(parse_authorized_key(&alice_entry).unwrap());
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
