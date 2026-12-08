//! Interactive prompts for quick mode (`client start --quick` and
//! `server start --quick`), used when the user opts into entering connection
//! details on a terminal. Fills only the values not already supplied on the
//! command line; nothing is persisted.

use anyhow::{Context, Result};
use std::io::{self, Write};

use flextunnel_core::auth::{
    AuthorizedClient, Fingerprint, parse_authorized_client, parse_fingerprint,
};
use flextunnel_core::iroh::EndpointId;

/// What `client start --quick` needs to know that the command line may not
/// have said.
pub struct QuickClient {
    /// The quick server to connect to.
    pub server_id: EndpointId,
    /// The fingerprint of the key that server has to prove.
    pub server_fingerprint: Fingerprint,
    pub socks_port: Option<u16>,
    pub http_port: Option<u16>,
}

/// Prompt (on the terminal) for the quick client's connection details: always
/// the server's EndpointId and key fingerprint, and each proxy port not
/// already given on the command line. Never writes a config file — the
/// collected values live only for this session. The quick client's own
/// credential is the key it made for the session, whose public key ID was
/// entered on the quick server.
pub fn quick_client(socks_port: Option<u16>, http_port: Option<u16>) -> Result<QuickClient> {
    // EndpointId of the server to connect to, and the fingerprint of the key
    // it has to prove (both printed by `server start --quick`).
    let server_id =
        prompt_endpoint_id("Server EndpointId (shown by `flextunnel server start --quick`)")?;
    let server_fingerprint =
        prompt_fingerprint("Server key fingerprint (shown by `flextunnel server start --quick`)")?;

    // Optional loopback proxy listeners; blank leaves them disabled.
    let socks_port = match socks_port {
        Some(port) => Some(port),
        None => prompt_optional_port("SOCKS5 port (blank = disabled)")?,
    };
    let http_port = match http_port {
        Some(port) => Some(port),
        None => prompt_optional_port("HTTP proxy port (blank = disabled)")?,
    };

    Ok(QuickClient {
        server_id,
        server_fingerprint,
        socks_port,
        http_port,
    })
}

/// Prompt for the quick server's `EndpointId` under `label`, re-asking until
/// it parses. Ids are public, so no masking is needed.
fn prompt_endpoint_id(label: &str) -> Result<EndpointId> {
    prompt_required(label, |value| {
        value
            .parse::<EndpointId>()
            .map_err(|err| format!("Invalid EndpointId: {err}"))
    })
}

/// Prompt for a server key fingerprint (`SHA384:...`), the one the quick
/// client pins, under `label`, re-asking until it parses. Fingerprints are
/// public, so no masking is needed.
fn prompt_fingerprint(label: &str) -> Result<Fingerprint> {
    prompt_required(label, |value| {
        parse_fingerprint(value).map_err(|err| format!("{err:#} (expected SHA384:...)"))
    })
}

/// Prompt for the one client the quick server admits, under `label`,
/// re-asking until it parses: the client's public key ID
/// (`mldsa87-sha384:...`), optionally followed by a name for the client, as
/// one line of an authorized-clients file. Public key IDs are public, so no
/// masking is needed.
pub fn prompt_authorized_client(label: &str) -> Result<AuthorizedClient> {
    prompt_required(label, |value| {
        parse_authorized_client(value)
            .map_err(|err| format!("{err:#} (expected mldsa87-sha384:...)"))
    })
}

/// Prompt under `label` until a line is entered that `parse` accepts, printing
/// what it says of each one it does not.
fn prompt_required<T>(label: &str, parse: impl Fn(&str) -> Result<T, String>) -> Result<T> {
    loop {
        print!("{label}: ");
        io::stdout().flush().context("Failed to write prompt")?;
        let mut line = String::new();
        if io::stdin()
            .read_line(&mut line)
            .context("Failed to read input")?
            == 0
        {
            anyhow::bail!("Input ended before a value was entered");
        }
        let value = line.trim();
        if value.is_empty() {
            eprintln!("A value is required.");
            continue;
        }
        match parse(value) {
            Ok(parsed) => return Ok(parsed),
            Err(err) => eprintln!("{err}"),
        }
    }
}

/// Prompt for an optional `u16` port; a blank line means "disabled" (`None`).
fn prompt_optional_port(label: &str) -> Result<Option<u16>> {
    loop {
        print!("{label}: ");
        io::stdout().flush().context("Failed to write prompt")?;
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .context("Failed to read input")?;
        let value = line.trim();
        if value.is_empty() {
            return Ok(None);
        }
        match value.parse::<u16>() {
            Ok(port) => return Ok(Some(port)),
            Err(_) => eprintln!("Enter a port number (1-65535) or leave blank."),
        }
    }
}
