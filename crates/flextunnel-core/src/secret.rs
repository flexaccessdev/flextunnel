//! Iroh identity key commands (`generate-iroh-key` / `show-iroh-id`).
//!
//! Client auth keypairs are not managed here: generate them with the
//! standalone `flexaccess-keys` CLI (see [`crate::auth`]).

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use iroh::{EndpointId, SecretKey};
use log::info;
use std::path::{Path, PathBuf};

/// Load the iroh secret key from its file: the base64 secret on the first line
/// that is neither blank nor a `#` comment (generated key files carry
/// `# created:` / `# public key:` headers above the secret).
pub fn load_secret(path: &Path) -> Result<SecretKey> {
    if !path.exists() {
        anyhow::bail!(
            "Secret key file not found: {}\nGenerate one with: flextunnel generate-iroh-key --output {}",
            path.display(),
            path.display()
        );
    }

    let content = std::fs::read_to_string(path).context("Failed to read secret key file")?;
    let Some(line) = content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
    else {
        anyhow::bail!(
            "No secret key found in {} (only blank lines or `#` comments)",
            path.display()
        );
    };
    load_secret_from_string(line)
}

/// Load a secret key from a base64-encoded string.
pub fn load_secret_from_string(base64_key: &str) -> Result<SecretKey> {
    let bytes = BASE64
        .decode(base64_key)
        .context("Invalid base64 in secret key")?;
    SecretKey::try_from(&bytes[..]).context("Invalid secret key (must be 32 bytes)")
}

/// The endpoint id (public key) a secret key gives an endpoint.
pub fn secret_to_endpoint_id(secret: &SecretKey) -> EndpointId {
    secret.public()
}

fn write_secret_to_output(
    output: &PathBuf,
    secret_content: &str,
    public_info: &str,
    force: bool,
    secret_label: &str,
) -> Result<()> {
    if output.as_os_str() == std::ffi::OsStr::new("-") {
        println!("{}", secret_content);
        eprintln!("{}", public_info);
        return Ok(());
    }

    if output.exists() && !force {
        anyhow::bail!(
            "File already exists: {}. Use --force to overwrite.",
            output.display()
        );
    }

    if let Some(parent) = output.parent() {
        std::fs::create_dir_all(parent).context("Failed to create parent directory")?;
    }

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut options = std::fs::OpenOptions::new();
        options.write(true).mode(0o600);
        if force {
            // Overwrite an existing file in place.
            options.create(true).truncate(true);
        } else {
            // Atomically refuse to overwrite, closing the TOCTOU window between
            // the `output.exists()` check above and this open.
            options.create_new(true);
        }
        let mut file = options
            .open(output)
            .context("Failed to open secret key file")?;

        // `.mode(0o600)` only takes effect when the file is created; on a
        // force-overwrite of a pre-existing file its old permissions persist,
        // so tighten the open descriptor explicitly before writing the secret.
        if force {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .context("Failed to set secret key file permissions")?;
        }

        file.write_all(secret_content.as_bytes())
            .context("Failed to write secret key file")?;
    }

    #[cfg(not(unix))]
    {
        use std::io::Write;

        // Mirror the Unix path: when not forcing, refuse to overwrite atomically
        // via `create_new` (closing the TOCTOU window after the `exists()` check)
        // instead of `std::fs::write`, which would truncate an existing file.
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        if force {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        let mut file = options
            .open(output)
            .context("Failed to open secret key file")?;
        file.write_all(secret_content.as_bytes())
            .context("Failed to write secret key file")?;
    }

    info!("{} saved to: {}", secret_label, output.display());
    println!("{}", public_info);

    Ok(())
}

/// Generate a new iroh secret key file (commented header + base64 secret, same
/// shape as the auth key file) and output the iroh id (EndpointId) to stdout.
/// With `json`, everything printed to stdout is a single JSON object (for QA
/// automation): created timestamp and iroh id, plus either the written file
/// path or, for `-`, the secret itself.
pub fn generate_iroh_key(output: PathBuf, force: bool, json: bool) -> Result<()> {
    let secret = SecretKey::generate();
    let secret_base64 = BASE64.encode(secret.to_bytes());
    let endpoint_id = secret_to_endpoint_id(&secret);
    let created = rfc3339_utc(std::time::SystemTime::now());
    let contents = format!("# created: {created}\n# public key: {endpoint_id}\n{secret_base64}\n");
    if output.as_os_str() == std::ffi::OsStr::new("-") {
        // Print the whole key file (comments + secret) to stdout, or one JSON
        // object carrying the same fields. No separate EndpointId line — the
        // `# public key:` comment already shows it.
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "created": created,
                    "endpoint_id": endpoint_id.to_string(),
                    "secret": secret_base64,
                })
            );
        } else {
            print!("{contents}");
        }
        return Ok(());
    }
    let public_info = if json {
        serde_json::json!({
            "created": created,
            "endpoint_id": endpoint_id.to_string(),
            "secret_file": output.display().to_string(),
        })
        .to_string()
    } else {
        format!("EndpointId: {}", endpoint_id)
    };
    write_secret_to_output(&output, &contents, &public_info, force, "Iroh key")
}

/// Resolve a server secret key from its key file — the only source for a
/// persistent identity (there is no inline variant; quick mode's ephemeral
/// identity never goes through here). Shared by `flextunnel server start` and
/// `flextunnel show-iroh-id`.
pub fn resolve_secret_key(secret_file: Option<&Path>) -> Result<SecretKey> {
    match secret_file {
        Some(path) => load_secret(path).with_context(|| {
            if path.exists() {
                "Failed to load secret key".to_string()
            } else {
                format!(
                    "Generate one with: flextunnel generate-iroh-key --output {}",
                    path.display()
                )
            }
        }),
        None => anyhow::bail!(
            "No secret key configured.\n\
             Generate one with: flextunnel generate-iroh-key -o <FILE>\n\
             Then pass --secret-file <FILE> or set secret_file in the config."
        ),
    }
}

/// Show the iroh id (EndpointId) for a server secret key file. With `json`,
/// prints a single JSON object instead (for QA automation).
pub fn show_iroh_id(secret_file: Option<&Path>, json: bool) -> Result<()> {
    let secret = resolve_secret_key(secret_file)?;
    let endpoint_id = secret_to_endpoint_id(&secret);
    if json {
        println!(
            "{}",
            serde_json::json!({ "endpoint_id": endpoint_id.to_string() })
        );
    } else {
        println!("{}", endpoint_id);
    }
    Ok(())
}

/// Format a timestamp as an RFC 3339 UTC instant, to the second: the
/// `created` stamp of a generated key, the identity keys made here and the
/// client auth keys the FFI crate makes.
pub fn rfc3339_utc(time: std::time::SystemTime) -> String {
    let seconds = time
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since_epoch| since_epoch.as_secs())
        .unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    let seconds_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

/// The proleptic Gregorian date of a day counted from 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    let year = year_of_era as i64 + era * 400;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_instants() {
        let at =
            |seconds| rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        // A leap day, and the last second of a year.
        assert_eq!(at(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(at(1_735_689_599), "2024-12-31T23:59:59Z");
    }
}
