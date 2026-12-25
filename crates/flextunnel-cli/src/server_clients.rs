//! `flextunnel server clients`: the clients of a server whose client
//! authorizations expire (`expiring_clients_db`), added, renewed, listed and
//! removed in its database while the server runs.
//!
//! Every date is set from here and none is further ahead than
//! [`MAX_AUTHORIZATION`], whichever way it is given: the limit is what keeps
//! a mistyped duration or year from authorizing a client for long.

use crate::clients_db::{Client, ClientsDb, client_name};
use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use flextunnel_core::auth::PublicKeyId;
use flextunnel_core::config::{self, MAX_AUTHORIZATION};
use jiff::Timestamp;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Where the database is: the server's config says, in its
/// `expiring_clients_db`. A command is given the config the server is, and
/// so cannot be pointed at another database than the one that server reads.
///
/// Each command takes it after its own name, once: an argument accepted on
/// either side of the name could be given twice, and clap would take the
/// second without a word.
#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct Location {
    /// The server's config file (TOML), whose `expiring_clients_db` holds
    /// the clients.
    #[arg(short = 'c', long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Use the config ~/.config/flextunnel/server.toml.
    #[arg(long)]
    default_config: bool,
}

impl Location {
    fn resolve(&self) -> Result<PathBuf> {
        let file = config::load_server_config(self.config.as_deref(), self.default_config)?
            .context("Name the server's config: -c <FILE> or --default-config")?;
        let server = config::resolve_server(config::ServerConfig::default(), Some(file))?;
        server.expiring_clients_db.context(
            "That config sets no expiring_clients_db: its server's client authorizations do not \
             expire, and its clients are the lines of its authorized_clients_file",
        )
    }
}

#[derive(Subcommand)]
pub enum ClientsAction {
    /// Authorize a new client until a date, at most 30 days ahead. The
    /// running server admits it at once. Creates the database if it is not
    /// there.
    #[command(arg_required_else_help = true)]
    Add {
        /// The client's public key ID (`mldsa87-id:...`), as
        /// `flexaccess-keys show-client-key` prints it.
        public_key_id: PublicKeyId,
        /// A name for the client, to tell it by and to name it with in
        /// `renew` and `remove`: letters, digits and hyphens, 63 at most
        /// (one DNS label, as a destination's name is), kept in lowercase.
        #[arg(long, value_parser = client_name_arg)]
        name: Option<String>,
        #[command(flatten)]
        expiry: Expiry,
        #[command(flatten)]
        location: Location,
    },
    /// Set a new date on a client, expired or not, at most 30 days ahead. A
    /// connected client stays connected; an expired one can connect again.
    #[command(arg_required_else_help = true)]
    Renew {
        /// The client's name or its public key ID.
        client: String,
        #[command(flatten)]
        expiry: Expiry,
        #[command(flatten)]
        location: Location,
    },
    /// List the clients with when each expires, the soonest first.
    List {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        location: Location,
    },
    /// Remove a client. If it is connected, the server disconnects it within
    /// a minute.
    #[command(arg_required_else_help = true)]
    Remove {
        /// The client's name or its public key ID.
        client: String,
        #[command(flatten)]
        location: Location,
    },
}

/// When an authorization ends: one of the two, always.
#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct Expiry {
    /// How long from now: a number and a unit, `m`, `h`, `d` or `w` (90m,
    /// 12h, 30d, 2w). At most 30 days.
    #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration)]
    for_duration: Option<Duration>,
    /// The date and time itself, RFC 3339 (2027-01-31T17:00:00Z). At most 30
    /// days from now.
    #[arg(long, value_name = "TIME")]
    until: Option<Timestamp>,
}

impl Expiry {
    /// The date this asks for, counted from `now`: in the future, and no
    /// further than [`MAX_AUTHORIZATION`]. It is a whole second, as `now` is
    /// taken to be, so that the date checked here is the date stored.
    fn date(&self, now: SystemTime) -> Result<SystemTime> {
        let latest = now + MAX_AUTHORIZATION;
        let limit = || {
            format!(
                "an authorization runs {} days at most",
                MAX_AUTHORIZATION.as_secs() / DAY
            )
        };
        match (self.for_duration, self.until) {
            (Some(duration), None) => {
                if duration.is_zero() {
                    bail!("--for needs a duration longer than nothing");
                }
                if duration > MAX_AUTHORIZATION {
                    bail!(
                        "--for {} is too long: {}",
                        span(duration.as_secs()),
                        limit()
                    );
                }
                Ok(now + duration)
            }
            (None, Some(until)) => {
                let date = SystemTime::try_from(until)
                    .map_err(|_| anyhow::anyhow!("--until {until} is out of range"))?;
                // Without its fraction, which is not stored: checked with it,
                // a time later in the present second would pass as a date
                // ahead and be stored as one already here.
                let date = whole_seconds(date);
                if date <= now {
                    bail!("--until {until} is not in the future");
                }
                if date > latest {
                    bail!(
                        "--until {until} is too far ahead: {}, so no later than {}",
                        limit(),
                        timestamp(latest)
                    );
                }
                Ok(date)
            }
            // clap's group lets through exactly one.
            _ => bail!("Give the date with --for or --until"),
        }
    }
}

/// A `--name` value: a name, in the one form a client's name takes.
fn client_name_arg(text: &str) -> Result<String, String> {
    match client_name(text) {
        Ok(name) if name.is_empty() => Err("a name cannot be empty".into()),
        Ok(name) => Ok(name),
        Err(e) => Err(e.to_string()),
    }
}

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const WEEK: u64 = 7 * DAY;

/// A `--for` value: a whole number and one unit.
fn parse_duration(text: &str) -> Result<Duration, String> {
    let expected = "expected a number and a unit, m, h, d or w: 90m, 12h, 30d, 2w";
    let text = text.trim();
    let Some(unit) = text.chars().next_back() else {
        return Err(expected.into());
    };
    let unit_seconds = match unit {
        'm' => MINUTE,
        'h' => HOUR,
        'd' => DAY,
        'w' => WEEK,
        _ => return Err(expected.into()),
    };
    let count: u64 = text[..text.len() - unit.len_utf8()]
        .parse()
        .map_err(|_| expected.to_string())?;
    count
        .checked_mul(unit_seconds)
        .map(Duration::from_secs)
        .ok_or_else(|| "too long".to_string())
}

/// `29d 23h`, `3h 05m`, `4m 10s`, `12s`.
fn span(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / DAY,
        (secs % DAY) / HOUR,
        (secs % HOUR) / MINUTE,
        secs % MINUTE,
    );
    if d > 0 && h > 0 {
        format!("{d}d {h}h")
    } else if d > 0 {
        format!("{d}d")
    } else if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

/// `date` as it is shown and as `--until` takes it: RFC 3339, in UTC.
fn timestamp(date: SystemTime) -> String {
    match Timestamp::try_from(whole_seconds(date)) {
        Ok(timestamp) => timestamp.to_string(),
        Err(_) => "a date out of range".to_string(),
    }
}

/// How `date` stands at `now`: `in 12d 3h`, or `expired 2d ago`.
fn standing(date: SystemTime, now: SystemTime) -> String {
    match date.duration_since(now) {
        Ok(left) if !left.is_zero() => format!("in {}", span(left.as_secs())),
        _ => {
            let ago = now.duration_since(date).unwrap_or_default();
            format!("expired {} ago", span(ago.as_secs()))
        }
    }
}

/// `2027-01-31T17:00:00Z (in 12d 3h)`.
fn dated(date: SystemTime, now: SystemTime) -> String {
    format!("{} ({})", timestamp(date), standing(date, now))
}

/// `time` without its fraction of a second: the precision dates are stored
/// and shown in, so that "30 days from now" reads back as 30 days.
fn whole_seconds(time: SystemTime) -> SystemTime {
    match time.duration_since(UNIX_EPOCH) {
        Ok(since_epoch) => UNIX_EPOCH + Duration::from_secs(since_epoch.as_secs()),
        Err(_) => time,
    }
}

pub fn run(action: ClientsAction) -> Result<()> {
    let now = whole_seconds(SystemTime::now());
    match action {
        ClientsAction::Add {
            public_key_id,
            name,
            expiry,
            location,
        } => {
            let path = location.resolve()?;
            let date = expiry.date(now)?;
            let name = name.as_deref().unwrap_or("");
            let added = ClientsDb::open_or_create(&path)?.add(&public_key_id, name, date)?;
            println!(
                "Authorized {} until {}.",
                added.label(),
                dated(added.expires_at, now)
            );
        }
        ClientsAction::Renew {
            client,
            expiry,
            location,
        } => {
            let path = location.resolve()?;
            let date = expiry.date(now)?;
            let (before, after) = ClientsDb::open_existing(&path)?.renew(&client, date)?;
            println!(
                "Renewed {}: it was authorized until {}, and is now until {}.",
                after.label(),
                dated(before.expires_at, now),
                dated(after.expires_at, now)
            );
        }
        ClientsAction::List { json, location } => {
            let path = location.resolve()?;
            let clients = ClientsDb::open_read_only(&path)?.list()?;
            match json {
                true => println!("{}", serde_json::to_string_pretty(&as_json(&clients, now))?),
                false => print!("{}", as_table(&clients, now)),
            }
        }
        ClientsAction::Remove { client, location } => {
            let path = location.resolve()?;
            let removed = ClientsDb::open_existing(&path)?.remove(&client)?;
            println!(
                "Removed {}, which was authorized until {}. If it is connected, the server \
                 disconnects it within a minute.",
                removed.label(),
                dated(removed.expires_at, now)
            );
        }
    }
    Ok(())
}

fn as_json(clients: &[Client], now: SystemTime) -> serde_json::Value {
    clients
        .iter()
        .map(|client| {
            serde_json::json!({
                "public_key_id": client.public_key_id,
                "name": client.name,
                "expires_at": timestamp(client.expires_at),
                "expired": client.expires_at <= now,
            })
        })
        .collect()
}

fn as_table(clients: &[Client], now: SystemTime) -> String {
    if clients.is_empty() {
        return "No clients. Authorize one with: flextunnel server clients add <PUBLIC_KEY_ID> \
                --for 30d\n"
            .to_string();
    }
    let rows: Vec<[String; 4]> = clients
        .iter()
        .map(|client| {
            [
                match client.name.is_empty() {
                    true => "-".to_string(),
                    false => client.name.clone(),
                },
                timestamp(client.expires_at),
                standing(client.expires_at, now),
                client.public_key_id.clone(),
            ]
        })
        .collect();
    let header = ["NAME", "EXPIRES", "", "PUBLIC KEY ID"].map(str::to_string);
    let width = |column: usize| {
        rows.iter()
            .chain([&header])
            .map(|row| row[column].chars().count())
            .max()
            .unwrap_or(0)
    };
    let widths = [width(0), width(1), width(2)];
    let mut table = String::new();
    for row in [&header].into_iter().chain(&rows) {
        let line = format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {}",
            row[0],
            row[1],
            row[2],
            row[3],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
        );
        table.push_str(line.trim_end());
        table.push('\n');
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAYS: Duration = Duration::from_secs(DAY);

    fn for_duration(text: &str) -> Expiry {
        Expiry {
            for_duration: Some(parse_duration(text).unwrap()),
            until: None,
        }
    }

    fn until(date: SystemTime) -> Expiry {
        Expiry {
            for_duration: None,
            until: Some(Timestamp::try_from(date).unwrap()),
        }
    }

    /// A fixed "now", on a whole second so that a date printed and parsed
    /// again is the same date.
    fn now() -> SystemTime {
        SystemTime::try_from("2027-01-01T00:00:00Z".parse::<Timestamp>().unwrap()).unwrap()
    }

    #[test]
    fn a_duration_is_a_number_and_a_unit() {
        let secs = |text: &str| parse_duration(text).map(|d| d.as_secs());
        assert_eq!(secs("90m"), Ok(90 * 60));
        assert_eq!(secs("12h"), Ok(12 * 3600));
        assert_eq!(secs("30d"), Ok(30 * 86400));
        assert_eq!(secs("2w"), Ok(14 * 86400));
        assert_eq!(secs(" 1d "), Ok(86400));
        for bad in [
            "", "30", "d", "30 d", "1.5d", "-1d", "30days", "1d12h", "30s", "30D", "１d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(parse_duration("99999999999999999999d").is_err());
        assert!(parse_duration(&format!("{}w", u64::MAX / 2)).is_err());
    }

    #[test]
    fn a_duration_counts_from_now() {
        assert_eq!(
            for_duration("12h").date(now()).unwrap(),
            now() + Duration::from_secs(12 * 3600)
        );
        assert!(for_duration("0m").date(now()).is_err());
    }

    /// The 30-day limit, whichever way the date is given: exactly 30 days
    /// passes, anything past it does not.
    #[test]
    fn no_date_is_set_more_than_thirty_days_ahead() {
        assert_eq!(MAX_AUTHORIZATION, 30 * DAYS);

        assert_eq!(for_duration("30d").date(now()).unwrap(), now() + 30 * DAYS);
        assert_eq!(for_duration("720h").date(now()).unwrap(), now() + 30 * DAYS);
        for too_long in ["31d", "721h", "5w", "300d", "43201m"] {
            let err = for_duration(too_long).date(now()).unwrap_err().to_string();
            assert!(err.contains("30 days at most"), "{too_long}: {err}");
        }
        assert!(for_duration("4w").date(now()).is_ok());

        assert_eq!(
            until(now() + 30 * DAYS).date(now()).unwrap(),
            now() + 30 * DAYS
        );
        for too_far in [
            now() + 30 * DAYS + Duration::from_secs(1),
            now() + 31 * DAYS,
            // The year mistyped.
            now() + 365 * DAYS,
        ] {
            let err = until(too_far).date(now()).unwrap_err().to_string();
            assert!(err.contains("30 days at most"), "{err}");
            assert!(err.contains("2027-01-31T00:00:00Z"), "{err}");
        }
    }

    #[test]
    fn an_until_date_is_in_the_future() {
        assert!(until(now() + Duration::from_secs(1)).date(now()).is_ok());
        for past in [
            now(),
            now() - DAYS,
            // Later in the present second: stored, it would be `now`.
            now() + Duration::from_millis(1),
            now() + Duration::from_millis(999),
        ] {
            let err = until(past).date(now()).unwrap_err().to_string();
            assert!(err.contains("not in the future"), "{err}");
        }
        // A fraction is dropped, as storing the date drops it.
        let a_second = now() + Duration::from_secs(1);
        assert_eq!(
            until(a_second + Duration::from_millis(900))
                .date(now())
                .unwrap(),
            a_second
        );
        assert_eq!(
            until(now() + 30 * DAYS + Duration::from_millis(900))
                .date(now())
                .unwrap(),
            now() + 30 * DAYS
        );
    }

    #[test]
    fn dates_are_shown_in_utc_with_how_they_stand() {
        let at = |seconds: u64| now() + Duration::from_secs(seconds);
        assert_eq!(timestamp(now()), "2027-01-01T00:00:00Z");
        assert_eq!(standing(at(12), now()), "in 12s");
        assert_eq!(standing(at(4 * 60 + 10), now()), "in 4m 10s");
        assert_eq!(standing(at(3 * 3600 + 5 * 60), now()), "in 3h 05m");
        assert_eq!(standing(at(30 * DAY), now()), "in 30d");
        assert_eq!(standing(at(29 * DAY + 23 * HOUR + 59), now()), "in 29d 23h");
        assert_eq!(standing(now(), at(2 * DAY)), "expired 2d ago");
        // At its very second a date has passed, as the server reads it.
        assert_eq!(standing(now(), now()), "expired 0s ago");
        assert_eq!(dated(at(60), now()), "2027-01-01T00:01:00Z (in 1m 00s)");
        // To the second, as dates are stored.
        let fraction = Duration::from_millis(876);
        assert_eq!(timestamp(now() + fraction), "2027-01-01T00:00:00Z");
        assert_eq!(whole_seconds(now() + fraction), now());
    }

    #[test]
    fn until_takes_an_rfc_3339_time_in_any_offset() {
        let parse = |text: &str| {
            text.parse::<Timestamp>()
                .map(|time| SystemTime::try_from(time).unwrap())
        };
        assert_eq!(parse("2027-01-01T00:00:00Z").unwrap(), now());
        assert_eq!(parse("2027-01-01T01:00:00+01:00").unwrap(), now());
        assert!(parse("2027-01-01").is_err());
        assert!(parse("tomorrow").is_err());
    }

    #[test]
    fn the_list_is_a_table_or_json() {
        let clients = [
            Client {
                public_key_id: "mldsa87-id:aaaa".into(),
                name: String::new(),
                expires_at: now() - DAYS,
            },
            Client {
                public_key_id: "mldsa87-id:bbbb".into(),
                name: "laptop".into(),
                expires_at: now() + 12 * DAYS,
            },
        ];
        assert_eq!(
            as_table(&clients, now()),
            "NAME    EXPIRES                               PUBLIC KEY ID\n\
             -       2026-12-31T00:00:00Z  expired 1d ago  mldsa87-id:aaaa\n\
             laptop  2027-01-13T00:00:00Z  in 12d          mldsa87-id:bbbb\n"
        );
        assert!(as_table(&[], now()).starts_with("No clients."));

        let json = as_json(&clients, now());
        assert_eq!(json[0]["expired"], true);
        assert_eq!(json[1]["expired"], false);
        assert_eq!(json[1]["name"], "laptop");
        assert_eq!(json[1]["expires_at"], "2027-01-13T00:00:00Z");
        assert_eq!(json[1]["public_key_id"], "mldsa87-id:bbbb");
        assert_eq!(as_json(&[], now()), serde_json::json!([]));
    }
}
