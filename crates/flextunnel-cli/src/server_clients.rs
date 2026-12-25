//! `flextunnel server clients`: the clients of a running server whose client
//! authorizations expire (`expiring_clients_db`), added, given a new date, listed and
//! removed by asking that server, over its control channel
//! (`server_control.rs`).
//!
//! A command opens no file of the server's. It names the server by its
//! EndpointId and sends what it was given; the server sets the dates, keeps
//! the 30-day limit and answers, and this prints the answer.

use crate::server_control::{
    self, Client, DAY, Expiry as Asked, HOUR, LIST_LIMIT_DEFAULT, LIST_LIMIT_MAX, MINUTE, Request,
    Response, Show, WEEK, client_name, span, timestamp, whole_seconds,
};
use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use flextunnel_core::auth::PublicKeyId;
use flextunnel_core::iroh::EndpointId;
use jiff::Timestamp;
use std::time::{Duration, SystemTime};

/// Which server: every command says, and after its own name, once — an
/// argument accepted on either side of the name could be given twice, and
/// clap would take the second without a word.
#[derive(Args)]
pub struct Server {
    /// The running server's EndpointId, as it logs it at startup
    /// (`server_node_id`).
    #[arg(long, value_name = "ENDPOINT_ID")]
    server: EndpointId,
}

#[derive(Subcommand)]
pub enum ClientsAction {
    /// Authorize a new client until a date, at most 30 days ahead. The
    /// server admits it at once.
    #[command(arg_required_else_help = true)]
    Add {
        /// The client's public key ID (`mldsa87-id:...`), as
        /// `flexaccess-keys show-client-key` prints it.
        public_key_id: PublicKeyId,
        /// A name for the client, to tell it by and to name it with in
        /// `set-expiry` and `remove`: letters, digits and hyphens, 63 at most
        /// (one DNS label, as a destination's name is), kept in lowercase.
        #[arg(long, value_parser = client_name_arg)]
        name: Option<String>,
        #[command(flatten)]
        expiry: Expiry,
        #[command(flatten)]
        server: Server,
    },
    /// Move a client's date, expired or not: later or earlier by a duration,
    /// or to a date and time. The new date is 30 days ahead at most, and as
    /// far in the past as it is given. With a date ahead a connected client
    /// stays connected, and an expired one can connect again. With one that
    /// has passed the client is expired: the server disconnects it within a
    /// minute, and it stays listed for a later date.
    #[command(arg_required_else_help = true)]
    SetExpiry {
        /// The client's name or its public key ID.
        client: String,
        #[command(flatten)]
        change: ExpiryChange,
        #[command(flatten)]
        server: Server,
    },
    /// List the clients with when each expires, the soonest first: all of
    /// them, or with --expired or --not-expired those only. A page is
    /// listed, of 100 unless --limit says otherwise, and the following
    /// pages with --offset.
    #[command(arg_required_else_help = true)]
    List {
        /// Only the clients whose date has passed.
        #[arg(long, conflicts_with = "not_expired")]
        expired: bool,
        /// Only the clients whose date is still ahead.
        #[arg(long)]
        not_expired: bool,
        /// How many clients to list, 1000 at most.
        #[arg(
            long,
            value_name = "N",
            default_value_t = LIST_LIMIT_DEFAULT,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(LIST_LIMIT_MAX))
        )]
        limit: u32,
        /// How many clients to pass over first: those of the pages before.
        #[arg(long, value_name = "N", default_value_t = 0)]
        offset: u64,
        /// Print the page as JSON: the clients, with the offset they start
        /// at and how many the server has in all.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        server: Server,
    },
    /// Remove a client. If it is connected, the server disconnects it within
    /// a minute.
    #[command(arg_required_else_help = true)]
    Remove {
        /// The client's name or its public key ID.
        client: String,
        #[command(flatten)]
        server: Server,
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
    /// What to ask the server for.
    fn asked(&self) -> Result<Asked> {
        match (self.for_duration, self.until) {
            (Some(duration), None) => Ok(Asked::ForSecs(duration.as_secs())),
            (None, Some(until)) => Ok(Asked::Until(until_second(until)?)),
            // clap's group lets through exactly one.
            _ => bail!("Give the date with --for or --until"),
        }
    }
}

/// What `set-expiry` does to the date a client has: one of the two, always.
#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct ExpiryChange {
    /// How much later (+) or earlier (-) than the date the client has: a
    /// sign, a number and a unit, `m`, `h`, `d` or `w` (+7d, -12h, +2w).
    /// Later is counted from now for a client whose date has passed.
    #[arg(
        long,
        value_name = "CHANGE",
        allow_hyphen_values = true,
        value_parser = parse_change
    )]
    by: Option<i64>,
    /// The date and time itself, RFC 3339 (2027-01-31T17:00:00Z): ahead, or
    /// one that has passed.
    #[arg(long, value_name = "TIME")]
    until: Option<Timestamp>,
}

impl ExpiryChange {
    /// What to ask the server for.
    fn asked(&self) -> Result<server_control::ExpiryChange> {
        match (self.by, self.until) {
            (Some(secs), None) => Ok(server_control::ExpiryChange::BySecs(secs)),
            (None, Some(until)) => Ok(server_control::ExpiryChange::Until(until_second(until)?)),
            // clap's group lets through exactly one.
            _ => bail!("Give the date with --by or --until"),
        }
    }
}

/// An `--until` time as the server is asked for it: its whole second, which
/// is what the server keeps. The date it checks is then the date it stores,
/// and a time later in the present second does not pass for one ahead.
fn until_second(until: Timestamp) -> Result<u64> {
    match u64::try_from(until.as_second()) {
        Ok(second) => Ok(second),
        Err(_) => bail!("--until {until} is before 1970, the earliest date a server keeps"),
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

/// A `--for` value: a whole number and one unit.
fn parse_duration(text: &str) -> Result<Duration, String> {
    duration(
        text.trim(),
        "expected a number and a unit, m, h, d or w: 90m, 12h, 30d, 2w",
    )
}

/// A `--by` value: a sign, a whole number and one unit, as the seconds it
/// moves a date by, later (`+`) or earlier (`-`). The sign is not left out:
/// it is what tells a date moved from a date counted from now, which `--for`
/// gives a new client.
fn parse_change(text: &str) -> Result<i64, String> {
    let expected = "expected + or -, a number and a unit, m, h, d or w: +7d, -12h, +2w";
    let (earlier, amount) = match text.trim().split_at_checked(1) {
        Some(("+", amount)) => (false, amount),
        Some(("-", amount)) => (true, amount),
        _ => return Err(expected.into()),
    };
    let secs =
        i64::try_from(duration(amount, expected)?.as_secs()).map_err(|_| "too long".to_string())?;
    Ok(if earlier { -secs } else { secs })
}

/// A whole number and one unit; anything else is refused as `expected` says.
/// The number is digits alone: with a sign of its own, which an integer may
/// be read with, a duration would pass for a change (`--by`).
fn duration(text: &str, expected: &str) -> Result<Duration, String> {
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
    let count = &text[..text.len() - unit.len_utf8()];
    if !count.bytes().all(|b| b.is_ascii_digit()) {
        return Err(expected.into());
    }
    let count: u64 = count.parse().map_err(|_| expected.to_string())?;
    count
        .checked_mul(unit_seconds)
        .map(Duration::from_secs)
        .ok_or_else(|| "too long".to_string())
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

impl ClientsAction {
    /// The server this is for, what to ask it, and whether the answer is
    /// wanted as JSON.
    fn into_request(self) -> Result<(EndpointId, Request, bool)> {
        Ok(match self {
            ClientsAction::Add {
                public_key_id,
                name,
                expiry,
                server,
            } => {
                let request = Request::Add {
                    public_key_id: public_key_id.to_string(),
                    name: name.unwrap_or_default(),
                    expiry: expiry.asked()?,
                };
                (server.server, request, false)
            }
            ClientsAction::SetExpiry {
                client,
                change,
                server,
            } => {
                let change = change.asked()?;
                (server.server, Request::SetExpiry { client, change }, false)
            }
            ClientsAction::List {
                expired,
                not_expired,
                limit,
                offset,
                json,
                server,
            } => {
                let show = match (expired, not_expired) {
                    (true, _) => Show::Expired,
                    (false, true) => Show::NotExpired,
                    (false, false) => Show::All,
                };
                let request = Request::List {
                    show,
                    offset,
                    limit,
                };
                (server.server, request, json)
            }
            ClientsAction::Remove { client, server } => {
                (server.server, Request::Remove { client }, false)
            }
        })
    }
}

/// Runs its own small runtime, like `client status`.
pub fn run(action: ClientsAction) -> Result<()> {
    let (server, request, json) = action.into_request()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let response = runtime.block_on(server_control::request(&server, &request))?;
    let now = whole_seconds(SystemTime::now());
    print!("{}", report(&request, response, json, now)?);
    Ok(())
}

/// The server's answer to `request` as the command prints it.
fn report(request: &Request, response: Response, json: bool, now: SystemTime) -> Result<String> {
    // Which clients were asked for, and where the page starts; a list is
    // the one answer that needs its question to be read.
    let (show, offset) = match request {
        Request::List { show, offset, .. } => (*show, *offset),
        _ => (Show::All, 0),
    };
    Ok(match response {
        Response::Added { client } => format!(
            "Authorized {} until {}.\n",
            client.label(),
            dated(client.expires_at, now)
        ),
        Response::ExpirySet { before, after } => format!(
            "{} was authorized until {}, and is now until {}.\n",
            after.label(),
            dated(before.expires_at, now),
            dated(after.expires_at, now)
        ),
        Response::Clients { clients, total } => match json {
            true => {
                let page = serde_json::json!({
                    "show": show,
                    "total": total,
                    "offset": offset,
                    "clients": as_json(&clients, now),
                });
                format!("{}\n", serde_json::to_string_pretty(&page)?)
            }
            false => as_page(&clients, show, offset, total, now),
        },
        Response::Removed { client } => format!(
            "Removed {}, which was authorized until {}. If it is connected, the server \
             disconnects it within a minute.\n",
            client.label(),
            dated(client.expires_at, now)
        ),
        Response::Error { message } => bail!(message),
    })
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

/// A page of the list: its clients as a table, and, when they are not all
/// of the `total` the server has of the kind asked for, which of them they
/// are and where the next begin.
fn as_page(clients: &[Client], show: Show, offset: u64, total: u64, now: SystemTime) -> String {
    let kind = match show {
        Show::All => "clients",
        Show::Expired => "expired clients",
        Show::NotExpired => "clients not expired",
    };
    if total == 0 {
        return match show {
            Show::All => "No clients. Authorize one with: flextunnel server clients add \
                          <PUBLIC_KEY_ID> --for 30d --server <ENDPOINT_ID>\n"
                .to_string(),
            _ => format!("No {kind}.\n"),
        };
    }
    if clients.is_empty() {
        return format!("No {kind} past the first {offset}: the server has {total}.\n");
    }
    let end = offset + clients.len() as u64;
    let mut page = as_table(clients, now);
    if offset > 0 || end < total {
        let mut kind = kind.to_string();
        kind[..1].make_ascii_uppercase();
        page.push_str(&format!("{kind} {} to {end} of {total}.", offset + 1));
        if end < total {
            page.push_str(&format!(" The next are listed with --offset {end}."));
        }
        page.push('\n');
    }
    page
}

fn as_table(clients: &[Client], now: SystemTime) -> String {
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

    /// A fixed "now", on a whole second so that a date printed and parsed
    /// again is the same date.
    fn now() -> SystemTime {
        SystemTime::try_from("2027-01-01T00:00:00Z".parse::<Timestamp>().unwrap()).unwrap()
    }

    /// `now()` in Unix seconds.
    const NOW: u64 = 1_798_761_600;

    fn until(text: &str) -> Result<Asked> {
        Expiry {
            for_duration: None,
            until: Some(text.parse().unwrap()),
        }
        .asked()
    }

    fn change(by: Option<&str>, until: Option<&str>) -> Result<server_control::ExpiryChange> {
        ExpiryChange {
            by: by.map(|text| parse_change(text).unwrap()),
            until: until.map(|text| text.parse().unwrap()),
        }
        .asked()
    }

    fn clients() -> [Client; 2] {
        [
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
        ]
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
            "", "30", "d", "30 d", "1.5d", "-1d", "+1d", "30days", "1d12h", "30s", "30D", "１d",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(parse_duration("99999999999999999999d").is_err());
        assert!(parse_duration(&format!("{}w", u64::MAX / 2)).is_err());
    }

    /// A change to a date says which way it goes: a sign, then a duration
    /// as `--for` takes one.
    #[test]
    fn a_change_is_a_sign_and_a_duration() {
        assert_eq!(parse_change("+7d"), Ok(7 * 86400));
        assert_eq!(parse_change("-7d"), Ok(-7 * 86400));
        assert_eq!(parse_change("-90m"), Ok(-90 * 60));
        assert_eq!(parse_change("+12h"), Ok(12 * 3600));
        assert_eq!(parse_change(" +2w "), Ok(14 * 86400));
        assert_eq!(parse_change("-0d"), Ok(0));
        for bad in [
            "", "+", "-", "7d", "+d", "+7", "++7d", "+-7d", "--7d", "-+7d", "+ 7d", "+7 d", "±7d",
            "+1.5d", "+7days", "+1d12h", "+30s", "+7D", "＋7d", "+１d",
        ] {
            let error = parse_change(bad).expect_err(bad);
            assert!(error.starts_with("expected + or -"), "{bad:?}: {error}");
        }
        assert_eq!(
            parse_change("+99999999999999999999d"),
            Err("expected + or -, a number and a unit, m, h, d or w: +7d, -12h, +2w".into())
        );
        for too_long in [
            format!("+{}w", u64::MAX / 2),
            format!("-{}m", u64::MAX / 60),
        ] {
            assert_eq!(parse_change(&too_long), Err("too long".into()));
        }
    }

    /// `set-expiry` asks the server for the change it was given, or for a time
    /// as the second it would be stored as.
    #[test]
    fn a_new_date_is_asked_for_as_a_change_or_a_whole_second() {
        use server_control::ExpiryChange::{BySecs, Until};
        assert_eq!(
            change(Some("+12h"), None).unwrap(),
            BySecs(12 * HOUR as i64)
        );
        assert_eq!(change(Some("-2w"), None).unwrap(), BySecs(-2 * WEEK as i64));
        assert_eq!(
            change(None, Some("2027-01-01T00:00:00.999Z")).unwrap(),
            Until(NOW)
        );
        // A time that has passed is asked for like any other, back to 1970.
        assert_eq!(
            change(None, Some("1970-01-01T00:00:00Z")).unwrap(),
            Until(0)
        );
        let error = change(None, Some("1969-12-31T23:59:59Z")).unwrap_err();
        assert!(error.to_string().contains("before 1970"), "{error}");
    }

    /// The server is asked for what the command was given: a duration to
    /// count from its own clock, or a time as the second it would be stored
    /// as.
    #[test]
    fn the_server_is_asked_for_a_duration_or_a_whole_second() {
        let asked = Expiry {
            for_duration: Some(parse_duration("12h").unwrap()),
            until: None,
        };
        assert_eq!(asked.asked().unwrap(), Asked::ForSecs(12 * HOUR));

        assert_eq!(until("2027-01-01T00:00:00Z").unwrap(), Asked::Until(NOW));
        assert_eq!(
            until("2027-01-01T01:00:00+01:00").unwrap(),
            Asked::Until(NOW)
        );
        // A fraction is dropped, as storing the date drops it: a time later
        // in a second is that second, not one ahead of it.
        for later_in_the_second in ["2027-01-01T00:00:00.001Z", "2027-01-01T00:00:00.999Z"] {
            assert_eq!(until(later_in_the_second).unwrap(), Asked::Until(NOW));
        }
        assert_eq!(
            until("2027-01-01T00:00:01.9Z").unwrap(),
            Asked::Until(NOW + 1)
        );
        let error = until("1969-12-31T23:59:59Z").unwrap_err().to_string();
        assert!(error.contains("before 1970"), "{error}");
    }

    #[test]
    fn until_takes_an_rfc_3339_time() {
        assert!("2027-01-01".parse::<Timestamp>().is_err());
        assert!("tomorrow".parse::<Timestamp>().is_err());
    }

    #[test]
    fn dates_are_shown_with_how_they_stand() {
        let at = |seconds: u64| now() + Duration::from_secs(seconds);
        assert_eq!(standing(at(12), now()), "in 12s");
        assert_eq!(standing(at(30 * DAY), now()), "in 30d");
        assert_eq!(standing(now(), at(2 * DAY)), "expired 2d ago");
        // At its very second a date has passed, as the server reads it.
        assert_eq!(standing(now(), now()), "expired 0s ago");
        assert_eq!(dated(at(60), now()), "2027-01-01T00:01:00Z (in 1m 00s)");
    }

    #[test]
    fn the_list_is_a_table_or_json() {
        let clients = clients();
        assert_eq!(
            as_table(&clients, now()),
            "NAME    EXPIRES                               PUBLIC KEY ID\n\
             -       2026-12-31T00:00:00Z  expired 1d ago  mldsa87-id:aaaa\n\
             laptop  2027-01-13T00:00:00Z  in 12d          mldsa87-id:bbbb\n"
        );

        // All of the server's clients are a table and nothing more...
        let all = Show::All;
        assert_eq!(
            as_page(&clients, all, 0, 2, now()),
            as_table(&clients, now())
        );
        assert!(as_page(&[], all, 0, 0, now()).starts_with("No clients. Authorize one"));
        // ...and a page of them says which they are, and where the next
        // begin while there are more.
        let lines = |offset, total| {
            let page = as_page(&clients, all, offset, total, now());
            let footer = page.strip_prefix(&as_table(&clients, now())).unwrap();
            footer.to_string()
        };
        assert_eq!(
            lines(0, 250),
            "Clients 1 to 2 of 250. The next are listed with --offset 2.\n"
        );
        assert_eq!(
            lines(100, 250),
            "Clients 101 to 102 of 250. The next are listed with --offset 102.\n"
        );
        assert_eq!(lines(248, 250), "Clients 249 to 250 of 250.\n");
        assert_eq!(
            as_page(&[], all, 300, 250, now()),
            "No clients past the first 300: the server has 250.\n"
        );

        // A list of the expired, or of those not expired, says which it is
        // of wherever it counts or finds none.
        let expired = &clients[..1];
        assert_eq!(
            as_page(expired, Show::Expired, 0, 1, now()),
            as_table(expired, now())
        );
        assert!(
            as_page(expired, Show::Expired, 0, 9, now())
                .ends_with("Expired clients 1 to 1 of 9. The next are listed with --offset 1.\n")
        );
        assert!(
            as_page(&clients[1..], Show::NotExpired, 8, 9, now())
                .ends_with("Clients not expired 9 to 9 of 9.\n")
        );
        assert_eq!(
            as_page(&[], Show::Expired, 0, 0, now()),
            "No expired clients.\n"
        );
        assert_eq!(
            as_page(&[], Show::NotExpired, 0, 0, now()),
            "No clients not expired.\n"
        );
        assert_eq!(
            as_page(&[], Show::Expired, 20, 9, now()),
            "No expired clients past the first 20: the server has 9.\n"
        );

        let json = as_json(&clients, now());
        assert_eq!(json[0]["expired"], true);
        assert_eq!(json[1]["expired"], false);
        assert_eq!(json[1]["name"], "laptop");
        assert_eq!(json[1]["expires_at"], "2027-01-13T00:00:00Z");
        assert_eq!(json[1]["public_key_id"], "mldsa87-id:bbbb");
        assert_eq!(as_json(&[], now()), serde_json::json!([]));
    }

    #[test]
    fn the_servers_answer_is_what_a_command_prints() {
        let [expired, laptop] = clients();
        let list = Request::List {
            show: Show::All,
            offset: 40,
            limit: 2,
        };
        let print = |response| {
            report(
                &Request::Remove { client: "x".into() },
                response,
                false,
                now(),
            )
            .unwrap()
        };
        assert_eq!(
            print(Response::Added {
                client: laptop.clone()
            }),
            "Authorized laptop (mldsa87-id:bbbb) until 2027-01-13T00:00:00Z (in 12d).\n"
        );
        let set = print(Response::ExpirySet {
            before: expired.clone(),
            after: Client {
                expires_at: now() + 2 * DAYS,
                ..expired.clone()
            },
        });
        assert_eq!(
            set,
            "mldsa87-id:aaaa was authorized until 2026-12-31T00:00:00Z (expired 1d ago), and is \
             now until 2027-01-03T00:00:00Z (in 2d).\n"
        );
        assert!(print(Response::Removed { client: expired }).starts_with("Removed mldsa87-id:"));

        // A page of the list, as the question it answers places it.
        let listed = || Response::Clients {
            clients: clients().to_vec(),
            total: 50,
        };
        let table = report(&list, listed(), false, now()).unwrap();
        assert!(table.starts_with("NAME"), "{table}");
        assert!(
            table.ends_with("Clients 41 to 42 of 50. The next are listed with --offset 42.\n"),
            "{table}"
        );
        let json = report(&list, listed(), true, now()).unwrap();
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json["show"], "all");
        assert_eq!(json["total"], 50);
        assert_eq!(json["offset"], 40);
        assert_eq!(json["clients"][1]["name"], "laptop");
        assert_eq!(json["clients"].as_array().unwrap().len(), 2);

        // What the server refuses is the command's error, in its words.
        let refused = Response::Error {
            message: "--for 31d is too long".into(),
        };
        let error = report(&list, refused, false, now())
            .unwrap_err()
            .to_string();
        assert_eq!(error, "--for 31d is too long");
    }
}
