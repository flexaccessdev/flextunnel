//! The server's control channel: how `flextunnel server clients` reaches the
//! running `flextunnel server start` whose client authorizations expire.
//!
//! The server is the only process that opens its expiring-clients database
//! (`clients_db.rs`). The commands ask it to add and list clients, set their
//! dates and remove them over this channel, and so act on the clients of the
//! server they name and of no other: there is no file for a command to find,
//! and none it could find wrongly.
//!
//! Transport: a Unix domain socket
//! (`~/.config/flextunnel/server-<instance key>.sock`) or a Windows named pipe
//! (`\\.\pipe\flextunnel-server-<instance key>-<user SID>`), the user's alone
//! (see `local_socket.rs`). The instance key is the one the server's lock
//! goes by ([`flextunnel_core::server::instance_key`]): one server per
//! identity holds that lock, so one serves this address, and a command names
//! the server by its EndpointId. Only a server with an expiring-clients
//! database serves it. Protocol: JSON Lines, strict request → response. Both
//! ends are this one binary and the repo has a no-compatibility policy, so
//! there is no protocol version field.
//!
//! Every date is set by the server, from its own clock, and none is further
//! ahead than [`MAX_AUTHORIZATION`], whichever way it is asked for: the limit
//! is what keeps a mistyped duration or year from authorizing a client for
//! long.
//!
//! macOS caps `sun_path` at 104 bytes, which the socket's path fits for a
//! home directory of up to 55 bytes. A longer home path surfaces as a clear
//! bind error.

use crate::clients_db::ClientsDb;
use crate::local_socket::{self, Address, ListenerGuard, read_line_capped, write_line};
use anyhow::{Context, Result, bail};
use flextunnel_core::auth::PublicKeyId;
use flextunnel_core::config::MAX_AUTHORIZATION;
use flextunnel_core::iroh::EndpointId;
use flextunnel_core::proxy::validate_destination_name;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

/// How long a command waits to connect.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a command waits for the server's answer: past the wait the
/// database allows itself on a lock, so its own error arrives first.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// How many clients `list` shows when it is not told.
pub const LIST_LIMIT_DEFAULT: u32 = 100;
/// The most clients one `list` shows. A server's list has no size it stops
/// at, so it is never asked for whole: a page is, and a full one — a client
/// is under 200 bytes on the wire — stays far inside what one line of the
/// channel may be ([`local_socket::MAX_LINE`]).
pub const LIST_LIMIT_MAX: u32 = 1000;

pub const MINUTE: u64 = 60;
pub const HOUR: u64 = 60 * MINUTE;
pub const DAY: u64 = 24 * HOUR;
pub const WEEK: u64 = 7 * DAY;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Authorize a new client, under `name` if it is not empty.
    Add {
        public_key_id: String,
        name: String,
        expiry: Expiry,
    },
    /// Set a new date on the client `client` names, by its name or its
    /// public key ID.
    SetExpiry {
        client: String,
        change: ExpiryChange,
    },
    /// A page of the clients `show` picks, the one that expires soonest
    /// first: up to `limit` of them ([`LIST_LIMIT_MAX`] at most) past the
    /// first `offset`.
    List { show: Show, offset: u64, limit: u32 },
    /// Remove the client `client` names.
    Remove { client: String },
}

/// Which clients a list is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Show {
    /// Every client.
    All,
    /// Those whose date has passed when the server reads the request.
    Expired,
    /// Those whose date is still ahead then.
    NotExpired,
}

/// When an authorization is to end, as the command was given it. The server
/// makes the date of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expiry {
    /// So many seconds from when the server reads the request.
    ForSecs(u64),
    /// At this second of Unix time.
    Until(u64),
}

/// What `set-expiry` does to the date a client has, as the command was given
/// it. The server makes the new date of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpiryChange {
    /// Moves it so many seconds later, or earlier if negative. Later is
    /// counted from when the server reads the request if the date has
    /// passed by then: what an expired client is given is time from now.
    BySecs(i64),
    /// Sets it to this second of Unix time.
    Until(u64),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum Response {
    Added {
        client: Client,
    },
    ExpirySet {
        before: Client,
        after: Client,
    },
    /// The page asked for, and how many clients of the kind asked for the
    /// server has in all.
    Clients {
        clients: Vec<Client>,
        total: u64,
    },
    Removed {
        client: Client,
    },
    Error {
        message: String,
    },
}

/// One client of a server whose client authorizations expire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    /// The client's public key ID (`mldsa87-id:...`), as flexaccess-keys
    /// prints it.
    pub public_key_id: String,
    /// What people call the client, one DNS label in lowercase; empty when
    /// it was given no name.
    pub name: String,
    /// When its authorization ends, to the second.
    #[serde(with = "unix_seconds")]
    pub expires_at: SystemTime,
}

impl Client {
    /// The client as messages name it: its name with its public key ID, or
    /// the ID alone.
    pub fn label(&self) -> String {
        match self.name.is_empty() {
            true => self.public_key_id.clone(),
            false => format!("{} ({})", self.name, self.public_key_id),
        }
    }
}

/// A date on the wire: whole seconds of Unix time.
mod unix_seconds {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    pub fn serialize<S: Serializer>(time: &SystemTime, s: S) -> Result<S::Ok, S::Error> {
        let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        s.serialize_u64(since_epoch.as_secs())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SystemTime, D::Error> {
        let seconds = u64::deserialize(d)?;
        UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or_else(|| D::Error::custom("a date out of range"))
    }
}

/// A client's name as it is stored: nothing for a client given none, or else
/// one DNS label in lowercase — 1 to 63 letters, digits and hyphens, with no
/// hyphen first or last nor in both the third and fourth places. The rule is
/// the one a destination's name follows, for the same reason: such a name is
/// usable as a hostname label, and so anywhere else.
pub fn client_name(input: &str) -> Result<String> {
    if input.trim().is_empty() {
        return Ok(String::new());
    }
    validate_destination_name(input)
        .map_err(|e| anyhow::anyhow!(e.replace("Destination name", "Client name")))
}

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

impl Expiry {
    /// The date this asks for, counted from `now`: in the future, and no
    /// further than [`MAX_AUTHORIZATION`]. `now` is a whole second, and so is
    /// the date: the precision dates are stored in.
    fn date(self, now: SystemTime) -> Result<SystemTime> {
        match self {
            Expiry::ForSecs(0) => bail!("--for needs a duration longer than nothing"),
            Expiry::ForSecs(secs) if secs > MAX_AUTHORIZATION.as_secs() => {
                bail!("--for {} is too long: {}", exact(secs), limit())
            }
            Expiry::ForSecs(secs) => Ok(now + Duration::from_secs(secs)),
            Expiry::Until(seconds) => {
                let date = until_date(seconds, now)?;
                if date <= now {
                    bail!("--until {} is not in the future", timestamp(date));
                }
                Ok(date)
            }
        }
    }
}

impl ExpiryChange {
    /// The date this makes of `was`, the date a client has, at `now`: no
    /// further ahead than [`MAX_AUTHORIZATION`], as any date a command sets
    /// is, and as far in the past as it is asked for, back to 1970, the
    /// earliest date that is stored. A date that has passed expires the
    /// client, which stays a client of the server: the way to end an
    /// authorization and keep it for a later date. Both are whole seconds,
    /// and so is the date.
    fn date(self, was: SystemTime, now: SystemTime) -> Result<SystemTime> {
        let secs = match self {
            ExpiryChange::Until(seconds) => return until_date(seconds, now),
            ExpiryChange::BySecs(0) => bail!("--by needs a duration longer than nothing"),
            ExpiryChange::BySecs(secs) => secs,
        };
        let by = Duration::from_secs(secs.unsigned_abs());
        if secs > 0 && by > MAX_AUTHORIZATION {
            bail!("--by +{} is too long: {}", exact(by.as_secs()), limit());
        }
        let (sign, date) = if secs > 0 {
            // Time added to a date that has passed is added to now: `+7d`
            // gives an expired client seven days, not seven days less the
            // time it has been expired.
            ('+', was.max(now).checked_add(by))
        } else {
            ('-', was.checked_sub(by))
        };
        let change = format!("--by {sign}{}", exact(by.as_secs()));
        let date = date.with_context(|| format!("{change} is out of range"))?;
        if date < UNIX_EPOCH {
            bail!(
                "{change} would end the authorization at {}, and no date before 1970 is kept",
                timestamp(date)
            );
        }
        let latest = now + MAX_AUTHORIZATION;
        if date > latest {
            bail!(
                "{change} would end the authorization at {}, which is too far ahead: {}, so no \
                 later than {}",
                timestamp(date),
                limit(),
                timestamp(latest)
            );
        }
        Ok(date)
    }
}

/// `an authorization runs 30 days at most`.
fn limit() -> String {
    format!(
        "an authorization runs {} days at most",
        MAX_AUTHORIZATION.as_secs() / DAY
    )
}

/// The date `--until` gave as `seconds` of Unix time, if at `now` it is no
/// further ahead than [`MAX_AUTHORIZATION`].
fn until_date(seconds: u64, now: SystemTime) -> Result<SystemTime> {
    let date = UNIX_EPOCH
        .checked_add(Duration::from_secs(seconds))
        .context("--until is out of range")?;
    let latest = now + MAX_AUTHORIZATION;
    if date > latest {
        bail!(
            "--until {} is too far ahead: {}, so no later than {}",
            timestamp(date),
            limit(),
            timestamp(latest)
        );
    }
    Ok(date)
}

/// `29d 23h`, `3h 05m`, `4m 10s`, `12s`.
pub fn span(secs: u64) -> String {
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

/// A duration in full, as one that is refused is named: `30d 1m`, `1d 2h 3m
/// 4s`, `0s`. [`span`] leaves out what is small beside the rest, and a
/// duration just past a limit would read as one that is within it.
fn exact(secs: u64) -> String {
    let parts = [
        (secs / DAY, 'd'),
        (secs % DAY / HOUR, 'h'),
        (secs % HOUR / MINUTE, 'm'),
        (secs % MINUTE, 's'),
    ];
    let shown: Vec<String> = parts
        .iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, unit)| format!("{count}{unit}"))
        .collect();
    match shown.is_empty() {
        true => "0s".to_string(),
        false => shown.join(" "),
    }
}

/// `date` as it is shown and as `--until` takes it: RFC 3339, in UTC.
pub fn timestamp(date: SystemTime) -> String {
    match Timestamp::try_from(whole_seconds(date)) {
        Ok(timestamp) => timestamp.to_string(),
        Err(_) => "a date out of range".to_string(),
    }
}

/// `time` without its fraction of a second: the precision dates are stored
/// and shown in, so that "30 days from now" reads back as 30 days.
pub fn whole_seconds(time: SystemTime) -> SystemTime {
    match time.duration_since(UNIX_EPOCH) {
        Ok(since_epoch) => UNIX_EPOCH + Duration::from_secs(since_epoch.as_secs()),
        Err(_) => time,
    }
}

// ---------------------------------------------------------------------------
// Naming
// ---------------------------------------------------------------------------

/// The control socket of the server `server`, beside its lock. The server
/// that binds and the commands that attach both derive it here.
#[cfg(unix)]
fn address(server: &EndpointId) -> Result<Address> {
    flextunnel_core::server::instance_file(server, "sock")
        .context("Could not determine the home directory, where a server's control socket is")
}

/// The control pipe of the server `server`. Pipe names are one machine-wide
/// namespace, so the user's SID is part of it, as in the client's. The server
/// that serves and the commands that attach both derive it here.
#[cfg(windows)]
fn address(server: &EndpointId) -> Result<Address> {
    let sid = crate::pipe_security::current_user_sid()
        .context("Failed to read the current user's SID")?;
    let key = flextunnel_core::server::instance_key(server);
    Ok(format!(r"\\.\pipe\flextunnel-server-{key}-{sid}"))
}

// ---------------------------------------------------------------------------
// Server side (runs inside `server start`)
// ---------------------------------------------------------------------------

/// Start serving the control channel of the server `own_id`, whose clients
/// are `clients`. The caller must already hold that server's lock (that is
/// what makes the stale-socket removal safe).
pub fn spawn(own_id: &EndpointId, clients: Arc<ClientsDb>) -> Result<ListenerGuard> {
    serve_at(address(own_id)?, clients)
}

fn serve_at(address: Address, clients: Arc<ClientsDb>) -> Result<ListenerGuard> {
    local_socket::listen(address, move |stream| {
        serve_connection(stream, clients.clone())
    })
}

/// Serve one attached command: read a JSON-line request, answer it with a
/// JSON-line response; repeat until EOF. A malformed line gets
/// `Response::Error` and the connection stays open.
async fn serve_connection<S>(stream: S, clients: Arc<ClientsDb>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        match read_line_capped(&mut stream, &mut line).await {
            Ok(0) => return, // EOF: the command has its answer.
            Ok(_) => {}
            Err(e) => {
                log::debug!("Control connection read failed: {e}");
                return;
            }
        }
        let response = match serde_json::from_slice::<Request>(&line) {
            Ok(request) => answer(request, &clients).await,
            Err(e) => Response::Error {
                message: format!("Bad request: {e}"),
            },
        };
        if let Err(e) = write_line(&mut stream, &response).await {
            log::debug!("Control connection write failed: {e}");
            return;
        }
    }
}

/// Answer `request` from the database, off the async threads: the database
/// is a file, and a write waits on the disk.
async fn answer(request: Request, clients: &Arc<ClientsDb>) -> Response {
    let clients = clients.clone();
    let handled = tokio::task::spawn_blocking(move || {
        handle(&clients, request, whole_seconds(SystemTime::now()))
    });
    match handled.await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => Response::Error {
            message: format!("{e:#}"),
        },
        Err(e) => Response::Error {
            message: format!("The server could not answer: {e}"),
        },
    }
}

/// What `request` does at `now`, and the server's log of it: the record of
/// who was let in until when, kept where the server's own is.
fn handle(clients: &ClientsDb, request: Request, now: SystemTime) -> Result<Response> {
    Ok(match request {
        Request::Add {
            public_key_id,
            name,
            expiry,
        } => {
            let id: PublicKeyId = public_key_id.parse().map_err(anyhow::Error::from)?;
            let client = clients.add(&id, &name, expiry.date(now)?)?;
            log::info!(
                "Client {} added, authorized until {}",
                client.label(),
                timestamp(client.expires_at)
            );
            Response::Added { client }
        }
        Request::SetExpiry { client, change } => {
            let (before, after) = clients.set_expiry(&client, |was| change.date(was, now))?;
            log::info!(
                "Client {} now authorized until {} (it was until {})",
                after.label(),
                timestamp(after.expires_at),
                timestamp(before.expires_at)
            );
            Response::ExpirySet { before, after }
        }
        Request::List {
            show,
            offset,
            limit,
        } => {
            if limit == 0 || limit > LIST_LIMIT_MAX {
                bail!("--limit {limit} is not 1 to {LIST_LIMIT_MAX}");
            }
            let (clients, total) = clients.page(show, now, offset, limit)?;
            Response::Clients { clients, total }
        }
        Request::Remove { client } => {
            let client = clients.remove(&client)?;
            log::info!(
                "Client {} removed (it was authorized until {})",
                client.label(),
                timestamp(client.expires_at)
            );
            Response::Removed { client }
        }
    })
}

// ---------------------------------------------------------------------------
// Command side (used by `flextunnel server clients`)
// ---------------------------------------------------------------------------

/// Ask the running server `server` and return its answer. An answer that is
/// an error comes back as the error it names.
pub async fn request(server: &EndpointId, request: &Request) -> Result<Response> {
    request_at(&address(server)?, request)
        .await
        .map_err(|e| explained(server, e))
}

/// `error` as the command reports it: what only [`request`] can say of it,
/// which knows the server asked, said in full.
fn explained(server: &EndpointId, error: anyhow::Error) -> anyhow::Error {
    if error.is::<NotServing>() {
        anyhow::anyhow!(
            "No flextunnel server {server} is taking client commands from this user. Either it \
             is not running, or it runs as another user, or its client authorizations do not \
             expire (its config sets no expiring_clients_db)."
        )
    } else if error.is::<NoAnswer>() {
        // A change may have been made all the same.
        anyhow::anyhow!(
            "{error}. See how its clients stand with: flextunnel server clients list --server \
             {server}"
        )
    } else {
        error
    }
}

/// Nothing serves the address asked.
#[derive(Debug)]
struct NotServing;

impl std::fmt::Display for NotServing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("No flextunnel server is serving that control channel")
    }
}

impl std::error::Error for NotServing {}

/// The server took the request and has not answered it in time.
#[derive(Debug)]
struct NoAnswer;

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let seconds = ANSWER_TIMEOUT.as_secs();
        write!(f, "The server did not answer in {seconds} seconds")
    }
}

impl std::error::Error for NoAnswer {}

async fn request_at(address: &Address, request: &Request) -> Result<Response> {
    let stream = match tokio::time::timeout(CONNECT_TIMEOUT, local_socket::open(address)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) if local_socket::is_not_running(&e) => return Err(NotServing.into()),
        Ok(Err(e)) => return Err(e).context("Failed to connect to the server's control channel"),
        Err(_) => bail!("Timed out connecting to the server's control channel"),
    };
    let mut stream = BufReader::new(stream);
    let answer = local_socket::round_trip(&mut stream, request);
    match tokio::time::timeout(ANSWER_TIMEOUT, answer).await {
        Ok(Ok(Response::Error { message })) => bail!(message),
        Ok(response) => response,
        Err(_) => Err(NoAnswer.into()),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients_db::LATEST_DATE;

    const DAYS: Duration = Duration::from_secs(DAY);

    /// A fixed "now", on a whole second as the server's is.
    fn now() -> SystemTime {
        SystemTime::try_from("2027-01-01T00:00:00Z".parse::<Timestamp>().unwrap()).unwrap()
    }

    fn until(date: SystemTime) -> Expiry {
        Expiry::Until(unix(date))
    }

    fn unix(date: SystemTime) -> u64 {
        date.duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    /// A date moved by so many days, later or (negative) earlier.
    fn by_days(days: i64) -> ExpiryChange {
        ExpiryChange::BySecs(days * DAY as i64)
    }

    /// The public key ID of a client key made from `seed`.
    fn client_id(seed: u8) -> String {
        let key = flextunnel_core::flexaccess_keys::PrivateKey::from_seed(&[seed; 32]).unwrap();
        key.public_key().id().to_string()
    }

    #[test]
    fn a_duration_counts_from_now() {
        assert_eq!(
            Expiry::ForSecs(12 * HOUR).date(now()).unwrap(),
            now() + Duration::from_secs(12 * HOUR)
        );
        assert!(Expiry::ForSecs(0).date(now()).is_err());
    }

    /// The 30-day limit, whichever way the date is given: exactly 30 days
    /// passes, anything past it does not.
    #[test]
    fn no_date_is_set_more_than_thirty_days_ahead() {
        assert_eq!(MAX_AUTHORIZATION, 30 * DAYS);

        assert_eq!(
            Expiry::ForSecs(30 * DAY).date(now()).unwrap(),
            now() + 30 * DAYS
        );
        assert!(Expiry::ForSecs(4 * WEEK).date(now()).is_ok());
        for too_long in [30 * DAY + 1, 31 * DAY, 5 * WEEK, 300 * DAY, u64::MAX] {
            let err = Expiry::ForSecs(too_long)
                .date(now())
                .unwrap_err()
                .to_string();
            assert!(err.contains("30 days at most"), "{too_long}: {err}");
        }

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
        assert!(Expiry::Until(u64::MAX).date(now()).is_err());
    }

    /// A change by a duration moves the date the client has, either way,
    /// and counts time added to a date that has passed from now.
    #[test]
    fn a_change_moves_the_date_a_client_has() {
        let was = now() + 10 * DAYS;
        assert_eq!(by_days(7).date(was, now()).unwrap(), was + 7 * DAYS);
        assert_eq!(by_days(-7).date(was, now()).unwrap(), was - 7 * DAYS);
        assert_eq!(
            ExpiryChange::BySecs(-90).date(was, now()).unwrap(),
            was - Duration::from_secs(90)
        );
        assert!(ExpiryChange::BySecs(0).date(was, now()).is_err());

        // Expired, a day ago or at this very second: seven days from now.
        for passed in [now() - DAYS, now() - 400 * DAYS, now()] {
            assert_eq!(by_days(7).date(passed, now()).unwrap(), now() + 7 * DAYS);
        }

        // A date and time replaces the date, whatever it was.
        let date = ExpiryChange::Until(unix(now() + DAYS));
        for was in [was, now() - DAYS] {
            assert_eq!(date.date(was, now()).unwrap(), now() + DAYS);
        }
    }

    /// No new date ends an authorization more than 30 days ahead: the date
    /// is left for the command to be given again.
    #[test]
    fn a_new_date_is_thirty_days_ahead_at_most() {
        let was = now() + 10 * DAYS;
        assert_eq!(by_days(20).date(was, now()).unwrap(), now() + 30 * DAYS);
        for too_long in [
            ExpiryChange::BySecs(20 * DAY as i64 + 1),
            by_days(21),
            by_days(300),
            ExpiryChange::BySecs(i64::MAX),
            ExpiryChange::Until(unix(now() + 31 * DAYS)),
        ] {
            let err = too_long.date(was, now()).unwrap_err().to_string();
            assert!(err.contains("30 days at most"), "{too_long:?}: {err}");
        }
        let err = by_days(21).date(was, now()).unwrap_err().to_string();
        assert!(
            err.starts_with("--by +21d would end the authorization at 2027-02-01T00:00:00Z"),
            "{err}"
        );
        assert!(err.contains("no later than 2027-01-31T00:00:00Z"), "{err}");
        // What is refused is named in full: a minute past 30 days is not
        // "30d", which an expired client may be given.
        let minute = MINUTE as i64;
        for (too_long, named) in [
            (30 * DAY as i64 + minute, "--by +30d 1m is too long"),
            (20 * DAY as i64 + minute, "--by +20d 1m would end"),
        ] {
            let err = ExpiryChange::BySecs(too_long).date(was, now());
            let err = err.unwrap_err().to_string();
            assert!(err.starts_with(named), "{err}");
        }
        let err = Expiry::ForSecs(30 * DAY + MINUTE).date(now()).unwrap_err();
        assert!(
            err.to_string().starts_with("--for 30d 1m is too long"),
            "{err}"
        );

        // Expired, the 30 days are all there to give.
        assert!(by_days(30).date(now() - DAYS, now()).is_ok());
        assert!(by_days(31).date(now() - DAYS, now()).is_err());
    }

    /// A new date may have passed, by a moment or by years: that expires the
    /// client, and nothing limits how far back, short of the earliest date
    /// that is stored.
    #[test]
    fn a_new_date_may_be_in_the_past() {
        let was = now() + 10 * DAYS;
        for (was, change, date) in [
            // To the present second, which has passed as the server reads it.
            (was, by_days(-10), now()),
            (was, by_days(-11), now() - DAYS),
            (was, by_days(-410), now() - 400 * DAYS),
            (was, ExpiryChange::Until(unix(now())), now()),
            (was, ExpiryChange::Until(unix(now() - DAYS)), now() - DAYS),
            (
                was,
                ExpiryChange::Until(1_000_000_000),
                UNIX_EPOCH + Duration::from_secs(1_000_000_000),
            ),
            (was, ExpiryChange::Until(0), UNIX_EPOCH),
            // Already expired, and moved further back.
            (
                now() - DAYS,
                ExpiryChange::BySecs(-60),
                now() - DAYS - Duration::from_secs(60),
            ),
            (now() - DAYS, ExpiryChange::Until(0), UNIX_EPOCH),
        ] {
            assert_eq!(change.date(was, now()).unwrap(), date, "{change:?}");
        }
        // The first second there is to store, and none before it.
        let since_1970 = unix(was) as i64;
        assert_eq!(
            ExpiryChange::BySecs(-since_1970).date(was, now()).unwrap(),
            UNIX_EPOCH
        );
        for too_early in [-since_1970 - 1, -since_1970 - 60 * DAY as i64, i64::MIN] {
            let err = ExpiryChange::BySecs(too_early).date(was, now());
            let err = err.unwrap_err().to_string();
            assert!(
                err.contains("no date before 1970") || err.contains("out of range"),
                "{too_early}: {err}"
            );
        }
        let err = ExpiryChange::BySecs(-since_1970 - DAY as i64).date(was, now());
        let err = err.unwrap_err().to_string();
        assert!(err.contains("at 1969-12-31T00:00:00Z"), "{err}");
    }

    #[test]
    fn an_until_date_is_in_the_future() {
        assert_eq!(
            until(now() + Duration::from_secs(1)).date(now()).unwrap(),
            now() + Duration::from_secs(1)
        );
        for past in [now(), now() - DAYS, UNIX_EPOCH] {
            let err = until(past).date(now()).unwrap_err().to_string();
            assert!(err.contains("not in the future"), "{err}");
        }
    }

    #[test]
    fn dates_are_shown_in_utc_to_the_second() {
        assert_eq!(timestamp(now()), "2027-01-01T00:00:00Z");
        let fraction = Duration::from_millis(876);
        assert_eq!(timestamp(now() + fraction), "2027-01-01T00:00:00Z");
        assert_eq!(whole_seconds(now() + fraction), now());
        assert_eq!(span(12), "12s");
        assert_eq!(span(4 * MINUTE + 10), "4m 10s");
        assert_eq!(span(3 * HOUR + 5 * MINUTE), "3h 05m");
        assert_eq!(span(30 * DAY), "30d");
        assert_eq!(span(29 * DAY + 23 * HOUR + 59), "29d 23h");

        // In full, nothing of it is left out.
        assert_eq!(exact(0), "0s");
        assert_eq!(exact(12), "12s");
        assert_eq!(exact(30 * DAY), "30d");
        assert_eq!(exact(30 * DAY + MINUTE), "30d 1m");
        assert_eq!(exact(3 * HOUR + 5), "3h 5s");
        assert_eq!(exact(29 * DAY + 23 * HOUR + 59), "29d 23h 59s");
        assert_eq!(exact(DAY + 2 * HOUR + 3 * MINUTE + 4), "1d 2h 3m 4s");
    }

    #[test]
    fn wire_types_roundtrip() {
        let client = Client {
            public_key_id: "mldsa87-id:aaaa".into(),
            name: "laptop".into(),
            expires_at: now(),
        };
        let json = serde_json::to_string(&Response::Added {
            client: client.clone(),
        })
        .unwrap();
        // A date is a number of seconds, whatever the clock's precision.
        assert!(json.contains("\"expires_at\":1798761600"), "{json}");
        match serde_json::from_str::<Response>(&json).unwrap() {
            Response::Added { client: back } => assert_eq!(back, client),
            other => panic!("expected Added, got {other:?}"),
        }

        let add = Request::Add {
            public_key_id: "mldsa87-id:aaaa".into(),
            name: String::new(),
            expiry: Expiry::ForSecs(60),
        };
        let json = serde_json::to_string(&add).unwrap();
        assert!(json.contains("\"expiry\":{\"for_secs\":60}"), "{json}");
        let moved = Request::SetExpiry {
            client: "laptop".into(),
            change: ExpiryChange::BySecs(-3600),
        };
        let json = serde_json::to_string(&moved).unwrap();
        assert!(json.contains("\"cmd\":\"set_expiry\""), "{json}");
        assert!(json.contains("\"change\":{\"by_secs\":-3600}"), "{json}");
        let set = Request::SetExpiry {
            client: "laptop".into(),
            change: ExpiryChange::Until(1_798_761_600),
        };
        let remove = Request::Remove {
            client: "laptop".into(),
        };
        let list = Request::List {
            show: Show::NotExpired,
            offset: 0,
            limit: LIST_LIMIT_DEFAULT,
        };
        let json = serde_json::to_string(&list).unwrap();
        assert!(json.contains("\"show\":\"not_expired\""), "{json}");
        for request in [add, moved, set, list, remove] {
            let json = serde_json::to_string(&request).unwrap();
            let _: Request = serde_json::from_str(&json).unwrap();
        }
    }

    /// A server's channel over the real platform transport (UDS here, named
    /// pipe on Windows), at an address of this test's own so that parallel
    /// `cargo test` runs never meet: a socket in the temp dir that also holds
    /// the database, or a pipe name carrying the process id.
    struct Served {
        _guard: ListenerGuard,
        dir: tempfile::TempDir,
        address: Address,
        clients: Arc<ClientsDb>,
    }

    impl Served {
        fn start(tag: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let address = test_address(dir.path(), tag);
            let clients = Arc::new(ClientsDb::open(&dir.path().join("clients.db")).unwrap());
            let guard = serve_at(address.clone(), clients.clone()).unwrap();
            Self {
                _guard: guard,
                dir,
                address,
                clients,
            }
        }

        async fn ask(&self, request: Request) -> Result<Response> {
            request_at(&self.address, &request).await
        }

        /// The clients' names with their dates, as the database holds them.
        fn dates(&self) -> Vec<(String, SystemTime)> {
            let clients = self.clients.all().unwrap();
            clients
                .into_iter()
                .map(|c| (c.name, c.expires_at))
                .collect()
        }
    }

    #[cfg(unix)]
    fn test_address(dir: &std::path::Path, tag: &str) -> Address {
        dir.join(format!("server-{tag}.sock"))
    }

    #[cfg(windows)]
    fn test_address(_dir: &std::path::Path, tag: &str) -> Address {
        format!(
            r"\\.\pipe\flextunnel-server-test-{tag}-{}",
            std::process::id()
        )
    }

    fn add(id: &str, name: &str, expiry: Expiry) -> Request {
        Request::Add {
            public_key_id: id.to_string(),
            name: name.to_string(),
            expiry,
        }
    }

    fn set_expiry(client: &str, change: ExpiryChange) -> Request {
        Request::SetExpiry {
            client: client.to_string(),
            change,
        }
    }

    /// The first page, as `list` asks for it when it is not told.
    fn list() -> Request {
        Request::List {
            show: Show::All,
            offset: 0,
            limit: LIST_LIMIT_DEFAULT,
        }
    }

    fn remove(client: &str) -> Request {
        Request::Remove {
            client: client.to_string(),
        }
    }

    /// The four requests against one server, as an operator's commands send
    /// them, with the 30-day limit holding for `add` and `set-expiry` alike,
    /// given as a duration or as a date, and `set-expiry` moving the date the
    /// client has.
    #[tokio::test]
    async fn clients_are_managed_through_the_servers_channel() {
        let served = Served::start("manage");
        let (laptop, phone) = (client_id(1), client_id(2));
        let from_now = |days: u64| until(SystemTime::now() + Duration::from_secs(days * DAY));
        let to_from_now = |days: u64| {
            ExpiryChange::Until(unix(SystemTime::now() + Duration::from_secs(days * DAY)))
        };
        let too_long = |result: Result<Response>| {
            let error = result
                .expect_err("more than 30 days must be refused")
                .to_string();
            assert!(error.contains("30 days at most"), "{error}");
        };

        // Nothing is there to set a date on or remove.
        match served.ask(list()).await.unwrap() {
            Response::Clients { clients, total } => {
                assert!(clients.is_empty());
                assert_eq!(total, 0);
            }
            other => panic!("expected Clients, got {other:?}"),
        }
        assert!(served.ask(set_expiry("laptop", by_days(1))).await.is_err());
        assert!(served.ask(remove("laptop")).await.is_err());

        // Past the limit, `add` adds nothing.
        too_long(
            served
                .ask(add(&laptop, "laptop", Expiry::ForSecs(31 * DAY)))
                .await,
        );
        too_long(served.ask(add(&laptop, "", from_now(31))).await);
        assert!(served.dates().is_empty());

        let before = whole_seconds(SystemTime::now());
        match served
            .ask(add(&laptop, "Laptop", Expiry::ForSecs(30 * DAY)))
            .await
            .unwrap()
        {
            Response::Added { client } => {
                assert_eq!(client.name, "laptop");
                assert_eq!(client.public_key_id, laptop);
                // Counted from the server's clock, to the second.
                assert!(client.expires_at >= before + 30 * DAYS);
                assert!(client.expires_at <= SystemTime::now() + 30 * DAYS);
                assert_eq!(client.expires_at, whole_seconds(client.expires_at));
            }
            other => panic!("expected Added, got {other:?}"),
        }
        served.ask(add(&phone, "", from_now(1))).await.unwrap();
        let added = served.dates();
        assert_eq!(added.len(), 2);
        assert_eq!((added[0].0.as_str(), added[1].0.as_str()), ("", "laptop"));
        match served.ask(list()).await.unwrap() {
            Response::Clients { clients, total } => {
                assert_eq!(clients, served.clients.all().unwrap());
                assert_eq!(total, 2);
            }
            other => panic!("expected Clients, got {other:?}"),
        }
        // The same client again is `set-expiry`'s to do; so is a taken name, and
        // a public key ID that is none is no client.
        let again = served.ask(add(&laptop, "", Expiry::ForSecs(DAY))).await;
        assert!(again.unwrap_err().to_string().contains("already a client"));
        let taken = served.ask(add(&client_id(3), "laptop", Expiry::ForSecs(DAY)));
        assert!(
            taken
                .await
                .unwrap_err()
                .to_string()
                .contains("already that of")
        );
        let mut mistyped = client_id(3);
        mistyped.pop();
        assert!(
            served
                .ask(add(&mistyped, "", Expiry::ForSecs(DAY)))
                .await
                .is_err()
        );
        assert!(
            served
                .ask(add(&client_id(3), "not a name", Expiry::ForSecs(DAY)))
                .await
                .is_err()
        );
        assert_eq!(served.dates(), added);

        // Past the limit, `set-expiry` leaves the date as it was: the laptop has
        // its 30 days, and the phone's one more would be 31.
        too_long(served.ask(set_expiry("laptop", by_days(1))).await);
        too_long(served.ask(set_expiry(&phone, by_days(30))).await);
        too_long(served.ask(set_expiry(&phone, to_from_now(400))).await);
        assert_eq!(served.dates(), added);

        // A change moves the date the client has, earlier or later, by
        // what it is asked: nothing of what was left is lost or counted
        // twice.
        match served
            .ask(set_expiry("laptop", by_days(-28)))
            .await
            .unwrap()
        {
            Response::ExpirySet { before, after } => {
                assert_eq!(before.expires_at, added[1].1);
                assert_eq!(after.expires_at, before.expires_at - 28 * DAYS);
            }
            other => panic!("expected ExpirySet, got {other:?}"),
        }
        served.ask(set_expiry(&phone, by_days(2))).await.unwrap();
        let moved = served.dates();
        assert_eq!((moved[0].0.as_str(), moved[1].0.as_str()), ("laptop", ""));
        assert_eq!(moved[0].1, added[1].1 - 28 * DAYS, "30 days left, 2 now");
        assert_eq!(moved[1].1, added[0].1 + 2 * DAYS, "1 day left, 3 now");

        // A date and time is the date, whatever the client had.
        let date = whole_seconds(SystemTime::now() + 5 * DAYS);
        match served
            .ask(set_expiry("laptop", ExpiryChange::Until(unix(date))))
            .await
            .unwrap()
        {
            Response::ExpirySet { before, after } => {
                assert_eq!(before.expires_at, moved[0].1);
                assert_eq!(after.expires_at, date);
            }
            other => panic!("expected ExpirySet, got {other:?}"),
        }

        // A date that has passed is set as any other, however far back, by
        // a change or as the date itself: the client is expired, and still
        // a client.
        let long_ago = whole_seconds(SystemTime::now() - 4000 * DAYS);
        for (client, into_the_past, date) in [
            (phone.as_str(), by_days(-4), moved[1].1 - 4 * DAYS),
            ("laptop", ExpiryChange::Until(unix(long_ago)), long_ago),
        ] {
            match served.ask(set_expiry(client, into_the_past)).await.unwrap() {
                Response::ExpirySet { after, .. } => {
                    assert_eq!(after.expires_at, date);
                    assert!(after.expires_at < SystemTime::now());
                }
                other => panic!("expected ExpirySet, got {other:?}"),
            }
        }
        let expired = served.dates();
        assert_eq!(
            expired,
            [
                ("laptop".to_string(), long_ago),
                (String::new(), moved[1].1 - 4 * DAYS)
            ]
        );

        match served.ask(remove(&phone)).await.unwrap() {
            Response::Removed { client } => assert_eq!(client.public_key_id, phone),
            other => panic!("expected Removed, got {other:?}"),
        }
        served.ask(remove("laptop")).await.unwrap();
        assert!(served.dates().is_empty());
        assert!(served.ask(remove("laptop")).await.is_err());
    }

    /// The list is asked for a page at a time, however many clients the
    /// server has: the whole of a long one would not fit in a line of the
    /// channel ([`local_socket::MAX_LINE`]), and no command is given it.
    #[tokio::test]
    async fn a_list_comes_a_page_at_a_time() {
        let served = Served::start("pages");
        // More clients than a command adds in a test's time, each as long on
        // the wire as a client gets: written by the table's own rules, in
        // one transaction.
        const MAX: usize = LIST_LIMIT_MAX as usize;
        const CLIENTS: usize = 6 * MAX + 7;
        let mut db = rusqlite::Connection::open(served.dir.path().join("clients.db")).unwrap();
        let tx = db.transaction().unwrap();
        let prefix = flextunnel_core::flexaccess_keys::PUBLIC_KEY_ID_PREFIX;
        for i in 0..CLIENTS {
            let id = format!(
                "{prefix}{i:0>width$}",
                width = client_id(1).len() - prefix.len()
            );
            tx.execute(
                "INSERT INTO clients (public_key_id, name, expires_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![id, format!("{i:0>63}"), LATEST_DATE as i64],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        drop(db);

        let held = served.clients.all().unwrap();
        assert_eq!(held.len(), CLIENTS);
        let whole = Response::Clients {
            clients: held.clone(),
            total: CLIENTS as u64,
        };
        assert!(serde_json::to_vec(&whole).unwrap().len() > local_socket::MAX_LINE);

        let page = async |offset: usize, limit: u32| {
            let request = Request::List {
                show: Show::All,
                offset: offset as u64,
                limit,
            };
            match served.ask(request).await? {
                Response::Clients { clients, total } => {
                    assert_eq!(total, CLIENTS as u64);
                    anyhow::Ok(clients)
                }
                other => panic!("expected Clients, got {other:?}"),
            }
        };
        assert_eq!(page(0, LIST_LIMIT_DEFAULT).await.unwrap(), held[..100]);
        // The largest pages, one after the other, are the whole list.
        let mut listed = Vec::new();
        while listed.len() < CLIENTS {
            let next = page(listed.len(), LIST_LIMIT_MAX).await.unwrap();
            assert_eq!(next.len(), MAX.min(CLIENTS - listed.len()));
            listed.extend(next);
        }
        assert_eq!(listed, held);
        assert!(page(CLIENTS, 10).await.unwrap().is_empty());
        assert_eq!(page(CLIENTS - 1, 10).await.unwrap(), held[CLIENTS - 1..]);

        // No page is larger than the largest, and none is of nothing.
        for limit in [0, LIST_LIMIT_MAX + 1, u32::MAX] {
            let error = page(0, limit).await.unwrap_err().to_string();
            assert!(error.contains("--limit"), "{limit}: {error}");
        }
    }

    /// A list of the expired, or of those not expired, is of the clients
    /// that are so on the server's clock when it reads the request.
    #[tokio::test]
    async fn a_list_is_of_all_the_expired_or_those_not_expired() {
        let served = Served::start("show");
        let (laptop, phone, tablet) = (client_id(1), client_id(2), client_id(3));
        // Two with a date ahead, added as a command adds them; one whose
        // date has passed, which no command can ask for, written as the
        // server would have left it.
        let ahead = add(&laptop, "laptop", Expiry::ForSecs(2 * DAY));
        served.ask(ahead).await.unwrap();
        served
            .ask(add(&phone, "phone", Expiry::ForSecs(DAY)))
            .await
            .unwrap();
        let passed = SystemTime::now() - Duration::from_secs(60);
        served
            .clients
            .add(&tablet.parse().unwrap(), "tablet", whole_seconds(passed))
            .unwrap();

        let names = async |show: Show| match served
            .ask(Request::List {
                show,
                offset: 0,
                limit: LIST_LIMIT_DEFAULT,
            })
            .await
            .unwrap()
        {
            Response::Clients { clients, total } => {
                assert_eq!(total, clients.len() as u64);
                clients.into_iter().map(|c| c.name).collect::<Vec<_>>()
            }
            other => panic!("expected Clients, got {other:?}"),
        };
        assert_eq!(names(Show::All).await, ["tablet", "phone", "laptop"]);
        assert_eq!(names(Show::Expired).await, ["tablet"]);
        assert_eq!(names(Show::NotExpired).await, ["phone", "laptop"]);

        // A date ahead moved into the past puts its client among the
        // expired, and an expired one is moved further back as readily.
        served.ask(set_expiry("phone", by_days(-2))).await.unwrap();
        served.ask(set_expiry("tablet", by_days(-1))).await.unwrap();
        assert_eq!(names(Show::Expired).await, ["tablet", "phone"]);
        assert_eq!(names(Show::NotExpired).await, ["laptop"]);
        served.ask(set_expiry("phone", by_days(1))).await.unwrap();
        assert_eq!(names(Show::Expired).await, ["tablet"]);

        // Given time, the expired one is among the others, with the time it
        // was given counted from now; removed, in neither.
        let before = whole_seconds(SystemTime::now());
        match served.ask(set_expiry("tablet", by_days(3))).await.unwrap() {
            Response::ExpirySet { after, .. } => {
                assert!(after.expires_at >= before + 3 * DAYS);
                assert!(after.expires_at <= SystemTime::now() + 3 * DAYS);
            }
            other => panic!("expected ExpirySet, got {other:?}"),
        }
        assert!(names(Show::Expired).await.is_empty());
        assert_eq!(names(Show::NotExpired).await, ["phone", "laptop", "tablet"]);
        served.ask(remove("phone")).await.unwrap();
        assert_eq!(names(Show::NotExpired).await, ["laptop", "tablet"]);
    }

    /// The largest page, full of clients as long on the wire as a client
    /// gets, is well within what a line may be.
    #[test]
    fn the_largest_page_fits_a_line() {
        let longest = Client {
            public_key_id: client_id(1),
            name: "a".repeat(63),
            expires_at: UNIX_EPOCH + Duration::from_secs(LATEST_DATE),
        };
        let page = Response::Clients {
            clients: vec![longest; LIST_LIMIT_MAX as usize],
            total: u64::MAX,
        };
        assert!(serde_json::to_vec(&page).unwrap().len() < local_socket::MAX_LINE / 2);
    }

    /// A date that has passed by the time the server reads it is refused,
    /// and so is the present second: stored, it would have expired already.
    #[tokio::test]
    async fn the_server_sets_no_date_that_is_not_ahead() {
        let served = Served::start("ahead");
        let now = SystemTime::now();
        for not_ahead in [now, now - Duration::from_secs(1), UNIX_EPOCH] {
            let refused = served.ask(add(&client_id(1), "", until(not_ahead))).await;
            let error = refused.unwrap_err().to_string();
            assert!(error.contains("not in the future"), "{error}");
        }
        assert!(served.dates().is_empty());
    }

    /// A malformed line gets an error while the connection stays open.
    #[tokio::test]
    async fn a_bad_request_is_answered_as_one() {
        use tokio::io::AsyncWriteExt;

        let served = Served::start("bad");
        let stream = local_socket::open(&served.address).await.unwrap();
        let mut stream = BufReader::new(stream);
        stream
            .get_mut()
            .write_all(b"{\"cmd\":\"nope\"}\n")
            .await
            .unwrap();
        let mut line = Vec::new();
        read_line_capped(&mut stream, &mut line).await.unwrap();
        match serde_json::from_slice::<Response>(&line).unwrap() {
            Response::Error { message } => assert!(message.contains("Bad request"), "{message}"),
            other => panic!("expected Error, got {other:?}"),
        }
        match local_socket::round_trip(&mut stream, &list())
            .await
            .unwrap()
        {
            Response::Clients { clients, .. } => assert!(clients.is_empty()),
            other => panic!("expected Clients, got {other:?}"),
        }
    }

    /// A command that finds no server says so, and makes nothing: neither a
    /// socket nor a database.
    #[tokio::test]
    async fn a_command_needs_the_running_server() {
        let served = Served::start("stopped");
        let Served {
            _guard: guard,
            dir,
            address,
            clients,
        } = served;
        drop(guard);
        drop(clients);
        // The listener's task is stopped at its next await.
        tokio::task::yield_now().await;

        let error = request_at(&address, &list()).await.unwrap_err();
        assert!(error.downcast_ref::<NotServing>().is_some(), "{error:#}");
        let never = test_address(dir.path(), "never");
        let error = request_at(&never, &add(&client_id(1), "", Expiry::ForSecs(DAY)))
            .await
            .unwrap_err();
        assert!(error.downcast_ref::<NotServing>().is_some(), "{error:#}");
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["clients.db"]);
    }

    /// A command that got no answer is told how to see where its clients
    /// stand, with the command as it has to be typed: for the server asked.
    #[test]
    fn an_unanswered_command_names_its_server() {
        let server = flextunnel_core::iroh::SecretKey::generate().public();
        let error = explained(&server, NoAnswer.into()).to_string();
        assert!(
            error.starts_with("The server did not answer in 10 seconds."),
            "{error}"
        );
        assert!(
            error.ends_with(&format!("flextunnel server clients list --server {server}")),
            "{error}"
        );
        let error = explained(&server, NotServing.into()).to_string();
        assert!(error.contains(&server.to_string()), "{error}");
        // Any other error is the server's own, or the channel's, as it is.
        let error = explained(&server, anyhow::anyhow!("--for 31d is too long"));
        assert_eq!(error.to_string(), "--for 31d is too long");
    }

    /// The channel's name is the server's own: another identity's is another.
    #[test]
    fn the_address_is_keyed_by_the_servers_identity() {
        let a = flextunnel_core::iroh::SecretKey::generate().public();
        let b = flextunnel_core::iroh::SecretKey::generate().public();
        let (address_a, address_b) = (address(&a).unwrap(), address(&b).unwrap());
        assert_eq!(address_a, address(&a).unwrap());
        assert_ne!(address_a, address_b);
        #[cfg(unix)]
        let address_a = address_a.to_str().unwrap().to_string();
        let key = flextunnel_core::server::instance_key(&a);
        assert!(address_a.contains(&key), "{address_a}");
    }
}
