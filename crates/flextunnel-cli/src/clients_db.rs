//! The expiring-clients database: the clients of a server whose client
//! authorizations all end at a date (`expiring_clients_db`).
//!
//! A SQLite file that the running server opens, and no other process: the
//! server asks it at every check ([`ExpiringClients`]), and changes it when
//! `flextunnel server clients` asks the server to, over its control channel
//! (`server_control.rs`). A client added, given a new date or removed is so admitted,
//! kept or dropped with no restart, and no command has a database to find.
//!
//! Every client has a date (`expires_at` is `NOT NULL`): a server in this mode
//! has no client that never expires. A client's name, where it has one, is
//! one DNS label ([`client_name`]), which the table checks too: a name in
//! this file can go wherever a later version puts it — a hostname, a URL, a
//! file name, a command line — with no client to rename first. How far ahead
//! a date may be set is the server's rule
//! ([`flextunnel_core::config::MAX_AUTHORIZATION`]), not the file's.

use crate::server_control::{Client, Show, client_name};
use anyhow::{Context, Result, bail};
use flextunnel_core::auth::{ExpiringClients, PublicKeyId};
use flextunnel_core::flexaccess_keys::PUBLIC_KEY_ID_PREFIX;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Marks the file as this database (`PRAGMA application_id`): "FLXC".
const APPLICATION_ID: i32 = 0x464c_5843;

/// The schema this build reads and writes (`PRAGMA user_version`). A file of
/// any other version is refused: there is no migration.
const SCHEMA_VERSION: i32 = 1;

/// How long an access waits on a lock another process holds on the file, as
/// a second server given the same database would. An access takes well under
/// a millisecond.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The table's own check of a name repeats [`client_name`]'s rule, so that
/// the file holds no other kind of name however a row got into it.
///
/// `clients_expiry` is the list's order, and holds all a list shows: a page
/// is read off it, and the clients of a kind counted in it, with no pass
/// over the table and no sort. The connection that lists is the one that
/// answers the server's checks of a client's date, so a list must not hold
/// it long, however many clients there are.
const SCHEMA: &str = "
    CREATE TABLE clients (
        public_key_id TEXT PRIMARY KEY NOT NULL,
        name          TEXT NOT NULL CHECK (
            name = '' OR (
                length(name) <= 63
                AND name NOT GLOB '*[^a-z0-9-]*'
                AND name NOT GLOB '-*'
                AND name NOT GLOB '*-'
                AND substr(name, 3, 2) <> '--'
            )
        ),
        expires_at    INTEGER NOT NULL
    ) STRICT;
    CREATE UNIQUE INDEX clients_name ON clients (name) WHERE name <> '';
    CREATE INDEX clients_expiry ON clients (expires_at, name, public_key_id);
";

/// A page of the clients whose date is from `?1` to `?2`: `?3` of them past
/// the first `?4`, in the list's order.
const PAGE_SQL: &str = "SELECT public_key_id, name, expires_at FROM clients \
                        WHERE expires_at BETWEEN ?1 AND ?2 \
                        ORDER BY expires_at, name, public_key_id LIMIT ?3 OFFSET ?4";

/// How many clients have a date from `?1` to `?2`.
const PAGE_COUNT_SQL: &str = "SELECT count(*) FROM clients WHERE expires_at BETWEEN ?1 AND ?2";

/// An open expiring-clients database.
#[derive(Debug)]
pub struct ClientsDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl ClientsDb {
    /// Open the database, creating it, with no client in it, if it is not
    /// there: the server's to do at its start, since nothing else opens the
    /// file.
    pub fn open(path: &Path) -> Result<Self> {
        let path = &file_path(path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create {}", parent.display()))?;
        }
        let mut conn =
            Connection::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // Under the write lock, so that two servers creating the file at
        // once cannot both find it empty.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| unreadable(path, e))?;
        // Only a file with nothing in it is new. One with a byte in it is a
        // database already, somebody's, even while it holds no table: it is
        // checked as it stands and never written to before it passes. (The
        // length is the file's own: under this lock SQLite counts a first
        // page that it has not written yet.)
        let length = std::fs::metadata(path)
            .with_context(|| format!("Failed to read {}", path.display()))?
            .len();
        if length == 0 {
            log::info!("Creating the expiring-clients database {}", path.display());
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        } else {
            check(&tx, path)?;
        }
        tx.commit()
            .with_context(|| format!("Failed to set up {}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    /// A page of the clients `show` picks at `now`, the one that expires
    /// soonest first: up to `limit` of them past the first `offset`, and how
    /// many of them there are in all. The list is never read whole: it has
    /// no size it stops at.
    pub fn page(
        &self,
        show: Show,
        now: SystemTime,
        offset: u64,
        limit: u32,
    ) -> Result<(Vec<Client>, u64)> {
        // A client has expired at the second of its date, as the server
        // reads it at a handshake.
        let now = unix_seconds(now)?;
        let (from, to) = match show {
            Show::All => (i64::MIN, i64::MAX),
            Show::Expired => (i64::MIN, now),
            Show::NotExpired => (now.saturating_add(1), i64::MAX),
        };
        let conn = self.conn.lock().expect("clients db lock");
        let total: i64 = conn.query_row(PAGE_COUNT_SQL, params![from, to], |r| r.get(0))?;
        // Past what SQLite counts to, an offset is past every client.
        let Ok(offset) = i64::try_from(offset) else {
            return Ok((Vec::new(), total as u64));
        };
        let mut statement = conn.prepare(PAGE_SQL)?;
        let clients = statement
            .query_map(params![from, to, limit, offset], client_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((clients, total as u64))
    }

    /// How many clients there are, and how many of them have a date that
    /// has passed at `now`.
    pub fn counts(&self, now: SystemTime) -> Result<(u64, u64)> {
        let conn = self.conn.lock().expect("clients db lock");
        let (total, expired): (i64, i64) = conn.query_row(
            "SELECT count(*), count(*) FILTER (WHERE expires_at <= ?1) FROM clients",
            params![unix_seconds(now)?],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((total as u64, expired as u64))
    }

    /// Every client, as [`Self::page`] orders them.
    #[cfg(test)]
    pub fn all(&self) -> Result<Vec<Client>> {
        Ok(self.page(Show::All, UNIX_EPOCH, 0, u32::MAX)?.0)
    }

    /// Authorize a new client until `expires_at`, under `name` if it is
    /// given one ([`client_name`]). An ID or a name the database already
    /// holds is refused: a new date is [`Self::set_expiry`]'s.
    pub fn add(&self, id: &PublicKeyId, name: &str, expires_at: SystemTime) -> Result<Client> {
        let (id, name) = (id.to_string(), client_name(name)?);
        let mut conn = self.conn.lock().expect("clients db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(existing) = by_id(&tx, &id)? {
            bail!(
                "{} is already a client; set a new date with: flextunnel server clients set-expiry",
                existing.label()
            );
        }
        if !name.is_empty()
            && let Some(existing) = by_name(&tx, &name)?
        {
            bail!("The name '{name}' is already that of {}", existing.label());
        }
        tx.execute(
            "INSERT INTO clients (public_key_id, name, expires_at) VALUES (?1, ?2, ?3)",
            params![id, name, unix_seconds(expires_at)?],
        )?;
        let added = by_id(&tx, &id)?.context("The client just added is not there")?;
        tx.commit()?;
        Ok(added)
    }

    /// Set a new date on the client `selector` names, expired or not: the one
    /// `new_date` makes of the date it has. The date is read and replaced in
    /// one transaction, so a date counted from is the date replaced; a
    /// `new_date` that fails leaves it as it was. Returns the client as it
    /// was and as it is.
    pub fn set_expiry(
        &self,
        selector: &str,
        new_date: impl FnOnce(SystemTime) -> Result<SystemTime>,
    ) -> Result<(Client, Client)> {
        let mut conn = self.conn.lock().expect("clients db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let before = find(&tx, selector)?;
        let expires_at = new_date(before.expires_at)?;
        tx.execute(
            "UPDATE clients SET expires_at = ?2 WHERE public_key_id = ?1",
            params![before.public_key_id, unix_seconds(expires_at)?],
        )?;
        let after = by_id(&tx, &before.public_key_id)?
            .context("The client just given a date is not there")?;
        tx.commit()?;
        Ok((before, after))
    }

    /// Remove the client `selector` names, and return it.
    pub fn remove(&self, selector: &str) -> Result<Client> {
        let mut conn = self.conn.lock().expect("clients db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let client = find(&tx, selector)?;
        tx.execute(
            "DELETE FROM clients WHERE public_key_id = ?1",
            params![client.public_key_id],
        )?;
        tx.commit()?;
        Ok(client)
    }
}

impl ExpiringClients for ClientsDb {
    fn expires_at(&self, id: &PublicKeyId) -> Result<Option<SystemTime>> {
        let conn = self.conn.lock().expect("clients db lock");
        let seconds: Option<i64> = conn
            .query_row(
                "SELECT expires_at FROM clients WHERE public_key_id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()
            .with_context(|| format!("Failed to read {}", self.path.display()))?;
        Ok(seconds.map(from_unix_seconds))
    }
}

/// Whether the database at `path`, which has something in it, is this one:
/// marked as it (`application_id`), at the schema this build reads
/// (`user_version`), and holding what that schema has. Anything else is told
/// apart in the error — another application's file, another version's, or
/// this one damaged — and nothing is written to it.
fn check(conn: &Connection, path: &Path) -> Result<()> {
    let pragma = |name: &str| -> Result<i32> {
        conn.pragma_query_value(None, name, |r| r.get(0))
            .map_err(|e| unreadable(path, e))
    };
    let (application, version) = (pragma("application_id")?, pragma("user_version")?);
    if application != APPLICATION_ID {
        bail!(
            "{} is not a flextunnel expiring-clients database: it is another application's \
             SQLite database, or one that no application has marked as its own \
             (application_id {application:#010x}). It was not changed. Name a file that does \
             not exist yet, and the server creates it.",
            path.display()
        );
    }
    if version != SCHEMA_VERSION {
        bail!(
            "{} is an expiring-clients database of another flextunnel version (schema \
             {version}, this one reads {SCHEMA_VERSION})",
            path.display()
        );
    }
    for (kind, name) in [
        ("table", "clients"),
        ("index", "clients_name"),
        ("index", "clients_expiry"),
    ] {
        let there: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = ?1 AND name = ?2)",
                params![kind, name],
                |r| r.get(0),
            )
            .map_err(|e| unreadable(path, e))?;
        if !there {
            bail!(
                "{} is damaged: it is marked as a flextunnel expiring-clients database, but \
                 its {kind} `{name}` is missing. It was not changed. Restore it from a backup, \
                 or move it away and the server starts a new one with no client in it.",
                path.display()
            );
        }
    }
    Ok(())
}

/// Why the file at `path` could not be read as a database.
fn unreadable(path: &Path, error: rusqlite::Error) -> anyhow::Error {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    let what = match error.sqlite_error_code() {
        Some(NotADatabase) => "is not a SQLite database, so not a flextunnel expiring-clients \
                               database. It was not changed"
            .to_string(),
        Some(DatabaseCorrupt) => "is a damaged SQLite database. Restore it from a backup, or \
                                  move it away and the server starts a new one with no client \
                                  in it"
            .to_string(),
        _ => {
            return anyhow::Error::new(error).context(format!("Failed to read {}", path.display()));
        }
    };
    anyhow::anyhow!("{} {what}", path.display())
}

/// The file `path` names, as SQLite is given it: in full. SQLite reads some
/// names as something other than a file — an empty one is a temporary
/// database deleted when it is closed, `:memory:` is one never written, a
/// name starting with `file:` is a URI — and none of them starts as a full
/// path does. An empty path, which names no file at all, is refused.
fn file_path(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("expiring_clients_db is empty: it names no file to keep the clients in");
    }
    std::path::absolute(path).with_context(|| format!("Failed to resolve {}", path.display()))
}

/// The client a command's `<CLIENT>` argument names: a public key ID, or
/// else a name, in any case. No name can pass for an ID, which has a colon.
fn find(conn: &Connection, selector: &str) -> Result<Client> {
    let selector = selector.trim();
    let found = match selector.starts_with(PUBLIC_KEY_ID_PREFIX) {
        true => {
            let id: PublicKeyId = selector.parse().map_err(anyhow::Error::from)?;
            by_id(conn, &id.to_string())?
        }
        false => by_name(conn, &selector.to_ascii_lowercase())?,
    };
    found.with_context(|| {
        format!(
            "No client '{selector}': name one by its name or its public key ID, as \
             `flextunnel server clients list` shows them"
        )
    })
}

fn by_id(conn: &Connection, id: &str) -> Result<Option<Client>> {
    Ok(conn
        .query_row(
            "SELECT public_key_id, name, expires_at FROM clients WHERE public_key_id = ?1",
            params![id],
            client_from_row,
        )
        .optional()?)
}

/// The client of that name. The unnamed ones have none to be found by.
fn by_name(conn: &Connection, name: &str) -> Result<Option<Client>> {
    if name.is_empty() {
        return Ok(None);
    }
    Ok(conn
        .query_row(
            "SELECT public_key_id, name, expires_at FROM clients WHERE name = ?1",
            params![name],
            client_from_row,
        )
        .optional()?)
}

fn client_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Client> {
    Ok(Client {
        public_key_id: row.get(0)?,
        name: row.get(1)?,
        expires_at: from_unix_seconds(row.get(2)?),
    })
}

/// `time` as the database stores it: whole seconds since the Unix epoch.
fn unix_seconds(time: SystemTime) -> Result<i64> {
    let since_epoch = time
        .duration_since(UNIX_EPOCH)
        .context("A date before 1970 cannot be stored")?;
    i64::try_from(since_epoch.as_secs()).context("The date is too far ahead to store")
}

/// The latest date a stored one reads as: the last second of the year 9999,
/// which the clock of every platform holds (Windows' ends some twenty
/// thousand years on, well short of what the column can).
pub const LATEST_DATE: u64 = 253_402_300_799;

/// A stored date. The server writes none more than 30 days ahead, and none
/// before 1970: one before the epoch reads as the epoch, long expired either
/// way, and one past [`LATEST_DATE`] as that, as far from expiring.
fn from_unix_seconds(seconds: i64) -> SystemTime {
    let seconds = u64::try_from(seconds).unwrap_or(0).min(LATEST_DATE);
    UNIX_EPOCH + Duration::from_secs(seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flextunnel_core::auth::{ClientKey, public_key_id};

    fn id(seed: u8) -> PublicKeyId {
        // Distinct keys by seed, without the cost of generating each.
        let key = flextunnel_core::flexaccess_keys::PrivateKey::from_seed(&[seed; 32]).unwrap();
        key.public_key().id()
    }

    /// A date `seconds` from when the tests started, to the second as the
    /// database keeps it. Counted from one moment, so that the same offset
    /// is the same date wherever a test asks for it.
    fn in_seconds(seconds: i64) -> SystemTime {
        static START: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
        let start = START.get_or_init(|| unix_seconds(SystemTime::now()).unwrap());
        from_unix_seconds(start + seconds)
    }

    fn db() -> (tempfile::TempDir, ClientsDb) {
        let dir = tempfile::tempdir().unwrap();
        let db = ClientsDb::open(&dir.path().join("clients.db")).unwrap();
        (dir, db)
    }

    #[test]
    fn clients_are_added_given_a_date_listed_and_removed() {
        let (_dir, db) = db();
        assert!(db.all().unwrap().is_empty());

        let later = db.add(&id(1), "laptop", in_seconds(3600)).unwrap();
        let sooner = db.add(&id(2), "", in_seconds(60)).unwrap();
        assert_eq!(later.name, "laptop");
        assert_eq!(later.public_key_id, id(1).to_string());
        assert_eq!(later.expires_at, in_seconds(3600));
        // The one that expires soonest comes first.
        assert_eq!(db.all().unwrap(), [sooner.clone(), later.clone()]);

        let (before, after) = db.set_expiry("laptop", |_| Ok(in_seconds(7200))).unwrap();
        assert_eq!(before, later);
        assert_eq!(after.expires_at, in_seconds(7200));
        assert_eq!(db.expires_at(&id(1)).unwrap(), Some(in_seconds(7200)));

        // The new date is made of the date the client has; one that is
        // refused leaves that date.
        let hour = Duration::from_secs(3600);
        let (before, after) = db.set_expiry("laptop", |was| Ok(was - hour)).unwrap();
        assert_eq!(before.expires_at, in_seconds(7200));
        assert_eq!(after.expires_at, in_seconds(3600));
        let refused = db
            .set_expiry("laptop", |_| bail!("not that date"))
            .unwrap_err();
        assert_eq!(refused.to_string(), "not that date");
        assert_eq!(db.expires_at(&id(1)).unwrap(), Some(in_seconds(3600)));

        assert_eq!(db.remove(&sooner.public_key_id).unwrap(), sooner);
        assert_eq!(db.all().unwrap(), [after]);
        assert_eq!(db.expires_at(&id(2)).unwrap(), None);
    }

    #[test]
    fn the_list_is_read_a_page_at_a_time() {
        let (_dir, db) = db();
        let all = |offset, limit| db.page(Show::All, in_seconds(0), offset, limit).unwrap();
        assert_eq!(all(0, 10), (vec![], 0));
        assert_eq!(db.counts(in_seconds(0)).unwrap(), (0, 0));

        // Seven clients, expiring a minute apart; two of the dates have
        // passed, and a third is the present second.
        let clients: Vec<Client> = (0..7)
            .map(|i| {
                db.add(&id(i), "", in_seconds(60 * (i64::from(i) - 2)))
                    .unwrap()
            })
            .collect();
        assert_eq!(db.counts(in_seconds(0)).unwrap(), (7, 3));
        assert_eq!(db.counts(in_seconds(-1)).unwrap(), (7, 2));

        assert_eq!(all(0, 3), (clients[..3].to_vec(), 7));
        assert_eq!(all(3, 3), (clients[3..6].to_vec(), 7));
        assert_eq!(all(6, 3), (clients[6..].to_vec(), 7));
        // Past the last, there is nothing, and still seven in all.
        for past in [7, 8, u64::MAX] {
            assert_eq!(all(past, 3), (vec![], 7));
        }
        assert_eq!(all(0, u32::MAX), (clients, 7));
    }

    /// A page and its count are read off the index that is the list's order:
    /// no pass over the table and no sort, which on a long list would hold
    /// the connection that also answers the server's checks.
    #[test]
    fn a_page_is_read_off_the_lists_index() {
        let (dir, db) = db();
        drop(db);
        let conn = Connection::open(dir.path().join("clients.db")).unwrap();
        let plan = |sql: &str, bound: usize| -> String {
            let mut statement = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let bound = vec![0i64; bound];
            let steps = statement
                .query_map(rusqlite::params_from_iter(bound), |r| r.get::<_, String>(3))
                .unwrap();
            steps.map(Result::unwrap).collect::<Vec<_>>().join("; ")
        };
        for (sql, bound) in [(PAGE_SQL, 4), (PAGE_COUNT_SQL, 2)] {
            let plan = plan(sql, bound);
            assert!(
                plan.contains("USING COVERING INDEX clients_expiry"),
                "{sql}: {plan}"
            );
            assert!(!plan.contains("SCAN"), "{sql}: {plan}");
            assert!(!plan.contains("TEMP B-TREE"), "{sql}: {plan}");
        }
    }

    /// The expired and those not expired are the two halves of the list, at
    /// the moment asked about: each paged and counted on its own, and a
    /// client at the very second of its date among the expired.
    #[test]
    fn the_list_is_all_the_expired_or_those_not_expired() {
        let (_dir, db) = db();
        let clients: Vec<Client> = (0..7)
            .map(|i| {
                db.add(&id(i), "", in_seconds(60 * (i64::from(i) - 2)))
                    .unwrap()
            })
            .collect();
        let page =
            |show, now, offset, limit| db.page(show, in_seconds(now), offset, limit).unwrap();

        assert_eq!(page(Show::Expired, 0, 0, 10), (clients[..3].to_vec(), 3));
        assert_eq!(page(Show::NotExpired, 0, 0, 10), (clients[3..].to_vec(), 4));
        // A second earlier, the third had a second left.
        assert_eq!(page(Show::Expired, -1, 0, 10), (clients[..2].to_vec(), 2));
        assert_eq!(
            page(Show::NotExpired, -1, 0, 10),
            (clients[2..].to_vec(), 5)
        );

        // Paged within the half, and counted as it.
        assert_eq!(page(Show::NotExpired, 0, 0, 3), (clients[3..6].to_vec(), 4));
        assert_eq!(page(Show::NotExpired, 0, 3, 3), (clients[6..].to_vec(), 4));
        assert_eq!(page(Show::NotExpired, 0, 4, 3), (vec![], 4));
        assert_eq!(page(Show::Expired, 0, 2, 3), (clients[2..3].to_vec(), 3));

        // Before any date and after every one.
        assert_eq!(page(Show::Expired, -1000, 0, 10), (vec![], 0));
        assert_eq!(page(Show::NotExpired, 1000, 0, 10), (vec![], 0));
        assert_eq!(page(Show::Expired, 1000, 0, 10).1, 7);
        assert_eq!(page(Show::All, 1000, 0, 10).1, 7);
    }

    #[test]
    fn an_expired_client_is_given_a_date_like_any_other() {
        let (_dir, db) = db();
        db.add(&id(1), "laptop", in_seconds(-60)).unwrap();
        let (before, after) = db.set_expiry("laptop", |_| Ok(in_seconds(60))).unwrap();
        assert!(before.expires_at < SystemTime::now());
        assert!(after.expires_at > SystemTime::now());
    }

    #[test]
    fn a_client_is_named_by_its_name_or_its_public_key_id() {
        let (_dir, db) = db();
        db.add(&id(1), "laptop", in_seconds(60)).unwrap();
        db.add(&id(2), "", in_seconds(60)).unwrap();

        assert!(db.set_expiry("laptop", |_| Ok(in_seconds(90))).is_ok());
        assert!(
            db.set_expiry(&id(1).to_string(), |_| Ok(in_seconds(90)))
                .is_ok()
        );
        assert!(
            db.set_expiry(&id(2).to_string(), |_| Ok(in_seconds(90)))
                .is_ok()
        );

        let unknown = db.set_expiry("phone", |_| Ok(in_seconds(90))).unwrap_err();
        assert!(unknown.to_string().contains("No client 'phone'"));
        assert!(
            db.set_expiry(&id(3).to_string(), |_| Ok(in_seconds(90)))
                .is_err()
        );
        // An unnamed client is not "the client named nothing".
        assert!(db.remove("").is_err());
        // A mistyped ID is refused as one, not looked up as a name.
        let mut mistyped = id(1).to_string();
        mistyped.pop();
        assert!(db.remove(&mistyped).is_err());
        assert_eq!(db.all().unwrap().len(), 2);
    }

    #[test]
    fn a_second_client_with_the_same_id_or_name_is_refused() {
        let (_dir, db) = db();
        db.add(&id(1), "laptop", in_seconds(60)).unwrap();

        let same_id = db.add(&id(1), "other", in_seconds(60)).unwrap_err();
        assert!(same_id.to_string().contains("already a client"));
        let same_name = db.add(&id(2), "laptop", in_seconds(60)).unwrap_err();
        assert!(same_name.to_string().contains("already that of"));
        // Any number may go unnamed.
        db.add(&id(3), "", in_seconds(60)).unwrap();
        db.add(&id(4), "", in_seconds(60)).unwrap();
        assert_eq!(db.all().unwrap().len(), 3);
    }

    /// A name is one DNS label, stored in lowercase and found in any case.
    #[test]
    fn a_name_is_one_dns_label() {
        let (_dir, db) = db();
        let longest = "a".repeat(63);
        for (seed, name) in [
            "laptop",
            "build-server-2",
            "a",
            "7",
            "a-b",
            longest.as_str(),
        ]
        .into_iter()
        .enumerate()
        {
            let added = db.add(&id(seed as u8), name, in_seconds(60)).unwrap();
            assert_eq!(added.name, name);
        }
        let added = db.add(&id(100), "  Alice-Laptop ", in_seconds(60)).unwrap();
        assert_eq!(added.name, "alice-laptop");
        assert_eq!(
            db.set_expiry("ALICE-laptop", |_| Ok(in_seconds(90)))
                .unwrap()
                .1,
            {
                let mut changed = added.clone();
                changed.expires_at = in_seconds(90);
                changed
            }
        );
        // The same name in another case is the same name.
        assert!(db.add(&id(101), "LAPTOP", in_seconds(60)).is_err());

        let held = db.all().unwrap().len();
        let too_long = "a".repeat(64);
        let like_an_id = format!("{PUBLIC_KEY_ID_PREFIX}mine");
        for name in [
            "alice laptop",
            "alice_laptop",
            "alice.laptop",
            "alice's",
            "-laptop",
            "laptop-",
            "ab--cd",
            "xn--laptop",
            "läptop",
            "laptop\nphone",
            "a/b",
            too_long.as_str(),
            like_an_id.as_str(),
        ] {
            let err = db.add(&id(200), name, in_seconds(60)).unwrap_err();
            assert!(
                err.to_string().starts_with("Client name"),
                "{name:?}: {err}"
            );
        }
        assert_eq!(db.all().unwrap().len(), held);
    }

    /// The table itself holds no other kind of name, whatever writes to it.
    #[test]
    fn the_table_refuses_a_name_that_is_not_a_dns_label() {
        let (dir, db) = db();
        drop(db);
        let conn = Connection::open(dir.path().join("clients.db")).unwrap();
        let insert = |key: &str, name: &str| {
            conn.execute(
                "INSERT INTO clients (public_key_id, name, expires_at) VALUES (?1, ?2, 0)",
                params![key, name],
            )
        };
        let longest = "a".repeat(63);
        for (key, name) in ["", "laptop", "build-server-2", "a", "7", "a-b", &longest]
            .into_iter()
            .enumerate()
        {
            // Just what `client_name` passes, and the unnamed.
            assert_eq!(client_name(name).unwrap(), name);
            insert(&key.to_string(), name).unwrap_or_else(|e| panic!("{name:?}: {e}"));
        }
        let too_long = "a".repeat(64);
        for name in [
            "Laptop",
            "alice laptop",
            "alice_laptop",
            "alice.laptop",
            "-laptop",
            "laptop-",
            "ab--cd",
            "xn--laptop",
            "läptop",
            " ",
            "a]b",
            "a^b",
            "a*b",
            &too_long,
        ] {
            assert!(insert("x", name).is_err(), "{name:?} must be refused");
            // Nor does `client_name` hand the table such a name.
            assert!(client_name(name).map_or(true, |stored| stored != name));
        }
    }

    /// What is asked of the database next is what was last written to it:
    /// that is the whole of "no restart".
    #[test]
    fn a_lookup_sees_every_change() {
        let (_dir, db) = db();
        assert_eq!(db.expires_at(&id(1)).unwrap(), None);

        db.add(&id(1), "laptop", in_seconds(60)).unwrap();
        assert_eq!(db.expires_at(&id(1)).unwrap(), Some(in_seconds(60)));
        db.set_expiry("laptop", |_| Ok(in_seconds(600))).unwrap();
        assert_eq!(db.expires_at(&id(1)).unwrap(), Some(in_seconds(600)));
        db.remove("laptop").unwrap();
        assert_eq!(db.expires_at(&id(1)).unwrap(), None);
    }

    #[test]
    fn the_server_creates_the_database_and_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("made/here/clients.db");
        ClientsDb::open(&path).unwrap();
        // And open it again as it is, keeping what it holds.
        let db = ClientsDb::open(&path).unwrap();
        db.add(&id(1), "", in_seconds(60)).unwrap();
        let db = ClientsDb::open(&path).unwrap();
        assert_eq!(db.all().unwrap().len(), 1);
    }

    /// The database is a file, at the path given. SQLite has names for a
    /// database that is none — the empty one (a temporary file, gone at
    /// exit), `:memory:`, a `file:` URI with its own parameters — and a
    /// server that took one would lose its clients at every restart: the
    /// empty one is refused, and the others are the plain files they spell.
    #[test]
    fn the_database_is_a_file_at_its_path() {
        let err = ClientsDb::open(Path::new("")).unwrap_err().to_string();
        assert!(err.contains("names no file"), "{err}");

        for name in [":memory:", "file:clients.db?mode=memory", "clients.db"] {
            // Given with no directory, it is a file of the current one.
            let full = file_path(Path::new(name)).unwrap();
            assert!(full.is_absolute(), "{name}: {}", full.display());
            assert!(full.ends_with(name), "{name}: {}", full.display());
        }

        // And at such a path a file is what is made. (Windows has no file
        // names with a colon or a question mark in them.)
        #[cfg(unix)]
        for name in [":memory:", "file:clients.db?mode=memory"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(name);
            let db = ClientsDb::open(&path).unwrap();
            db.add(&id(1), "laptop", in_seconds(60)).unwrap();
            drop(db);
            assert!(path.is_file(), "{name} must be a file");
            assert_eq!(ClientsDb::open(&path).unwrap().all().unwrap().len(), 1);
        }
    }

    #[test]
    fn another_file_or_another_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();

        // Some other SQLite database.
        let other = dir.path().join("other.db");
        Connection::open(&other)
            .unwrap()
            .execute_batch("CREATE TABLE t (x)")
            .unwrap();
        let err = ClientsDb::open(&other).unwrap_err().to_string();
        assert!(err.contains("not a flextunnel expiring-clients database"));

        // This database, at a schema this build does not read.
        let path = dir.path().join("clients.db");
        drop(ClientsDb::open(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        let err = ClientsDb::open(&path).unwrap_err().to_string();
        assert!(err.contains("another flextunnel version"));

        // Not a database at all.
        let text = dir.path().join("authorized_clients");
        std::fs::write(&text, format!("{} laptop\n", id(1))).unwrap();
        let err = ClientsDb::open(&text).unwrap_err().to_string();
        assert!(err.contains("not a SQLite database"), "{err}");
        // And it is left as it was.
        assert!(
            std::fs::read_to_string(&text)
                .unwrap()
                .ends_with(" laptop\n")
        );
    }

    /// The two marks a database carries, which say whose it is.
    fn marks(path: &Path) -> (i32, i32) {
        let conn = Connection::open(path).unwrap();
        let pragma = |name: &str| conn.pragma_query_value(None, name, |r| r.get(0)).unwrap();
        (pragma("application_id"), pragma("user_version"))
    }

    /// Only a file with nothing in it is made the database. A SQLite
    /// database that holds no table is still somebody's — another
    /// application's, marked as its own, or this one's with its table gone —
    /// and is refused as it stands, with nothing in it changed.
    #[test]
    fn only_a_file_with_nothing_in_it_is_made_the_database() {
        let dir = tempfile::tempdir().unwrap();

        // No file, and a file of no bytes: both are new.
        let new = dir.path().join("new.db");
        ClientsDb::open(&new).unwrap();
        let empty = dir.path().join("empty.db");
        std::fs::write(&empty, b"").unwrap();
        ClientsDb::open(&empty).unwrap();
        for path in [&new, &empty] {
            assert_eq!(marks(path), (APPLICATION_ID, SCHEMA_VERSION));
            assert!(ClientsDb::open(path).unwrap().all().unwrap().is_empty());
        }

        // Another application's database with no table in it, marked as its
        // own or not marked at all.
        for (name, application, version) in [
            ("marked.db", 0x1234_5678, 7),
            ("versioned.db", 0, 3),
            ("unmarked.db", 0, 0),
        ] {
            let path = dir.path().join(name);
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "application_id", application)
                .unwrap();
            conn.pragma_update(None, "user_version", version).unwrap();
            // Written, with or without marks: a database of one empty page.
            conn.execute_batch("CREATE TABLE t (x); DROP TABLE t; VACUUM")
                .unwrap();
            drop(conn);
            let before = std::fs::read(&path).unwrap();
            assert!(!before.is_empty());

            let err = ClientsDb::open(&path).unwrap_err().to_string();
            assert!(
                err.contains("not a flextunnel expiring-clients database"),
                "{name}: {err}"
            );
            assert!(err.contains("another application"), "{name}: {err}");
            assert_eq!(marks(&path), (application, version), "{name}");
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "{name} must be left as it was"
            );
        }

        // This database with its table gone, or its index: damaged, and not
        // made anew over what is left of it.
        for (name, damage) in [
            ("no-table.db", "DROP TABLE clients"),
            ("no-index.db", "DROP INDEX clients_name"),
            ("no-order.db", "DROP INDEX clients_expiry"),
        ] {
            let path = dir.path().join(name);
            let db = ClientsDb::open(&path).unwrap();
            db.add(&id(1), "laptop", in_seconds(60)).unwrap();
            drop(db);
            Connection::open(&path)
                .unwrap()
                .execute_batch(damage)
                .unwrap();
            let before = std::fs::read(&path).unwrap();

            let err = ClientsDb::open(&path).unwrap_err().to_string();
            assert!(err.contains("is damaged"), "{name}: {err}");
            assert_eq!(
                std::fs::read(&path).unwrap(),
                before,
                "{name} must be left as it was"
            );
        }
    }

    #[test]
    fn a_client_without_a_date_cannot_be_stored() {
        let (dir, db) = db();
        drop(db);
        let conn = Connection::open(dir.path().join("clients.db")).unwrap();
        let no_date = conn.execute(
            "INSERT INTO clients (public_key_id, name, expires_at) VALUES ('x', '', NULL)",
            [],
        );
        assert!(no_date.is_err());
    }

    /// A date in the file that no clock holds — none the server wrote — is
    /// read as the nearest one that does, on every platform.
    #[test]
    fn a_stored_date_out_of_range_is_read_as_the_nearest_in_it() {
        let (dir, db) = db();
        let conn = Connection::open(dir.path().join("clients.db")).unwrap();
        for (key, date) in [
            ("far", i64::MAX),
            ("before", i64::MIN),
            ("last", LATEST_DATE as i64),
        ] {
            conn.execute(
                "INSERT INTO clients (public_key_id, name, expires_at) VALUES (?1, ?1, ?2)",
                params![key, date],
            )
            .unwrap();
        }
        let dates: Vec<_> = db
            .all()
            .unwrap()
            .into_iter()
            .map(|c| (c.name, c.expires_at))
            .collect();
        let latest = UNIX_EPOCH + Duration::from_secs(LATEST_DATE);
        assert_eq!(
            dates,
            [
                ("before".to_string(), UNIX_EPOCH),
                ("last".to_string(), latest),
                ("far".to_string(), latest),
            ]
        );
    }

    #[test]
    fn the_stored_id_is_the_one_a_client_key_shows() {
        let (_dir, db) = db();
        let key = ClientKey::generate().unwrap();
        let shown = public_key_id(&key.public_key());
        db.add(&shown.parse().unwrap(), "", in_seconds(60)).unwrap();
        assert_eq!(db.all().unwrap()[0].public_key_id, shown);
        assert!(db.expires_at(&key.public_key().id()).unwrap().is_some());
    }
}
