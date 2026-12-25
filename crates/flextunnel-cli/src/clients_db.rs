//! The expiring-clients database: the clients of a server whose client
//! authorizations all end at a date (`expiring_clients_db`).
//!
//! A SQLite file, written only by `flextunnel server clients` and read by the
//! running server, which opens it read-only and asks it at every check
//! ([`ExpiringClients`]): a client added, renewed or removed here is admitted,
//! kept or dropped with no restart. SQLite's own file locking is what lets
//! the two processes share the file; it stays in the default rollback-journal
//! mode, so a reader needs no write access and no sidecar files are left
//! beside it.
//!
//! Every client has a date (`expires_at` is `NOT NULL`): a server in this mode
//! has no client that never expires. A client's name, where it has one, is
//! one DNS label ([`client_name`]), which the table checks too: a name in
//! this file can go wherever a later version puts it — a hostname, a URL, a
//! file name, a command line — with no client to rename first. How far ahead a date may be set is the
//! commands' rule ([`flextunnel_core::config::MAX_AUTHORIZATION`]), not the
//! file's.

use anyhow::{Context, Result, bail};
use flextunnel_core::auth::{ExpiringClients, PublicKeyId};
use flextunnel_core::flexaccess_keys::PUBLIC_KEY_ID_PREFIX;
use flextunnel_core::proxy::validate_destination_name;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Marks the file as this database (`PRAGMA application_id`): "FLXC".
const APPLICATION_ID: i32 = 0x464c_5843;

/// The schema this build reads and writes (`PRAGMA user_version`). A file of
/// any other version is refused: there is no migration.
const SCHEMA_VERSION: i32 = 1;

/// How long an access waits on the other process's lock. A command's write
/// and the server's read each take well under a millisecond.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// The table's own check of a name repeats [`client_name`]'s rule, so that
/// the file holds no other kind of name however a row got into it.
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
";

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

/// One client of the database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    /// The client's public key ID (`mldsa87-id:...`), as flexaccess-keys
    /// prints it.
    pub public_key_id: String,
    /// What people call the client, one DNS label in lowercase; empty when
    /// it was given no name.
    pub name: String,
    /// When its authorization ends, to the second.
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

/// An open expiring-clients database.
#[derive(Debug)]
pub struct ClientsDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl ClientsDb {
    /// Open an existing database to read it: for the server, and for listing.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        Self::open_existing_with(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
    }

    /// Open an existing database to change the clients it holds. A missing
    /// one is not created: a mistyped path must not pass for an empty
    /// database.
    pub fn open_existing(path: &Path) -> Result<Self> {
        Self::open_existing_with(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    fn open_existing_with(path: &Path, access: OpenFlags) -> Result<Self> {
        if !path.exists() {
            bail!(
                "The expiring-clients database {} does not exist.\n\
                 Adding the first client creates it: \
                 flextunnel server clients add <PUBLIC_KEY_ID> --for 30d --db {}",
                path.display(),
                path.display()
            );
        }
        let conn = Connection::open_with_flags(path, access | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .with_context(|| format!("Failed to open {}", path.display()))?;
        Self::opened(path, conn)
    }

    /// Open the database to add a client, creating it if it is not there.
    pub fn open_or_create(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create {}", parent.display()))?;
        }
        let mut conn =
            Connection::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        // Under the write lock, so that two commands creating the file at
        // once cannot both find it empty.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let objects: i64 = tx.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
        if objects == 0 {
            tx.execute_batch(SCHEMA)?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()
            .with_context(|| format!("Failed to set up {}", path.display()))?;
        Self::opened(path, conn)
    }

    fn opened(path: &Path, conn: Connection) -> Result<Self> {
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let pragma = |name: &str| -> Result<i32> {
            conn.pragma_query_value(None, name, |r| r.get(0))
                .with_context(|| format!("Failed to read {}", path.display()))
        };
        let (application, version) = (pragma("application_id")?, pragma("user_version")?);
        if application != APPLICATION_ID {
            bail!(
                "{} is not a flextunnel expiring-clients database",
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
        Ok(Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    /// Every client, the one that expires soonest first.
    pub fn list(&self) -> Result<Vec<Client>> {
        let conn = self.conn.lock().expect("clients db lock");
        let mut statement = conn.prepare(
            "SELECT public_key_id, name, expires_at FROM clients \
             ORDER BY expires_at, name, public_key_id",
        )?;
        let clients = statement
            .query_map([], client_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(clients)
    }

    /// Authorize a new client until `expires_at`, under `name` if it is
    /// given one ([`client_name`]). An ID or a name the database already
    /// holds is refused: renewing is [`Self::renew`]'s.
    pub fn add(&self, id: &PublicKeyId, name: &str, expires_at: SystemTime) -> Result<Client> {
        let (id, name) = (id.to_string(), client_name(name)?);
        let mut conn = self.conn.lock().expect("clients db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(existing) = by_id(&tx, &id)? {
            bail!(
                "{} is already a client; set a new date with: flextunnel server clients renew",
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

    /// Set a new date on the client `selector` names, expired or not. Returns
    /// the client as it was and as it is.
    pub fn renew(&self, selector: &str, expires_at: SystemTime) -> Result<(Client, Client)> {
        let mut conn = self.conn.lock().expect("clients db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let before = find(&tx, selector)?;
        tx.execute(
            "UPDATE clients SET expires_at = ?2 WHERE public_key_id = ?1",
            params![before.public_key_id, unix_seconds(expires_at)?],
        )?;
        let after =
            by_id(&tx, &before.public_key_id)?.context("The client just renewed is not there")?;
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

/// A stored date. One before the epoch, which no command writes, reads as
/// the epoch: long expired either way.
fn from_unix_seconds(seconds: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).unwrap_or(0))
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
        let db = ClientsDb::open_or_create(&dir.path().join("clients.db")).unwrap();
        (dir, db)
    }

    #[test]
    fn clients_are_added_renewed_listed_and_removed() {
        let (_dir, db) = db();
        assert!(db.list().unwrap().is_empty());

        let later = db.add(&id(1), "laptop", in_seconds(3600)).unwrap();
        let sooner = db.add(&id(2), "", in_seconds(60)).unwrap();
        assert_eq!(later.name, "laptop");
        assert_eq!(later.public_key_id, id(1).to_string());
        assert_eq!(later.expires_at, in_seconds(3600));
        // The one that expires soonest comes first.
        assert_eq!(db.list().unwrap(), [sooner.clone(), later.clone()]);

        let (before, after) = db.renew("laptop", in_seconds(7200)).unwrap();
        assert_eq!(before, later);
        assert_eq!(after.expires_at, in_seconds(7200));
        assert_eq!(db.expires_at(&id(1)).unwrap(), Some(in_seconds(7200)));

        assert_eq!(db.remove(&sooner.public_key_id).unwrap(), sooner);
        assert_eq!(db.list().unwrap(), [after]);
        assert_eq!(db.expires_at(&id(2)).unwrap(), None);
    }

    #[test]
    fn an_expired_client_is_renewed_like_any_other() {
        let (_dir, db) = db();
        db.add(&id(1), "laptop", in_seconds(-60)).unwrap();
        let (before, after) = db.renew("laptop", in_seconds(60)).unwrap();
        assert!(before.expires_at < SystemTime::now());
        assert!(after.expires_at > SystemTime::now());
    }

    #[test]
    fn a_client_is_named_by_its_name_or_its_public_key_id() {
        let (_dir, db) = db();
        db.add(&id(1), "laptop", in_seconds(60)).unwrap();
        db.add(&id(2), "", in_seconds(60)).unwrap();

        assert!(db.renew("laptop", in_seconds(90)).is_ok());
        assert!(db.renew(&id(1).to_string(), in_seconds(90)).is_ok());
        assert!(db.renew(&id(2).to_string(), in_seconds(90)).is_ok());

        let unknown = db.renew("phone", in_seconds(90)).unwrap_err();
        assert!(unknown.to_string().contains("No client 'phone'"));
        assert!(db.renew(&id(3).to_string(), in_seconds(90)).is_err());
        // An unnamed client is not "the client named nothing".
        assert!(db.remove("").is_err());
        // A mistyped ID is refused as one, not looked up as a name.
        let mut mistyped = id(1).to_string();
        mistyped.pop();
        assert!(db.remove(&mistyped).is_err());
        assert_eq!(db.list().unwrap().len(), 2);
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
        assert_eq!(db.list().unwrap().len(), 3);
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
        assert_eq!(db.renew("ALICE-laptop", in_seconds(90)).unwrap().1, {
            let mut renewed = added.clone();
            renewed.expires_at = in_seconds(90);
            renewed
        });
        // The same name in another case is the same name.
        assert!(db.add(&id(101), "LAPTOP", in_seconds(60)).is_err());

        let held = db.list().unwrap().len();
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
        assert_eq!(db.list().unwrap().len(), held);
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

    /// The server's read-only handle sees what a command writes after it was
    /// opened: that is the whole of "no restart".
    #[test]
    fn a_read_only_handle_sees_later_writes() {
        let (dir, writer) = db();
        let reader = ClientsDb::open_read_only(&dir.path().join("clients.db")).unwrap();
        assert_eq!(reader.expires_at(&id(1)).unwrap(), None);

        writer.add(&id(1), "laptop", in_seconds(60)).unwrap();
        assert_eq!(reader.expires_at(&id(1)).unwrap(), Some(in_seconds(60)));
        writer.renew("laptop", in_seconds(600)).unwrap();
        assert_eq!(reader.expires_at(&id(1)).unwrap(), Some(in_seconds(600)));
        writer.remove("laptop").unwrap();
        assert_eq!(reader.expires_at(&id(1)).unwrap(), None);
    }

    #[test]
    fn a_read_only_handle_cannot_write() {
        let (dir, _writer) = db();
        let reader = ClientsDb::open_read_only(&dir.path().join("clients.db")).unwrap();
        assert!(reader.add(&id(1), "", in_seconds(60)).is_err());
    }

    #[test]
    fn the_server_does_not_create_a_missing_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clients.db");
        let err = ClientsDb::open_read_only(&path).unwrap_err();
        assert!(err.to_string().contains("does not exist"));
        assert!(!path.exists());
    }

    #[test]
    fn the_commands_create_the_database_and_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("made/here/clients.db");
        ClientsDb::open_or_create(&path).unwrap();
        // And open it again as it is, keeping what it holds.
        let db = ClientsDb::open_or_create(&path).unwrap();
        db.add(&id(1), "", in_seconds(60)).unwrap();
        let db = ClientsDb::open_or_create(&path).unwrap();
        assert_eq!(db.list().unwrap().len(), 1);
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
        for opened in [
            ClientsDb::open_or_create(&other),
            ClientsDb::open_read_only(&other),
        ] {
            let err = opened.unwrap_err().to_string();
            assert!(err.contains("not a flextunnel expiring-clients database"));
        }

        // This database, at a schema this build does not read.
        let path = dir.path().join("clients.db");
        drop(ClientsDb::open_or_create(&path).unwrap());
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        for opened in [
            ClientsDb::open_or_create(&path),
            ClientsDb::open_read_only(&path),
        ] {
            assert!(
                opened
                    .unwrap_err()
                    .to_string()
                    .contains("another flextunnel version")
            );
        }

        // Not a database at all.
        let text = dir.path().join("authorized_clients");
        std::fs::write(&text, format!("{} laptop\n", id(1))).unwrap();
        assert!(ClientsDb::open_read_only(&text).is_err());
        assert!(ClientsDb::open_or_create(&text).is_err());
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

    #[test]
    fn the_stored_id_is_the_one_a_client_key_shows() {
        let (_dir, db) = db();
        let key = ClientKey::generate().unwrap();
        let shown = public_key_id(&key.public_key());
        db.add(&shown.parse().unwrap(), "", in_seconds(60)).unwrap();
        assert_eq!(db.list().unwrap()[0].public_key_id, shown);
        assert!(db.expires_at(&key.public_key().id()).unwrap().is_some());
    }
}
