//! The transport under this binary's local control channels — the client's
//! (`ipc.rs`) and the server's (`server_control.rs`): a Unix domain socket or
//! a Windows named pipe, open to the user that serves it and to no one else,
//! carrying JSON Lines.
//!
//! What goes over a channel describes the user's network or changes who a
//! server admits, so the Unix socket is chmod'd 0600 (owner only), in a 0700
//! directory. Windows pipe names are one machine-wide namespace and the
//! default pipe descriptor lets Everyone read, so each pipe instance gets an
//! owner-only descriptor, and a command that attaches refuses a pipe another
//! user owns (see `pipe_security.rs`).
//!
//! A socket is not a single-instance lock (a socket file persists after a
//! crash and offers no kernel-enforced liveness). Whoever serves one holds the
//! lock that goes with its address, and *because* it does, removing a stale
//! socket file before the bind is safe: no other live process can own it.

use anyhow::{Context, Result};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::task::JoinHandle;

#[cfg(windows)]
use crate::pipe_security;

/// Cap on one JSON line in either direction.
pub const MAX_LINE: usize = 1024 * 1024;

/// Where a channel is served: the socket file on Unix, the pipe name on
/// Windows.
#[cfg(unix)]
pub type Address = std::path::PathBuf;
#[cfg(windows)]
pub type Address = String;

/// One accepted connection, as the serving end holds it.
#[cfg(unix)]
pub type ServerStream = tokio::net::UnixStream;
#[cfg(windows)]
pub type ServerStream = tokio::net::windows::named_pipe::NamedPipeServer;

/// One connection, as the attaching end holds it.
#[cfg(unix)]
pub type ClientStream = tokio::net::UnixStream;
#[cfg(windows)]
pub type ClientStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Owns the accept task; dropping it stops serving and (Unix) removes the
/// socket file.
pub struct ListenerGuard {
    task: JoinHandle<()>,
    #[cfg(unix)]
    socket: std::path::PathBuf,
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        self.task.abort();
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Serve `address`, handing each connection to `serve` on a task of its own.
/// The caller must already hold the lock that goes with the address (that is
/// what makes the stale-socket removal safe).
#[cfg(unix)]
pub fn listen<F, Fut>(socket: Address, serve: F) -> Result<ListenerGuard>
where
    F: Fn(ServerStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    // Owner-only directory before the bind: the socket is created with umask
    // permissions and only chmod'd below, so the directory is what keeps other
    // users out in between. It usually exists already (the lock's creation
    // makes it with umask permissions), so tighten it rather than only
    // creating it that way.
    if let Some(dir) = socket.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("Failed to create {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to set permissions on {}", dir.display()))?;
    }
    // Safe unconditionally: the caller's lock guarantees no live owner.
    let _ = std::fs::remove_file(&socket);
    let listener = tokio::net::UnixListener::bind(&socket)
        .with_context(|| format!("Failed to bind control socket {}", socket.display()))?;
    // Owner-only: see the module docs.
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("Failed to set permissions on {}", socket.display()))?;
    log::info!("Control socket listening on {}", socket.display());

    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    tokio::spawn(serve(stream));
                }
                Err(e) => {
                    log::warn!("Control socket accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
    Ok(ListenerGuard { task, socket })
}

/// Serve `address`, handing each connection to `serve` on a task of its own.
#[cfg(windows)]
pub fn listen<F, Fut>(name: Address, serve: F) -> Result<ListenerGuard>
where
    F: Fn(ServerStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    use tokio::net::windows::named_pipe::ServerOptions;

    let sid = pipe_security::current_user_sid().context("Failed to read the current user's SID")?;
    // `first_pipe_instance` makes creation fail if another process already
    // owns the name — defense in depth on top of the caller's lock, and what
    // keeps another user's squatted pipe from being joined.
    let mut first = ServerOptions::new();
    first.first_pipe_instance(true);
    let mut server = pipe_security::create_owner_only(&first, &name, &sid)
        .with_context(|| format!("Failed to create control pipe {name}"))?;
    log::info!("Control pipe listening on {name}");

    let task = tokio::spawn(async move {
        loop {
            if let Err(e) = server.connect().await {
                log::warn!("Control pipe connect failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            // Create the next pipe instance *before* serving the connected one
            // so the name never briefly disappears for a concurrent attacher.
            // A transient creation failure must not disable the channel for
            // the rest of the process — retry until it succeeds (the guard
            // aborts this task on shutdown, which bounds the loop).
            let next = loop {
                match pipe_security::create_owner_only(&ServerOptions::new(), &name, &sid) {
                    Ok(next) => break next,
                    Err(e) => {
                        log::warn!("Failed to re-create control pipe {name}: {e}; retrying");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            };
            let conn = std::mem::replace(&mut server, next);
            tokio::spawn(serve(conn));
        }
    });
    Ok(ListenerGuard { task })
}

/// Connect to whatever serves `address`. An error [`is_not_running`] tells
/// apart means nothing does.
#[cfg(unix)]
pub async fn open(path: &Address) -> std::io::Result<ClientStream> {
    tokio::net::UnixStream::connect(path).await
}

/// Connect to whatever serves `address`. An error [`is_not_running`] tells
/// apart means nothing does.
#[cfg(windows)]
pub async fn open(name: &Address) -> std::io::Result<ClientStream> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let sid = pipe_security::current_user_sid()?;
    // All pipe instances can be momentarily busy between one attacher
    // connecting and the server pre-creating the next instance; retry
    // briefly (the caller's timeout bounds the wait).
    loop {
        match ClientOptions::new().open(name) {
            // Only a pipe this user's process created is the one meant.
            Ok(stream) => {
                pipe_security::check_owner(&stream, &sid)?;
                return Ok(stream);
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Whether a failed [`open`] found nothing serving the address.
pub fn is_not_running(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    )
}

/// Write `message` as one JSON line.
pub async fn write_line<W>(writer: &mut W, message: &impl Serialize) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut buf = serde_json::to_vec(message).map_err(std::io::Error::other)?;
    buf.push(b'\n');
    writer.write_all(&buf).await
}

/// Send one JSON-line request on `stream` and read its JSON-line response.
pub async fn round_trip<S, A>(stream: &mut BufReader<S>, request: &impl Serialize) -> Result<A>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: DeserializeOwned,
{
    write_line(stream.get_mut(), request).await?;

    let mut line = Vec::new();
    let read = read_line_capped(stream, &mut line).await?;
    if read == 0 {
        anyhow::bail!("The control connection was closed before the answer");
    }
    serde_json::from_slice(&line).context("Malformed control response")
}

/// Read one `\n`-terminated line into `buf`, rejecting lines over [`MAX_LINE`]
/// (`read_line` alone would buffer without bound). Returns the number of bytes
/// read (0 on clean EOF); the trailing newline is stripped.
pub async fn read_line_capped<R>(reader: &mut R, buf: &mut Vec<u8>) -> std::io::Result<usize>
where
    R: AsyncBufRead + Unpin,
{
    let mut total = 0usize;
    loop {
        let read = (&mut *reader)
            .take((MAX_LINE + 1 - buf.len()) as u64)
            .read_until(b'\n', buf)
            .await?;
        total += read;
        if read == 0 || buf.last() == Some(&b'\n') {
            while matches!(buf.last(), Some(b'\n') | Some(b'\r')) {
                buf.pop();
            }
            return Ok(total);
        }
        if buf.len() > MAX_LINE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "control message exceeds the 1 MiB line cap",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_dir_is_tightened_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let socket_dir = dir.path().join("flextunnel");
        std::fs::create_dir(&socket_dir).unwrap();
        std::fs::set_permissions(&socket_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let socket = socket_dir.join("test.sock");
        let guard = listen(socket.clone(), |_stream| async {}).unwrap();
        let mode = |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode(&socket_dir) & 0o777, 0o700);
        assert_eq!(mode(&socket) & 0o777, 0o600);
        // Stopping takes the socket file with it.
        drop(guard);
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn oversized_line_is_rejected() {
        let mut input = vec![b'a'; MAX_LINE + 10];
        input.push(b'\n');
        let mut reader = BufReader::new(std::io::Cursor::new(input));
        let mut buf = Vec::new();
        let err = read_line_capped(&mut reader, &mut buf).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn capped_reader_handles_lines_and_eof() {
        let mut reader = BufReader::new(std::io::Cursor::new(b"hello\nworld".to_vec()));
        let mut buf = Vec::new();
        assert_eq!(read_line_capped(&mut reader, &mut buf).await.unwrap(), 6);
        assert_eq!(buf, b"hello");
        buf.clear();
        // Final unterminated chunk, then clean EOF.
        assert_eq!(read_line_capped(&mut reader, &mut buf).await.unwrap(), 5);
        assert_eq!(buf, b"world");
        buf.clear();
        assert_eq!(read_line_capped(&mut reader, &mut buf).await.unwrap(), 0);
    }
}
