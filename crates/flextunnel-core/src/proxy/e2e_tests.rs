//! End-to-end tests over real (loopback) iroh endpoints.
//!
//! These exercise the *actual* [`ProxyServer`] accept/handshake path and the
//! full [`ProxyClient`] session — not just the codecs — by binding endpoints to
//! `127.0.0.1:0` with relay + discovery disabled and connecting via a direct
//! address, so they are fully hermetic (no network, no relay, deterministic).
//!
//! The client tests cover the lazy model: nothing connects before first use,
//! each destination reaches its own server, routes pick the destination,
//! requests are held while a destination connects, an idle connection is
//! closed and redialed, and one destination's failure leaves the others alone.
//!
//! The server tests cover both misconfiguration guard rails:
//!
//! * **Duplicate server** — a client advisory makes the server self-block (record
//!   its own id + shut down), and a server refuses to start once its id is
//!   recorded (startup guard, tested via [`crate::blocklist`]).
//! * **Duplicate client** — two client processes sharing one key (same node id)
//!   are detected and the id is blocklisted. Client identity is ephemeral in
//!   production, so a fixed key is injected here — the only way to reproduce a
//!   duplicate client id, exactly as the design intends.

use crate::auth::{AuthorizedClient, AuthorizedClients, ClientKey, Fingerprint, ServerKey};
use crate::blocklist::BlockList;
use crate::error::ProxyError;
use crate::flexaccess_keys;
use crate::proxy::signaling::{self, Hello, HelloResponse, StreamRequest, Target};
use crate::proxy::{
    ClientConfig, DestinationConfig, DestinationState, DestinationStatus, EndpointProvider,
    EndpointStart, ForwardManager, ForwardSpec, HeldDestination, LocalListeners, ProxyClient,
    ProxyServer, ProxyServerParams, RoutedSet, ServerRoutes, reserved, server_routes,
};
use crate::transport::endpoint::{ClientEndpoint, DirectPaths, RelayConfig, server_setup};
use crate::transport::{ALPN, BACKGROUND_IDLE_TIMEOUT, build_quic_transport_config};
use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{
    Builder as EndpointBuilder, Connection, QuicTransportConfig, RecvStream, SendStream, Side,
    presets,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The one authorized client keypair shared by the tests: servers authorize
/// its public key ID, clients prove it in their handshakes.
fn test_client_key() -> &'static ClientKey {
    static KEY: std::sync::OnceLock<ClientKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| ClientKey::generate().unwrap())
}

/// The one server keypair shared by the tests: every test server proves it,
/// and clients pin [`test_server_fingerprint`].
fn test_server_key() -> &'static ServerKey {
    static KEY: std::sync::OnceLock<ServerKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| flexaccess_keys::PrivateKey::generate().unwrap().into())
}

/// [`test_client_key`]'s private key, to sign with in another role.
fn client_private_key() -> flexaccess_keys::PrivateKey {
    test_client_key().secret_str().parse().unwrap()
}

/// The fingerprint of [`test_server_key`].
fn test_server_fingerprint() -> Fingerprint {
    test_server_key().fingerprint()
}

/// The clients a test server admits by default: [`test_client_key`] alone.
fn test_authorized_clients() -> AuthorizedClients {
    authorizing(test_client_key())
}

/// An authorized-clients list holding only `key`'s public key ID.
fn authorizing(key: &ClientKey) -> AuthorizedClients {
    AuthorizedClients::List(
        flexaccess_keys::parse_authorized_client_entries(
            &[crate::auth::public_key_id(&key.public_key())],
            "e2e_tests",
        )
        .unwrap(),
    )
}

/// Bind a hermetic loopback endpoint: relay off, no discovery, `127.0.0.1:0`.
/// Servers get the ALPN so they can accept; clients only dial.
async fn loopback_endpoint(secret: SecretKey, is_server: bool) -> Endpoint {
    loopback_endpoint_full(secret, is_server, MemoryLookup::new()).await
}

/// The hermetic base every test endpoint is built on, in place of the relay
/// setup: relay off, no discovery, `127.0.0.1:0`. `lookup` holds out-of-band
/// addresses for the peers the endpoint dials by id alone.
fn loopback_base(side: Side, lookup: MemoryLookup) -> EndpointBuilder {
    loopback_base_with(lookup, build_quic_transport_config(side).unwrap())
}

/// [`loopback_base`] on a transport config of the test's own.
fn loopback_base_with(
    lookup: MemoryLookup,
    transport_config: QuicTransportConfig,
) -> EndpointBuilder {
    Endpoint::builder(presets::Empty)
        .relay_mode(RelayMode::Disabled)
        .transport_config(transport_config)
        .crypto_provider(flexaccess_iroh::crypto::crypto_provider())
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .unwrap()
        .address_lookup(lookup)
}

/// The full-knob loopback endpoint: a server is made one as a real server is
/// (its identity and the ALPN); clients only dial.
async fn loopback_endpoint_full(
    secret: SecretKey,
    is_server: bool,
    lookup: MemoryLookup,
) -> Endpoint {
    let side = if is_server {
        Side::Server
    } else {
        Side::Client
    };
    let base = loopback_base(side, lookup);
    let builder = if is_server {
        server_setup(base, secret)
    } else {
        base.secret_key(secret)
    };
    builder.bind().await.unwrap()
}

async fn with_timeout<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .expect("operation timed out")
}

/// Spawn a `ProxyServer` on `endpoint` with a single authorized client key, an empty
/// routed set, and the given blocklist path. Returns the server's own id.
fn spawn_server(endpoint: Endpoint, blocklist_path: std::path::PathBuf) -> iroh::EndpointId {
    spawn_server_full(endpoint, blocklist_path, HashMap::new(), Vec::new())
}

/// Spawn a `ProxyServer` with configurable host aliases. The authorized client
/// key is always [`test_client_key`]; `routed_domains` seeds the routed set
/// (empty = deny all). Returns
/// the server's own id.
fn spawn_server_full(
    endpoint: Endpoint,
    blocklist_path: std::path::PathBuf,
    host_aliases: HashMap<String, String>,
    routed_domains: Vec<String>,
) -> iroh::EndpointId {
    spawn_server_task(endpoint, blocklist_path, host_aliases, routed_domains).0
}

/// [`spawn_server_full`], with the server's task: it ends when the server
/// stops, with what [`ProxyServer::run`] returned.
fn spawn_server_task(
    endpoint: Endpoint,
    blocklist_path: std::path::PathBuf,
    host_aliases: HashMap<String, String>,
    routed_domains: Vec<String>,
) -> (
    iroh::EndpointId,
    tokio::task::JoinHandle<crate::error::ProxyResult<()>>,
) {
    let own_id = endpoint.id();
    let no_cidrs: Vec<String> = Vec::new();
    let server = ProxyServer::new(ProxyServerParams {
        own_id,
        server_key: test_server_key().clone(),
        authorized_clients: test_authorized_clients(),
        host_aliases,
        allow_implicit_loopback: true,
        routed_set: RoutedSet::new(&routed_domains, &no_cidrs).unwrap(),
        routed_domains,
        routed_cidrs: no_cidrs,
        blocklist: BlockList::load(blocklist_path).unwrap(),
        first_client: None,
    });
    let task = tokio::spawn(async move {
        // Surface why the server task ended — captured by the test harness and
        // shown on failure, aiding diagnosis. This must NOT panic: a
        // duplicate-server self-block legitimately returns `Err` here (it's the
        // expected outcome of one test), so it's informational, not an assertion.
        let stopped = server.run(&endpoint).await;
        if let Err(e) = &stopped {
            eprintln!("e2e test server task ended: {e}");
        }
        // As a real server does once its accept loop ends (`RunningServer`'s
        // `serve` and then `close`): a close that takes every connection on
        // the endpoint with it, whatever they had left to send.
        endpoint.close().await;
        stopped
    });
    (own_id, task)
}

/// Baseline [`ProxyServerParams`]: [`test_server_key`] to prove, the
/// [`test_client_key`] authorized and everything else empty/off. Tests override the fields they exercise.
fn base_params(own_id: iroh::EndpointId, blocklist_path: std::path::PathBuf) -> ProxyServerParams {
    ProxyServerParams {
        own_id,
        server_key: test_server_key().clone(),
        authorized_clients: test_authorized_clients(),
        host_aliases: HashMap::new(),
        allow_implicit_loopback: true,
        routed_set: RoutedSet::default(),
        routed_domains: Vec::new(),
        routed_cidrs: Vec::new(),
        blocklist: BlockList::load(blocklist_path).unwrap(),
        first_client: None,
    }
}

/// Spawn a `ProxyServer` built from explicit [`ProxyServerParams`].
fn spawn_server_params(endpoint: Endpoint, params: ProxyServerParams) {
    let server = ProxyServer::new(params);
    tokio::spawn(async move {
        if let Err(e) = server.run(&endpoint).await {
            eprintln!("e2e test server task ended: {e}");
        }
    });
}

/// [`spawn_server_params`], keeping a handle to the server so a test can ask
/// which clients are connected to it.
fn spawn_server_handle(endpoint: Endpoint, params: ProxyServerParams) -> Arc<ProxyServer> {
    let server = ProxyServer::new(params);
    tokio::spawn({
        let server = server.clone();
        async move {
            if let Err(e) = server.run(&endpoint).await {
                eprintln!("e2e test server task ended: {e}");
            }
        }
    });
    server
}

/// A routed set (and its raw rules) for all of loopback.
fn loopback_cidr_set() -> (RoutedSet, Vec<String>) {
    let cidrs = vec!["127.0.0.0/8".to_string()];
    (RoutedSet::new(&[], &cidrs).unwrap(), cidrs)
}

/// Poll `pred` until it holds, or panic after 10s.
async fn wait_until(what: &str, pred: impl Fn() -> bool) {
    let start = Instant::now();
    while !pred() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// A tiny loopback echo server: greets "HELLO", then echoes. Returns its port.
async fn spawn_echo() -> u16 {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo.accept().await {
            tokio::spawn(async move {
                let _ = sock.write_all(b"HELLO").await;
                let mut buf = [0u8; 256];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// Perform the client side of the auth handshake and return the open control
/// stream + the server's response: the [`test_client_key`] credential, sent
/// once the server proved [`test_server_key`].
async fn client_handshake(
    ep: &Endpoint,
    server_addr: EndpointAddr,
    nonce: u128,
    duplicate_server_observed: bool,
) -> (Connection, SendStream, RecvStream, HelloResponse) {
    handshake_with_key(
        ep,
        server_addr,
        test_client_key(),
        nonce,
        duplicate_server_observed,
    )
    .await
}

/// [`client_handshake`] proving `key` in place of [`test_client_key`].
async fn handshake_with_key(
    ep: &Endpoint,
    server_addr: EndpointAddr,
    key: &ClientKey,
    nonce: u128,
    duplicate_server_observed: bool,
) -> (Connection, SendStream, RecvStream, HelloResponse) {
    let conn = with_timeout(ep.connect(server_addr, ALPN)).await.unwrap();
    let (send, recv) = open_auth_stream(&conn).await;
    let signature = crate::auth::sign_client_proof(key, &conn).unwrap();
    let mut hello = Hello::new(key.public_str(), signature, nonce);
    hello.duplicate_server_observed = duplicate_server_observed;
    let (send, recv, resp) = send_hello(send, recv, &hello).await;
    (conn, send, recv, resp)
}

/// Open the auth stream on `conn` as a client does, up to the server's proof,
/// which must be [`test_server_key`]'s for this connection.
async fn open_auth_stream(conn: &Connection) -> (SendStream, RecvStream) {
    let (mut send, mut recv) = with_timeout(conn.open_bi()).await.unwrap();
    let init = signaling::encode_auth_init(&signaling::AuthInit::new()).unwrap();
    signaling::write_message(&mut send, &init).await.unwrap();
    send.flush().await.unwrap();
    let proof = with_timeout(signaling::read_message(
        &mut recv,
        signaling::MAX_HANDSHAKE_SIZE,
    ))
    .await
    .unwrap();
    let proof = signaling::decode_server_proof(&proof).unwrap();
    assert!(
        crate::auth::verify_server_proof(
            &test_server_fingerprint(),
            conn,
            &proof.public_key,
            &proof.signature
        ),
        "the server proves its key on this connection"
    );
    (send, recv)
}

/// Send `hello` on an auth stream the server has proven itself on, and return
/// the stream with the server's response.
async fn send_hello(
    mut send: SendStream,
    mut recv: RecvStream,
    hello: &Hello,
) -> (SendStream, RecvStream, HelloResponse) {
    signaling::write_message(&mut send, &signaling::encode_hello(hello).unwrap())
        .await
        .unwrap();
    send.flush().await.unwrap();
    let data = with_timeout(signaling::read_message(
        &mut recv,
        signaling::MAX_HANDSHAKE_SIZE,
    ))
    .await
    .unwrap();
    let resp = signaling::decode_hello_response(&data).unwrap();
    (send, recv, resp)
}

/// Open a tunnel stream to `127.0.0.1:port` through `conn` and assert the echo
/// round-trip ("HELLO" greeting + our echoed bytes) completes.
async fn assert_echo_roundtrip(conn: &Connection, port: u16) {
    echo_stream(conn, port).await;
}

/// [`assert_echo_roundtrip`], handing back the tunnel stream it leaves open.
async fn echo_stream(conn: &Connection, port: u16) -> (SendStream, RecvStream) {
    let (mut send, mut recv) = with_timeout(conn.open_bi()).await.unwrap();
    let target = Target::Ip(format!("127.0.0.1:{port}").parse().unwrap());
    signaling::write_request(&mut send, &StreamRequest::Connect(target))
        .await
        .unwrap();
    send.flush().await.unwrap();
    let rep = with_timeout(signaling::read_reply(&mut recv))
        .await
        .unwrap();
    assert_eq!(rep, signaling::REP_SUCCESS, "tunnel stream should connect");
    send.write_all(b"ping").await.unwrap();
    send.flush().await.unwrap();
    let mut buf = [0u8; 9]; // "HELLO" + "ping"
    with_timeout(recv.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"HELLOping");
    (send, recv)
}

/// Every endpoint a client under test has built, in build order.
type Built = Arc<std::sync::Mutex<Vec<Endpoint>>>;

/// How each endpoint but the rebuilt ones was asked to start, in build order.
type Starts = Arc<std::sync::Mutex<Vec<EndpointStart>>>;

/// A hermetic [`EndpointProvider`]: each destination endpoint — and each
/// rebuild of one — is a fresh loopback endpoint resolving servers through
/// `lookup`, recorded in the returned [`Built`] list so a test can count the
/// builds and inspect the endpoints.
fn loopback_provider(lookup: MemoryLookup) -> (EndpointProvider, Built, Starts) {
    let built: Built = Default::default();
    let starts: Starts = Default::default();
    let provider: EndpointProvider = {
        let (built, starts) = (built.clone(), starts.clone());
        Arc::new(move |_cfg: &DestinationConfig, start: EndpointStart| {
            starts.lock().unwrap().push(start);
            let (lookup, built) = (lookup.clone(), built.clone());
            let build = move || {
                let (lookup, built) = (lookup.clone(), built.clone());
                async move {
                    let endpoint =
                        loopback_endpoint_full(SecretKey::generate(), false, lookup).await;
                    built.lock().unwrap().push(endpoint.clone());
                    endpoint
                }
            };
            Box::pin(async move {
                let first = build().await;
                Ok(ClientEndpoint::from_parts(
                    first,
                    Arc::new(move || {
                        let next = build();
                        Box::pin(async move { Ok(next.await) })
                    }),
                ))
            })
        })
    };
    (provider, built, starts)
}

/// A destination called `name` for the server `server_id`, pinning
/// [`test_server_key`], authenticating with [`test_client_key`] and routing
/// nothing beyond its loopback name.
fn destination(name: &str, server_id: EndpointId) -> DestinationConfig {
    DestinationConfig {
        name: name.to_string(),
        server_id,
        server_fingerprint: test_server_fingerprint(),
        client_key: Arc::new(test_client_key().clone()),
        relay: RelayConfig::default(),
        direct_paths: DirectPaths::default(),
        routed_domains: Vec::new(),
        routed_cidrs: Vec::new(),
        keep_connected: false,
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// A full [`ProxyClient`] session with real SOCKS5 and HTTP front-ends.
struct TestClient {
    client: Arc<ProxyClient>,
    socks: SocketAddr,
    http: SocketAddr,
    built: Built,
    starts: Starts,
    session: tokio::task::JoinHandle<()>,
}

impl TestClient {
    fn status(&self, name: &str) -> DestinationStatus {
        self.client
            .status()
            .destinations
            .into_iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("no destination {name}"))
    }

    fn state(&self, name: &str) -> DestinationState {
        self.status(name).state
    }

    /// How many endpoints the client has built so far.
    fn built(&self) -> usize {
        self.built.lock().unwrap().len()
    }

    fn endpoint(&self, index: usize) -> Endpoint {
        self.built.lock().unwrap()[index].clone()
    }
}

impl Drop for TestClient {
    fn drop(&mut self) {
        self.session.abort();
    }
}

/// Start a client session over `destinations`, whose endpoints resolve servers
/// through `lookup`.
async fn start_client(
    destinations: Vec<DestinationConfig>,
    idle_timeout: Option<Duration>,
    lookup: MemoryLookup,
) -> TestClient {
    let (provider, built, starts) = loopback_provider(lookup);
    let client = Arc::new(
        ProxyClient::with_endpoint_provider(
            ClientConfig {
                destinations,
                idle_timeout,
            },
            provider,
        )
        .unwrap(),
    );
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (socks, http) = (
        socks_listener.local_addr().unwrap(),
        http_listener.local_addr().unwrap(),
    );
    let session = tokio::spawn({
        let client = client.clone();
        async move {
            let listeners = LocalListeners::tcp(Some(socks_listener), Some(http_listener));
            if let Err(e) = client.run(listeners).await {
                eprintln!("e2e test client session ended: {e}");
            }
        }
    });
    TestClient {
        client,
        socks,
        http,
        built,
        starts,
        session,
    }
}

/// Greet the SOCKS5 proxy at `socks` and send a CONNECT for `host:port`
/// (domain form), without waiting for the reply.
async fn socks_request(socks: SocketAddr, host: &str, port: u16) -> TcpStream {
    let mut app = TcpStream::connect(socks).await.unwrap();
    app.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method = [0u8; 2];
    with_timeout(app.read_exact(&mut method)).await.unwrap();
    assert_eq!(method, [0x05, 0x00], "no-auth method selected");
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    app.write_all(&request).await.unwrap();
    app
}

/// Read the SOCKS5 CONNECT reply and return its reply code.
async fn socks_reply(app: &mut TcpStream) -> u8 {
    let mut reply = [0u8; 10];
    with_timeout(app.read_exact(&mut reply)).await.unwrap();
    reply[1]
}

/// SOCKS5 CONNECT to `host:port` through the proxy at `socks`.
async fn socks_connect(socks: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    let mut app = socks_request(socks, host, port).await;
    let rep = socks_reply(&mut app).await;
    (app, rep)
}

/// Complete the [`spawn_echo`] exchange on a connected stream: the "HELLO"
/// greeting, then our bytes echoed back.
async fn expect_echo<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(app: &mut S) {
    let mut greeting = [0u8; 5];
    with_timeout(app.read_exact(&mut greeting)).await.unwrap();
    assert_eq!(&greeting, b"HELLO");
    app.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    with_timeout(app.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"ping");
}

/// SOCKS5 CONNECT to `host:port` and run the echo exchange, returning the
/// still-open stream.
async fn socks_echo(socks: SocketAddr, host: &str, port: u16) -> TcpStream {
    let (mut app, rep) = socks_connect(socks, host, port).await;
    assert_eq!(
        rep,
        signaling::REP_SUCCESS,
        "CONNECT {host}:{port} should succeed"
    );
    expect_echo(&mut app).await;
    app
}

/// [`socks_echo`] to destination `m1`, whose first dial must succeed. A failed
/// one is looked for while the request is held: a retry that connects clears
/// it from the status, but not before a backoff many polls long.
async fn socks_echo_on_first_dial(client: &TestClient, port: u16) -> TcpStream {
    tokio::select! {
        app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", port) => app,
        _ = wait_until("the request", || client.status("m1").failed_attempts > 0) => {
            panic!("the first dial failed: {:?}", client.status("m1").last_error)
        }
    }
}

/// `GET path` on `http://flextunnel.internal` through the SOCKS5 proxy,
/// returning the whole HTTP response.
async fn status_get(socks: SocketAddr, path: &str) -> String {
    let (mut app, rep) = socks_connect(socks, "flextunnel.internal", 80).await;
    assert_eq!(
        rep,
        signaling::REP_SUCCESS,
        "the status host always answers"
    );
    app.write_all(format!("GET {path} HTTP/1.1\r\nHost: flextunnel.internal\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    with_timeout(app.read_to_end(&mut response)).await.unwrap();
    String::from_utf8(response).unwrap()
}

/// A loopback server endpoint plus the address a client reaches it at.
async fn server_endpoint(secret: SecretKey) -> (Endpoint, EndpointAddr) {
    let endpoint = loopback_endpoint(secret, true).await;
    let addr = EndpointAddr::new(endpoint.id()).with_ip_addr(endpoint.bound_sockets()[0]);
    (endpoint, addr)
}

/// Nothing happens until a destination is used: no endpoint is built, the
/// server sees no client. The first request for the destination's loopback name
/// connects it and reaches the server's loopback; the connection then stays
/// for the next request.
#[tokio::test]
async fn nothing_connects_before_first_use() {
    let echo_port = spawn_echo().await;
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("lazy-first-use");
    // An empty routed set: the destination's loopback name needs no server config.
    let server = spawn_server_handle(server_ep, base_params(server_id, bl_path.clone()));

    let client = start_client(
        vec![destination("m1", server_id)],
        Some(Duration::from_secs(300)),
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(client.built(), 0, "no endpoint before first use");
    assert_eq!(client.state("m1"), DestinationState::Idle);
    assert!(
        server.connected_client_keys().is_empty(),
        "the server saw nobody"
    );
    // Looking at the client's status is not a use.
    let page = status_get(client.socks, "/status.json").await;
    assert!(page.contains("\"state\": \"idle\""), "{page}");
    assert_eq!(client.built(), 0, "the status page connects nothing");

    let app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(client.built(), 1);
    let status = client.status("m1");
    assert_eq!(status.state, DestinationState::Connected);
    assert_eq!(status.open_streams, 1);
    assert!(status.connected_since.is_some() && status.client_node_id.is_some());
    assert_eq!(
        server.connected_client_keys(),
        [crate::auth::public_key_id(&test_client_key().public_key())]
    );

    // The stream ends; the connection stays for the next request.
    drop(app);
    wait_until("the stream to be released", || {
        client.status("m1").open_streams == 0
    })
    .await;
    assert_eq!(client.state("m1"), DestinationState::Connected);
    let _app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(
        client.built(),
        1,
        "the second request reused the connection"
    );

    let _ = std::fs::remove_file(bl_path);
}

/// Each destination name reaches its own server, and using one leaves the
/// other untouched.
#[tokio::test]
async fn each_destination_reaches_its_own_server() {
    let echo_port = spawn_echo().await;
    let (ep1, addr1) = server_endpoint(SecretKey::generate()).await;
    let (ep2, addr2) = server_endpoint(SecretKey::generate()).await;
    let (id1, id2) = (ep1.id(), ep2.id());
    let server1 = spawn_server_handle(ep1, base_params(id1, temp_blocklist("two-dest-1")));
    let server2 = spawn_server_handle(ep2, base_params(id2, temp_blocklist("two-dest-2")));

    let client = start_client(
        vec![destination("m1", id1), destination("m2", id2)],
        None,
        MemoryLookup::from_endpoint_info(vec![addr1, addr2]),
    )
    .await;

    let _app2 = socks_echo(client.socks, "m2.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(client.state("m2"), DestinationState::Connected);
    assert_eq!(client.state("m1"), DestinationState::Idle);
    assert_eq!(client.built(), 1);
    assert_eq!(server2.connected_client_keys().len(), 1);
    assert!(
        server1.connected_client_keys().is_empty(),
        "server 1 was never dialed"
    );

    let _app1 = socks_echo(client.socks, "M1.LocalHost.FlexTunnel.Internal", echo_port).await;
    assert_eq!(client.state("m1"), DestinationState::Connected);
    assert_eq!(client.built(), 2, "each destination has its own endpoint");
    assert_eq!(server1.connected_client_keys().len(), 1);
    assert_ne!(
        client.status("m1").client_node_id,
        client.status("m2").client_node_id
    );
}

/// A reconfigure keeps each destination it leaves unchanged as it is — its
/// connection and the streams open on it carry on — and replaces the others:
/// a changed one is closed, its streams ending, and connects afresh on its
/// next use; a removed one is gone.
#[tokio::test]
async fn a_reconfigure_keeps_the_unchanged_destinations_connected() {
    let echo_port = spawn_echo().await;
    let (ep1, addr1) = server_endpoint(SecretKey::generate()).await;
    let (ep2, addr2) = server_endpoint(SecretKey::generate()).await;
    let (id1, id2) = (ep1.id(), ep2.id());
    spawn_server_handle(ep1, base_params(id1, temp_blocklist("reconfigure-1")));
    spawn_server_handle(ep2, base_params(id2, temp_blocklist("reconfigure-2")));

    let client = start_client(
        vec![destination("m1", id1), destination("m2", id2)],
        None,
        MemoryLookup::from_endpoint_info(vec![addr1, addr2]),
    )
    .await;
    let mut app1 = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    let mut app2 = socks_echo(client.socks, "m2.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(client.built(), 2);
    let m1_since = client.status("m1").connected_since;

    // m1 as it was; m2 with a route more.
    let mut m2 = destination("m2", id2);
    m2.routed_domains = strings(&["m2.example"]);
    client
        .client
        .reconfigure(vec![destination("m1", id1), m2], Vec::new())
        .unwrap();

    // m2's connection is closed with it, and its stream ends.
    let mut buf = [0u8; 4];
    let ended = with_timeout(async {
        let _ = app2.write_all(b"ping").await;
        app2.read(&mut buf).await
    })
    .await;
    assert!(matches!(ended, Ok(0) | Err(_)), "m2's stream ended");
    assert_eq!(client.state("m2"), DestinationState::Idle, "m2 is new");
    // m1 is untouched: the same connection, its stream still open.
    app1.write_all(b"pong").await.unwrap();
    with_timeout(app1.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"pong");
    let m1 = client.status("m1");
    assert_eq!(m1.state, DestinationState::Connected);
    assert_eq!(m1.connected_since, m1_since);
    assert_eq!(m1.open_streams, 1);

    // The new m2 connects on its next use, with an endpoint of its own.
    let _app2 = socks_echo(client.socks, "m2.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(client.state("m2"), DestinationState::Connected);
    assert_eq!(client.built(), 3);

    // Removed, m1 is gone, and its stream with it.
    let mut m2_config = destination("m2", id2);
    m2_config.routed_domains = strings(&["m2.example"]);
    client
        .client
        .reconfigure(vec![m2_config], Vec::new())
        .unwrap();
    let ended = with_timeout(async {
        let _ = app1.write_all(b"ping").await;
        app1.read(&mut buf).await
    })
    .await;
    assert!(matches!(ended, Ok(0) | Err(_)), "m1's stream ended");
    let names: Vec<String> = client
        .client
        .status()
        .destinations
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(names, ["m2"]);
    assert_eq!(client.state("m2"), DestinationState::Connected, "m2 kept");

    // A configuration the client cannot run is refused, changing nothing.
    assert!(client.client.reconfigure(Vec::new(), Vec::new()).is_err());
    assert_eq!(client.state("m2"), DestinationState::Connected);
}

/// The client's close waits for the close of a destination a reconfigure
/// took out, so its endpoint is closed once the client's close returns.
#[tokio::test]
async fn a_close_waits_for_a_destination_taken_out() {
    let echo_port = spawn_echo().await;
    let (ep1, addr1) = server_endpoint(SecretKey::generate()).await;
    let (ep2, addr2) = server_endpoint(SecretKey::generate()).await;
    let (id1, id2) = (ep1.id(), ep2.id());
    spawn_server_handle(ep1, base_params(id1, temp_blocklist("retired-close-1")));
    spawn_server_handle(ep2, base_params(id2, temp_blocklist("retired-close-2")));
    let client = start_client(
        vec![destination("m1", id1), destination("m2", id2)],
        None,
        MemoryLookup::from_endpoint_info(vec![addr1, addr2]),
    )
    .await;
    let _app1 = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    let m1_endpoint = client.endpoint(0);

    client
        .client
        .reconfigure(vec![destination("m2", id2)], Vec::new())
        .unwrap();
    with_timeout(client.client.close()).await;
    assert!(m1_endpoint.is_closed(), "the close waited for m1's");
}

/// A held destination's routes are refused — never dialed directly — while the
/// live destinations serve as ever; a reconfigure without it lets its targets
/// go direct again.
#[tokio::test]
async fn a_held_destination_refuses_what_it_routes() {
    let echo_port = spawn_echo().await;
    let (ep, addr) = server_endpoint(SecretKey::generate()).await;
    let id = ep.id();
    spawn_server_handle(ep, base_params(id, temp_blocklist("held")));
    let client = start_client(
        vec![destination("m1", id)],
        None,
        MemoryLookup::from_endpoint_info(vec![addr]),
    )
    .await;

    let held = HeldDestination {
        name: "pending".into(),
        routed_domains: Vec::new(),
        routed_cidrs: strings(&["127.0.0.1/32"]),
    };
    client
        .client
        .reconfigure(vec![destination("m1", id)], vec![held])
        .unwrap();
    // 127.0.0.1 would connect directly, to the echo server: held, it is refused.
    let (_app, rep) = socks_connect(client.socks, "127.0.0.1", echo_port).await;
    assert_eq!(rep, signaling::REP_NET_UNREACHABLE);
    let (_app, rep) = socks_connect(
        client.socks,
        "pending.localhost.flextunnel.internal",
        echo_port,
    )
    .await;
    assert_eq!(rep, signaling::REP_NET_UNREACHABLE);
    let dialer = client.client.dialer();
    let target = Target::Domain("127.0.0.1".into(), echo_port);
    assert_eq!(dialer.destination_for(&target).as_deref(), Some("pending"));
    let refused = with_timeout(dialer.connect(&target))
        .await
        .err()
        .expect("held");
    assert!(refused.to_string().contains("not set up"), "{refused:#}");
    // The live destination serves on.
    let _app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(
        client.client.status().destinations.len(),
        1,
        "held is not a destination"
    );

    client
        .client
        .reconfigure(vec![destination("m1", id)], Vec::new())
        .unwrap();
    let (_app, rep) = socks_connect(client.socks, "127.0.0.1", echo_port).await;
    assert_eq!(rep, signaling::REP_SUCCESS, "direct again");
}

/// The client's routes pick the destination — the most specific rule across
/// destinations wins — and a target on nobody's list is dialed directly,
/// connecting nothing.
#[tokio::test]
async fn routes_pick_the_destination_and_the_rest_goes_direct() {
    let echo_port = spawn_echo().await;
    let (ep1, addr1) = server_endpoint(SecretKey::generate()).await;
    let (ep2, addr2) = server_endpoint(SecretKey::generate()).await;
    let (id1, id2) = (ep1.id(), ep2.id());
    // Each server routes what its destination sends it, aliased to loopback
    // so the echo server answers.
    let server_params = |id, tag: &str, domains: &[&str], cidrs: &[&str]| {
        let (domains, cidrs) = (strings(domains), strings(cidrs));
        ProxyServerParams {
            host_aliases: domains
                .iter()
                .map(|d| (d.clone(), "127.0.0.1".to_string()))
                .collect(),
            routed_set: RoutedSet::new(&domains, &cidrs).unwrap(),
            routed_domains: domains,
            routed_cidrs: cidrs,
            ..base_params(id, temp_blocklist(tag))
        }
    };
    spawn_server_params(ep1, server_params(id1, "routes-1", &["*.corp.test"], &[]));
    spawn_server_params(
        ep2,
        server_params(id2, "routes-2", &["db.corp.test"], &["127.0.0.0/8"]),
    );

    let mut m1 = destination("m1", id1);
    m1.routed_domains = strings(&["*.corp.test"]);
    let mut m2 = destination("m2", id2);
    m2.routed_domains = strings(&["db.corp.test"]);
    m2.routed_cidrs = strings(&["127.0.0.1"]);
    let client = start_client(
        vec![m1, m2],
        None,
        MemoryLookup::from_endpoint_info(vec![addr1, addr2]),
    )
    .await;
    let streams = |host: &str| client.status(host).open_streams;

    // `localhost` is on no list: dialed from here, nothing connects.
    let direct = socks_echo(client.socks, "localhost", echo_port).await;
    assert_eq!(client.built(), 0, "a direct target builds no endpoint");
    assert_eq!((streams("m1"), streams("m2")), (0, 0));
    drop(direct);

    // A wildcard route → its destination.
    let api = socks_echo(client.socks, "api.corp.test", echo_port).await;
    assert_eq!((streams("m1"), streams("m2")), (1, 0));
    assert_eq!(client.state("m2"), DestinationState::Idle);

    // An exact route on the other destination beats that wildcard.
    let db = socks_echo(client.socks, "db.corp.test", echo_port).await;
    assert_eq!((streams("m1"), streams("m2")), (1, 1));

    // An IP (here in domain form) is routed by network.
    let ip = socks_echo(client.socks, "127.0.0.1", echo_port).await;
    assert_eq!((streams("m1"), streams("m2")), (1, 2));
    // With the root dot it is the same address, dialed as one by the server.
    let dotted = socks_echo(client.socks, "127.0.0.1.", echo_port).await;
    assert_eq!((streams("m1"), streams("m2")), (1, 3));

    drop((api, db, ip, dotted));
}

/// A client route its server does not also list is refused by that server:
/// the server's routed set stays the authority.
#[tokio::test]
async fn a_route_the_server_does_not_list_is_refused() {
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    spawn_server_params(
        server_ep,
        base_params(server_id, temp_blocklist("route-refused")),
    );

    let mut m1 = destination("m1", server_id);
    m1.routed_domains = strings(&["*.corp.test"]);
    let client = start_client(
        vec![m1],
        None,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;
    let (_app, rep) = socks_connect(client.socks, "api.corp.test", 443).await;
    assert_eq!(rep, signaling::REP_NOT_ALLOWED);
    // The destination did connect — the refusal is the server's answer.
    assert_eq!(client.state("m1"), DestinationState::Connected);
}

/// A destination reads what its server routes when it first connects, and
/// keeps it: the client's status page then says which of the destination's
/// rules the server refuses — `unchecked` until then, since looking connects
/// nothing.
#[tokio::test]
async fn a_destination_checks_its_routes_with_the_server_on_first_use() {
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = spawn_server_full(
        server_ep,
        temp_blocklist("route-check"),
        HashMap::new(),
        strings(&["*.corp.test"]),
    );
    let mut m1 = destination("m1", server_id);
    m1.routed_domains = strings(&["*.corp.test", "*.other.test"]);
    let client = start_client(
        vec![m1],
        None,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;

    let routes = |page: &str| -> Vec<(String, String)> {
        let body = page.split_once("\r\n\r\n").unwrap().1;
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        json["routes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["rule"].as_str().unwrap().to_string(),
                    r["server"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    let pair = |rule: &str, server: &str| (rule.to_string(), server.to_string());
    assert_eq!(
        routes(&status_get(client.socks, "/status.json").await),
        [
            pair("m1.localhost.flextunnel.internal", "unchecked"),
            pair("*.other.test", "unchecked"),
            pair("*.corp.test", "unchecked")
        ]
    );
    assert_eq!(client.built(), 0, "the status page connects nothing");

    // Any use connects; this one the server refuses.
    let (_app, rep) = socks_connect(client.socks, "x.other.test", 443).await;
    assert_eq!(rep, signaling::REP_NOT_ALLOWED);
    wait_until("the server's routes are read", || {
        client.status("m1").server_routes.is_some()
    })
    .await;
    assert_eq!(
        client.status("m1").server_routes,
        Some(ServerRoutes {
            routed_domains: strings(&[reserved::IMPLICIT_LOOPBACK_ROUTE, "*.corp.test"]),
            routed_cidrs: Vec::new()
        })
    );
    assert_eq!(
        routes(&status_get(client.socks, "/status.json").await),
        [
            pair("m1.localhost.flextunnel.internal", "allowed"),
            pair("*.other.test", "not allowed"),
            pair("*.corp.test", "allowed")
        ]
    );
}

/// Port forwards and `nc` go through the dialer, which holds a request while
/// its destination connects — here across a server that is not up yet, then
/// comes up: a failed first attempt is retried for the request still waiting.
///
/// The stand-in for "not up yet" is the server's own endpoint with nothing
/// serving on it: every accepted connection is closed on the spot, so an
/// attempt fails fast (the alternative, a dead address, would sit out the
/// full connect timeout per attempt). The server then comes up on that same
/// endpoint — same identity, same address — exactly as a late-starting
/// service would.
#[tokio::test]
async fn dialer_holds_while_the_server_comes_up() {
    let echo_port = spawn_echo().await;
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("dialer-hold");
    let params = base_params(server_id, bl_path.clone());

    let (up_tx, mut up_rx) = tokio::sync::watch::channel(false);
    tokio::spawn({
        let server_ep = server_ep.clone();
        async move {
            loop {
                // Only the accept wait is cancellable: an accepted connection
                // is always answered (closed), never dropped on the floor.
                let incoming = tokio::select! {
                    incoming = server_ep.accept() => incoming,
                    _ = up_rx.wait_for(|up| *up) => break,
                };
                let Some(incoming) = incoming else { return };
                if let Ok(conn) = incoming.await {
                    conn.close(0u32.into(), b"not up yet");
                }
            }
            let server = ProxyServer::new(params);
            if let Err(e) = server.run(&server_ep).await {
                eprintln!("e2e dialer-hold test server task ended: {e}");
            }
        }
    });

    let client = start_client(
        vec![destination("m1", server_id)],
        None,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;
    let dialer = client.client.dialer();

    // A forward to a host no destination routes is refused outright.
    let unrouted = dialer
        .connect(&Target::Domain("off-list.invalid".into(), 443))
        .await
        .err()
        .expect("unrouted target refused");
    assert!(
        unrouted.to_string().contains("no destination routes"),
        "{unrouted:#}"
    );
    assert_eq!(client.built(), 0);

    // The request makes the destination dial; the attempt fails; the request
    // stays held and the destination reports the failure.
    let pending = tokio::spawn({
        let dialer = dialer.clone();
        async move {
            dialer
                .connect(&Target::Domain(
                    "m1.localhost.flextunnel.internal".into(),
                    echo_port,
                ))
                .await
        }
    });
    wait_until("the first attempt to fail", || {
        client.status("m1").failed_attempts >= 1
    })
    .await;
    assert!(!pending.is_finished(), "the request is held, not failed");
    let status = client.status("m1");
    assert_eq!(status.waiting, 1);
    assert!(status.last_error.is_some() && status.next_attempt_at.is_some());

    // The server comes up; the retry (1s backoff) lands and the held request
    // proceeds as if nothing had happened.
    up_tx.send_replace(true);
    let mut stream = with_timeout(pending)
        .await
        .unwrap()
        .expect("held request connects");
    expect_echo(&mut stream).await;
    let status = client.status("m1");
    assert_eq!(status.state, DestinationState::Connected);
    assert_eq!(status.failed_attempts, 0, "a connection clears the outage");
    assert!(status.last_error.is_none());
    assert_eq!((status.open_streams, status.waiting), (1, 0));

    let _ = std::fs::remove_file(bl_path);
}

/// A connection with no stream open for the idle timeout is closed, endpoint
/// and all, and the server sees the client leave; an open stream keeps it up
/// however long it lasts. The next request redials on a fresh endpoint.
#[tokio::test]
async fn idle_connection_is_closed_and_redialed_on_demand() {
    let echo_port = spawn_echo().await;
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("idle-timeout");
    let server = spawn_server_handle(server_ep, base_params(server_id, bl_path.clone()));

    let idle_timeout = Duration::from_millis(300);
    let client = start_client(
        vec![destination("m1", server_id)],
        Some(idle_timeout),
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;

    // In use: well past the idle timeout, the connection is still there.
    let mut app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    tokio::time::sleep(idle_timeout * 3).await;
    assert_eq!(client.state("m1"), DestinationState::Connected);
    app.write_all(b"more").await.unwrap();
    let mut echoed = [0u8; 4];
    with_timeout(app.read_exact(&mut echoed)).await.unwrap();
    assert_eq!(&echoed, b"more");

    // Unused: it closes, and so does its endpoint.
    drop(app);
    wait_until("the idle connection to close", || {
        client.state("m1") == DestinationState::Idle
    })
    .await;
    let first = client.endpoint(0);
    wait_until("the idle endpoint to close", || first.is_closed()).await;
    wait_until("the server to see the client leave", || {
        server.connected_client_keys().is_empty()
    })
    .await;
    wait_until("the endpoint to be forgotten", || {
        client.status("m1").client_node_id.is_none()
    })
    .await;
    assert_eq!(
        client.status("m1").failed_attempts,
        0,
        "idling is not a failure"
    );

    // The next request redials, on a new endpoint.
    let _app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(client.built(), 2);
    assert_eq!(client.state("m1"), DestinationState::Connected);

    let _ = std::fs::remove_file(bl_path);
}

/// The first dial finds the server through the address lookup; one after an
/// idle close dials the paths that connection had, without waiting for its
/// endpoint to come online. Here the lookup knows nothing by then, so nothing
/// else could have reached the server.
#[tokio::test]
async fn a_redial_after_idling_uses_the_known_paths() {
    let echo_port = spawn_echo().await;
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("known-paths");
    let _server = spawn_server_handle(server_ep, base_params(server_id, bl_path.clone()));

    let lookup = MemoryLookup::from_endpoint_info(vec![server_addr]);
    let client = start_client(
        vec![destination("m1", server_id)],
        Some(Duration::from_millis(200)),
        lookup.clone(),
    )
    .await;
    drop(socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await);
    wait_until("the idle connection to close", || {
        client.status("m1").client_node_id.is_none()
    })
    .await;

    lookup.remove_endpoint_info(server_id);
    let _app = socks_echo_on_first_dial(&client, echo_port).await;
    assert_eq!(
        *client.starts.lock().unwrap(),
        [EndpointStart::Online, EndpointStart::Bound]
    );

    let _ = std::fs::remove_file(bl_path);
}

/// Known paths that lead nowhere any more do not keep a server from being
/// found: it moved while the destination was idle, and the first attempt
/// reaches it where the lookup says it is now.
#[tokio::test]
async fn a_redial_finds_a_server_that_moved_while_idle() {
    let echo_port = spawn_echo().await;
    let server_secret = SecretKey::generate();
    let (server_ep, server_addr) = server_endpoint(server_secret.clone()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("stale-known-paths");
    spawn_server_params(server_ep.clone(), base_params(server_id, bl_path.clone()));

    let lookup = MemoryLookup::from_endpoint_info(vec![server_addr.clone()]);
    let client = start_client(
        vec![destination("m1", server_id)],
        Some(Duration::from_millis(200)),
        lookup.clone(),
    )
    .await;
    drop(socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await);
    wait_until("the idle connection to close", || {
        client.status("m1").client_node_id.is_none()
    })
    .await;

    // The new one is bound before the old one closes, so it cannot be given
    // the same port.
    let (server_ep2, server_addr2) = server_endpoint(server_secret).await;
    assert_ne!(server_addr, server_addr2);
    server_ep.close().await;
    lookup.set_endpoint_info(server_addr2);
    spawn_server_params(server_ep2, base_params(server_id, bl_path.clone()));

    let _app = socks_echo_on_first_dial(&client, echo_port).await;
    assert_eq!(
        *client.starts.lock().unwrap(),
        [EndpointStart::Online, EndpointStart::Bound]
    );

    let _ = std::fs::remove_file(bl_path);
}

/// With the app in the background an unused connection is closed long before
/// the configured idle timeout, and one with a stream open is not.
#[tokio::test]
async fn the_background_closes_only_an_unused_connection() {
    let echo_port = spawn_echo().await;
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("background-idle");
    let _server = spawn_server_handle(server_ep, base_params(server_id, bl_path.clone()));
    let client = start_client(
        vec![destination("m1", server_id)],
        Some(Duration::from_secs(300)),
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;

    let app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    client.client.set_background(true);
    tokio::time::sleep(BACKGROUND_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    assert_eq!(client.state("m1"), DestinationState::Connected, "in use");

    // Unused, but the app is in front again: the configured timeout applies.
    client.client.set_background(false);
    drop(app);
    tokio::time::sleep(BACKGROUND_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    assert_eq!(client.state("m1"), DestinationState::Connected);

    // Unused for longer than the background allows already: closed as the app
    // goes there.
    client.client.set_background(true);
    let backgrounded = Instant::now();
    wait_until("the unused connection to close", || {
        client.state("m1") == DestinationState::Idle
    })
    .await;
    assert!(backgrounded.elapsed() < BACKGROUND_IDLE_TIMEOUT);

    let _ = std::fs::remove_file(bl_path);
}

/// A connection that drops with nobody using it is not redialed: the
/// destination goes idle and stays idle — no background reconnect loop —
/// until a request wants it, which is then held for the redial.
#[tokio::test]
async fn a_dropped_connection_is_redialed_only_on_demand() {
    let echo_port = spawn_echo().await;

    // First server incarnation, on a secret the test keeps to resurrect it.
    let server_secret = SecretKey::generate();
    let (server_ep, server_addr) = server_endpoint(server_secret.clone()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("drop-no-redial");
    spawn_server_params(server_ep.clone(), base_params(server_id, bl_path.clone()));

    // The lookup is held externally so the resurrected server's fresh address
    // can be published mid-test.
    let lookup = MemoryLookup::from_endpoint_info(vec![server_addr]);
    let client = start_client(vec![destination("m1", server_id)], None, lookup.clone()).await;
    drop(socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await);
    wait_until("the stream to be released", || {
        client.status("m1").open_streams == 0
    })
    .await;

    // Drop the connection out from under the session.
    server_ep.close().await;
    wait_until("the destination to go idle after the drop", || {
        let status = client.status("m1");
        status.state == DestinationState::Idle && status.client_node_id.is_none()
    })
    .await;
    let status = client.status("m1");
    assert_eq!(status.failed_attempts, 1, "the drop is recorded");
    assert!(status.last_error.is_some());
    let built = client.built();

    // Well past the first backoff step, still nothing has been tried.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let status = client.status("m1");
    assert_eq!(status.state, DestinationState::Idle);
    assert_eq!(status.failed_attempts, 1, "no attempt without a request");
    assert_eq!(client.built(), built, "no endpoint without a request");

    // Resurrect the server on the same identity (a fresh nonce — a restart,
    // not a duplicate) and publish its new address.
    let (server_ep2, server_addr2) = server_endpoint(server_secret).await;
    lookup.set_endpoint_info(server_addr2);
    spawn_server_params(server_ep2, base_params(server_id, bl_path.clone()));

    // A request brings the destination back.
    let _app = socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    let status = client.status("m1");
    assert_eq!(status.state, DestinationState::Connected);
    assert_eq!(status.failed_attempts, 0);
    assert_eq!(client.built(), built + 1);

    let _ = std::fs::remove_file(bl_path);
}

/// Connection holding: a SOCKS request arriving while its destination's
/// server is unreachable is *held* while the destination redials, and then
/// proceeds transparently on the fresh connection instead of being refused
/// with network-unreachable. The request is issued during the outage, the
/// server is resurrected on the same identity, and the held request completes
/// end-to-end.
#[tokio::test]
async fn a_request_is_held_until_the_server_is_back() {
    let echo_port = spawn_echo().await;

    let server_secret = SecretKey::generate();
    let (server_ep, server_addr) = server_endpoint(server_secret.clone()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("hold-reconnect");
    spawn_server_params(server_ep.clone(), base_params(server_id, bl_path.clone()));

    let lookup = MemoryLookup::from_endpoint_info(vec![server_addr]);
    let client = start_client(vec![destination("m1", server_id)], None, lookup.clone()).await;
    drop(socks_echo(client.socks, "m1.localhost.flextunnel.internal", echo_port).await);

    // Drop the connection out from under the session and wait for it to notice.
    server_ep.close().await;
    wait_until("the client to notice the drop", || {
        client.state("m1") != DestinationState::Connected
    })
    .await;

    // Issue the request during the outage: the SOCKS handshake completes (the
    // listener is up), but the CONNECT reply is held while the destination
    // waits out its backoff and redials.
    let mut app = socks_request(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    let mut reply = [0u8; 10];
    // Peeked, not read: nothing of a reply that did arrive would be consumed,
    // and only the timeout — no byte and no close — means it is being held.
    let mut probe = [0u8; 1];
    let early = tokio::time::timeout(Duration::from_millis(500), app.peek(&mut probe)).await;
    assert!(
        early.is_err(),
        "the request was answered (or the connection closed) instead of held: {early:?}"
    );
    assert_eq!(client.status("m1").waiting, 1);

    // Resurrect the server on the same identity and publish its new address.
    let (server_ep2, server_addr2) = server_endpoint(server_secret).await;
    lookup.set_endpoint_info(server_addr2);
    spawn_server_params(server_ep2, base_params(server_id, bl_path.clone()));

    // The redial (backoff ~1s) wakes the held request, which then proceeds:
    // the echo greeting arriving through the SOCKS stream proves it.
    with_timeout(app.read_exact(&mut reply)).await.unwrap();
    assert_eq!(
        reply[1],
        signaling::REP_SUCCESS,
        "held request should succeed once the server is back"
    );
    expect_echo(&mut app).await;

    let _ = std::fs::remove_file(bl_path);
}

/// Endpoint-rebuild escalation: when attempts keep failing on an endpoint that
/// is broken beyond repair (here: closed out from under the session — the
/// loopback stand-in for a wedged endpoint whose relay link or path state
/// never recovers), the destination must escalate to rebuilding the endpoint
/// via its factory and reconnect on the fresh one. The old endpoint can never
/// connect again, so recovery itself proves the rebuild ran; the changed node
/// id confirms it.
///
/// A kept-connected destination supplies the standing demand that drives the
/// retries, and shows it connecting unasked at start.
#[tokio::test]
async fn a_kept_destination_reconnects_by_rebuilding_a_dead_endpoint() {
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let bl_path = temp_blocklist("rebuild-endpoint");
    spawn_server_params(server_ep, base_params(server_id, bl_path.clone()));

    let mut kept = destination("m1", server_id);
    kept.keep_connected = true;
    let client = start_client(
        vec![kept],
        // Never closed for idleness either way: it is kept connected.
        Some(Duration::from_millis(200)),
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;
    let connected = || client.state("m1") == DestinationState::Connected;
    wait_until("the kept destination to connect unasked", connected).await;
    let first_id = client.status("m1").client_node_id;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(connected(), "a kept destination is not closed as idle");

    // Kill the client's own endpoint. Every attempt on it fails immediately,
    // so the backoff series reaches the rebuild escalation well inside the
    // wait window.
    client.endpoint(0).close().await;
    wait_until("the client to notice the drop", || !connected()).await;
    // Own, longer bound: reaching the rebuild takes the full early backoff
    // series (1s + 2s + 4s plus jitter), which crowds `wait_until`'s 10s.
    let start = Instant::now();
    while !connected() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "timed out waiting for the destination to reconnect on a rebuilt endpoint"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_ne!(
        client.status("m1").client_node_id,
        first_id,
        "recovery must have swapped in a freshly built endpoint"
    );
    assert!(client.built() >= 2);

    let _ = std::fs::remove_file(bl_path);
}

/// A server that refuses this client's key fails that destination's requests
/// at once — the first as soon as the rejection arrives, later ones without
/// dialing at all — and the other destination is unaffected.
#[tokio::test]
async fn a_rejected_key_fails_fast_and_spares_the_other_destination() {
    let echo_port = spawn_echo().await;
    let (ep1, addr1) = server_endpoint(SecretKey::generate()).await;
    let (ep2, addr2) = server_endpoint(SecretKey::generate()).await;
    let (id1, id2) = (ep1.id(), ep2.id());
    // Server 1 authorizes somebody else's key.
    let stranger = ClientKey::generate().unwrap();
    spawn_server_params(
        ep1,
        ProxyServerParams {
            authorized_clients: authorizing(&stranger),
            ..base_params(id1, temp_blocklist("rejected-1"))
        },
    );
    spawn_server_params(ep2, base_params(id2, temp_blocklist("rejected-2")));

    let client = start_client(
        vec![destination("m1", id1), destination("m2", id2)],
        None,
        MemoryLookup::from_endpoint_info(vec![addr1, addr2]),
    )
    .await;

    let started = Instant::now();
    let (_app, rep) =
        socks_connect(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(rep, signaling::REP_NOT_ALLOWED);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "not held for the full window"
    );
    let status = client.status("m1");
    assert_eq!(status.state, DestinationState::Failed);
    assert!(
        status
            .last_error
            .as_deref()
            .unwrap_or_default()
            .contains("Authentication failed"),
        "{:?}",
        status.last_error
    );

    // Asked again right away: refused without another dial.
    let started = Instant::now();
    let (_app, rep) =
        socks_connect(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(rep, signaling::REP_NOT_ALLOWED);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "failed fast"
    );
    assert_eq!(client.status("m1").failed_attempts, 1, "no second dial");

    // The other destination works as if nothing happened.
    let _app = socks_echo(client.socks, "m2.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(client.state("m2"), DestinationState::Connected);
}

/// `http://flextunnel.internal/servers/<destination>/…` is that server's own
/// status page, fetched on demand — which connects the destination like any
/// other use — and relayed verbatim, from the SOCKS and HTTP front-ends alike.
#[tokio::test]
async fn a_servers_status_page_is_fetched_through_the_client() {
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let params = ProxyServerParams {
        routed_set: RoutedSet::new(&strings(&["marker.example.com"]), &[]).unwrap(),
        routed_domains: strings(&["marker.example.com"]),
        ..base_params(server_id, temp_blocklist("status-proxy"))
    };
    spawn_server_params(server_ep, params);

    let client = start_client(
        vec![destination("m1", server_id)],
        None,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;

    // An unknown destination is a local 404 and connects nothing.
    let missing = status_get(client.socks, "/servers/nope.internal/status.json").await;
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing:.60}");
    assert_eq!(client.built(), 0);

    // JSON through SOCKS: the server's own view, node id and routed set,
    // led by the implicit loopback it serves.
    let response = status_get(client.socks, "/servers/m1/status.json").await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response:.60}");
    let body = response.split_once("\r\n\r\n").expect("headers").1;
    let status: serde_json::Value = serde_json::from_str(body).expect("server JSON status");
    assert_eq!(status["server_node_id"], server_id.to_string());
    assert_eq!(
        status["routed_domains"],
        serde_json::json!([reserved::IMPLICIT_LOOPBACK_ROUTE, "marker.example.com"])
    );
    assert_eq!(client.built(), 1, "fetching it connected the destination");
    assert_eq!(client.state("m1"), DestinationState::Connected);

    // HTML at the bare path. It is the server's content under the client's
    // own host name, so the client sends it with an origin of its own.
    let response = status_get(client.socks, "/servers/m1/").await;
    assert!(
        response.contains("Content-Type: text/html"),
        "{response:.200}"
    );
    assert!(response.contains("flextunnel server status"));
    assert!(response.contains("marker.example.com"));
    let head = response.split_once("\r\n\r\n").expect("headers").0;
    assert!(
        head.contains("Content-Security-Policy: sandbox\r\n"),
        "{head}"
    );
    assert!(head.contains("X-Content-Type-Options: nosniff"), "{head}");
    // The client's own page is its own origin and carries no sandbox.
    let own = status_get(client.socks, "/").await;
    assert!(!own.contains("Content-Security-Policy"), "{own:.300}");

    // Through the HTTP proxy as a plain GET, with `Accept` picking text.
    let mut app = TcpStream::connect(client.http).await.unwrap();
    app.write_all(
        b"GET http://flextunnel.internal/servers/m1 HTTP/1.1\r\n\
          Host: flextunnel.internal\r\nAccept: text/plain\r\n\r\n",
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    with_timeout(app.read_to_end(&mut response)).await.unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response:.60}");
    assert!(
        response.contains("Content-Type: text/plain"),
        "{response:.200}"
    );
    assert!(response.contains("flextunnel server status"));

    // The client's own page now shows the destination connected.
    let page = status_get(client.socks, "/status.json").await;
    assert!(page.contains("\"state\": \"connected\""), "{page}");
}

/// A server's routed lists are read from it by a connection made for the
/// question alone — no client session, no destination — and gone once it is
/// answered. A key the server does not authorize is turned away as such.
#[tokio::test]
async fn a_servers_routes_are_fetched_in_one_connection() {
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let domains = strings(&["*.corp.example", "marker.example.com"]);
    let cidrs = strings(&["10.0.0.0/8", "192.168.1.7"]);
    let server = spawn_server_handle(
        server_ep,
        ProxyServerParams {
            routed_set: RoutedSet::new(&domains, &cidrs).unwrap(),
            routed_domains: domains.clone(),
            routed_cidrs: cidrs.clone(),
            ..base_params(server_id, temp_blocklist("routes-fetch"))
        },
    );
    let endpoint = loopback_endpoint_full(
        SecretKey::generate(),
        false,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;
    let relay = RelayConfig::default();
    let pinned = test_server_fingerprint();

    let routes = with_timeout(server_routes::fetch_over(
        &endpoint,
        server_id,
        &pinned,
        test_client_key(),
        &relay,
    ))
    .await
    .expect("an authorized client is answered");
    assert_eq!(
        routes,
        ServerRoutes {
            routed_domains: domains,
            routed_cidrs: cidrs,
        }
    );
    wait_until("the server to see the connection gone", || {
        server.connected_client_keys().is_empty()
    })
    .await;

    let stranger = ClientKey::generate().unwrap();
    let err = with_timeout(server_routes::fetch_over(
        &endpoint, server_id, &pinned, &stranger, &relay,
    ))
    .await
    .expect_err("an unauthorized key is refused");
    assert!(matches!(err, ProxyError::AuthenticationFailed(_)), "{err}");

    // Nor is a server asked that proves another key than the one pinned.
    let other_pin = ClientKey::generate().unwrap().public_key().fingerprint();
    let err = with_timeout(server_routes::fetch_over(
        &endpoint,
        server_id,
        &other_pin,
        test_client_key(),
        &relay,
    ))
    .await
    .expect_err("a server proving another key is refused");
    assert!(matches!(err, ProxyError::AuthenticationFailed(_)), "{err}");
    endpoint.close().await;
}

/// Asking a server for its routes with the key of a live tunnel leaves that
/// tunnel alone. A duplicate client is two live connections from one endpoint
/// id; the fetch has an endpoint of its own, and two endpoints proving one
/// key are one client asking twice.
#[tokio::test]
async fn a_routes_fetch_with_a_live_tunnels_key_leaves_the_tunnel_alone() {
    let blocklist = temp_blocklist("routes-fetch-live");
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let server = spawn_server_handle(server_ep, base_params(server_id, blocklist.clone()));

    // The live tunnel, authenticated with the key the fetch uses.
    let tunnel_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (tunnel, _send, _recv, response) =
        client_handshake(&tunnel_ep, server_addr.clone(), 1, false).await;
    assert!(response.accepted, "the tunnel's client is accepted");

    let fetch_ep = loopback_endpoint_full(
        SecretKey::generate(),
        false,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;
    with_timeout(server_routes::fetch_over(
        &fetch_ep,
        server_id,
        &test_server_fingerprint(),
        test_client_key(),
        &RelayConfig::default(),
    ))
    .await
    .expect("the key of a live tunnel is answered");

    // The tunnel is still there and still served: a stream opened on it now
    // is answered, and nobody was taken for a duplicate.
    assert!(tunnel.close_reason().is_none(), "the tunnel was closed");
    let page = fetch_status(&tunnel, "/", None).await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page:.40}");
    assert_eq!(
        server.connected_client_keys(),
        [crate::auth::public_key_id(&test_client_key().public_key())]
    );
    let recorded = BlockList::load(blocklist.clone()).map(|bl| bl.blocked_client_count());
    assert_eq!(recorded.unwrap_or(0), 0, "a client was blocklisted");

    fetch_ep.close().await;
    tunnel_ep.close().await;
    let _ = std::fs::remove_file(&blocklist);
}

/// A peer that takes the connection but grants no stream to authenticate on
/// holds the handshake for its timeout and no longer: opening the stream waits
/// on the peer, and has no bound of its own.
#[tokio::test]
async fn a_peer_granting_no_stream_times_the_handshake_out() {
    let no_streams = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(0u32.into())
        .build();
    let server = server_setup(
        loopback_base(Side::Server, MemoryLookup::new()).transport_config(no_streams),
        SecretKey::generate(),
    )
    .bind()
    .await
    .unwrap();
    let server_addr = EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);
    // Accepts, then only holds the connection open.
    let accepted = tokio::spawn({
        let server = server.clone();
        async move { server.accept().await.expect("an incoming connection").await }
    });

    let client = loopback_endpoint(SecretKey::generate(), false).await;
    let connection = with_timeout(client.connect(server_addr, ALPN))
        .await
        .unwrap();
    let _held = with_timeout(accepted)
        .await
        .unwrap()
        .expect("the server accepts");

    // Waited out for real (the timeout is 10s): an endpoint's own tasks keep
    // a paused clock from running ahead.
    let handshake_timeout = crate::proxy::client::HANDSHAKE_TIMEOUT;
    let started = Instant::now();
    let result = tokio::time::timeout(
        handshake_timeout + Duration::from_secs(10),
        crate::proxy::destination::exchange_hello(
            &connection,
            test_client_key(),
            &test_server_fingerprint(),
            1,
            false,
        ),
    )
    .await
    .expect("the handshake gives up by itself");
    match result {
        Err(ProxyError::Signaling(reason)) => assert!(reason.contains("timed out"), "{reason}"),
        Err(other) => panic!("expected the handshake to time out: {other}"),
        Ok(_) => panic!("a handshake with no stream to run on succeeded"),
    }
    assert!(
        started.elapsed() >= handshake_timeout,
        "{:?}",
        started.elapsed()
    );

    connection.close(0u32.into(), b"done");
    client.close().await;
    server.close().await;
}

/// The front-end addresses are part of the status only while something
/// listens on them: closing the listeners withdraws them — with the
/// destinations still served, to the dialer — and so does the end of the
/// session, after which a dialer that outlived it is turned away at once.
#[tokio::test]
async fn listener_addresses_are_reported_only_while_served() {
    let echo_port = spawn_echo().await;
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = spawn_server(server_ep, temp_blocklist("listen-addrs"));
    let lookup = MemoryLookup::from_endpoint_info(vec![server_addr]);

    let client = start_client(vec![destination("m1", server_id)], None, lookup.clone()).await;
    // Reported once the session is serving them (it starts on its own task).
    wait_until("the listeners to be reported", || {
        let status = client.client.status();
        (status.socks_listen, status.http_listen) == (Some(client.socks), Some(client.http))
    })
    .await;

    client.client.close_local_listeners();
    wait_until("the listeners to be withdrawn", || {
        let status = client.client.status();
        status.socks_listen.is_none() && status.http_listen.is_none()
    })
    .await;
    // Listener-only: the destination managers are still running.
    let dialer = client.client.dialer();
    let target = Target::Domain("m1.localhost.flextunnel.internal".into(), echo_port);
    let mut stream = with_timeout(dialer.connect(&target))
        .await
        .expect("still tunnels");
    expect_echo(&mut stream).await;
    drop(stream);

    // The session ending withdraws them too, without any close signal.
    let other = start_client(vec![destination("m1", server_id)], None, lookup).await;
    wait_until("the second session's listeners to be reported", || {
        other.client.status().socks_listen.is_some()
    })
    .await;
    other.session.abort();
    wait_until("the ended session's addresses to be withdrawn", || {
        let status = other.client.status();
        status.socks_listen.is_none() && status.http_listen.is_none()
    })
    .await;

    // And once the client is closed, a dialer kept past it gets an answer.
    client.session.abort();
    client.client.close().await;
    let refused = with_timeout(dialer.connect(&target))
        .await
        .err()
        .expect("closed");
    assert!(refused.to_string().contains("was closed"), "{refused:#}");
}

/// Port forwards bypass the local proxy front-ends: the listener hands an
/// accepted TCP stream straight to a QUIC data stream on the destination that
/// routes the forward's target — here an idle one, which the first forwarded
/// connection brings up. The server still rejects a target outside its
/// routed-set whitelist.
#[tokio::test]
async fn a_forward_connects_its_destination_and_relays() {
    let bl_path = temp_blocklist("forward");
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let (routed_set, routed_cidrs) = loopback_cidr_set();
    let params = ProxyServerParams {
        routed_set,
        routed_cidrs,
        ..base_params(server_id, bl_path.clone())
    };
    spawn_server_params(server_ep, params);

    // The client routes more than the server allows: loopback (allowed) and a
    // domain the server does not list.
    let mut m1 = destination("m1", server_id);
    m1.routed_cidrs = strings(&["127.0.0.0/8"]);
    m1.routed_domains = strings(&["off-list.invalid"]);
    let client = start_client(
        vec![m1],
        None,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;
    let dialer = client.client.dialer();

    let echo_port = spawn_echo().await;
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = probe.local_addr().unwrap().port();
    drop(probe);
    let manager = ForwardManager::new(
        tokio::runtime::Handle::current(),
        dialer.clone(),
        &[ForwardSpec {
            id: "echo".into(),
            local_port,
            target: Target::Ip(format!("127.0.0.1:{echo_port}").parse().unwrap()),
        }],
    );

    // A forward that is merely listening connects nothing.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(client.built(), 0);
    assert_eq!(client.state("m1"), DestinationState::Idle);

    let mut local = None;
    for _ in 0..50 {
        match TcpStream::connect(("127.0.0.1", local_port)).await {
            Ok(stream) => {
                local = Some(stream);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let mut local = local.expect("forward listener reachable");
    // The first forwarded connection brings the destination up.
    expect_echo(&mut local).await;
    assert_eq!(manager.statuses()[0].active, 1);
    assert_eq!(client.state("m1"), DestinationState::Connected);
    assert_eq!(client.status("m1").open_streams, 1);

    // Routed by the client but not by the server: the server says no.
    let rejected = dialer
        .connect(&Target::Domain("off-list.invalid".into(), 443))
        .await
        .err()
        .expect("server rejects the target");
    assert!(
        rejected.to_string().contains("not allowed"),
        "unexpected rejection: {rejected:#}"
    );

    drop(manager);
    let _ = std::fs::remove_file(bl_path);
}

/// `len` bytes that depend on their position and on `seed`, so a lost,
/// repeated or reordered run of them shows.
fn patterned(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed)
        .collect()
}

/// A forward carries a bulk transfer intact in both directions at once, and a
/// half-close crosses it either way: the local app's EOF reaches the target
/// while the target is still sending, what the target sends afterwards still
/// arrives, and the target's close ends the local stream.
#[tokio::test]
async fn a_forward_relays_bulk_data_and_half_closes() {
    const LEN: usize = 3 * 1024 * 1024 + 4321;

    let bl_path = temp_blocklist("forward-bulk");
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let server_id = server_ep.id();
    let (routed_set, routed_cidrs) = loopback_cidr_set();
    let params = ProxyServerParams {
        routed_set,
        routed_cidrs,
        ..base_params(server_id, bl_path.clone())
    };
    spawn_server_params(server_ep, params);

    let mut m1 = destination("m1", server_id);
    m1.routed_cidrs = strings(&["127.0.0.0/8"]);
    let client = start_client(
        vec![m1],
        None,
        MemoryLookup::from_endpoint_info(vec![server_addr]),
    )
    .await;

    // The target sends its own bulk while it reads the app's to EOF, then
    // reports what it read and closes.
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (sock, _) = target.accept().await.unwrap();
        let (mut from_app, mut to_app) = sock.into_split();
        let sending = tokio::spawn(async move {
            to_app.write_all(&patterned(0xB7, LEN)).await.unwrap();
            to_app
        });
        let mut received = Vec::new();
        from_app.read_to_end(&mut received).await.unwrap();
        let mut to_app = sending.await.unwrap();
        let verdict: &[u8] = if received == patterned(0x5A, LEN) {
            b"INTACT"
        } else {
            b"BROKEN"
        };
        to_app.write_all(verdict).await.unwrap();
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = probe.local_addr().unwrap().port();
    drop(probe);
    let manager = ForwardManager::new(
        tokio::runtime::Handle::current(),
        client.client.dialer(),
        &[ForwardSpec {
            id: "bulk".into(),
            local_port,
            target: Target::Ip(format!("127.0.0.1:{target_port}").parse().unwrap()),
        }],
    );
    let mut local = None;
    for _ in 0..50 {
        match TcpStream::connect(("127.0.0.1", local_port)).await {
            Ok(stream) => {
                local = Some(stream);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let (mut from_target, mut to_target) = local.expect("forward listener reachable").into_split();

    let sending = tokio::spawn(async move {
        to_target.write_all(&patterned(0x5A, LEN)).await.unwrap();
        // EOF for the target, with its own bulk and verdict still to come.
        to_target.shutdown().await.unwrap();
        to_target
    });
    let mut received = Vec::new();
    with_timeout(from_target.read_to_end(&mut received))
        .await
        .unwrap();
    let _to_target = with_timeout(sending).await.unwrap();

    let (bulk, verdict) = received.split_at(received.len().saturating_sub(6));
    assert_eq!(verdict, b"INTACT", "the target read the app's bytes intact");
    assert!(
        bulk == patterned(0xB7, LEN),
        "the app read the target's bytes intact"
    );

    drop(manager);
    let _ = std::fs::remove_file(bl_path);
}

/// The shared startup path ([`crate::server::prepare`], used by the CLI and
/// the desktop app) yields a server that accepts an authorized client and
/// tunnels an on-list target; dropping `serve` stops it.
#[tokio::test]
async fn prepared_server_serves_an_authorized_client() {
    let bl_path = temp_blocklist("prepared-server");
    let secret = SecretKey::generate();
    let (_, routed_cidrs) = loopback_cidr_set();
    let prepared = crate::server::prepare(crate::server::ServerOptions {
        secret_key: secret.clone(),
        auth_key: test_server_key().clone(),
        authorized_clients: test_authorized_clients(),
        first_client: None,
        relay_urls: Vec::new(),
        relay_auth_token: None,
        relay_quic_addr_discovery: None,
        direct_paths: DirectPaths::default(),
        host_aliases: HashMap::new(),
        allow_implicit_loopback: true,
        routed_domains: Vec::new(),
        routed_cidrs,
        blocklist_file: bl_path.clone(),
    })
    .unwrap();
    assert_eq!(prepared.own_id(), secret.public());
    assert_eq!(prepared.fingerprint(), test_server_fingerprint());

    let running = Arc::new(
        prepared
            .bind_with(loopback_base(Side::Server, MemoryLookup::new()))
            .await,
    );
    let server_ep = running.endpoint();
    assert_eq!(
        server_ep.id(),
        secret.public(),
        "bound under the configured identity"
    );
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn({
        let running = running.clone();
        async move {
            tokio::select! {
                res = running.serve() => res.map(|()| false),
                _ = stop_rx => Ok(true),
            }
        }
    });
    assert!(running.connected_client_keys().is_empty(), "no client yet");

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, ctrl_send, ctrl_recv, response) =
        client_handshake(&client_ep, server_addr, 77, false).await;
    assert!(response.accepted, "authorized client accepted");
    assert_echo_roundtrip(&conn, spawn_echo().await).await;
    // The live client shows by the public key ID of the key it
    // authenticated with, until it leaves.
    assert_eq!(
        running.connected_client_keys(),
        [crate::auth::public_key_id(&test_client_key().public_key())]
    );
    drop((ctrl_send, ctrl_recv));
    conn.close(0u32.into(), b"done");
    wait_until("the client to leave", || {
        running.connected_client_keys().is_empty()
    })
    .await;

    stop_tx.send(()).unwrap();
    let stopped = with_timeout(served).await.unwrap().unwrap();
    assert!(stopped, "serve ran until stopped");
    running.close().await;
    let _ = std::fs::remove_file(bl_path);
}

fn temp_blocklist(tag: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("flextunnel-e2e-{tag}-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

/// Poll the persisted blocklist until `pred` holds, or panic after a timeout.
/// Replaces a fixed sleep so the persistence check waits for the server's write
/// instead of assuming a fixed delay is enough (which flakes under load).
async fn wait_for_blocklist(path: &std::path::Path, pred: impl Fn(&BlockList) -> bool) {
    let start = Instant::now();
    let deadline = Duration::from_secs(5);
    loop {
        if let Ok(bl) = BlockList::load(path.to_path_buf())
            && pred(&bl)
        {
            return;
        }
        assert!(
            start.elapsed() < deadline,
            "blocklist at {} did not reach the expected state within {deadline:?}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Two clients sharing one key (same node id) with different instance nonces are
/// a confirmed duplicate: the id is blocklisted and the second is rejected.
#[tokio::test]
async fn duplicate_client_is_detected_and_blocklisted() {
    let bl_path = temp_blocklist("dupclient");

    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    spawn_server(server_ep, bl_path.clone());

    // Two client processes sharing one secret → identical node id.
    let client_secret = SecretKey::generate();
    let ep1 = loopback_endpoint(client_secret.clone(), false).await;
    let ep2 = loopback_endpoint(client_secret, false).await;
    let client_id = ep1.id();

    // First client authenticates and stays live (held in scope).
    let (_conn1, _s1, _r1, resp1) = client_handshake(&ep1, server_addr.clone(), 1, false).await;
    assert!(resp1.accepted, "first client should be accepted");

    // Second client, same node id but a different instance nonce → duplicate.
    let (_conn2, _s2, _r2, resp2) = client_handshake(&ep2, server_addr.clone(), 2, false).await;
    assert!(!resp2.accepted, "duplicate client must be rejected");
    assert!(
        resp2
            .reject_reason
            .as_deref()
            .unwrap_or_default()
            .contains("duplicate"),
        "reject reason should mention duplicate: {:?}",
        resp2.reject_reason
    );

    // The server persisted the offending node id to the blocklist. Poll rather
    // than assume a fixed delay is enough (avoids flaking under load).
    wait_for_blocklist(&bl_path, |bl| bl.is_client_blocked(&client_id.to_string())).await;

    let _ = std::fs::remove_file(&bl_path);
}

/// A client advisory (`duplicate_server_observed`) makes the server self-block:
/// it records its own id in the blocklist and stops, and the client that
/// reported it is told why before the connection goes.
///
/// On several threads, as a real server runs, and against several servers in
/// turn: the stop has the endpoint closed with every connection on it, and
/// when the server tripped it before answering, that close reached the client
/// in place of the answer in about one handshake of four.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_self_blocks_on_duplicate_advisory() {
    for round in 0..8 {
        let bl_path = temp_blocklist(&format!("selfblock-{round}"));

        let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
        let server_addr =
            EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
        let (own_id, server_task) =
            spawn_server_task(server_ep, bl_path.clone(), HashMap::new(), Vec::new());

        let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
        let (_conn, _s, _r, resp) = client_handshake(&client_ep, server_addr, 9, true).await;
        assert!(
            !resp.accepted,
            "self-blocking server should reject the connection"
        );
        assert!(
            resp.reject_reason
                .as_deref()
                .is_some_and(|r| r.contains("duplicate server id")),
            "reject reason should mention the duplicate: {:?}",
            resp.reject_reason
        );

        // The server recorded its own id as conflicted. Poll rather than assume
        // a fixed delay is enough (avoids flaking under load).
        wait_for_blocklist(&bl_path, |bl| bl.is_server_conflicted(&own_id.to_string())).await;

        // And it stopped: its accept loop ended, with the duplicate as the
        // reason. The record above is written before the stop is tripped, and
        // the handler closes the reporting connection either way, so neither
        // shows it.
        let stopped = with_timeout(server_task).await.unwrap();
        assert!(
            matches!(stopped, Err(ProxyError::DuplicateServerId(_))),
            "the server should stop on its duplicate: {stopped:?}"
        );

        let _ = std::fs::remove_file(&bl_path);
    }
}

/// A server that has blocked itself stops whether or not its answer can be
/// written: a client that grants the auth stream a few bytes of credit at a
/// time, and reads none of the answer once it has read the server's proof,
/// leaves the write waiting, and the server stops all the same once the
/// answer's deadline has passed.
#[tokio::test]
async fn server_self_block_does_not_wait_on_the_clients_credit() {
    let bl_path = temp_blocklist("selfblock-no-credit");

    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    let (_own_id, server_task) =
        spawn_server_task(server_ep, bl_path.clone(), HashMap::new(), Vec::new());

    let eight_bytes = crate::transport::quic_transport_config(Side::Client, 8, 8).unwrap();
    let client_ep = loopback_base_with(MemoryLookup::new(), eight_bytes)
        .secret_key(SecretKey::generate())
        .bind()
        .await
        .unwrap();
    let conn = with_timeout(client_ep.connect(server_addr, ALPN))
        .await
        .unwrap();
    // The proof arrives through that window all the same: reading it is what
    // grants the server more.
    let (mut send, _recv) = open_auth_stream(&conn).await;
    let signature = crate::auth::sign_client_proof(test_client_key(), &conn).unwrap();
    let mut hello = Hello::new(test_client_key().public_str(), signature, 9);
    hello.duplicate_server_observed = true;
    signaling::write_message(&mut send, &signaling::encode_hello(&hello).unwrap())
        .await
        .unwrap();
    send.flush().await.unwrap();

    // The connection and its unread stream are held open all the while.
    let stopped = with_timeout(server_task).await.unwrap();
    assert!(
        matches!(stopped, Err(ProxyError::DuplicateServerId(_))),
        "the server should stop on its duplicate: {stopped:?}"
    );
    drop(conn);

    let _ = std::fs::remove_file(&bl_path);
}

/// The routed-set whitelist is enforced on the *requested* hostname before any
/// alias resolution, so a `*.web.internal` host alias whose subdomain was
/// never added to the routed set does NOT smuggle an off-list host past the
/// gate. The same request, once the wildcard is on the routed set, resolves
/// through the alias to the server's loopback and pipes bytes.
#[tokio::test]
async fn wildcard_host_alias_still_requires_routed_set_coverage() {
    // The alias rewrites to loopback; this echo server is the on-list dial target.
    let echo_port = spawn_echo().await;
    let host_aliases = HashMap::from([("*.web.internal".to_string(), "127.0.0.1".to_string())]);

    // --- Off-list: the alias exists, but the routed set does not cover it. ---
    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    spawn_server_full(
        server_ep,
        temp_blocklist("wildcard-alias-offlist"),
        host_aliases.clone(),
        // Covers a different name — `*.web.internal` is deliberately absent.
        vec!["allowed.example.com".to_string()],
    );

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, _cs, _cr, resp) = client_handshake(&client_ep, server_addr, 61, false).await;
    assert!(resp.accepted, "client should be accepted");

    let (mut send, mut recv) = with_timeout(conn.open_bi()).await.unwrap();
    signaling::write_request(
        &mut send,
        &StreamRequest::Connect(Target::Domain("db.web.internal".to_string(), echo_port)),
    )
    .await
    .unwrap();
    send.flush().await.unwrap();
    let rep = with_timeout(signaling::read_reply(&mut recv))
        .await
        .unwrap();
    assert_eq!(
        rep,
        signaling::REP_NOT_ALLOWED,
        "off-list wildcard-aliased host must be rejected by the whitelist before aliasing"
    );

    // --- On-list: add the wildcard to the routed set; the alias now resolves. ---
    let server_ep2 = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr2 =
        EndpointAddr::new(server_ep2.id()).with_ip_addr(server_ep2.bound_sockets()[0]);
    spawn_server_full(
        server_ep2,
        temp_blocklist("wildcard-alias-onlist"),
        host_aliases,
        vec!["*.web.internal".to_string()],
    );

    let client_ep2 = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn2, _cs2, _cr2, resp2) = client_handshake(&client_ep2, server_addr2, 62, false).await;
    assert!(resp2.accepted, "client should be accepted");

    let (mut send2, mut recv2) = with_timeout(conn2.open_bi()).await.unwrap();
    signaling::write_request(
        &mut send2,
        &StreamRequest::Connect(Target::Domain("db.web.internal".to_string(), echo_port)),
    )
    .await
    .unwrap();
    send2.flush().await.unwrap();
    let rep2 = with_timeout(signaling::read_reply(&mut recv2))
        .await
        .unwrap();
    assert_eq!(
        rep2,
        signaling::REP_SUCCESS,
        "on-list wildcard alias should resolve to the server's loopback"
    );
    // Round-trip through the aliased loopback echo server: greeting + echo.
    send2.write_all(b"ping").await.unwrap();
    send2.flush().await.unwrap();
    let mut buf = [0u8; 9]; // "HELLO" + "ping"
    with_timeout(recv2.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"HELLOping");
}

/// End-to-end status request: a [`StreamRequest::Status`] stream is served by
/// the server itself as an HTTP status page, in the format the request's path
/// or `Accept` header asks for.
#[tokio::test]
async fn status_request_serves_the_server_status_page() {
    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    // A distinctive routed domain we expect to see rendered on the status page.
    let host_aliases = HashMap::from([("nas.internal".to_string(), "192.168.1.9".to_string())]);
    spawn_server_full(
        server_ep,
        temp_blocklist("status-page"),
        host_aliases,
        vec![
            "marker.example.com".to_string(),
            "corp.example.com".to_string(),
        ],
    );

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (client_conn, _cs, _cr, cresp) = client_handshake(&client_ep, server_addr, 1, false).await;
    assert!(cresp.accepted, "client should be accepted");
    // The bare path: expect an HTTP 200 whose body contains the routed domain.
    let body = fetch_status(&client_conn, "/", None).await;
    assert!(
        body.starts_with("HTTP/1.1 200"),
        "status page should be 200: {body:.40}"
    );
    assert!(
        body.contains("marker.example.com"),
        "status page should list the configured routed domain"
    );

    let body = fetch_status(&client_conn, "/status.txt", None).await;
    assert!(
        body.starts_with("HTTP/1.1 200"),
        "text status should be 200: {body:.40}"
    );
    assert!(
        body.contains("Content-Type: text/plain; charset=utf-8"),
        "text status should use text/plain"
    );
    assert!(
        body.contains("flextunnel server status"),
        "text status should include a plain heading"
    );
    assert!(
        body.contains("  - nas.internal -> 192.168.1.9"),
        "text status should show the configured host alias"
    );

    let body = fetch_status(&client_conn, "/status.json", None).await;
    assert!(
        body.starts_with("HTTP/1.1 200"),
        "json status should be 200: {body:.40}"
    );
    assert!(
        body.contains("Content-Type: application/json; charset=utf-8"),
        "json status should use application/json"
    );
    let json_body = body
        .split_once("\r\n\r\n")
        .expect("json status response should include headers")
        .1;
    let status: serde_json::Value =
        serde_json::from_str(json_body).expect("json status body should parse");
    assert_eq!(
        status["routed_domains"],
        serde_json::json!([
            reserved::IMPLICIT_LOOPBACK_ROUTE,
            "marker.example.com",
            "corp.example.com"
        ]),
        "json status should list the implicit loopback, then the configured routed domains"
    );
    assert_eq!(
        status["host_aliases"],
        serde_json::json!([
            {"name": reserved::IMPLICIT_LOOPBACK_ROUTE, "target": "localhost"},
            {"name": "nas.internal", "target": "192.168.1.9"}
        ]),
        "json status should list the implicit loopback's alias, then the configured one"
    );

    // Accept-header negotiation: a `/` request with `Accept: text/plain` should
    // also return the plain-text status response (not the HTML page).
    let body = fetch_status(&client_conn, "/", Some("text/plain")).await;
    assert!(
        body.starts_with("HTTP/1.1 200"),
        "accept-text status should be 200: {body:.40}"
    );
    assert!(
        body.contains("Content-Type: text/plain; charset=utf-8"),
        "accept-text status should use text/plain"
    );
    assert!(
        body.contains("flextunnel server status"),
        "accept-text status should include a plain heading"
    );

    drop(client_conn);
}

/// Open a stream with `request` on `conn` and return the server's reply code
/// along with the stream halves.
async fn open_stream(conn: &Connection, request: StreamRequest) -> (SendStream, RecvStream, u8) {
    let (mut send, mut recv) = with_timeout(conn.open_bi()).await.unwrap();
    signaling::write_request(&mut send, &request).await.unwrap();
    send.flush().await.unwrap();
    let rep = with_timeout(signaling::read_reply(&mut recv))
        .await
        .unwrap();
    (send, recv, rep)
}

/// A connect to a destination's loopback name — what a client sends for
/// `<name>.localhost.flextunnel.internal` — reaches `localhost:<port>` on a
/// server with nothing configured: its implicit loopback, routed and aliased
/// like any domain.
#[tokio::test]
async fn loopback_request_dials_the_servers_own_loopback() {
    let echo_port = spawn_echo().await;
    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    spawn_server(server_ep, temp_blocklist("loopback-request"));

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, _cs, _cr, resp) = client_handshake(&client_ep, server_addr, 63, false).await;
    assert!(resp.accepted, "client should be accepted");

    // Plain `localhost` is off the routed set and must be refused...
    let localhost = StreamRequest::Connect(Target::Domain("localhost".to_string(), echo_port));
    let (_send, _recv, rep) = open_stream(&conn, localhost).await;
    assert_eq!(
        rep,
        signaling::REP_NOT_ALLOWED,
        "bare localhost is subject to the routed set"
    );

    // ...while the loopback name is routed to it.
    let (mut send, mut recv, rep) = open_stream(&conn, loopback_name_request(echo_port)).await;
    assert_eq!(
        rep,
        signaling::REP_SUCCESS,
        "the implicit loopback routes the loopback name"
    );
    send.write_all(b"ping").await.unwrap();
    send.flush().await.unwrap();
    let mut buf = [0u8; 9]; // "HELLO" + "ping"
    with_timeout(recv.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"HELLOping");

    // A connect failure surfaces as a failure reply. Port 0 is unconnectable
    // on every platform (nothing can listen on it), so this never depends on
    // which loopback ports happen to be in use.
    let (_send, _recv, rep) = open_stream(&conn, loopback_name_request(0)).await;
    assert_ne!(
        rep,
        signaling::REP_SUCCESS,
        "closed loopback port must not reply success"
    );
}

/// The request a client sends for `m1.localhost.flextunnel.internal:<port>`.
fn loopback_name_request(port: u16) -> StreamRequest {
    StreamRequest::Connect(Target::Domain(
        "m1.localhost.flextunnel.internal".to_string(),
        port,
    ))
}

/// A server with `allow_implicit_loopback` off refuses a loopback name — even
/// with a catch-all routed set — and lists neither the implicit route nor its
/// alias, while what its routed set names explicitly, loopback included,
/// still goes through.
#[tokio::test]
async fn loopback_request_is_refused_when_loopback_is_off() {
    let echo_port = spawn_echo().await;
    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    let (_, routed_cidrs) = loopback_cidr_set();
    let routed_domains = strings(&["*"]);
    spawn_server_params(
        server_ep.clone(),
        ProxyServerParams {
            allow_implicit_loopback: false,
            routed_set: RoutedSet::new(&routed_domains, &routed_cidrs).unwrap(),
            routed_domains,
            routed_cidrs,
            ..base_params(server_ep.id(), temp_blocklist("loopback-off"))
        },
    );

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, _cs, _cr, resp) = client_handshake(&client_ep, server_addr, 63, false).await;
    assert!(resp.accepted, "client should be accepted");

    let (_send, _recv, rep) = open_stream(&conn, loopback_name_request(echo_port)).await;
    assert_eq!(
        rep,
        signaling::REP_NOT_ALLOWED,
        "a loopback name is refused with allow_implicit_loopback off, catch-all or not"
    );

    let body = fetch_status(&conn, "/status.json", None).await;
    let status: serde_json::Value =
        serde_json::from_str(body.split_once("\r\n\r\n").expect("headers").1).unwrap();
    assert_eq!(status["routed_domains"], serde_json::json!(["*"]));
    assert_eq!(status["host_aliases"], serde_json::json!([]));

    // Loopback the routed set lists is an ordinary routed target.
    let routed = StreamRequest::Connect(Target::Ip(std::net::SocketAddr::from((
        [127, 0, 0, 1],
        echo_port,
    ))));
    let (_send, mut recv, rep) = open_stream(&conn, routed).await;
    assert_eq!(
        rep,
        signaling::REP_SUCCESS,
        "routed loopback still goes through"
    );
    let mut buf = [0u8; 5];
    with_timeout(recv.read_exact(&mut buf)).await.unwrap();
    assert_eq!(&buf, b"HELLO");
}

/// The reserved `flextunnel.internal` namespace belongs to the client, which
/// answers it locally. A server refuses it as a target outright — even one
/// that routes every hostname — but for a destination's loopback name, its
/// implicit loopback (covered by its own tests).
#[tokio::test]
async fn reserved_names_are_refused_as_targets() {
    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    spawn_server_full(
        server_ep,
        temp_blocklist("reserved-target"),
        HashMap::new(),
        vec!["*".to_string()],
    );

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, _cs, _cr, resp) = client_handshake(&client_ep, server_addr, 64, false).await;
    assert!(resp.accepted, "client should be accepted");
    for host in [
        "flextunnel.internal",
        "FlexTunnel.Internal",
        "sub.flextunnel.internal",
        "localhost.flextunnel.internal",
        "a.m1.localhost.flextunnel.internal",
    ] {
        let request = StreamRequest::Connect(Target::Domain(host.to_string(), 80));
        let (_send, _recv, rep) = open_stream(&conn, request).await;
        assert_eq!(rep, signaling::REP_NOT_ALLOWED, "{host} must be refused");
    }
}

/// Ask the server for its status page over a [`StreamRequest::Status`] stream
/// — `path` and the optional `Accept` header pick the format — and return the
/// full HTTP response after consuming the per-stream success reply byte.
async fn fetch_status(conn: &Connection, path: &str, accept: Option<&str>) -> String {
    let (mut send, mut recv, rep) = open_stream(conn, StreamRequest::Status).await;
    assert_eq!(
        rep,
        signaling::REP_SUCCESS,
        "a status request should reply success"
    );
    let accept_header = accept
        .map(|a| format!("Accept: {a}\r\n"))
        .unwrap_or_default();
    let _ = send
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: flextunnel.internal\r\n{accept_header}\r\n")
                .as_bytes(),
        )
        .await;
    let _ = send.finish();
    let bytes = with_timeout(recv.read_to_end(64 * 1024)).await.unwrap();
    String::from_utf8(bytes).unwrap()
}

/// Quick mode end to end: a server that admits one client by its public key
/// ID, with no authorized-clients file at all, serves the client that proves
/// that key exactly like any other (tunnel streams pipe), and turns away a
/// client proving another.
#[tokio::test]
async fn quick_server_admits_the_client_with_the_entered_public_key_id() {
    let echo_port = spawn_echo().await;
    let (routed_set, cidrs) = loopback_cidr_set();

    // The client's key is made up front — its public key ID is what the user
    // enters at the quick server's prompt.
    let client_key = ClientKey::generate().unwrap();

    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    let mut params = base_params(server_ep.id(), temp_blocklist("quickok"));
    params.authorized_clients =
        AuthorizedClients::One(AuthorizedClient::from(client_key.public_key().id()));
    params.routed_set = routed_set;
    params.routed_cidrs = cidrs;
    spawn_server_params(server_ep, params);

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, _cs, _cr, resp) =
        handshake_with_key(&client_ep, server_addr.clone(), &client_key, 1, false).await;
    assert!(
        resp.accepted,
        "the client whose public key ID was entered must be accepted: {:?}",
        resp.reject_reason
    );
    assert_echo_roundtrip(&conn, echo_port).await;

    // Any other key is a stranger's, [`test_client_key`] included: a quick
    // server has no authorized-clients file.
    let stranger_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (_conn, _cs, _cr, resp) = client_handshake(&stranger_ep, server_addr, 2, false).await;
    assert!(!resp.accepted, "another key must be rejected");
}

/// A quick server's one client key reaches the handshake through the shared
/// startup path ([`crate::server::prepare`]): on a server prepared with its
/// public key ID, and a server key of its own, the client that pins that
/// server key and proves the entered client key is served, and another key
/// is rejected.
#[tokio::test]
async fn prepared_quick_server_admits_only_the_entered_client() {
    let bl_path = temp_blocklist("prepared-quick");
    let echo_port = spawn_echo().await;
    let client_key = ClientKey::generate().unwrap();
    let (_, routed_cidrs) = loopback_cidr_set();
    let prepared = crate::server::prepare(crate::server::ServerOptions {
        secret_key: SecretKey::generate(),
        auth_key: test_server_key().clone(),
        authorized_clients: AuthorizedClients::One(AuthorizedClient::from(
            client_key.public_key().id(),
        )),
        first_client: None,
        relay_urls: Vec::new(),
        relay_auth_token: None,
        relay_quic_addr_discovery: None,
        direct_paths: DirectPaths::default(),
        host_aliases: HashMap::new(),
        allow_implicit_loopback: true,
        routed_domains: Vec::new(),
        routed_cidrs,
        blocklist_file: bl_path.clone(),
    })
    .unwrap();
    let running = Arc::new(
        prepared
            .bind_with(loopback_base(Side::Server, MemoryLookup::new()))
            .await,
    );
    let server_ep = running.endpoint();
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    let served = tokio::spawn({
        let running = running.clone();
        async move { running.serve().await }
    });

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, _cs, _cr, resp) =
        handshake_with_key(&client_ep, server_addr.clone(), &client_key, 1, false).await;
    assert!(
        resp.accepted,
        "the entered client must be accepted: {:?}",
        resp.reject_reason
    );
    assert_echo_roundtrip(&conn, echo_port).await;

    let stranger = loopback_endpoint(SecretKey::generate(), false).await;
    let (_conn, _cs, _cr, resp) = client_handshake(&stranger, server_addr, 2, false).await;
    assert!(!resp.accepted, "another key must be rejected");

    served.abort();
    let _ = served.await;
    running.close().await;
    let _ = std::fs::remove_file(bl_path);
}

/// Every broken credential is an auth failure: a key that is no key, an
/// unauthorized (though validly proving) key, a proof made on another
/// connection (a captured `Hello` replayed), a proof by another key, and the
/// server's own proof handed back. Only the intact [`test_client_key`]
/// credential is accepted (covered by the other tests via
/// [`client_handshake`]).
#[tokio::test]
async fn broken_credentials_are_rejected() {
    let server_ep = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server_ep.id()).with_ip_addr(server_ep.bound_sockets()[0]);
    spawn_server(server_ep, temp_blocklist("badcreds"));

    let client_ep = loopback_endpoint(SecretKey::generate(), false).await;
    // A connection of the same client to the same server, for a proof that is
    // valid there and nowhere else.
    let other_conn = with_timeout(client_ep.connect(server_addr.clone(), ALPN))
        .await
        .unwrap();
    let stranger = ClientKey::generate().unwrap();
    let key = test_client_key();

    type Credential<'a> = Box<dyn Fn(&Connection) -> (String, String) + 'a>;
    let cases: Vec<(&str, Credential<'_>)> = vec![
        (
            "malformed key",
            Box::new(|conn| {
                (
                    "mldsa87-pub:!!!".to_string(),
                    crate::auth::sign_client_proof(key, conn).unwrap(),
                )
            }),
        ),
        (
            "unauthorized key",
            Box::new(|conn| {
                (
                    stranger.public_str(),
                    crate::auth::sign_client_proof(&stranger, conn).unwrap(),
                )
            }),
        ),
        (
            "proof of another connection",
            Box::new(|_conn| {
                (
                    key.public_str(),
                    crate::auth::sign_client_proof(key, &other_conn).unwrap(),
                )
            }),
        ),
        (
            "proof by another key",
            Box::new(|conn| {
                (
                    key.public_str(),
                    crate::auth::sign_client_proof(&stranger, conn).unwrap(),
                )
            }),
        ),
        (
            "a server proof",
            Box::new(|conn| {
                (
                    key.public_str(),
                    crate::auth::sign_server_proof(&ServerKey::from(client_private_key()), conn)
                        .unwrap(),
                )
            }),
        ),
        (
            "empty signature",
            Box::new(|_conn| (key.public_str(), String::new())),
        ),
    ];
    for (what, credential) in cases {
        let conn = with_timeout(client_ep.connect(server_addr.clone(), ALPN))
            .await
            .unwrap();
        let (send, recv) = open_auth_stream(&conn).await;
        let (public_key, signature) = credential(&conn);
        let (_send, _recv, resp) =
            send_hello(send, recv, &Hello::new(public_key, signature, 5)).await;
        assert!(!resp.accepted, "{what} must be rejected");
        assert!(
            resp.reject_reason
                .as_deref()
                .unwrap_or_default()
                .contains("authentication"),
            "{what}: reject reason should mention authentication: {:?}",
            resp.reject_reason
        );
    }
    other_conn.close(0u32.into(), b"done");
}

/// A client turns away a server that does not prove the key it pinned, before
/// it says anything about itself: the impostor here holds the server's
/// endpoint identity and proves a key of its own, and all it ever reads on the
/// auth stream is the client's `AuthInit` — no key, no proof, no nonce — until
/// the client closes the connection on it.
#[tokio::test]
async fn a_client_tells_a_server_that_proves_another_key_nothing() {
    let impostor_key: ServerKey = flexaccess_keys::PrivateKey::generate().unwrap().into();
    let server = loopback_endpoint(SecretKey::generate(), true).await;
    let server_addr = EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);
    // What the impostor read after its proof — every byte, not whole messages
    // — and the close it was sent.
    let impostor = tokio::spawn({
        let server = server.clone();
        async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let init = signaling::read_message(&mut recv, signaling::MAX_HANDSHAKE_SIZE)
                .await
                .unwrap();
            signaling::decode_auth_init(&init).unwrap();
            // A genuine proof of this very connection, by the wrong key.
            let proof = signaling::ServerProof::new(
                impostor_key.public_str(),
                crate::auth::sign_server_proof(&impostor_key, &conn).unwrap(),
            );
            signaling::write_message(&mut send, &signaling::encode_server_proof(&proof).unwrap())
                .await
                .unwrap();
            send.flush().await.unwrap();
            // Raw bytes: a message reader reports a `Hello` the close cut
            // short as an error, the same as none sent at all.
            let mut after_proof = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                after_proof.extend_from_slice(&buf[..n]);
            }
            (after_proof, conn.closed().await)
        }
    });

    let client = loopback_endpoint(SecretKey::generate(), false).await;
    let connection = with_timeout(client.connect(server_addr, ALPN))
        .await
        .unwrap();
    let result = with_timeout(crate::proxy::destination::exchange_hello(
        &connection,
        test_client_key(),
        &test_server_fingerprint(),
        1,
        false,
    ))
    .await;
    match result {
        Err(ProxyError::AuthenticationFailed(reason)) => {
            assert!(reason.contains("did not prove"), "{reason}")
        }
        Err(other) => panic!("expected an authentication failure: {other}"),
        Ok(_) => panic!("a server proving another key was trusted"),
    }

    let (after_proof, closed) = with_timeout(impostor).await.unwrap();
    assert!(
        after_proof.is_empty(),
        "the client sent {} byte(s) after the proof",
        after_proof.len()
    );
    let closed = closed.to_string();
    assert!(
        closed.contains("server key not proven"),
        "the client closes with its reason: {closed}"
    );
    client.close().await;
    server.close().await;
}

/// A destination whose server proves another key than the one it pins fails
/// like one whose key the server refuses: at once, with the reason, and
/// without the other destination noticing.
#[tokio::test]
async fn a_wrong_server_fingerprint_fails_fast_and_spares_the_other_destination() {
    let echo_port = spawn_echo().await;
    let (ep1, addr1) = server_endpoint(SecretKey::generate()).await;
    let (ep2, addr2) = server_endpoint(SecretKey::generate()).await;
    let (id1, id2) = (ep1.id(), ep2.id());
    let server1 = spawn_server_handle(ep1, base_params(id1, temp_blocklist("wrong-pin-1")));
    spawn_server_params(ep2, base_params(id2, temp_blocklist("wrong-pin-2")));

    // The first destination pins a key its server does not hold.
    let mut wrong_pin = destination("m1", id1);
    wrong_pin.server_fingerprint = ClientKey::generate().unwrap().public_key().fingerprint();
    let client = start_client(
        vec![wrong_pin, destination("m2", id2)],
        None,
        MemoryLookup::from_endpoint_info(vec![addr1, addr2]),
    )
    .await;

    let started = Instant::now();
    let (_app, rep) =
        socks_connect(client.socks, "m1.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(rep, signaling::REP_NOT_ALLOWED);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "not held for the full window"
    );
    let status = client.status("m1");
    assert_eq!(status.state, DestinationState::Failed);
    let last_error = status.last_error.unwrap_or_default();
    assert!(
        last_error.contains("did not prove") && last_error.contains("server key fingerprint"),
        "{last_error}"
    );
    assert!(
        server1.connected_client_keys().is_empty(),
        "the server never admitted the client"
    );

    let _app = socks_echo(client.socks, "m2.localhost.flextunnel.internal", echo_port).await;
    assert_eq!(client.state("m2"), DestinationState::Connected);
}

/// The startup guard: a server whose own id is already recorded as conflicted
/// must be refused. (The CLI performs the same check in `run_server`; here we
/// assert the underlying predicate the guard relies on.)
#[tokio::test]
async fn startup_guard_recognizes_conflicted_own_id() {
    let bl_path = temp_blocklist("startupguard");

    let secret = SecretKey::generate();
    let own_id = secret.public();

    let mut bl = BlockList::load(bl_path.clone()).unwrap();
    assert!(!bl.is_server_conflicted(&own_id.to_string()));
    bl.add_conflicted_server(&own_id.to_string(), "test");
    crate::blocklist::write_atomic(bl.path(), &bl.to_json().unwrap()).unwrap();

    // A fresh load (as the CLI does at startup) sees the conflict and would bail.
    let reloaded = BlockList::load(bl_path.clone()).unwrap();
    assert!(reloaded.is_server_conflicted(&own_id.to_string()));

    let _ = std::fs::remove_file(&bl_path);
}

/// A peer is granted the streams tunnels use and no others, so it cannot have
/// this side hold a window for any other: a client opens a bidirectional
/// stream to its server at once, where a unidirectional stream from either
/// end, or any stream from the server, waits.
#[tokio::test]
async fn a_peer_is_granted_only_the_streams_tunnels_use() {
    const TEST_ALPN: &[u8] = b"flextunnel-test/streams-granted";
    const WAIT: Duration = Duration::from_millis(500);

    let server = loopback_base(Side::Server, MemoryLookup::new())
        .secret_key(SecretKey::from_bytes(&[73; 32]))
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let server_addr = EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);
    let client = loopback_base(Side::Client, MemoryLookup::new())
        .secret_key(SecretKey::from_bytes(&[74; 32]))
        .bind()
        .await
        .unwrap();

    let from_server = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let bi = matches!(tokio::time::timeout(WAIT, conn.open_bi()).await, Ok(Ok(_)));
        let uni = matches!(tokio::time::timeout(WAIT, conn.open_uni()).await, Ok(Ok(_)));
        conn.closed().await;
        (bi, uni)
    });

    let conn = with_timeout(client.connect(server_addr, TEST_ALPN))
        .await
        .unwrap();
    with_timeout(conn.open_bi()).await.unwrap();
    let uni = tokio::time::timeout(WAIT, conn.open_uni()).await;
    assert!(uni.is_err(), "the client opened a unidirectional stream");

    // Past both of the server's waits before the connection goes.
    tokio::time::sleep(2 * WAIT).await;
    conn.close(0u32.into(), b"done");
    let (bi, uni) = with_timeout(from_server).await.unwrap();
    assert!(!bi, "the server opened a bidirectional stream");
    assert!(!uni, "the server opened a unidirectional stream");
}

/// A stream's flow-control window follows its reader. Unread, a stream holds
/// what every stream starts with and no more: the peer gets
/// [`STREAM_RECEIVE_WINDOW`](crate::transport::STREAM_RECEIVE_WINDOW) ahead of
/// the reader and is held there. Read, it never lets the peer further ahead
/// than [`STREAM_RECEIVE_WINDOW_MAX`](crate::transport::STREAM_RECEIVE_WINDOW_MAX).
///
/// That a window grows is shown on windows a fraction of that size, set
/// through the same config. A window grows when half of it is read within two
/// round trips, of 5 ms at least: that is 500 Mbit/s for the real starting
/// window over loopback, more than an unoptimized build delivers, so there a
/// reader that takes all it is sent is rightly given no more. A small window
/// is one the sender is held back by on any machine, which is what growth is
/// for, and it is kept when the reader stops.
#[tokio::test]
async fn a_streams_window_follows_its_reader() {
    use crate::transport::{STREAM_RECEIVE_WINDOW, STREAM_RECEIVE_WINDOW_MAX};

    // Only the iOS build's windows stay as they start.
    assert_eq!(
        STREAM_RECEIVE_WINDOW_MAX > STREAM_RECEIVE_WINDOW,
        !cfg!(target_os = "ios")
    );
    // The real windows through the config every endpoint is built with.
    window_follows_its_reader(
        |side| build_quic_transport_config(side).unwrap(),
        STREAM_RECEIVE_WINDOW,
        STREAM_RECEIVE_WINDOW_MAX,
        false,
    )
    .await;
    let (start, max) = (64 * 1024, 1024 * 1024);
    window_follows_its_reader(
        |side| crate::transport::quic_transport_config(side, start, max).unwrap(),
        start,
        max,
        true,
    )
    .await;
}

/// One stream between two endpoints of `config`, whose streams start with a
/// window of `start` bytes that grows to `max`: held at `start` unread, never
/// more than `max` ahead of its reader, and with `grows`, further ahead than
/// `start` once it has been read at full speed.
async fn window_follows_its_reader(
    config: impl Fn(Side) -> QuicTransportConfig,
    start: u32,
    max: u32,
    grows: bool,
) {
    use std::sync::atomic::{AtomicU64, Ordering};

    const TEST_ALPN: &[u8] = b"flextunnel-test/stream-window";
    let (start, max) = (u64::from(start), u64::from(max));
    // What the reader takes at a stretch before it stops to see how far ahead
    // the sender gets: several times what a window needs to reach its maximum.
    let stretch = 4 * max;
    // Long enough for a sender with credit to use all of it.
    const SETTLE: Duration = Duration::from_millis(500);

    let server = loopback_base_with(MemoryLookup::new(), config(Side::Server))
        .secret_key(SecretKey::from_bytes(&[71; 32]))
        .alpns(vec![TEST_ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let server_addr = EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);
    let client = loopback_base_with(MemoryLookup::new(), config(Side::Client))
        .secret_key(SecretKey::from_bytes(&[72; 32]))
        .bind()
        .await
        .unwrap();

    // The far side writes to the stream opened to it for as long as the
    // stream takes it, counting what it has taken.
    let sent = Arc::new(AtomicU64::new(0));
    let sender = tokio::spawn({
        let sent = Arc::clone(&sent);
        async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, _recv) = conn.accept_bi().await.unwrap();
            let chunk = vec![5u8; 64 * 1024];
            while let Ok(n) = send.write(&chunk).await {
                sent.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    });

    let all = async {
        let conn = client.connect(server_addr, TEST_ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"go").await.unwrap();

        // Unread, the stream takes its starting window and stops there.
        while sent.load(Ordering::Relaxed) < start {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(SETTLE).await;
        assert_eq!(sent.load(Ordering::Relaxed), start);

        // Read at full speed and then stopped, it is never more than the
        // maximum ahead, and where the window is to grow, more than it
        // started with: a sender still getting up to speed gets several
        // stretches to be held back by the window.
        let mut read = 0u64;
        let mut chunks: [bytes::Bytes; 32] = std::array::from_fn(|_| bytes::Bytes::new());
        let mut ahead = 0;
        for _ in 0..if grows { 8 } else { 1 } {
            let until = read + stretch;
            while read < until {
                let n = recv.read_many_chunks(&mut chunks).await.unwrap().unwrap();
                read += chunks[..n].iter().map(|c| c.len() as u64).sum::<u64>();
            }
            tokio::time::sleep(SETTLE).await;
            ahead = sent.load(Ordering::Relaxed) - read;
            assert!(ahead <= max, "{ahead} bytes ahead of the reader");
            if ahead > start {
                break;
            }
        }
        if grows {
            assert!(ahead > start, "the window never grew: {ahead} bytes ahead");
        }
        recv.stop(0u32.into()).unwrap();
    };
    tokio::time::timeout(Duration::from_secs(120), all)
        .await
        .expect("timed out");
    sender.await.unwrap();
}

/// A server whose clients expire, on a loopback endpoint: its address, and
/// the store its clients' dates are set in while it runs.
async fn spawn_expiring_server(
    tag: &str,
) -> (
    EndpointAddr,
    Arc<crate::auth::testing::MemoryClients>,
    Arc<ProxyServer>,
) {
    let (server_ep, server_addr) = server_endpoint(SecretKey::generate()).await;
    let store = Arc::new(crate::auth::testing::MemoryClients::default());
    let (routed_set, routed_cidrs) = loopback_cidr_set();
    let server = spawn_server_handle(
        server_ep,
        ProxyServerParams {
            authorized_clients: AuthorizedClients::Expiring(store.clone()),
            routed_set,
            routed_cidrs,
            ..base_params(server_addr.id, temp_blocklist(tag))
        },
    );
    (server_addr, store, server)
}

/// A handshake from a fresh client endpoint, proving `key`.
async fn handshake_from_new_endpoint(
    server_addr: &EndpointAddr,
    key: &ClientKey,
) -> (Endpoint, Connection, SendStream, RecvStream, HelloResponse) {
    let endpoint = loopback_endpoint(SecretKey::generate(), false).await;
    let (conn, send, recv, resp) =
        handshake_with_key(&endpoint, server_addr.clone(), key, 1, false).await;
    (endpoint, conn, send, recv, resp)
}

/// A server whose clients expire serves a client until its date, tells an
/// expired client that it expired, and tells a key it never had nothing more
/// than any server tells a stranger. A renewal lets the expired one back in
/// with nothing restarted.
#[tokio::test]
async fn an_expiring_server_admits_a_client_until_its_date() {
    use crate::auth::testing::{in_ms, ms_ago};
    let echo_port = spawn_echo().await;
    let (server_addr, store, _server) = spawn_expiring_server("expiring-admits").await;
    let (current, expired, stranger) = (
        ClientKey::generate().unwrap(),
        ClientKey::generate().unwrap(),
        ClientKey::generate().unwrap(),
    );
    store.set(&current, in_ms(3_600_000));
    store.set(&expired, ms_ago(1_000));

    let (_ep, conn, _send, _recv, resp) = handshake_from_new_endpoint(&server_addr, &current).await;
    assert!(resp.accepted, "refused: {:?}", resp.reject_reason);
    assert_echo_roundtrip(&conn, echo_port).await;

    let (_ep, _conn, _send, _recv, resp) =
        handshake_from_new_endpoint(&server_addr, &expired).await;
    assert!(!resp.accepted, "an expired client must be refused");
    assert_eq!(
        resp.reject_reason.as_deref(),
        Some("client authorization expired")
    );

    let (_ep, _conn, _send, _recv, resp) =
        handshake_from_new_endpoint(&server_addr, &stranger).await;
    assert!(!resp.accepted, "an unknown key must be refused");
    assert_eq!(
        resp.reject_reason.as_deref(),
        Some("public-key authentication failed")
    );

    store.set(&expired, in_ms(3_600_000));
    let (_ep, conn, _send, _recv, resp) = handshake_from_new_endpoint(&server_addr, &expired).await;
    assert!(resp.accepted, "refused: {:?}", resp.reject_reason);
    assert_echo_roundtrip(&conn, echo_port).await;
}

/// That a key's authorization expired is said to its holder alone: a peer
/// that presents an expired client's public key without proving it is told
/// what any stranger is.
#[tokio::test]
async fn only_the_holder_of_an_expired_key_is_told_it_expired() {
    let (server_addr, store, _server) = spawn_expiring_server("expiring-unproven").await;
    let expired = ClientKey::generate().unwrap();
    store.set(&expired, crate::auth::testing::ms_ago(1_000));

    let endpoint = loopback_endpoint(SecretKey::generate(), false).await;
    let conn = with_timeout(endpoint.connect(server_addr, ALPN))
        .await
        .unwrap();
    let (send, recv) = open_auth_stream(&conn).await;
    // The expired client's public key, under another key's proof.
    let other = ClientKey::generate().unwrap();
    let signature = crate::auth::sign_client_proof(&other, &conn).unwrap();
    let hello = Hello::new(expired.public_str(), signature, 1);
    let (_send, _recv, resp) = send_hello(send, recv, &hello).await;
    assert!(!resp.accepted);
    assert_eq!(
        resp.reject_reason.as_deref(),
        Some("public-key authentication failed")
    );
}

/// Looking the client up is part of the handshake and under its deadline: a
/// store that does not answer ends the handshake there, and with it the
/// handler and the place it holds among the server's connections, rather
/// than when the store answers at last.
#[tokio::test]
async fn a_client_lookup_that_does_not_answer_ends_the_handshake() {
    let (server_addr, store, _server) = spawn_expiring_server("expiring-slow-lookup").await;
    let key = ClientKey::generate().unwrap();
    store.set(&key, crate::auth::testing::in_ms(3_600_000));
    // Well past the handshake's 10 seconds, which are waited out for real:
    // an endpoint's own tasks keep a paused clock from running ahead. (The
    // lookup itself is on a thread the runtime waits for at the test's end.)
    store.set_delay(Duration::from_secs(16));

    let endpoint = loopback_endpoint(SecretKey::generate(), false).await;
    let conn = with_timeout(endpoint.connect(server_addr, ALPN))
        .await
        .unwrap();
    let started = Instant::now();
    let (mut send, _recv) = open_auth_stream(&conn).await;
    let signature = crate::auth::sign_client_proof(&key, &conn).unwrap();
    let hello = Hello::new(key.public_str(), signature, 1);
    signaling::write_message(&mut send, &signaling::encode_hello(&hello).unwrap())
        .await
        .unwrap();
    send.flush().await.unwrap();

    let closed = tokio::time::timeout(Duration::from_secs(14), conn.closed())
        .await
        .expect("the server must give the handshake up at its deadline");
    let iroh::endpoint::ConnectionError::ApplicationClosed(close) = &closed else {
        panic!("the server must close the connection itself: {closed}");
    };
    assert_eq!(close.error_code, 1u32.into());
    assert_eq!(&close.reason[..], b"handshake timed out");
    assert!(
        started.elapsed() >= Duration::from_secs(9),
        "closed before the deadline: {:?}",
        started.elapsed()
    );
}

/// A client that is connected when its authorization expires is
/// disconnected then, with the close code for it, and refused when it comes
/// back.
#[tokio::test]
async fn a_connected_client_is_disconnected_when_its_authorization_expires() {
    let echo_port = spawn_echo().await;
    let (server_addr, store, server) = spawn_expiring_server("expiring-live").await;
    let key = ClientKey::generate().unwrap();
    store.set(&key, crate::auth::testing::in_ms(1_500));

    let connected = Instant::now();
    let (_ep, conn, _send, _recv, resp) = handshake_from_new_endpoint(&server_addr, &key).await;
    assert!(resp.accepted, "refused: {:?}", resp.reject_reason);
    assert_echo_roundtrip(&conn, echo_port).await;

    let closed = with_timeout(conn.closed()).await;
    let iroh::endpoint::ConnectionError::ApplicationClosed(close) = &closed else {
        panic!("the server must close the connection itself: {closed}");
    };
    assert_eq!(close.error_code, 3u32.into());
    assert_eq!(&close.reason[..], b"authorization expired");
    assert!(
        connected.elapsed() >= Duration::from_millis(1_200),
        "closed before the date: {:?}",
        connected.elapsed()
    );
    wait_until("the server to see the connection gone", || {
        server.connected_client_keys().is_empty()
    })
    .await;

    let (_ep, _conn, _send, _recv, resp) = handshake_from_new_endpoint(&server_addr, &key).await;
    assert_eq!(
        resp.reject_reason.as_deref(),
        Some("client authorization expired")
    );
}

/// A renewal made while a client is connected keeps it connected past the
/// date it was admitted until.
#[tokio::test]
async fn a_renewal_keeps_a_connected_client_connected() {
    let echo_port = spawn_echo().await;
    let (server_addr, store, server) = spawn_expiring_server("expiring-renewed").await;
    let key = ClientKey::generate().unwrap();
    store.set(&key, crate::auth::testing::in_ms(1_000));

    let (_ep, conn, _send, _recv, resp) = handshake_from_new_endpoint(&server_addr, &key).await;
    assert!(resp.accepted, "refused: {:?}", resp.reject_reason);
    store.set(&key, crate::auth::testing::in_ms(3_600_000));

    // Well past the first date.
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert!(
        conn.close_reason().is_none(),
        "the renewed client was disconnected: {:?}",
        conn.close_reason()
    );
    assert_eq!(server.connected_client_keys().len(), 1);
    assert_echo_roundtrip(&conn, echo_port).await;
}

/// A connection is over when its heartbeat is: the server closes it, so that
/// a tunnel stream opened earlier does not go on relaying with nothing left
/// to end it at the client's date.
#[tokio::test]
async fn a_connection_that_loses_its_heartbeat_is_closed() {
    let echo_port = spawn_echo().await;
    let (server_addr, store, server) = spawn_expiring_server("expiring-no-heartbeat").await;
    let key = ClientKey::generate().unwrap();
    store.set(&key, crate::auth::testing::in_ms(1_500));

    let (_ep, conn, mut control, _control_recv, resp) =
        handshake_from_new_endpoint(&server_addr, &key).await;
    assert!(resp.accepted, "refused: {:?}", resp.reject_reason);
    let (mut send, mut recv) = echo_stream(&conn, echo_port).await;

    // The client ends its control stream and keeps the tunnel stream.
    control.finish().unwrap();

    let closed = with_timeout(conn.closed()).await;
    let iroh::endpoint::ConnectionError::ApplicationClosed(close) = &closed else {
        panic!("the server must close the connection itself: {closed}");
    };
    assert_eq!(close.error_code, 5u32.into());
    assert_eq!(&close.reason[..], b"heartbeat lost");
    wait_until("the server to see the connection gone", || {
        server.connected_client_keys().is_empty()
    })
    .await;

    // Nothing more comes through the tunnel stream, at the date or after.
    tokio::time::sleep(Duration::from_millis(2_000)).await;
    let _ = send.write_all(b"ping").await;
    let mut buf = [0u8; 4];
    assert!(with_timeout(recv.read_exact(&mut buf)).await.is_err());
}
