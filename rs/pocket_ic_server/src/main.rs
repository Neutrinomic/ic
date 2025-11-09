#![allow(clippy::disallowed_types)]
use aide::{
    axum::{
        ApiRouter, IntoApiResponse,
        routing::{delete, get, post},
    },
    openapi::{Info, OpenApi},
};
use async_trait::async_trait;
use axum::{
    Extension, Json,
    body::Body as AxumBody,
    extract::{DefaultBodyLimit, Path, State},
    http,
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
};
use axum_server::Handle;
use clap::Parser;
use http_body_util::BodyExt;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use ic_canister_sandbox_backend_lib::{
    RUN_AS_CANISTER_SANDBOX_FLAG, RUN_AS_COMPILER_SANDBOX_FLAG, RUN_AS_SANDBOX_LAUNCHER_FLAG,
    canister_sandbox_main, compiler_sandbox::compiler_sandbox_main,
    launcher::sandbox_launcher_main,
};
use ic_crypto_iccsa::{public_key_bytes_from_der, types::SignatureBytes, verify};
use ic_crypto_sha2::Sha256;
use ic_crypto_utils_threshold_sig_der::parse_threshold_sig_key_from_der;
use libc::{RLIMIT_NOFILE, getrlimit, rlimit, setrlimit};
use pocket_ic::common::rest::{BinaryBlob, BlobCompression, BlobId, RawVerifyCanisterSigArg};
use pocket_ic_server::BlobStore;
use pocket_ic_server::state_api::routes::{handler_prune_graph, handler_read_graph};
use pocket_ic_server::state_api::{
    routes::{
        AppState, RouterExt, http_gateway_routes, instances_routes, set_global_app_state, status,
    },
    state::{ApiState, PocketIcApiStateBuilder},
};
use std::cmp::max;
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::File;
use std::io::Write;
use std::io::{self, Error};
use std::path::PathBuf;
use std::pin::Pin;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Runtime;
use tokio::sync::{Notify, RwLock, mpsc::channel};
use tower::ServiceExt;
use tower_http::trace::TraceLayer;
use tracing::{debug, error, info};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::filter::EnvFilter;

const TTL_SEC: u64 = 60;
// axum logs rejections from built-in extractors with the `axum::rejection`
// target, at `TRACE` level. `axum::rejection=trace` enables showing those events
const DEFAULT_LOG_LEVELS: &str = "pocket_ic_server=info,tower_http=info,axum::rejection=trace";
const LOG_DIR_PATH_ENV_NAME: &str = "POCKET_IC_LOG_DIR";
const LOG_DIR_LEVELS_ENV_NAME: &str = "POCKET_IC_LOG_DIR_LEVELS";

enum ServerRunner {
    Tcp { listener: std::net::TcpListener },
    Stdio { notify: Arc<Notify> },
}

#[derive(Clone)]
enum ServerShutdownHandle {
    Network(axum_server::Handle),
    Stdio(Arc<Notify>),
}

impl ServerShutdownHandle {
    fn shutdown(&self) {
        match self {
            ServerShutdownHandle::Network(handle) => handle.shutdown(),
            ServerShutdownHandle::Stdio(notify) => notify.notify_waiters(),
        }
    }
}

#[derive(Parser)]
#[clap(name = "pocket-ic-server")]
#[clap(version = "10.0.0")]
struct Args {
    /// The IP address to which the PocketIC server should bind (defaults to 127.0.0.1)
    #[clap(long, short)]
    ip_addr: Option<String>,
    /// Log levels for PocketIC server logs (defaults to `pocket_ic_server=info,tower_http=info,axum::rejection=trace`).
    #[clap(long, short)]
    log_levels: Option<String>,
    /// The port at which the PocketIC server should listen
    #[clap(long, short, default_value_t = 0)]
    port: u16,
    /// The file to which the PocketIC server port should be written
    #[clap(long)]
    port_file: Option<PathBuf>,
    /// The time-to-live of the PocketIC server in seconds
    #[clap(long, default_value_t = TTL_SEC)]
    ttl: u64,
    /// Serve the PocketIC API over stdin/stdout instead of binding a TCP port.
    #[clap(long)]
    stdio: bool,
}

/// Get the path of the current running binary.
fn current_binary_path() -> Option<PathBuf> {
    std::env::args().next().map(PathBuf::from)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
unsafe extern "C" {
    fn install_backtrace_handler();
}

fn increase_nofile_limit(mut new_limit: u64) -> io::Result<()> {
    unsafe {
        let mut limit = rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };

        // Get current limits
        if getrlimit(RLIMIT_NOFILE, &mut limit) != 0 {
            return Err(Error::last_os_error());
        }

        // Set new limit
        if new_limit > limit.rlim_max {
            debug!(
                "Setting the maximum number of open files to match the hard limit: {}",
                limit.rlim_max
            );
            new_limit = limit.rlim_max;
        }
        limit.rlim_cur = new_limit;

        if setrlimit(RLIMIT_NOFILE, &limit) != 0 {
            return Err(Error::last_os_error());
        }
    }

    Ok(())
}

fn main() {
    let current_binary_path = current_binary_path().unwrap();
    let current_binary_name = current_binary_path.file_name().unwrap().to_str().unwrap();
    let allowed_binary_names = ["pocket-ic", "pocket-ic-server", "pocket-ic-server-head-nns"];
    if !allowed_binary_names.contains(&current_binary_name) {
        // The fact that `pocket-ic-server-head-nns` is allowed is an internal implementation
        // detail that we do not advertize in the public-facing error message.
        panic!(
            "The PocketIc server binary name must be \"pocket-ic\" or \"pocket-ic-server\" (without quotes)."
        )
    }

    // Set RUST_MIN_STACK if not yet set:
    // the value of 8192000 is set according to `ic-os/components/ic/ic-replica.service`.
    unsafe { std::env::set_var("RUST_MIN_STACK", "8192000") };

    // Set the maximum number of open files:
    // the limit of 16777216 is set according to `ic-os/components/ic/ic-replica.service`.
    if let Err(e) = increase_nofile_limit(16777216) {
        error!(
            "Failed to increase the maximum number of open files: {:?}",
            e
        );
    }

    // Check if `pocket-ic-server` is running in the canister sandbox mode where it waits
    // for commands from the parent process. This check has to be performed
    // before the arguments are parsed because the parent process does not pass
    // all the normally required arguments of `pocket-ic-server`.
    if std::env::args().any(|arg| arg == RUN_AS_CANISTER_SANDBOX_FLAG) {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        unsafe {
            install_backtrace_handler();
        }
        canister_sandbox_main();
    } else if std::env::args().any(|arg| arg == RUN_AS_SANDBOX_LAUNCHER_FLAG) {
        sandbox_launcher_main();
    } else if std::env::args().any(|arg| arg == RUN_AS_COMPILER_SANDBOX_FLAG) {
        compiler_sandbox_main();
    } else {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(16)
            // we use the tokio rt to dispatch blocking operations in the background
            .max_blocking_threads(16)
            .build()
            .expect("Failed to create tokio runtime!");
        let runtime_arc = Arc::new(rt);
        runtime_arc.block_on(async { start(runtime_arc.clone()).await });
    }
}

async fn start(runtime: Arc<Runtime>) {
    let args = Args::parse();

    if args.stdio {
        if args.ip_addr.is_some() || args.port != 0 || args.port_file.is_some() {
            eprintln!("--stdio cannot be combined with --ip-addr, --port, or --port-file");
            process::exit(1);
        }
    }

    let port_file = if let (false, Some(port_file_path)) = (args.stdio, &args.port_file) {
        match create_file(port_file_path) {
            Ok(f) => Some(f),
            Err(_) => {
                // A PocketIC server is already running => terminate.
                return;
            }
        }
    } else {
        None
    };

    let _guard = setup_tracing(args.log_levels);

    let (server_runner, real_port) = if args.stdio {
        (
            ServerRunner::Stdio {
                notify: Arc::new(Notify::new()),
            },
            None,
        )
    } else {
        let ip_addr = args.ip_addr.unwrap_or_else(|| "127.0.0.1".to_string());
        let addr = format!("{}:{}", ip_addr, args.port);
        let listener = std::net::TcpListener::bind(addr.clone())
            .unwrap_or_else(|_| panic!("Failed to bind PocketIC server to address {addr}"));
        let real_port = listener.local_addr().unwrap().port();
        (ServerRunner::Tcp { listener }, Some(real_port))
    };

    // The shared, mutable state of the PocketIC process.
    let mut api_builder = PocketIcApiStateBuilder::default();
    if let Some(port) = real_port {
        api_builder = api_builder.with_port(port);
    }
    let api_state = api_builder.build();
    // A time-to-live mechanism: Requests bump this value, and the server
    // gracefully shuts down when the value wasn't bumped for a while.
    let min_alive_until = Arc::new(AtomicU64::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64,
    ));
    let app_state = AppState {
        api_state,
        pending_requests: Arc::new(AtomicU64::new(0)),
        min_alive_until,
        runtime,
        blob_store: Arc::new(InMemoryBlobStore::new()),
    };
    set_global_app_state(app_state.clone());

    let router = ApiRouter::<()>::new()
        //
        // Serve OpenAPI documentation.
        .route("/api.json", get(serve_api))
        //
        // Get server health.
        .directory_route("/status", get(status))
        //
        // Set a blob store entry.
        .directory_route("/blobstore", post(set_blob_store_entry))
        //
        // Get a blob store entry.
        .directory_route("/blobstore/{id}", get(get_blob_store_entry))
        //
        // Verify signature.
        .directory_route("/verify_signature", post(verify_signature))
        //
        // Read state: Poll a result based on a received Started{} reply.
        .route("/read_graph/{state_label}/{op_id}", get(handler_read_graph))
        //
        // Prune state: Prune a result after successful polling based on a received Started{} reply.
        .route(
            "/prune_graph/{state_label}/{op_id}",
            delete(handler_prune_graph),
        )
        //
        // All instance routes.
        .nest("/instances", instances_routes::<()>())
        // All HTTP gateway routes.
        .nest("/http_gateway", http_gateway_routes::<()>())
        .fallback(|| async { (StatusCode::NOT_FOUND, "") })
        .layer(DefaultBodyLimit::disable())
        .route_layer(middleware::from_fn_with_state(
            app_state.clone(),
            bump_last_request_timestamp,
        ));

    let mut api = OpenApi {
        info: Info {
            description: Some("PocketIC server API".to_string()),
            ..Info::default()
        },
        ..OpenApi::default()
    };

    let router = router
        // Generate documentation
        .finish_api(&mut api)
        // Expose documentation
        .layer(Extension(api))
        // For examples on how to customize the logging spans:
        // https://github.com/tokio-rs/axum/blob/main/examples/tracing-aka-logging/src/main.rs#L45
        .layer(TraceLayer::new_for_http());

    let make_service = router.clone().into_make_service();
    let router_service = make_service.clone();
    let stdio_router = router.clone();

    let handle = Handle::new();
    let shutdown_handle = match &server_runner {
        ServerRunner::Tcp { .. } => ServerShutdownHandle::Network(handle.clone()),
        ServerRunner::Stdio { notify } => ServerShutdownHandle::Stdio(notify.clone()),
    };
    let listening_handle = match &server_runner {
        ServerRunner::Tcp { .. } => Some(handle.clone()),
        ServerRunner::Stdio { .. } => None,
    };
    let axum_handle = handle.clone();
    let port_file_path = args.port_file.clone();
    let app_state_clone = app_state.clone();
    // This is a safeguard against orphaning this child process.
    let ttl_shutdown = shutdown_handle.clone();
    tokio::spawn(async move {
        loop {
            let pending_requests = app_state.pending_requests.load(Ordering::SeqCst);
            let min_alive_until =
                UNIX_EPOCH + Duration::from_nanos(app_state.min_alive_until.load(Ordering::SeqCst));
            let elapsed = SystemTime::now()
                .duration_since(min_alive_until)
                .unwrap_or_default();
            if pending_requests == 0 && elapsed > Duration::from_secs(args.ttl) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        terminate(app_state, ttl_shutdown, port_file_path).await;
    });
    // Register a signal handler.
    let (tx, mut rx) = channel(1);
    let signal_shutdown = shutdown_handle.clone();
    let port_file_path = args.port_file.clone();
    tokio::spawn(async move {
        if let Some(()) = rx.recv().await {
            terminate(app_state_clone, signal_shutdown, port_file_path).await;
        }
    });
    ctrlc::set_handler(move || {
        tx.blocking_send(())
            .expect("Could not send signal on channel.")
    })
    .expect("Error setting Ctrl-C handler");

    let main_task = match server_runner {
        ServerRunner::Tcp { listener } => {
            let service = router_service.clone();
            let axum_handle = axum_handle.clone();
            tokio::spawn(async move {
                axum_server::from_tcp(listener)
                    .handle(axum_handle)
                    .serve(service)
                    .await
                    .unwrap();
            })
        }
        ServerRunner::Stdio { notify } => {
            let router = stdio_router.clone();
            tokio::spawn(async move { serve_stdio(router, notify).await.unwrap() })
        }
    };

    // Wait until the PocketIC server starts listening.
    if let Some(handle) = listening_handle {
        while handle.listening().await.is_none() {}
    }

    if let (Some(mut port_file), Some(port)) = (port_file, real_port) {
        let _ = port_file.write_all(format!("{port}\n").as_bytes());
        let _ = port_file.flush();
    }

    match real_port {
        Some(port) => info!("The PocketIC server is listening on port {}", port),
        None => info!("The PocketIC server is serving requests over stdio"),
    }

    main_task.await.unwrap();
}

async fn terminate(
    app_state: AppState,
    shutdown_handle: ServerShutdownHandle,
    port_file_path: Option<PathBuf>,
) {
    debug!("The PocketIC server will terminate");

    app_state.api_state.stop_all_http_gateways().await;
    ApiState::delete_all_instances(app_state.api_state).await;

    if let Some(port_file_path) = port_file_path {
        // Clean up port file.
        let _ = std::fs::remove_file(port_file_path);
    }

    shutdown_handle.shutdown();
}

async fn serve_stdio(router: axum::Router<()>, notify: Arc<Notify>) -> Result<(), hyper::Error> {
    let service = service_fn(move |req: http::Request<Incoming>| {
        let router = router.clone();
        async move {
            let (parts, body) = req.into_parts();
            let axum_body = AxumBody::from_stream(body.into_data_stream());
            let req = http::Request::from_parts(parts, axum_body);
            let response = router
                .clone()
                .oneshot(req)
                .await
                .map_err(|err| match err {})?;
            Ok::<_, Infallible>(response)
        }
    });

    let connection = http1::Builder::new().serve_connection(TokioIo::new(StdioIo::new()), service);
    tokio::pin!(connection);

    tokio::select! {
        res = &mut connection => res,
        _ = notify.notified() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    }
}

struct StdioIo {
    stdin: tokio::io::Stdin,
    stdout: tokio::io::Stdout,
}

impl StdioIo {
    fn new() -> Self {
        Self {
            stdin: tokio::io::stdin(),
            stdout: tokio::io::stdout(),
        }
    }
}

impl AsyncRead for StdioIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_read(cx, buf)
    }
}

impl AsyncWrite for StdioIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdout).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_shutdown(cx)
    }
}

async fn serve_api(Extension(api): Extension<OpenApi>) -> impl IntoApiResponse {
    Json(api)
}

// Registers a global subscriber that collects tracing events and spans.
fn setup_tracing(log_levels: Option<String>) -> Option<WorkerGuard> {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    use tracing_subscriber::prelude::*;

    let mut layers = Vec::new();

    let default_log_filter = || {
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            log_levels
                .clone()
                .unwrap_or(DEFAULT_LOG_LEVELS.to_string())
                .into()
        })
    };

    layers.push(
        tracing_subscriber::fmt::layer()
            .with_filter(default_log_filter())
            .boxed(),
    );

    let guard = match std::env::var(LOG_DIR_PATH_ENV_NAME).map(std::path::PathBuf::from) {
        Ok(p) => {
            std::fs::create_dir_all(&p).expect("Could not create directory");
            let dt = OffsetDateTime::from(std::time::SystemTime::now());
            let logfile_suffix = dt.format(&Rfc3339).unwrap().replace(':', "_");
            let appender = tracing_appender::rolling::never(
                &p,
                format!("pocket_ic_server_{logfile_suffix}.log"),
            );
            let (non_blocking_appender, guard) = tracing_appender::non_blocking(appender);

            let log_dir_filter: EnvFilter =
                tracing_subscriber::EnvFilter::try_from_env(LOG_DIR_LEVELS_ENV_NAME)
                    .unwrap_or_else(|_| default_log_filter());
            layers.push(
                tracing_subscriber::fmt::layer()
                    .with_writer(non_blocking_appender)
                    // disable color escape codes in files
                    .with_ansi(false)
                    .with_filter(log_dir_filter)
                    .boxed(),
            );
            Some(guard)
        }
        _ => None,
    };

    tracing_subscriber::registry().with(layers).init();

    guard
}

// Create a file at a given path ensuring atomically that the file was created freshly and giving an error otherwise.
fn create_file<P: AsRef<std::path::Path>>(file_path: P) -> std::io::Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&file_path)
}

struct PendingGuard {
    pending_requests: Arc<AtomicU64>,
    min_alive_until: Arc<AtomicU64>,
}

impl PendingGuard {
    fn new(pending_requests: Arc<AtomicU64>, min_alive_until: Arc<AtomicU64>) -> Self {
        pending_requests.fetch_add(1, Ordering::SeqCst);
        Self {
            pending_requests,
            min_alive_until,
        }
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        // TTL should not decrease: If now is later
        // than the current TTL (from previous requests), reset it.
        // Otherwise, a previous request set a larger TTL and we don't
        // touch it.
        let alive_until = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        self.min_alive_until
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |min_alive_until| {
                Some(max(min_alive_until, alive_until))
            })
            .unwrap();
        // Only mark the pending request as completed (by subtracting the counter)
        // *after* updating TTL!
        self.pending_requests.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn bump_last_request_timestamp(
    State(AppState {
        pending_requests,
        min_alive_until,
        ..
    }): State<AppState>,
    request: http::Request<axum::body::Body>,
    next: Next,
) -> impl IntoApiResponse {
    let _guard = PendingGuard::new(pending_requests.clone(), min_alive_until.clone());
    next.run(request).await
}

async fn get_blob_store_entry(
    State(AppState { blob_store, .. }): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoApiResponse {
    let hash = hex::decode(id);
    if hash.is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let blob = blob_store.fetch(BlobId(hash.unwrap())).await;
    match blob {
        Some(BinaryBlob {
            compression: BlobCompression::Gzip,
            ..
        }) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_ENCODING, "gzip")],
            blob.unwrap().data,
        )
            .into_response(),
        Some(BinaryBlob {
            compression: BlobCompression::NoCompression,
            ..
        }) => (StatusCode::OK, blob.unwrap().data).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn set_blob_store_entry(
    headers: HeaderMap,
    State(AppState { blob_store, .. }): State<AppState>,
    body: axum::body::Bytes,
) -> (StatusCode, String) {
    let content_encoding = headers.get(axum::http::header::CONTENT_ENCODING);

    let blob = {
        match content_encoding {
            Some(content_encoding) => {
                let encoding_type = content_encoding.to_str();
                match encoding_type {
                    Ok("gzip") => BinaryBlob {
                        data: body.to_vec(),
                        compression: BlobCompression::Gzip,
                    },
                    _ => {
                        return (
                            StatusCode::BAD_REQUEST,
                            "Bad encoding: Only 'gzip' content encoding is supported".to_owned(),
                        );
                    }
                }
            }
            None => BinaryBlob {
                data: body.to_vec(),
                compression: BlobCompression::NoCompression,
            },
        }
    };
    let blob_id = hex::encode(blob_store.store(blob).await.0);
    (StatusCode::OK, blob_id)
}

pub async fn verify_signature(
    axum::extract::Json(RawVerifyCanisterSigArg {
        msg,
        sig,
        pubkey,
        root_pubkey,
    }): axum::extract::Json<RawVerifyCanisterSigArg>,
) -> (StatusCode, Json<Result<(), String>>) {
    match public_key_bytes_from_der(&pubkey) {
        Ok(pubkey) => match parse_threshold_sig_key_from_der(&root_pubkey) {
            Ok(root_pubkey) => match verify(&msg, SignatureBytes(sig), pubkey, &root_pubkey) {
                Ok(()) => (StatusCode::OK, Json(Ok(()))),
                Err(err) => (
                    StatusCode::NOT_ACCEPTABLE,
                    Json(Err(format!(
                        "Canister signature verification failed: {err:?}"
                    ))),
                ),
            },
            Err(err) => (
                StatusCode::BAD_REQUEST,
                Json(Err(format!(
                    "Failed to parse DER encoded root public key: {err:?}"
                ))),
            ),
        },
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(Err(format!(
                "Failed to parse DER encoded public key: {err:?}"
            ))),
        ),
    }
}

// -------------------------------------------------------------------------------------
struct InMemoryBlobStore {
    map: RwLock<HashMap<BlobId, BinaryBlob>>,
}

impl InMemoryBlobStore {
    pub fn new() -> Self {
        InMemoryBlobStore {
            map: RwLock::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl BlobStore for InMemoryBlobStore {
    async fn store(&self, blob: BinaryBlob) -> BlobId {
        let mut hasher = Sha256::new();
        hasher.write(&blob.data);
        let key = BlobId(hasher.finish().to_vec());
        let mut m = self.map.write().await;
        m.insert(key.clone(), blob);
        key
    }

    async fn fetch(&self, blob_id: BlobId) -> Option<BinaryBlob> {
        let m = self.map.read().await;
        m.get(&blob_id).cloned()
    }
}
