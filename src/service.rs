use crate::{
    app::{App, Command},
    config::Config,
    federation::WireError,
    rules, store,
};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path as RoutePath, Request, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    serve::Listener,
};
use ftlnav_ops::{
    local_admin::{self as api, Frame},
    local_admin_v2 as v2,
    telemetry::{
        DEFAULT_MAX_STORAGE_BYTES, FederationTelemetryAck, FederationTelemetryBatch,
        MAX_FED_BATCH_BUCKETS, TELEMETRY_FEDERATION_VERSION, TELEMETRY_SCHEMA_VERSION,
        TelemetryEvent, TelemetrySeriesQuery, TelemetryStore,
    },
};
use ftlnav_spec::{
    BEGIN_PATH, CONFIRM_PATH, ErrorCode, MAX_BODY_BYTES, PAIR_PATH, PairBegin, PairConfirm,
    Problem, RULE_SET_PATH, SUBSCRIPTION_PATH, SYNC_PATH, SyncRequest, TELEMETRY_PATH, VERSION,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    io,
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    signal::unix::{SignalKind, signal},
    sync::{Mutex, OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{self, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use uuid::Uuid;

const ADMIN_NAME: &str = "admin.sock";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const LOCAL_INPUT_TIMEOUT: Duration = Duration::from_secs(3);
const LOCAL_OUTPUT_TIMEOUT: Duration = Duration::from_secs(5);
const RULE_WRITE_TIMEOUT: Duration = Duration::from_secs(180);
const REVEAL_RATE_WINDOW_SECS: i64 = 60;
const REVEAL_RATE_MAX_REQUESTS: usize = 20;

struct Shared {
    root: PathBuf,
    app: Mutex<App>,
    coordinator: Mutex<v2::OperationCoordinator>,
    commit_lock: Mutex<()>,
    rules_write: Mutex<()>,
    reveal_rate: Mutex<std::collections::VecDeque<i64>>,
    public_requests: Semaphore,
    telemetry: Mutex<TelemetryStore>,
    geoip: Arc<crate::geoip::GeoIpResolver>,
    peer_geo_presence: Mutex<std::collections::BTreeMap<String, Value>>,
}

fn telemetry_max_storage_bytes() -> u64 {
    std::env::var("FTLNAV_TELEMETRY_MAX_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_STORAGE_BYTES)
}

fn open_telemetry_store(root: &Path) -> Result<TelemetryStore> {
    TelemetryStore::open(root, telemetry_max_storage_bytes())
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum LocalResponse {
    Error { error: String },
    Success { result: Value },
}

pub async fn call(root: &Path, command: Command) -> Result<Value> {
    store::check_directory(root)?;
    let operation_timeout = match command {
        Command::RulesRefresh | Command::RulesImport { .. } | Command::RuleTask { .. } => {
            RULE_WRITE_TIMEOUT + LOCAL_OUTPUT_TIMEOUT
        }
        _ => Duration::from_secs(30),
    };
    let mut stream = timeout(
        LOCAL_INPUT_TIMEOUT,
        UnixStream::connect(root.join(ADMIN_NAME)),
    )
    .await
    .context("Hub admin socket connect timed out")?
    .context("Hub service is unavailable")?;
    timeout(LOCAL_INPUT_TIMEOUT, send(&mut stream, &command)).await??;
    match timeout(operation_timeout, receive(&mut stream))
        .await
        .context("Hub operation timed out")??
    {
        LocalResponse::Success { result } => Ok(result),
        LocalResponse::Error { error } => bail!(error),
    }
}

pub async fn run(root: &Path) -> Result<()> {
    let _instance_lock = store::service_lock(root)?;
    let config: Config = store::load_private(root, "instance.json")?;
    config.verify_identity().await?;
    let tcp = TcpListener::bind(config.bind)
        .await
        .context("bind Hub HTTPS listener")?;
    let tls = TlsListener::new(tcp, TlsAcceptor::from(config.tls()?));
    let app = App::open(root, config)?;
    let local_path = root.join(ADMIN_NAME);
    let unix = local_listener(&local_path)?;
    let _socket_cleanup = SocketCleanup(local_path);
    let telemetry_store = open_telemetry_store(root)?;
    let geoip = crate::geoip::GeoIpResolver::open(root);
    let shared = Arc::new(Shared {
        root: root.to_owned(),
        app: Mutex::new(app),
        coordinator: Mutex::new(v2::OperationCoordinator::open(root)),
        commit_lock: Mutex::new(()),
        rules_write: Mutex::new(()),
        reveal_rate: Mutex::new(std::collections::VecDeque::new()),
        public_requests: Semaphore::new(64),
        telemetry: Mutex::new(telemetry_store),
        geoip,
        peer_geo_presence: Mutex::new(std::collections::BTreeMap::new()),
    });
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let retention_shared = shared.clone();
    let retention_task = tokio::spawn(async move {
        let mut tick = time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    let now_ts = crate::federation::now();
                    let mut store = retention_shared.telemetry.lock().await;
                    let _ = store.enforce_retention_and_budget(now_ts);
                }
            }
        }
    });
    let mut terminate = signal(SignalKind::terminate())?;
    let interrupt = tokio::signal::ctrl_c();
    let public = axum::serve(tls, routes(shared.clone())).with_graceful_shutdown(async move {
        tokio::select! { _ = interrupt => {}, _ = terminate.recv() => {} }
    });
    let res = tokio::select! {
        result = public => result.context("Hub HTTPS listener exited"),
        result = local_loop(unix, shared) => result.context("Hub local listener exited"),
    };
    let _ = stop_tx.send(true);
    let _ = retention_task.await;
    res
}

fn routes(shared: Arc<Shared>) -> Router {
    Router::new()
        .route(BEGIN_PATH, post(begin))
        .route(CONFIRM_PATH, post(confirm))
        .route(PAIR_PATH, get(pair))
        .route(SYNC_PATH, post(sync))
        .route(TELEMETRY_PATH, post(telemetry_ingest))
        .route(SUBSCRIPTION_PATH, get(subscription))
        .route(RULE_SET_PATH, get(rule))
        .route(
            ftlnav_spec::native_pairing::PAIR_BEGIN_PATH,
            post(native_pair_begin),
        )
        .route(
            ftlnav_spec::native_pairing::PAIR_FINISH_PATH,
            post(native_pair_finish),
        )
        .route(
            ftlnav_spec::native_pairing::SESSION_PATH,
            post(native_session),
        )
        .route(
            ftlnav_spec::native_pairing::CONFIG_PATH,
            post(native_config),
        )
        .route(
            ftlnav_spec::native_pairing::REPORT_PATH,
            post(native_report),
        )
        .route(
            ftlnav_spec::native_pairing::SERVICE_PROBES_PATH,
            post(native_service_probes),
        )
        .route(
            ftlnav_spec::native_pairing::PILOT_PREFS_PATH,
            post(native_pilot_prefs),
        )
        .route(
            ftlnav_spec::native_pairing::FLEET_SNAPSHOT_PATH,
            post(native_fleet_snapshot),
        )
        .route(
            ftlnav_spec::native_pairing::FLEET_EXPLAIN_PATH,
            post(native_fleet_explain),
        )
        .route(
            ftlnav_spec::native_pairing::FLEET_OPERATE_PLAN_PATH,
            post(native_fleet_operate_plan),
        )
        .route(
            ftlnav_spec::native_pairing::FLEET_OPERATE_COMMIT_PATH,
            post(native_fleet_operate_commit),
        )
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            shared.clone(),
            public_limits,
        ))
        .with_state(shared)
}

async fn public_limits(
    State(shared): State<Arc<Shared>>,
    request: Request,
    next: Next,
) -> Response {
    let mut response = if let Ok(_permit) = shared.public_requests.try_acquire() {
        timeout(HTTP_TIMEOUT, next.run(request))
            .await
            .unwrap_or_else(|_| {
                fault(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Unavailable).into_response()
            })
    } else {
        fault(StatusCode::TOO_MANY_REQUESTS, ErrorCode::RateLimited).into_response()
    };
    let headers = response.headers_mut();
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn begin(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<PairBegin>, JsonRejection>,
) -> ApiResult {
    let reply = shared.app.lock().await.begin(json_input(body)?)?;
    Ok(Json(reply).into_response())
}

async fn confirm(
    State(shared): State<Arc<Shared>>,
    path: Result<RoutePath<Uuid>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<PairConfirm>, JsonRejection>,
) -> ApiResult {
    let id = parameter(path)?;
    let secret = bearer(&headers)?;
    let reply = shared
        .app
        .lock()
        .await
        .confirm(id, secret, json_input(body)?)?;
    Ok(Json(reply).into_response())
}

async fn pair(
    State(shared): State<Arc<Shared>>,
    path: Result<RoutePath<Uuid>, PathRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let id = parameter(path)?;
    let reply = shared.app.lock().await.pair_status(id, bearer(&headers)?)?;
    Ok(Json(reply).into_response())
}

async fn sync(
    State(shared): State<Arc<Shared>>,
    path: Result<RoutePath<Uuid>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<SyncRequest>, JsonRejection>,
) -> ApiResult {
    let id = parameter(path)?;
    let secret = bearer(&headers)?;
    let reply = shared
        .app
        .lock()
        .await
        .sync(id, secret, json_input(body)?)?;
    Ok(Json(reply).into_response())
}

async fn telemetry_ingest(
    State(shared): State<Arc<Shared>>,
    path: Result<RoutePath<Uuid>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<FederationTelemetryBatch>, JsonRejection>,
) -> ApiResult {
    let id = parameter(path)?;
    let secret = bearer(&headers)?;
    let batch = json_input(body)?;
    if batch.version != TELEMETRY_FEDERATION_VERSION
        || batch.pair_id != id.to_string()
        || batch.buckets.len() > MAX_FED_BATCH_BUCKETS
    {
        return Err(fault(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest));
    }
    let scope = shared
        .app
        .lock()
        .await
        .authorize_telemetry(id, secret, &batch.outpost_instance_id, &batch.grant_id)
        .map_err(anyhow::Error::from)?;

    let mut accepted_candidates = Vec::with_capacity(batch.buckets.len());
    let mut rejected = 0usize;
    let outpost_str = scope.outpost_id.to_string();
    for bucket in &batch.buckets {
        if bucket.outpost_instance_id != outpost_str {
            return Err(fault(StatusCode::FORBIDDEN, ErrorCode::ScopeDenied));
        }
        if !scope.allowed_endpoints.contains(&bucket.endpoint_id)
            || !scope.allowed_authz.contains(&bucket.authorization_id)
        {
            rejected += 1;
            continue;
        }
        accepted_candidates.push(bucket.clone());
    }

    let now_ts = crate::federation::now();
    if accepted_candidates.is_empty() && rejected > 0 {
        let mut store = shared.telemetry.lock().await;
        let _ = store.record_event(TelemetryEvent {
            id: format!("fed-scope-deny-{id}-{}", batch.seq),
            ts: now_ts,
            severity: "warning".into(),
            category: "security".into(),
            source: "hub.federation".into(),
            title: "Rejected out-of-scope federation telemetry batch".into(),
            detail: Some(format!("pair_id={id} rejected_buckets={rejected}")),
            endpoint_id: None,
            pair_id: Some(id.to_string()),
        });
        return Err(fault(StatusCode::FORBIDDEN, ErrorCode::ScopeDenied));
    }

    let mut geo_updates: Vec<(String, Value)> = Vec::new();
    let (accepted_buckets, duplicate_buckets) = {
        let mut store = shared.telemetry.lock().await;
        let res = if accepted_candidates.is_empty() {
            (0, 0)
        } else {
            store
                .ingest_remote_buckets(&accepted_candidates, now_ts)
                .map_err(|_| fault(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Unavailable))?
        };
        for ev in &batch.events {
            if ev.category == "geo_presence" {
                if let Some(detail) = &ev.detail
                    && let Ok(parsed) = serde_json::from_str::<Value>(detail)
                {
                    geo_updates.push((outpost_str.clone(), parsed));
                }
                continue;
            }
            let mut sanitized = ev.clone();
            sanitized.pair_id = Some(id.to_string());
            let _ = store.record_event(sanitized);
        }
        res
    };
    if !geo_updates.is_empty() {
        let mut pg = shared.peer_geo_presence.lock().await;
        for (oid, val) in geo_updates {
            pg.insert(oid, val);
        }
    }

    Ok(Json(FederationTelemetryAck {
        version: TELEMETRY_FEDERATION_VERSION,
        accepted_buckets,
        duplicate_buckets,
        rejected_buckets: rejected,
        last_seq: batch.seq,
    })
    .into_response())
}

async fn native_pair_begin(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::BeginFrame>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let mut app = shared.app.lock().await;
    let (hub_id, origin) = {
        let (id, o) = app.hub_identity();
        (id, o.to_owned())
    };
    match app
        .pilot_pairing
        .handle_begin(hub_id, &origin, frame, crate::federation::now())
    {
        Ok(challenge) => Json(challenge).into_response(),
        Err((status, err)) => (status, Json(err)).into_response(),
    }
}

async fn native_pair_finish(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::FinishFrame>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let mut app = shared.app.lock().await;
    let (hub_id, origin) = {
        let (id, o) = app.hub_identity();
        (id, o.to_owned())
    };
    match app
        .pilot_pairing
        .handle_finish(hub_id, &origin, frame, crate::federation::now())
    {
        Ok(paired) => Json(paired).into_response(),
        Err((status, err)) => (status, Json(err)).into_response(),
    }
}

async fn native_session(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::SessionRequestFrame>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let mut app = shared.app.lock().await;
    let now = crate::federation::now();
    let (hub_id, origin) = {
        let (id, o) = app.hub_identity();
        (id, o.to_owned())
    };
    // Look up subscription deadline before mutating pilot_pairing.
    let sub_id_opt = app
        .pilot_pairing
        .list_summary(hub_id, &origin, now)
        .get("devices")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter().find(|d| {
                d.get("device_id").and_then(Value::as_str)
                    == Some(frame.device.device_id.to_string().as_str())
            })
        })
        .and_then(|d| d.get("subscription_id").and_then(Value::as_str))
        .and_then(|s| Uuid::parse_str(s).ok());
    let deadline = sub_id_opt.and_then(|sid| app.subscription_active_deadline(sid, now));
    match app
        .pilot_pairing
        .handle_session(hub_id, &origin, frame, now, |_| deadline)
    {
        Ok(session) => Json(session).into_response(),
        Err((status, err)) => (status, Json(err)).into_response(),
    }
}

async fn native_config(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::ReadConfigFrame>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let mut app = shared.app.lock().await;
    let now = crate::federation::now();
    let (hub_id, origin) = {
        let (id, o) = app.hub_identity();
        (id, o.to_owned())
    };
    // Pre-render the subscription config if device exists so we avoid simultaneous &mut / & borrows.
    let dev_meta = app
        .pilot_pairing
        .list_summary(hub_id, &origin, now)
        .get("devices")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter().find(|d| {
                d.get("device_id").and_then(Value::as_str)
                    == Some(frame.device.device_id.to_string().as_str())
            })
        })
        .and_then(|d| d.get("subscription_id").and_then(Value::as_str))
        .and_then(|s| Uuid::parse_str(s).ok());
    let pre_rendered = dev_meta.and_then(|sub_id| {
        app.pilot_pairing
            .rule_token_for_device(frame.device.device_id)
            .map(|tok| app.render_subscription_for_pilot(sub_id, tok, now))
    });
    match app
        .pilot_pairing
        .handle_config(hub_id, &origin, frame, now, |_, _| {
            pre_rendered.unwrap_or_else(|| Err(anyhow::anyhow!("subscription unavailable")))
        }) {
        Ok(cfg) => Json(cfg).into_response(),
        Err((status, err)) => (status, Json(err)).into_response(),
    }
}

async fn native_report(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::ReportFrame>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let mut app = shared.app.lock().await;
    let (hub_id, origin) = {
        let (id, o) = app.hub_identity();
        (id, o.to_owned())
    };
    match app
        .pilot_pairing
        .handle_report(hub_id, &origin, frame, crate::federation::now())
    {
        Ok(ack) => Json(ack).into_response(),
        Err((status, err)) => (status, Json(err)).into_response(),
    }
}

async fn native_service_probes(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::ServiceProbesSyncRequest>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let mut app = shared.app.lock().await;
    let (hub_id, _) = app.hub_identity();
    match app
        .pilot_pairing
        .handle_service_probes_sync(hub_id, frame, crate::federation::now())
    {
        Ok(ack) => Json(ack).into_response(),
        Err((status, err)) => (status, Json(err)).into_response(),
    }
}

async fn native_fleet_snapshot(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::FleetObserveSnapshotRequest>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let now_ts = crate::federation::now();
    let (dev, status_val, diag_val, endpoints_val, users_val, devices_val, subs_val, outpost_meta, attribution) = {
        let mut app = shared.app.lock().await;
        let (hub_id, _) = app.hub_identity();
        let dev = match app
            .pilot_pairing
            .authorize_fleet_observe_snapshot(hub_id, &frame, now_ts)
        {
            Ok(d) => d,
            Err((status, err)) => return (status, Json(err)).into_response(),
        };
        let status_val = app
            .v2_read_sync(v2::Method::Status, &serde_json::json!({}))
            .unwrap_or_else(|_| serde_json::json!({}));
        let diag_val = app
            .v2_read_sync(v2::Method::DiagnosticsSummary, &serde_json::json!({}))
            .unwrap_or_else(|_| serde_json::json!({}));
        let endpoints_val = app
            .v2_read_sync(v2::Method::EndpointsList, &serde_json::json!({"limit": 200}))
            .unwrap_or_else(|_| serde_json::json!({"items": []}));
        let can_operate = dev.is_fleet_operate_active(now_ts);
        let (users_val, devices_val, subs_val) = if can_operate {
            let u = app
                .v2_read_sync(v2::Method::UsersList, &serde_json::json!({"limit": 100}))
                .unwrap_or_else(|_| serde_json::json!({"items": []}));
            let d = app
                .v2_read_sync(v2::Method::DevicesList, &serde_json::json!({"limit": 200}))
                .unwrap_or_else(|_| serde_json::json!({"items": []}));
            let s = app
                .v2_read_sync(v2::Method::SubscriptionsList, &serde_json::json!({"limit": 200}))
                .unwrap_or_else(|_| serde_json::json!({"items": []}));
            (u, d, s)
        } else {
            (
                serde_json::json!({"items": []}),
                serde_json::json!({"items": []}),
                serde_json::json!({"items": []}),
            )
        };
        let (attribution, _known_devices, outpost_meta) = app.telemetry_topology_context();
        (
            dev,
            status_val,
            diag_val,
            endpoints_val,
            users_val,
            devices_val,
            subs_val,
            outpost_meta,
            attribution,
        )
    };

    let raw_snap = shared
        .telemetry
        .lock()
        .await
        .snapshot(now_ts, None)
        .unwrap_or_else(|_| serde_json::json!({}));
    let peer_geo_snapshot = shared.peer_geo_presence.lock().await.clone();

    let pair_to_outpost: std::collections::BTreeMap<String, String> = outpost_meta
        .iter()
        .map(|(out_id, (pair_id, _, _, _))| (pair_id.clone(), out_id.clone()))
        .collect();
    let mut outpost_stats: std::collections::BTreeMap<String, (f64, f64, u64, u64)> =
        std::collections::BTreeMap::new();
    let mut total_up_bps = 0.0f64;
    let mut total_down_bps = 0.0f64;
    let mut total_up_24h = 0u64;
    let mut total_down_24h = 0u64;

    if let Some(items) = raw_snap.get("by_authorization").and_then(|v| v.as_array()) {
        for item in items {
            let authz_id = item
                .get("authorization_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let u_bps = item.get("upload_bps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let d_bps = item.get("download_bps").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let u_24 = item.get("upload_bytes_24h").and_then(|v| v.as_u64()).unwrap_or(0);
            let d_24 = item.get("download_bytes_24h").and_then(|v| v.as_u64()).unwrap_or(0);
            total_up_bps += u_bps;
            total_down_bps += d_bps;
            total_up_24h = total_up_24h.saturating_add(u_24);
            total_down_24h = total_down_24h.saturating_add(d_24);
            if let Some(attr) = attribution.get(authz_id)
                && let Some(out_id) = pair_to_outpost.get(&attr.pair_id)
            {
                let e = outpost_stats.entry(out_id.clone()).or_insert((0.0, 0.0, 0, 0));
                e.0 += u_bps;
                e.1 += d_bps;
                e.2 = e.2.saturating_add(u_24);
                e.3 = e.3.saturating_add(d_24);
            }
        }
    }

    let endpoints_arr = endpoints_val
        .get("items")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut outposts = Vec::with_capacity(outpost_meta.len());
    for (out_id, (pair_id, friendly_name, status_str, adv)) in &outpost_meta {
        let pushed_geo = peer_geo_snapshot
            .get(out_id)
            .and_then(|v| v.get("outpost_geo"))
            .filter(|v| !v.is_null())
            .cloned();
        let resolved_geo = if pushed_geo.is_some() {
            pushed_geo
        } else if let Some((host, port)) = adv {
            shared
                .geoip
                .resolve_host_info(host, *port)
                .await
                .and_then(|g| serde_json::to_value(g).ok())
        } else {
            None
        };
        let (u_bps, d_bps, u_24, d_24) = outpost_stats
            .get(out_id)
            .copied()
            .unwrap_or((0.0, 0.0, 0, 0));
        let ep_count = endpoints_arr
            .iter()
            .filter(|e| e.get("pair_id").and_then(|v| v.as_str()) == Some(pair_id.as_str()))
            .count();
        let healthy_ep_count = endpoints_arr
            .iter()
            .filter(|e| {
                e.get("pair_id").and_then(|v| v.as_str()) == Some(pair_id.as_str())
                    && e.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false)
                    && e.get("health").and_then(|v| v.as_str()) == Some("healthy")
            })
            .count();
        outposts.push(serde_json::json!({
            "outpost_id": out_id,
            "pair_id": pair_id,
            "name": friendly_name,
            "status": status_str,
            "advertise_host": adv.as_ref().map(|(h, _)| h.as_str()),
            "endpoint_count": ep_count,
            "healthy_endpoint_count": healthy_ep_count,
            "upload_bps": u_bps,
            "download_bps": d_bps,
            "upload_bytes_24h": u_24,
            "download_bytes_24h": d_24,
            "geo": resolved_geo,
        }));
    }

    let mut alerts: Vec<serde_json::Value> = Vec::new();
    if status_val.get("health").and_then(|v| v.as_str()) != Some("ready") {
        alerts.push(serde_json::json!({
            "severity": "warning",
            "code": "hub_degraded",
            "message": "Hub instance health is degraded (check rules or vault status).",
        }));
    }
    let pending_rev = diag_val
        .get("pending_revocations")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if pending_rev > 0 {
        alerts.push(serde_json::json!({
            "severity": "warning",
            "code": "pending_revocations",
            "message": format!("{pending_rev} federation revocation(s) awaiting Outpost convergence."),
        }));
    }

    let can_operate = dev.is_fleet_operate_active(now_ts);
    Json(serde_json::json!({
        "version": ftlnav_spec::native_pairing::NATIVE_PAIRING_VERSION,
        "type": "fleet_observe_snapshot",
        "scope": "hub_federated_proxy_only",
        "read_only": !can_operate,
        "excludes_client_direct": true,
        "direct_traffic_observable": false,
        "window": frame.window,
        "observed_at": ftlnav_ops::local_admin::utc(now_ts),
        "authorized_device_id": dev.device_id,
        "fleet_observe_expires_at": dev.fleet_observe_expires_at.and_then(ftlnav_ops::local_admin::utc),
        "fleet_operate_authorized": can_operate,
        "fleet_operate_expires_at": dev.fleet_operate_expires_at.and_then(ftlnav_ops::local_admin::utc),
        "allowed_operate_actions": if can_operate { ftlnav_spec::native_pairing::FLEET_OPERATE_ALLOWED_ACTIONS } else { &[] },
        "hub": status_val,
        "diagnostics": {
            "active_grants": diag_val.get("active_grants").cloned().unwrap_or(serde_json::json!(0)),
            "pending_revocations": pending_rev,
            "rules_status": diag_val.get("rules_status").cloned().unwrap_or(serde_json::json!("unknown")),
            "vault_status": diag_val.get("vault_status").cloned().unwrap_or(serde_json::json!("unknown")),
        },
        "telemetry": {
            "upload_bps": total_up_bps,
            "download_bps": total_down_bps,
            "upload_bytes_24h": total_up_24h,
            "download_bytes_24h": total_down_24h,
        },
        "outposts": outposts,
        "endpoints": endpoints_arr,
        "users": users_val.get("items").cloned().unwrap_or_else(|| serde_json::json!([])),
        "devices": devices_val.get("items").cloned().unwrap_or_else(|| serde_json::json!([])),
        "subscriptions": subs_val.get("items").cloned().unwrap_or_else(|| serde_json::json!([])),
        "alerts": alerts,
    }))
    .into_response()
}

async fn native_pilot_prefs(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::PilotPrefsSyncRequest>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let mut app = shared.app.lock().await;
    let (hub_id, _) = app.hub_identity();
    match app
        .pilot_pairing
        .handle_pilot_prefs_sync(hub_id, frame, crate::federation::now())
    {
        Ok(ack) => Json(ack).into_response(),
        Err((status, err)) => (status, Json(err)).into_response(),
    }
}

async fn native_fleet_operate_plan(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::FleetOperatePlanRequest>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let now_ts = crate::federation::now();
    let parsed_action: v2::Action = match serde_json::from_value(serde_json::json!(frame.action)) {
        Ok(a) => a,
        Err(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::Forbidden,
                )),
            )
                .into_response();
        }
    };
    let (dev, rev, impact) = {
        let mut app = shared.app.lock().await;
        let (hub_id, _) = app.hub_identity();
        let dev = match app
            .pilot_pairing
            .authorize_fleet_operate_plan(hub_id, &frame, now_ts)
        {
            Ok(d) => d,
            Err((status, err)) => return (status, Json(err)).into_response(),
        };
        let rev = app.state_revision();
        let impact = match app.v2_plan(parsed_action, frame.resource_id.as_deref(), &frame.payload) {
            Ok(imp) => imp,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"code": e.code.as_str(), "message": e.message})),
                )
                    .into_response();
            }
        };
        (dev, rev, impact)
    };
    let actor_id = format!("pilot-l2-{}", dev.device_id);
    let plan_params = v2::PlanParams {
        actor_id,
        session_id: dev.device_id.to_string(),
        action: parsed_action,
        resource_id: frame.resource_id.clone(),
        if_revision: Some(rev.clone()),
        if_digest: None,
        idempotency_key: format!("pilot-plan-{}", &frame.nonce[..24]),
        payload: frame.payload.clone(),
    };
    let mut coord = shared.coordinator.lock().await;
    match coord.create_plan(&plan_params, &rev, None, impact, v2::now_unix()) {
        Ok(plan) => Json(serde_json::json!({
            "version": ftlnav_spec::native_pairing::NATIVE_PAIRING_VERSION,
            "type": "fleet_operate_plan",
            "plan": plan,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"code": e.code.as_str(), "message": e.message})),
        )
            .into_response(),
    }
}

async fn native_fleet_operate_commit(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::FleetOperateCommitRequest>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let now_ts = crate::federation::now();
    // Strict lock order matching Local Admin v2: commit_lock -> app -> coordinator.
    let _commit_guard = shared.commit_lock.lock().await;
    let mut app = shared.app.lock().await;
    let (hub_id, _) = app.hub_identity();
    let dev = match app
        .pilot_pairing
        .authorize_fleet_operate_commit(hub_id, &frame, now_ts)
    {
        Ok(d) => d,
        Err((status, err)) => return (status, Json(err)).into_response(),
    };
    let current_rev = app.state_revision();
    let commit_params = v2::CommitParams {
        actor_id: format!("pilot-l2-{}", dev.device_id),
        session_id: dev.device_id.to_string(),
        plan_id: frame.plan_id.clone(),
        idempotency_key: format!("pilot-commit-{}", &frame.nonce[..24]),
        expected_revision: Some(current_rev.clone()),
        expected_digest: None,
        confirm: frame.confirm_high_risk,
    };
    let ticket = {
        let mut coord = shared.coordinator.lock().await;
        match coord.prepare_commit(&commit_params, &current_rev, None, v2::now_unix()) {
            Ok(v2::CommitReady::Replay(record)) => {
                return Json(serde_json::json!({
                    "version": ftlnav_spec::native_pairing::NATIVE_PAIRING_VERSION,
                    "type": "fleet_operate_commit",
                    "operation": record,
                }))
                .into_response();
            }
            Ok(v2::CommitReady::Execute(t)) => t,
            Err(e) => {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({"code": e.code.as_str(), "message": e.message})),
                )
                    .into_response();
            }
        }
    };
    if !ftlnav_spec::native_pairing::FLEET_OPERATE_ALLOWED_ACTIONS.contains(&ticket.action.as_str()) {
        return (
            StatusCode::FORBIDDEN,
            Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                ftlnav_spec::native_pairing::NativePairingErrorCode::Forbidden,
            )),
        )
            .into_response();
    }
    let exec = app.v2_execute_sync(ticket.action, ticket.resource_id.as_deref(), &ticket.payload);
    let rev_after = app.state_revision();
    let outcome = match exec {
        Ok((summary, delivery, _binding)) => v2::CommitOutcome {
            state: v2::OperationState::Succeeded,
            revision_after: rev_after,
            summary: Some(summary),
            error: None,
            delivery,
        },
        Err(err) => v2::CommitOutcome {
            state: v2::OperationState::Failed,
            revision_after: rev_after,
            summary: None,
            error: Some(err),
            delivery: None,
        },
    };
    let mut coord = shared.coordinator.lock().await;
    match coord.record_outcome(&ticket, outcome, v2::now_unix()) {
        Ok(record) => Json(serde_json::json!({
            "version": ftlnav_spec::native_pairing::NATIVE_PAIRING_VERSION,
            "type": "fleet_operate_commit",
            "operation": record,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"code": e.code.as_str(), "message": e.message})),
        )
            .into_response(),
    }
}

async fn native_fleet_explain(
    State(shared): State<Arc<Shared>>,
    body: Result<Json<ftlnav_spec::native_pairing::FleetRoutingExplainRequest>, JsonRejection>,
) -> Response {
    let frame = match body {
        Ok(Json(v)) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                    ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                )),
            )
                .into_response();
        }
    };
    let now_ts = crate::federation::now();
    let (default_policy, overrides, explicit_policy) = {
        let mut app = shared.app.lock().await;
        let (hub_id, _) = app.hub_identity();
        if let Err((status, err)) = app
            .pilot_pairing
            .authorize_fleet_routing_explain(hub_id, &frame, now_ts)
        {
            return (status, Json(err)).into_response();
        }
        let explicit_policy = match frame
            .policy
            .as_deref()
            .map(|raw| raw.parse::<crate::policy::PolicyName>())
            .transpose()
        {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                        ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                    )),
                )
                    .into_response();
            }
        };
        let (default_policy, overrides) = match app.routing(frame.subscription_id) {
            Ok(r) => r,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                        ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
                    )),
                )
                    .into_response();
            }
        };
        (default_policy, overrides, explicit_policy)
    };

    match rules::query::explain_with_simulation(
        &shared.root,
        frame.target.trim(),
        explicit_policy.unwrap_or(default_policy),
        &overrides,
        None,
    )
    .await
    {
        Ok(trace) => Json(serde_json::json!({
            "version": ftlnav_spec::native_pairing::NATIVE_PAIRING_VERSION,
            "type": "fleet_routing_explain",
            "read_only": true,
            "target": frame.target.trim(),
            "observed_at": ftlnav_ops::local_admin::utc(now_ts),
            "trace": trace,
        }))
        .into_response(),
        Err(_) => (
            StatusCode::BAD_REQUEST,
            Json(ftlnav_spec::native_pairing::ErrorFrame::new(
                ftlnav_spec::native_pairing::NativePairingErrorCode::InvalidRequest,
            )),
        )
            .into_response(),
    }
}

async fn subscription(
    State(shared): State<Arc<Shared>>,
    path: Result<RoutePath<String>, PathRejection>,
) -> ApiResult {
    let secret = parameter(path)?;
    let (yaml, routing_mode, preset) = shared.app.lock().await.profile_with_meta(&secret)?;
    let mut response = ([(header::CONTENT_TYPE, "application/yaml")], yaml).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::HeaderName::from_static("profile-update-interval"),
        HeaderValue::from_static("1"),
    );
    headers.insert(
        header::HeaderName::from_static("x-ftlnav-routing-mode"),
        HeaderValue::from_static(routing_mode.as_str()),
    );
    headers.insert(
        header::HeaderName::from_static("x-ftlnav-naming-preset"),
        HeaderValue::from_static(preset.as_str()),
    );
    Ok(response)
}

async fn rule(
    State(shared): State<Arc<Shared>>,
    path: Result<RoutePath<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let (secret, name) = parameter(path)?;
    let set = shared.app.lock().await.rule_authorized(&secret, &name)?;
    // Do not hold the state mutex while reading rule data. Recheck scope after the asynchronous read.
    let bytes = rules::read(&shared.root, set).await?;
    shared.app.lock().await.rule_authorized(&secret, &name)?;
    // No shared object store: the on-disk content was revalidated, and the
    // subscription and its provider membership were checked a second time.
    Ok(rule_response(&headers, bytes))
}

fn rule_response(headers: &HeaderMap, bytes: Vec<u8>) -> Response {
    use sha2::{Digest, Sha256};
    let tag = format!("\"{:x}\"", Sha256::digest(&bytes));
    let matches = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|v| v == "*" || v.strip_prefix("W/").unwrap_or(v) == tag);
    let mut response = if matches {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response()
    };
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&tag).expect("quoted hex"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache, must-revalidate"),
    );
    response
}

type ApiResult = Result<Response, ApiError>;

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    problem: Problem,
}

fn fault(status: StatusCode, code: ErrorCode) -> ApiError {
    ApiError {
        status,
        problem: Problem {
            version: VERSION,
            code,
        },
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        if let Some(error) = error.downcast_ref::<WireError>()
            && let Ok(status) = StatusCode::from_u16(error.status)
        {
            return Self {
                status,
                problem: error.problem(),
            };
        }
        fault(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::Unavailable)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.problem)).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

async fn not_found() -> ApiError {
    fault(StatusCode::NOT_FOUND, ErrorCode::NotFound)
}

async fn method_not_allowed() -> ApiError {
    fault(StatusCode::METHOD_NOT_ALLOWED, ErrorCode::InvalidRequest)
}

fn parameter<T>(input: Result<RoutePath<T>, PathRejection>) -> Result<T, ApiError> {
    input
        .map(|RoutePath(value)| value)
        .map_err(|_| fault(StatusCode::NOT_FOUND, ErrorCode::NotFound))
}

fn json_input<T>(input: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    input.map(|Json(value)| value).map_err(|error| {
        let status = if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        };
        fault(status, ErrorCode::InvalidRequest)
    })
}

fn bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    let invalid = || fault(StatusCode::UNAUTHORIZED, ErrorCode::Unauthorized);
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let raw = values
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or_else(invalid)?;
    let (kind, token) = raw.split_once(' ').ok_or_else(invalid)?;
    if values.next().is_some()
        || !kind.eq_ignore_ascii_case("bearer")
        || token.len() != 64
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid());
    }
    Ok(token)
}

async fn local_loop(listener: UnixListener, shared: Arc<Shared>) -> Result<()> {
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = requests.join_next(), if !requests.is_empty() => {},
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if requests.len() < 16 {
                    requests.spawn(local_request(stream, shared.clone()));
                }
            }
        }
    }
}

async fn local_request(mut stream: UnixStream, shared: Arc<Shared>) -> Result<()> {
    let frame = api::receive(&mut stream).await;
    match frame {
        Ok(Frame::V2(request)) => {
            let envelope = handle_v2(&shared, request).await;
            let bytes = match envelope.encode() {
                Ok(bytes) => bytes,
                Err(err) => {
                    let fallback = v2::ResponseEnvelope::err(
                        envelope.request_id,
                        envelope.instance_id,
                        envelope.revision,
                        envelope.observed_at,
                        err,
                    );
                    serde_json::to_vec(&fallback)?
                }
            };
            timeout(LOCAL_OUTPUT_TIMEOUT, async {
                stream.write_all(&bytes).await?;
                stream.shutdown().await?;
                Ok::<(), anyhow::Error>(())
            })
            .await?
        }
        other => {
            let outcome = match other {
                Ok(Frame::Read(request)) => snapshot(&shared, &request)
                    .await
                    .map_err(anyhow::Error::msg),
                Ok(Frame::Legacy(command)) => legacy_command(&shared, command).await,
                Ok(Frame::V2(_)) => unreachable!(),
                Err(code) => Err(anyhow::Error::msg(code)),
            };
            let response = match outcome {
                Ok(result) => LocalResponse::Success { result },
                Err(error) => LocalResponse::Error {
                    error: error.to_string(),
                },
            };
            timeout(LOCAL_OUTPUT_TIMEOUT, send(&mut stream, &response)).await?
        }
    }
}

async fn handle_v2(shared: &Shared, request: v2::Request) -> v2::ResponseEnvelope {
    let (instance_id, revision) = {
        let app = shared.app.lock().await;
        (app.instance_id_string(), app.state_revision())
    };
    let observed_at = v2::now_utc();
    if let Err(err) = request.check_instance(v2::Product::Hub, &instance_id) {
        return v2::ResponseEnvelope::err(
            request.request_id,
            instance_id,
            revision,
            observed_at,
            err,
        );
    }
    let result = dispatch_v2(shared, &request).await;
    let final_rev = shared.app.lock().await.state_revision();
    let final_obs = v2::now_utc();
    match result {
        Ok(value) => {
            v2::ResponseEnvelope::ok(request.request_id, instance_id, final_rev, final_obs, value)
        }
        Err(err) => {
            v2::ResponseEnvelope::err(request.request_id, instance_id, final_rev, final_obs, err)
        }
    }
}

async fn dispatch_v2(shared: &Shared, request: &v2::Request) -> Result<Value, v2::ErrorBody> {
    use crate::app::admin_v2::{
        RulesActivatePayload, RulesRollbackPayload, RulesStagePayload, domain_err, parse_params,
        parse_uuid,
    };
    use v2::{
        Action, CommitOutcome, CommitParams, CommitReady, DeliveryParams, ErrorBody, ErrorCode,
        IdParams, ListParams, Method, OperationState, PlanParams, RulesExplainParams,
        RulesSearchParams,
    };

    match request.method {
        Method::Snapshot => {
            let list: ListParams = parse_params(&request.params)?;
            let offset = list.validate()? as u32;
            let v1_req = api::Request {
                operation: api::Operation::LocalSnapshot,
                version: api::VERSION,
                product: "hub".into(),
                instance_id: request.instance_id.clone(),
                offset,
                limit: list.limit,
            };
            snapshot(shared, &v1_req)
                .await
                .map_err(|code| ErrorBody::new(ErrorCode::Unavailable, code))
        }
        Method::CertificatesStatus => {
            let cert_path = shared.app.lock().await.tls_cert_path();
            let leaf = api::certificate("https", &cert_path).await;
            let layout = ftlnav_ops::instance::Layout::resolve(
                ftlnav_ops::instance::Product::Hub,
                None,
                Some(shared.root.clone()),
            )
            .ok();
            let renewable = layout
                .as_ref()
                .and_then(|l| {
                    ftlnav_ops::certificate::Certificates::new(l)
                        .renewable()
                        .ok()
                })
                .unwrap_or(false);
            let timer_next = match layout
                .as_ref()
                .and_then(|l| ftlnav_ops::lifecycle::Services::new(l).ok())
            {
                Some(s) => s.renewal_status().await.ok().flatten(),
                None => None,
            };
            Ok(serde_json::json!({
                "certificates": [leaf],
                "managed_renewable": renewable,
                "next_scheduled_renewal": timer_next,
            }))
        }
        Method::LifecycleStatus => {
            let layout = ftlnav_ops::instance::Layout::resolve(
                ftlnav_ops::instance::Product::Hub,
                None,
                Some(shared.root.clone()),
            )
            .map_err(domain_err)?;
            let unit_status = match ftlnav_ops::lifecycle::Services::new(&layout) {
                Ok(services) => services.status().await.ok(),
                Err(_) => None,
            };
            Ok(serde_json::json!({
                "service": "running",
                "pid": std::process::id(),
                "systemd": unit_status,
            }))
        }
        Method::RulesCatalog => rules::inspect(&shared.root).await.map_err(domain_err),
        Method::RulesSearch => {
            let p: RulesSearchParams = parse_params(&request.params)?;
            let set = ftlnav_spec::RuleSet::parse(&p.set)
                .ok_or_else(|| ErrorBody::new(ErrorCode::ValidationFailed, "unknown rule set"))?;
            rules::query::search(&shared.root, set, p.query.as_deref(), p.offset, p.limit)
                .await
                .map_err(domain_err)
        }
        Method::RulesExplain => {
            let p: RulesExplainParams = parse_params(&request.params)?;
            if p.policy.is_some() && p.subscription_id.is_some() {
                return Err(ErrorBody::new(
                    ErrorCode::ValidationFailed,
                    "choose either a subscription_id or a policy",
                ));
            }
            let sub_id = p.subscription_id.as_deref().map(parse_uuid).transpose()?;
            let explicit_policy = p
                .policy
                .as_deref()
                .map(|raw| {
                    raw.parse::<crate::policy::PolicyName>()
                        .map_err(|e| ErrorBody::new(ErrorCode::ValidationFailed, e.to_string()))
                })
                .transpose()?;
            let (default_policy, mut overrides) = shared
                .app
                .lock()
                .await
                .routing(sub_id)
                .map_err(domain_err)?;
            for raw in &p.overrides {
                let parsed = crate::policy::Override::parse(raw)
                    .map_err(|e| ErrorBody::new(ErrorCode::ValidationFailed, e.to_string()))?;
                overrides.push(parsed);
            }
            rules::query::explain_with_simulation(
                &shared.root,
                &p.target,
                explicit_policy.unwrap_or(default_policy),
                &overrides,
                p.group_selection.as_ref(),
            )
            .await
            .map_err(domain_err)
        }
        Method::OperationsGet => {
            let p: IdParams = parse_params(&request.params)?;
            let coord = shared.coordinator.lock().await;
            let op = coord
                .get_operation(&p.id)
                .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "unknown operation"))?;
            serde_json::to_value(op)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode operation failed"))
        }
        Method::OperationsList => {
            let query: ListParams = parse_params(&request.params)?;
            let items = shared.coordinator.lock().await.list_operations();
            let (page, next_cursor, total) = query.page(items)?;
            Ok(serde_json::json!({"items": page, "total": total, "next_cursor": next_cursor}))
        }
        Method::OperationsPlan => {
            let p: PlanParams = parse_params(&request.params)?;
            let (rev, impact) = {
                let app = shared.app.lock().await;
                let rev = app.state_revision();
                let impact = app.v2_plan(p.action, p.resource_id.as_deref(), &p.payload)?;
                (rev, impact)
            };
            let mut coord = shared.coordinator.lock().await;
            let plan = coord.create_plan(&p, &rev, None, impact, v2::now_unix())?;
            serde_json::to_value(plan)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode plan failed"))
        }
        Method::OperationsCommit => {
            // Serialize concurrent v2 commits cleanly across both sync and async paths.
            let _commit_guard = shared.commit_lock.lock().await;
            let p: CommitParams = parse_params(&request.params)?;
            // Strict lock order: commit_lock -> app -> coordinator.
            // Keep `app` locked across revision validation, durable write-ahead
            // `running` intent persistence, and synchronous SQLite execution so no
            // concurrent CLI mutation or second commit can slip in between.
            let mut app = shared.app.lock().await;
            let current_rev = app.state_revision();
            let ticket = {
                let mut coord = shared.coordinator.lock().await;
                match coord.prepare_commit(&p, &current_rev, None, v2::now_unix())? {
                    CommitReady::Replay(record) => {
                        return serde_json::to_value(record).map_err(|_| {
                            ErrorBody::new(ErrorCode::Unavailable, "encode operation failed")
                        });
                    }
                    CommitReady::Execute(ticket) => ticket,
                }
            };
            let is_async = matches!(
                ticket.action,
                Action::RulesRefresh
                    | Action::RulesStage
                    | Action::RulesActivate
                    | Action::RulesRollback
                    | Action::CertificateRenew
                    | Action::CertificateSchedule
            );
            if !is_async {
                let exec = app.v2_execute_sync(
                    ticket.action,
                    ticket.resource_id.as_deref(),
                    &ticket.payload,
                );
                #[cfg(feature = "test-crash-barrier")]
                if let Ok(barrier_path) = std::env::var("FTLNAV_TEST_CRASH_BARRIER_FILE")
                    && !barrier_path.is_empty()
                {
                    let _ = std::fs::write(&barrier_path, ticket.operation_id.as_bytes());
                    tokio::time::sleep(Duration::from_secs(300)).await;
                }
                let rev_after = app.state_revision();
                let instance_id = app.instance_id_string();
                let (outcome, delivery_binding, audit_err) = match exec {
                    Ok((summary, delivery, binding)) => (
                        CommitOutcome {
                            state: OperationState::Succeeded,
                            revision_after: rev_after,
                            summary: Some(summary),
                            error: None,
                            delivery,
                        },
                        binding,
                        None,
                    ),
                    Err(err) => {
                        let code = err.code.as_str().to_owned();
                        (
                            CommitOutcome {
                                state: OperationState::Failed,
                                revision_after: rev_after,
                                summary: None,
                                error: Some(err),
                                delivery: None,
                            },
                            None,
                            Some(code),
                        )
                    }
                };
                if matches!(
                    ticket.action,
                    Action::SubscriptionDeliveryImport
                        | Action::SubscriptionDeliveryMode
                        | Action::SubscriptionRotateUrl
                        | Action::SubscriptionExport
                ) {
                    let url_gen = delivery_binding
                        .as_ref()
                        .map(|b| b.url_generation)
                        .unwrap_or(0);
                    let _ = crate::vault::append_audit(
                        &shared.root,
                        &crate::vault::DeliveryAuditEntry {
                            ts: v2::now_utc(),
                            actor_id: ticket.actor_id.clone(),
                            instance_id,
                            subscription_id: ticket
                                .resource_id
                                .clone()
                                .unwrap_or_else(|| "instance".into()),
                            url_generation: url_gen,
                            action: ticket.action.as_str().into(),
                            outcome: if audit_err.is_none() { "ok" } else { "denied" }.into(),
                            error_code: audit_err,
                        },
                    );
                }
                let mut coord = shared.coordinator.lock().await;
                let record = coord.record_outcome_with_binding(
                    &ticket,
                    outcome,
                    delivery_binding,
                    v2::now_unix(),
                )?;
                return serde_json::to_value(record).map_err(|_| {
                    ErrorBody::new(ErrorCode::Unavailable, "encode operation failed")
                });
            }
            let origin_host = app.origin_host();
            drop(app);
            // Async I/O runs while `_commit_guard` remains held and write-ahead
            // `running` intent is already durably on disk. Capture ALL errors
            // inside the block so `record_outcome` always records final state.
            let exec: Result<(Value, Option<crate::app::admin_v2::DeliveryItem>), ErrorBody> =
                async {
                    match ticket.action {
                        Action::RulesRefresh => {
                            let _writer = shared.rules_write.try_lock().map_err(|_| {
                                ErrorBody::new(
                                    ErrorCode::RateLimited,
                                    "another rule operation is running",
                                )
                            })?;
                            timeout(RULE_WRITE_TIMEOUT, rules::refresh(&shared.root))
                                .await
                                .map_err(|_| {
                                    ErrorBody::new(ErrorCode::Timeout, "rule refresh timed out")
                                })?
                                .map_err(domain_err)
                                .and_then(|v| {
                                    serde_json::to_value(v).map(|val| (val, None)).map_err(|_| {
                                        ErrorBody::new(
                                            ErrorCode::Unavailable,
                                            "encode rules failed",
                                        )
                                    })
                                })
                        }
                        Action::RulesStage => {
                            let sp: RulesStagePayload = parse_params(&ticket.payload)?;
                            let _writer = shared.rules_write.try_lock().map_err(|_| {
                                ErrorBody::new(
                                    ErrorCode::RateLimited,
                                    "another rule operation is running",
                                )
                            })?;
                            timeout(
                                RULE_WRITE_TIMEOUT,
                                rules::stage(
                                    &shared.root,
                                    Path::new(&sp.directory),
                                    Path::new(&sp.manifest),
                                ),
                            )
                            .await
                            .map_err(|_| {
                                ErrorBody::new(ErrorCode::Timeout, "rule staging timed out")
                            })?
                            .map(|val| (val, None))
                            .map_err(domain_err)
                        }
                        Action::RulesActivate => {
                            let ap: RulesActivatePayload = parse_params(&ticket.payload)?;
                            let _writer = shared.rules_write.try_lock().map_err(|_| {
                                ErrorBody::new(
                                    ErrorCode::RateLimited,
                                    "another rule operation is running",
                                )
                            })?;
                            timeout(RULE_WRITE_TIMEOUT, rules::activate(&shared.root, &ap.id))
                                .await
                                .map_err(|_| {
                                    ErrorBody::new(ErrorCode::Timeout, "rule activation timed out")
                                })?
                                .map(|val| (val, None))
                                .map_err(domain_err)
                        }
                        Action::RulesRollback => {
                            let rp: RulesRollbackPayload = parse_params(&ticket.payload)?;
                            let _writer = shared.rules_write.try_lock().map_err(|_| {
                                ErrorBody::new(
                                    ErrorCode::RateLimited,
                                    "another rule operation is running",
                                )
                            })?;
                            timeout(
                                RULE_WRITE_TIMEOUT,
                                rules::rollback(&shared.root, rp.expected_id),
                            )
                            .await
                            .map_err(|_| {
                                ErrorBody::new(ErrorCode::Timeout, "rule rollback timed out")
                            })?
                            .map(|val| (val, None))
                            .map_err(domain_err)
                        }
                        Action::CertificateRenew => {
                            let layout = ftlnav_ops::instance::Layout::resolve(
                                ftlnav_ops::instance::Product::Hub,
                                None,
                                Some(shared.root.clone()),
                            )
                            .map_err(domain_err)?;
                            let certs = ftlnav_ops::certificate::Certificates::new(&layout);
                            match certs.renew_for(true, origin_host.as_deref()).await {
                                Ok(Some(_)) => Ok((serde_json::json!({"renewed": true}), None)),
                                Ok(None) => Err(ErrorBody::new(
                                    ErrorCode::NotSupported,
                                    "certificate is externally managed and cannot be auto-renewed",
                                )),
                                Err(e) => Err(domain_err(e)),
                            }
                        }
                        Action::CertificateSchedule => {
                            let layout = ftlnav_ops::instance::Layout::resolve(
                                ftlnav_ops::instance::Product::Hub,
                                None,
                                Some(shared.root.clone()),
                            )
                            .map_err(domain_err)?;
                            let services = ftlnav_ops::lifecycle::Services::new(&layout)
                                .map_err(domain_err)?;
                            let timer = services.install_renewal().await.map_err(domain_err)?;
                            Ok((serde_json::json!({"timer": timer}), None))
                        }
                        _ => Err(ErrorBody::new(
                            ErrorCode::NotSupported,
                            "unexpected async action",
                        )),
                    }
                }
                .await;
            let rev_after = shared.app.lock().await.state_revision();
            let outcome = match exec {
                Ok((summary, delivery)) => CommitOutcome {
                    state: OperationState::Succeeded,
                    revision_after: rev_after,
                    summary: Some(summary),
                    error: None,
                    delivery,
                },
                Err(err) if err.code == ErrorCode::Timeout => CommitOutcome {
                    state: OperationState::OutcomeUnknown,
                    revision_after: rev_after,
                    summary: None,
                    error: Some(ErrorBody::new(
                        ErrorCode::OutcomeUnknown,
                        "operation timed out after start; inspect live state before retrying",
                    )),
                    delivery: None,
                },
                Err(err) => CommitOutcome {
                    state: OperationState::Failed,
                    revision_after: rev_after,
                    summary: None,
                    error: Some(err),
                    delivery: None,
                },
            };
            let mut coord = shared.coordinator.lock().await;
            let record = coord.record_outcome(&ticket, outcome, v2::now_unix())?;
            serde_json::to_value(record)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode operation failed"))
        }
        Method::OperationsDelivery => {
            let p: DeliveryParams = parse_params(&request.params)?;
            // Strict lock order: app -> coordinator (matches commit_lock -> app -> coordinator).
            let app = shared.app.lock().await;
            let instance_id = app.instance_id_string();
            let mut coord = shared.coordinator.lock().await;
            let mut bound_sub = String::new();
            let mut bound_gen = 0u64;
            let res = coord.consume_delivery_checked(&p, v2::now_unix(), |binding| {
                if let Some(b) = binding {
                    bound_sub = b.subscription_id.clone();
                    bound_gen = b.url_generation;
                    app.validate_delivery_binding(b)?;
                }
                Ok(())
            });
            if !bound_sub.is_empty() || p.operation_id.starts_with("dlv_") {
                let _ = crate::vault::append_audit(
                    &shared.root,
                    &crate::vault::DeliveryAuditEntry {
                        ts: v2::now_utc(),
                        actor_id: p.actor_id.clone(),
                        instance_id,
                        subscription_id: if bound_sub.is_empty() {
                            p.operation_id.clone()
                        } else {
                            bound_sub
                        },
                        url_generation: bound_gen,
                        action: "subscription.delivery.consume".into(),
                        outcome: if res.is_ok() { "ok" } else { "denied" }.into(),
                        error_code: res.as_ref().err().map(|e| e.code.as_str().into()),
                    },
                );
            }
            let delivered = res?;
            serde_json::to_value(delivered)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode delivery failed"))
        }
        Method::SubscriptionDeliveryReveal => {
            let p: v2::DeliveryRevealParams = parse_params(&request.params)?;
            if !v2::valid_id(&p.actor_id, 64) || !v2::valid_id(&p.session_id, 64) {
                return Err(ErrorBody::new(
                    ErrorCode::ValidationFailed,
                    "invalid actor_id or session_id",
                ));
            }
            let sub_id = parse_uuid(&p.subscription_id)?;
            if !p.confirm {
                return Err(ErrorBody::new(
                    ErrorCode::ValidationFailed,
                    "explicit operator reveal confirmation is required",
                ));
            }
            let now_ts = v2::now_unix();
            {
                let mut rate = shared.reveal_rate.lock().await;
                while rate
                    .front()
                    .is_some_and(|ts| now_ts.saturating_sub(*ts) >= REVEAL_RATE_WINDOW_SECS)
                {
                    rate.pop_front();
                }
                if rate.len() >= REVEAL_RATE_MAX_REQUESTS {
                    let instance_id = shared.app.lock().await.instance_id_string();
                    let _ = crate::vault::append_audit(
                        &shared.root,
                        &crate::vault::DeliveryAuditEntry {
                            ts: v2::now_utc(),
                            actor_id: p.actor_id.clone(),
                            instance_id,
                            subscription_id: sub_id.to_string(),
                            url_generation: 0,
                            action: "subscription.delivery.reveal".into(),
                            outcome: "denied".into(),
                            error_code: Some(ErrorCode::RateLimited.as_str().into()),
                        },
                    );
                    return Err(ErrorBody::new(
                        ErrorCode::RateLimited,
                        "too many delivery reveal requests; wait before trying again",
                    ));
                }
                rate.push_back(now_ts);
            }
            let mut app = shared.app.lock().await;
            let instance_id = app.instance_id_string();
            let revealed =
                match app.reveal_managed(sub_id, p.expected_url_generation, p.include_yaml) {
                    Ok(r) => r,
                    Err(err) => {
                        let body = domain_err(err);
                        let _ = crate::vault::append_audit(
                            &shared.root,
                            &crate::vault::DeliveryAuditEntry {
                                ts: v2::now_utc(),
                                actor_id: p.actor_id.clone(),
                                instance_id,
                                subscription_id: sub_id.to_string(),
                                url_generation: 0,
                                action: "subscription.delivery.reveal".into(),
                                outcome: "denied".into(),
                                error_code: Some(body.code.as_str().into()),
                            },
                        );
                        return Err(body);
                    }
                };
            let yaml_included = revealed.yaml.is_some();
            let mut content = serde_json::json!({
                "subscription_id": revealed.subscription_id,
                "url_generation": revealed.url_generation,
                "url": &*revealed.url,
                "publication_status": revealed.publication_status,
                "published": revealed.published,
                "expected": revealed.expected,
                "ready": revealed.ready,
            });
            if let Some(yaml) = &revealed.yaml {
                content["yaml"] = serde_json::Value::String(yaml.to_string());
            }
            let binding = v2::DeliveryBinding {
                instance_id: instance_id.clone(),
                subscription_id: revealed.subscription_id.to_string(),
                url_generation: revealed.url_generation,
                digest_hex: revealed.digest_hex.clone(),
            };
            let mut coord = shared.coordinator.lock().await;
            let ticket = coord.register_ephemeral_delivery(
                &p.actor_id,
                &p.session_id,
                "subscription_delivery".into(),
                content,
                "Protected managed subscription link. Handle confidentially; reusable bearer capability.".into(),
                Some(binding),
                v2::DEFAULT_EPHEMERAL_DELIVERY_TTL_SECS,
                now_ts,
            )?;
            let _ = crate::vault::append_audit(
                &shared.root,
                &crate::vault::DeliveryAuditEntry {
                    ts: v2::now_utc(),
                    actor_id: p.actor_id.clone(),
                    instance_id,
                    subscription_id: revealed.subscription_id.to_string(),
                    url_generation: revealed.url_generation,
                    action: "subscription.delivery.reveal".into(),
                    outcome: "ok".into(),
                    error_code: None,
                },
            );
            Ok(serde_json::json!({
                "delivery_id": ticket.delivery_id,
                "subscription_id": revealed.subscription_id,
                "url_generation": revealed.url_generation,
                "expires_at": ticket.expires_at,
                "one_time": ticket.one_time,
                "publication_status": revealed.publication_status,
                "published": revealed.published,
                "expected": revealed.expected,
                "ready": revealed.ready,
                "yaml_included": yaml_included,
            }))
        }
        Method::SubscriptionDeliveryExport => {
            let p: v2::DeliveryExportParams =
                crate::app::admin_v2::parse_secret_params(&request.params)?;
            if !v2::valid_id(&p.actor_id, 64) || !v2::valid_id(&p.session_id, 64) {
                return Err(ErrorBody::new(
                    ErrorCode::ValidationFailed,
                    "invalid actor_id or session_id",
                ));
            }
            let sub_id = parse_uuid(&p.subscription_id)?;
            if !p.confirm {
                return Err(ErrorBody::new(
                    ErrorCode::ValidationFailed,
                    "explicit operator export confirmation is required",
                ));
            }
            let want_yaml = match p.format.as_str() {
                "url" => false,
                "yaml" => true,
                _ => {
                    return Err(ErrorBody::new(
                        ErrorCode::ValidationFailed,
                        "format must be 'url' or 'yaml'",
                    ));
                }
            };
            let now_ts = v2::now_unix();
            {
                let mut rate = shared.reveal_rate.lock().await;
                while rate
                    .front()
                    .is_some_and(|ts| now_ts.saturating_sub(*ts) >= REVEAL_RATE_WINDOW_SECS)
                {
                    rate.pop_front();
                }
                if rate.len() >= REVEAL_RATE_MAX_REQUESTS {
                    return Err(ErrorBody::new(
                        ErrorCode::RateLimited,
                        "too many delivery export requests; wait before trying again",
                    ));
                }
                rate.push_back(now_ts);
            }
            let mut app = shared.app.lock().await;
            let instance_id = app.instance_id_string();
            let revealed = match &p.url {
                Some(raw_url) => app
                    .verify_holder_export(sub_id, raw_url, p.expected_url_generation, want_yaml)
                    .map_err(domain_err)?,
                None => app
                    .reveal_managed(sub_id, p.expected_url_generation, want_yaml)
                    .map_err(domain_err)?,
            };
            if want_yaml && !revealed.ready {
                return Err(ErrorBody::new(
                    ErrorCode::Unavailable,
                    "endpoint publication is pending; static YAML cannot be exported until ready",
                ));
            }
            let (kind, content, notice) = if want_yaml {
                (
                    "subscription_yaml".to_owned(),
                    serde_json::json!({
                        "subscription_id": revealed.subscription_id,
                        "url_generation": revealed.url_generation,
                        "yaml": revealed.yaml.as_deref().map(String::as_str).unwrap_or(""),
                        "publication_status": revealed.publication_status,
                        "published": revealed.published,
                        "expected": revealed.expected,
                        "ready": revealed.ready,
                    }),
                    "One-time static YAML snapshot. Static files do not auto-refresh and include proxy credentials.".to_owned(),
                )
            } else {
                (
                    "subscription_url".to_owned(),
                    serde_json::json!({
                        "subscription_id": revealed.subscription_id,
                        "url_generation": revealed.url_generation,
                        "url": &*revealed.url,
                        "publication_status": revealed.publication_status,
                        "published": revealed.published,
                        "expected": revealed.expected,
                        "ready": revealed.ready,
                    }),
                    "Protected subscription link. Reusable bearer capability; keep private."
                        .to_owned(),
                )
            };
            let binding = v2::DeliveryBinding {
                instance_id: instance_id.clone(),
                subscription_id: revealed.subscription_id.to_string(),
                url_generation: revealed.url_generation,
                digest_hex: revealed.digest_hex.clone(),
            };
            let mut coord = shared.coordinator.lock().await;
            let ticket = coord.register_ephemeral_delivery(
                &p.actor_id,
                &p.session_id,
                kind,
                content,
                notice,
                Some(binding),
                v2::DEFAULT_EPHEMERAL_DELIVERY_TTL_SECS,
                now_ts,
            )?;
            let _ = crate::vault::append_audit(
                &shared.root,
                &crate::vault::DeliveryAuditEntry {
                    ts: v2::now_utc(),
                    actor_id: p.actor_id.clone(),
                    instance_id,
                    subscription_id: revealed.subscription_id.to_string(),
                    url_generation: revealed.url_generation,
                    action: "subscription.delivery.export".into(),
                    outcome: "ok".into(),
                    error_code: None,
                },
            );
            Ok(serde_json::json!({
                "delivery_id": ticket.delivery_id,
                "subscription_id": revealed.subscription_id,
                "url_generation": revealed.url_generation,
                "format": p.format,
                "expires_at": ticket.expires_at,
                "one_time": ticket.one_time,
                "publication_status": revealed.publication_status,
                "published": revealed.published,
                "expected": revealed.expected,
                "ready": revealed.ready,
            }))
        }
        Method::TelemetryCapabilities => {
            let storage = shared.telemetry.lock().await.storage_stats();
            Ok(serde_json::json!({
                "schema_version": TELEMETRY_SCHEMA_VERSION,
                "supported": true,
                "role": "hub",
                "authority": "hub_federated_authorized_attribution",
                "sample_interval_secs": ftlnav_ops::telemetry::SAMPLE_INTERVAL_SECS,
                "resolutions": ["minute", "hour", "day"],
                "retention": {
                    "minute_secs": ftlnav_ops::telemetry::MINUTE_RETENTION_SECS,
                    "hour_secs": ftlnav_ops::telemetry::HOUR_RETENTION_SECS,
                    "day_secs": ftlnav_ops::telemetry::DAY_RETENTION_SECS,
                },
                "attribution_dimensions": ["user", "device", "subscription", "endpoint", "protocol"],
                "attribution_label": "逻辑设备授权流量",
                "direct_traffic_observable": false,
                "storage": storage,
            }))
        }
        Method::TelemetrySnapshot => {
            let now_ts = crate::federation::now();
            let (attribution, known_devices, outpost_meta) =
                shared.app.lock().await.telemetry_topology_context();
            let mut snap = shared
                .telemetry
                .lock()
                .await
                .snapshot(now_ts, None)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "telemetry snapshot failed"))?;

            let pair_to_outpost: std::collections::BTreeMap<String, String> = outpost_meta
                .iter()
                .map(|(out_id, (pair_id, _, _, _))| (pair_id.clone(), out_id.clone()))
                .collect();

            // Attribute per-authorization traffic strictly to Hub's own users, logical devices, subscriptions, AND specific Outposts.
            struct DeviceAgg {
                name: String,
                user_id: String,
                user_name: String,
                u_bps: f64,
                d_bps: f64,
                u_24: u64,
                d_24: u64,
            }
            struct DeviceOutpostAgg {
                device_name: String,
                user_id: String,
                user_name: String,
                pair_id: String,
                u_bps: f64,
                d_bps: f64,
                u_24: u64,
                d_24: u64,
            }
            let mut by_user: std::collections::BTreeMap<String, (String, f64, f64, u64, u64)> =
                std::collections::BTreeMap::new();
            let mut by_device: std::collections::BTreeMap<String, DeviceAgg> =
                std::collections::BTreeMap::new();
            let mut by_device_outpost: std::collections::BTreeMap<
                (String, String),
                DeviceOutpostAgg,
            > = std::collections::BTreeMap::new();
            let mut by_sub: std::collections::BTreeMap<
                String,
                (String, String, f64, f64, u64, u64),
            > = std::collections::BTreeMap::new();
            let mut unattributed_up = 0u64;
            let mut unattributed_down = 0u64;

            if let Some(items) = snap.get("by_authorization").and_then(|v| v.as_array()) {
                for item in items {
                    let authz_id = item
                        .get("authorization_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let u_bps = item
                        .get("upload_bps")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);
                    let d_bps = item
                        .get("download_bps")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);
                    let u_24 = item
                        .get("upload_bytes_24h")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    let d_24 = item
                        .get("download_bytes_24h")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    if let Some(attr) = attribution.get(authz_id) {
                        let ue = by_user
                            .entry(attr.user_id.clone())
                            .or_insert_with(|| (attr.user_name.clone(), 0.0, 0.0, 0, 0));
                        ue.1 += u_bps;
                        ue.2 += d_bps;
                        ue.3 += u_24;
                        ue.4 += d_24;

                        let de =
                            by_device
                                .entry(attr.device_id.clone())
                                .or_insert_with(|| DeviceAgg {
                                    name: attr.device_name.clone(),
                                    user_id: attr.user_id.clone(),
                                    user_name: attr.user_name.clone(),
                                    u_bps: 0.0,
                                    d_bps: 0.0,
                                    u_24: 0,
                                    d_24: 0,
                                });
                        de.u_bps += u_bps;
                        de.d_bps += d_bps;
                        de.u_24 += u_24;
                        de.d_24 += d_24;

                        if let Some(outpost_id) = pair_to_outpost.get(&attr.pair_id) {
                            let doe = by_device_outpost
                                .entry((attr.device_id.clone(), outpost_id.clone()))
                                .or_insert_with(|| DeviceOutpostAgg {
                                    device_name: attr.device_name.clone(),
                                    user_id: attr.user_id.clone(),
                                    user_name: attr.user_name.clone(),
                                    pair_id: attr.pair_id.clone(),
                                    u_bps: 0.0,
                                    d_bps: 0.0,
                                    u_24: 0,
                                    d_24: 0,
                                });
                            doe.u_bps += u_bps;
                            doe.d_bps += d_bps;
                            doe.u_24 += u_24;
                            doe.d_24 += d_24;
                        }

                        let se = by_sub
                            .entry(attr.subscription_id.clone())
                            .or_insert_with(|| {
                                (attr.device_id.clone(), attr.user_id.clone(), 0.0, 0.0, 0, 0)
                            });
                        se.2 += u_bps;
                        se.3 += d_bps;
                        se.4 += u_24;
                        se.5 += d_24;
                    } else {
                        unattributed_up += u_24;
                        unattributed_down += d_24;
                    }
                }
            }

            // Build Outpost directory (with real DNS+MMDB GeoIP for every federated Outpost!) and merged client origins
            let peer_geo_snapshot = shared.peer_geo_presence.lock().await.clone();
            let mut outpost_directory = Vec::with_capacity(outpost_meta.len());
            let mut merged_client_origins = Vec::new();
            for (out_id, (pair_id, friendly_name, status_str, adv)) in &outpost_meta {
                let pushed_geo = peer_geo_snapshot
                    .get(out_id)
                    .and_then(|v| v.get("outpost_geo"))
                    .filter(|v| !v.is_null())
                    .cloned();
                let resolved_geo = if pushed_geo.is_some() {
                    pushed_geo
                } else if let Some((host, port)) = adv {
                    shared
                        .geoip
                        .resolve_host_info(host, *port)
                        .await
                        .and_then(|g| serde_json::to_value(g).ok())
                } else {
                    None
                };
                outpost_directory.push(serde_json::json!({
                    "outpost_instance_id": out_id,
                    "pair_id": pair_id,
                    "name": friendly_name,
                    "status": status_str,
                    "advertise_host": adv.as_ref().map(|(h, _)| h.as_str()),
                    "geo": resolved_geo,
                }));

                if let Some(origins) = peer_geo_snapshot
                    .get(out_id)
                    .and_then(|v| v.get("client_origins"))
                    .and_then(|v| v.as_array())
                {
                    for orig in origins {
                        let last_seen = orig
                            .get("last_seen_ts")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        if now_ts.saturating_sub(last_seen) > 1_200 {
                            continue;
                        }
                        let mut enriched = orig.clone();
                        if let Some(eo) = enriched.as_object_mut() {
                            eo.insert("outpost_instance_id".into(), serde_json::json!(out_id));
                            eo.insert("outpost_name".into(), serde_json::json!(friendly_name));
                            if let Some(aid) = eo
                                .get("authorization_id")
                                .and_then(|v| v.as_str())
                                .map(ToOwned::to_owned)
                                && let Some(attr) = attribution.get(&aid)
                            {
                                eo.insert("device_id".into(), serde_json::json!(attr.device_id));
                                eo.insert(
                                    "device_name".into(),
                                    serde_json::json!(attr.device_name),
                                );
                                eo.insert("user_name".into(), serde_json::json!(attr.user_name));
                            }
                        }
                        merged_client_origins.push(enriched);
                    }
                }
            }

            if let Some(obj) = snap.as_object_mut() {
                obj.insert("role".into(), serde_json::json!("hub"));
                obj.insert(
                    "authority".into(),
                    serde_json::json!("hub_federated_authorized_attribution"),
                );
                obj.insert(
                    "attribution_label".into(),
                    serde_json::json!("逻辑设备授权流量"),
                );
                obj.insert("direct_traffic_observable".into(), serde_json::json!(false));
                obj.insert(
                    "by_user".into(),
                    serde_json::Value::Array(
                        by_user
                            .into_iter()
                            .map(|(uid, (name, u_bps, d_bps, u_24, d_24))| {
                                serde_json::json!({
                                    "user_id": uid,
                                    "user_name": name,
                                    "upload_bps": (u_bps * 100.0).round() / 100.0,
                                    "download_bps": (d_bps * 100.0).round() / 100.0,
                                    "upload_bytes_24h": u_24,
                                    "download_bytes_24h": d_24,
                                })
                            })
                            .collect(),
                    ),
                );
                obj.insert(
                    "by_device".into(),
                    serde_json::Value::Array(
                        by_device
                            .into_iter()
                            .map(|(did, d)| {
                                serde_json::json!({
                                    "device_id": did,
                                    "device_name": d.name,
                                    "user_id": d.user_id,
                                    "user_name": d.user_name,
                                    "attribution_scope": "logical_device_authorization",
                                    "upload_bps": (d.u_bps * 100.0).round() / 100.0,
                                    "download_bps": (d.d_bps * 100.0).round() / 100.0,
                                    "upload_bytes_24h": d.u_24,
                                    "download_bytes_24h": d.d_24,
                                })
                            })
                            .collect(),
                    ),
                );
                obj.insert(
                    "by_subscription".into(),
                    serde_json::Value::Array(
                        by_sub
                            .into_iter()
                            .map(|(sid, (did, uid, u_bps, d_bps, u_24, d_24))| {
                                serde_json::json!({
                                    "subscription_id": sid,
                                    "device_id": did,
                                    "user_id": uid,
                                    "upload_bps": (u_bps * 100.0).round() / 100.0,
                                    "download_bps": (d_bps * 100.0).round() / 100.0,
                                    "upload_bytes_24h": u_24,
                                    "download_bytes_24h": d_24,
                                })
                            })
                            .collect(),
                    ),
                );
                obj.insert(
                    "by_device_outpost".into(),
                    serde_json::Value::Array(
                        by_device_outpost
                            .into_iter()
                            .map(|((did, oid), d)| {
                                serde_json::json!({
                                    "device_id": did,
                                    "device_name": d.device_name,
                                    "user_id": d.user_id,
                                    "user_name": d.user_name,
                                    "outpost_instance_id": oid,
                                    "pair_id": d.pair_id,
                                    "upload_bps": (d.u_bps * 100.0).round() / 100.0,
                                    "download_bps": (d.d_bps * 100.0).round() / 100.0,
                                    "upload_bytes_24h": d.u_24,
                                    "download_bytes_24h": d.d_24,
                                })
                            })
                            .collect(),
                    ),
                );
                obj.insert(
                    "known_devices".into(),
                    serde_json::Value::Array(known_devices),
                );
                obj.insert(
                    "outpost_directory".into(),
                    serde_json::Value::Array(outpost_directory),
                );
                obj.insert(
                    "client_origins".into(),
                    serde_json::Value::Array(merged_client_origins),
                );
                obj.insert(
                    "unattributed_bytes_24h".into(),
                    serde_json::json!({
                        "upload": unattributed_up,
                        "download": unattributed_down,
                        "total": unattributed_up + unattributed_down,
                    }),
                );
            }
            Ok(snap)
        }
        Method::TelemetrySeries => {
            let query: TelemetrySeriesQuery = parse_params(&request.params)?;
            let now_ts = crate::federation::now();
            let filter_set = if query.user_id.is_some()
                || query.device_id.is_some()
                || query.subscription_id.is_some()
            {
                let attribution = shared.app.lock().await.telemetry_attribution_index();
                let mut set = std::collections::BTreeSet::new();
                for (authz_id, attr) in attribution {
                    if let Some(uid) = &query.user_id
                        && &attr.user_id != uid
                    {
                        continue;
                    }
                    if let Some(did) = &query.device_id
                        && &attr.device_id != did
                    {
                        continue;
                    }
                    if let Some(sid) = &query.subscription_id
                        && &attr.subscription_id != sid
                    {
                        continue;
                    }
                    set.insert(authz_id);
                }
                Some(set)
            } else {
                None
            };
            shared
                .telemetry
                .lock()
                .await
                .query_series(&query, now_ts, filter_set.as_ref())
                .map_err(|_| {
                    ErrorBody::new(ErrorCode::Unavailable, "telemetry series query failed")
                })
        }
        Method::TelemetryEvents => {
            #[derive(Deserialize, Default)]
            #[serde(deny_unknown_fields)]
            struct EventsParams {
                #[serde(default)]
                limit: Option<usize>,
            }
            let params: EventsParams = parse_params(&request.params)?;
            let limit = params.limit.unwrap_or(50).clamp(1, 200);
            let items = shared
                .telemetry
                .lock()
                .await
                .list_events(limit)
                .map_err(|_| {
                    ErrorBody::new(ErrorCode::Unavailable, "telemetry events query failed")
                })?;
            Ok(serde_json::json!({
                "items": items,
                "total": items.len(),
            }))
        }
        Method::Status | Method::Health | Method::DiagnosticsSummary => {
            let mut value = shared
                .app
                .lock()
                .await
                .v2_read_sync(request.method, &request.params)?;
            let journal = shared.coordinator.lock().await.journal_status();
            let telem_storage = shared.telemetry.lock().await.storage_stats();
            if let Some(obj) = value.as_object_mut() {
                if journal.locked && obj.contains_key("health") {
                    obj.insert("health".into(), serde_json::json!("degraded"));
                }
                if let Ok(jv) = serde_json::to_value(journal) {
                    obj.insert("operation_journal".into(), jv);
                }
                if request.method == Method::DiagnosticsSummary {
                    obj.insert(
                        "telemetry".into(),
                        serde_json::json!({ "storage": telem_storage }),
                    );
                }
            }
            Ok(value)
        }
        other => shared.app.lock().await.v2_read_sync(other, &request.params),
    }
}

async fn snapshot(shared: &Shared, request: &api::Request) -> Result<Value, &'static str> {
    let (mut view, path) = shared.app.lock().await.snapshot(request)?;
    // Never hold the business lock while inspecting a certificate.
    let cert = api::certificate("https", &path).await;
    if cert.status != "current" {
        view.health = "degraded".into();
    }
    if request.offset == 0 {
        view.certificates.push(cert);
    }
    api::encode(view)
}

async fn legacy_command(shared: &Shared, command: Command) -> Result<Value> {
    match command {
        Command::RuleTask { task } => {
            let _writer = shared
                .rules_write
                .try_lock()
                .context("another rule operation is running")?;
            let routing = if let crate::rule_tasks::Task::Explain { subscription, .. } = &task {
                Some(shared.app.lock().await.routing(*subscription)?)
            } else {
                None
            };
            timeout(RULE_WRITE_TIMEOUT, task.execute(&shared.root, routing))
                .await
                .context("rule operation timed out")?
        }
        Command::RulesRefresh => refresh_rules(shared, None).await,
        Command::RulesImport {
            directory,
            manifest,
        } => refresh_rules(shared, Some((directory, manifest))).await,
        command => shared.app.lock().await.admin(command),
    }
}

async fn refresh_rules(
    shared: &Shared,
    import: Option<(PathBuf, Option<PathBuf>)>,
) -> Result<Value> {
    let _writer = shared
        .rules_write
        .try_lock()
        .context("another rule update is running")?;
    let version = timeout(RULE_WRITE_TIMEOUT, async {
        match import {
            None => rules::refresh(&shared.root).await,
            Some((folder, None)) => rules::import_pinned(&shared.root, &folder).await,
            Some((folder, Some(manifest))) => {
                rules::import_verified(&shared.root, &folder, &manifest).await
            }
        }
    })
    .await
    .context("rule update timed out")??;
    Ok(serde_json::to_value(version)?)
}

async fn send(stream: &mut UnixStream, value: &impl Serialize) -> Result<()> {
    let bytes =
        serde_json::to_vec(value).map_err(|_| anyhow::anyhow!("could not encode local message"))?;
    ensure!(
        bytes.len() <= MAX_BODY_BYTES,
        "local message exceeds size limit"
    );
    stream.write_all(&bytes).await?;
    stream.shutdown().await?;
    Ok(())
}

async fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> Result<T> {
    let mut bytes = Vec::new();
    stream
        .take((MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(
        bytes.len() <= MAX_BODY_BYTES,
        "local message exceeds size limit"
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid local message"))
}

fn local_listener(path: &Path) -> Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(file) => {
            ensure!(
                file.file_type().is_socket(),
                "existing local admin path is not a socket"
            );
            std::fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect local admin socket"),
    }
    let listener = UnixListener::bind(path).context("bind protected local admin socket")?;
    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(error).context("protect local admin socket");
    }
    Ok(listener)
}

struct SocketCleanup(PathBuf);

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    slots: Arc<Semaphore>,
    pending: JoinSet<Option<(BoundedTls, SocketAddr)>>,
}

impl TlsListener {
    fn new(tcp: TcpListener, acceptor: TlsAcceptor) -> Self {
        Self {
            tcp,
            acceptor,
            slots: Arc::new(Semaphore::new(128)),
            pending: JoinSet::new(),
        }
    }
}

impl Listener for TlsListener {
    type Io = BoundedTls;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (BoundedTls, SocketAddr) {
        loop {
            tokio::select! {
                Some(result) = self.pending.join_next(), if !self.pending.is_empty() => {
                    if let Ok(Some(connection)) = result { return connection; }
                }
                result = self.tcp.accept(), if self.pending.len() < 24 => {
                    let (socket, address) = match result {
                        Ok(incoming) => incoming,
                        Err(_) => { time::sleep(Duration::from_millis(250)).await; continue; }
                    };
                    let Ok(permit) = self.slots.clone().try_acquire_owned() else { continue; };
                    let acceptor = self.acceptor.clone();
                    self.pending.spawn(async move {
                        let stream = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(socket)).await.ok()?.ok()?;
                        Some((BoundedTls { stream, _permit: permit }, address))
                    });
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

struct BoundedTls {
    stream: TlsStream<TcpStream>,
    _permit: OwnedSemaphorePermit,
}

impl AsyncRead for BoundedTls {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        bytes: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, bytes)
    }
}

impl AsyncWrite for BoundedTls {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}
#[cfg(test)]
mod conditional_tests {
    use super::*;
    #[test]
    fn private_provider_revalidates_each_representation() {
        let mut request = HeaderMap::new();
        let reply = rule_response(&request, vec![1]);
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(
            reply.headers()[header::CACHE_CONTROL],
            "private, no-cache, must-revalidate"
        );
        let value = reply.headers()[header::ETAG].to_str().unwrap();
        request.insert(
            header::IF_NONE_MATCH,
            format!("\"old\", W/{value}").parse().unwrap(),
        );
        assert_eq!(
            rule_response(&request, vec![1]).status(),
            StatusCode::NOT_MODIFIED
        );
        assert_eq!(rule_response(&request, vec![2]).status(), StatusCode::OK);
    }

    fn make_test_shared(dir: &Path, config: Config) -> Arc<Shared> {
        let app = App::open(dir, config).unwrap();
        Arc::new(Shared {
            root: dir.to_owned(),
            app: Mutex::new(app),
            coordinator: Mutex::new(v2::OperationCoordinator::open(dir)),
            commit_lock: Mutex::new(()),
            rules_write: Mutex::new(()),
            reveal_rate: Mutex::new(std::collections::VecDeque::new()),
            public_requests: Semaphore::new(16),
            telemetry: Mutex::new(open_telemetry_store(dir).unwrap()),
            geoip: crate::geoip::GeoIpResolver::open(dir),
            peer_geo_presence: Mutex::new(std::collections::BTreeMap::new()),
        })
    }

    fn make_test_config(dir: &Path) -> Config {
        Config {
            hub_id: Uuid::new_v4(),
            name: "test-hub-service".into(),
            bind: "127.0.0.1:8443".parse().unwrap(),
            origin: "https://hub.example.test:8443".into(),
            tls_cert: dir.join("cert.pem"),
            tls_key: dir.join("key.pem"),
            tls_ca: None,
            lease_secs: 600,
            default_policy: crate::policy::PolicyName::CnWhitelistV1,
            default_routing_mode: crate::policy::RoutingMode::ClientManaged,
            default_group_naming_preset: crate::policy::GroupNamingPreset::MinimalEn,
            fallback_probe: None,
            delivery_mode: None,
            delivery_schema: None,
        }
    }

    fn v2_req(instance_id: &str, method: v2::Method, params: Value) -> v2::Request {
        v2::Request {
            request_id: format!("req-{}", Uuid::new_v4()),
            version: v2::VERSION,
            product: v2::Product::Hub,
            instance_id: instance_id.to_owned(),
            method,
            params,
        }
    }

    #[tokio::test]
    async fn hub_v2_concurrent_commits_serialize_and_never_duplicate_credentials() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("ftlnav-hub-conc-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let cfg = make_test_config(&dir);
        let hub_id = cfg.hub_id.to_string();
        let shared = make_test_shared(&dir, cfg);

        // Plan a one-time federation invitation (issues a 256-bit invitation credential).
        let rev0 = shared.app.lock().await.state_revision();
        let plan_resp = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsPlan,
                serde_json::json!({
                    "actor_id": "op-conc",
                    "session_id": "sess-conc",
                    "action": "federation.invite",
                    "if_revision": rev0,
                    "idempotency_key": "idem-invite-conc",
                    "payload": {}
                }),
            ),
        )
        .await;
        let plan_id = plan_resp.result.unwrap()["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();

        // Fire two concurrent commits with the exact same plan_id & idempotency_key.
        let commit_params = serde_json::json!({
            "actor_id": "op-conc",
            "session_id": "sess-conc",
            "plan_id": plan_id,
            "idempotency_key": "idem-invite-conc",
            "expected_revision": rev0,
            "confirm": true
        });
        let (r1, r2) = tokio::join!(
            handle_v2(
                &shared,
                v2_req(&hub_id, v2::Method::OperationsCommit, commit_params.clone())
            ),
            handle_v2(
                &shared,
                v2_req(&hub_id, v2::Method::OperationsCommit, commit_params)
            )
        );
        let op1 = r1.result.expect("first commit ok");
        let op2 = r2.result.expect("second commit replays ok");
        assert_eq!(op1["state"], "succeeded");
        assert_eq!(op2["state"], "succeeded");
        assert_eq!(op1["operation_id"], op2["operation_id"]);

        // Exactly 1 federation invitation credential created — zero duplicate credentials!
        let app = shared.app.lock().await;
        let pairs_view = app
            .v2_read_sync(v2::Method::FederationPairs, &serde_json::json!({}))
            .unwrap();
        assert_eq!(pairs_view["invitations"].as_array().unwrap().len(), 1);
        drop(app);

        // Two competing plans planned at the SAME revision commit concurrently:
        // exactly one succeeds, the other MUST fail with `revision_conflict`!
        let rev1 = shared.app.lock().await.state_revision();
        let pa = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsPlan,
                serde_json::json!({
                    "actor_id": "op-conc",
                    "session_id": "sess-conc",
                    "action": "user.create",
                    "if_revision": rev1,
                    "idempotency_key": "idem-race-a",
                    "payload": {"name": "race-a"}
                }),
            ),
        )
        .await
        .result
        .unwrap()["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let pb = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsPlan,
                serde_json::json!({
                    "actor_id": "op-conc",
                    "session_id": "sess-conc",
                    "action": "user.create",
                    "if_revision": rev1,
                    "idempotency_key": "idem-race-b",
                    "payload": {"name": "race-b"}
                }),
            ),
        )
        .await
        .result
        .unwrap()["plan_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (ra, rb) = tokio::join!(
            handle_v2(
                &shared,
                v2_req(
                    &hub_id,
                    v2::Method::OperationsCommit,
                    serde_json::json!({
                        "actor_id": "op-conc",
                        "session_id": "sess-conc",
                        "plan_id": pa,
                        "idempotency_key": "idem-race-a",
                        "expected_revision": rev1,
                        "confirm": true
                    })
                )
            ),
            handle_v2(
                &shared,
                v2_req(
                    &hub_id,
                    v2::Method::OperationsCommit,
                    serde_json::json!({
                        "actor_id": "op-conc",
                        "session_id": "sess-conc",
                        "plan_id": pb,
                        "idempotency_key": "idem-race-b",
                        "expected_revision": rev1,
                        "confirm": true
                    })
                )
            )
        );
        let (ok_count, conflict_count) = [&ra, &rb].iter().fold((0, 0), |(ok, conf), resp| {
            if resp.result.is_some() {
                (ok + 1, conf)
            } else if resp
                .error
                .as_ref()
                .is_some_and(|e| e.code == v2::ErrorCode::RevisionConflict)
            {
                (ok, conf + 1)
            } else {
                (ok, conf)
            }
        });
        assert_eq!(ok_count, 1);
        assert_eq!(conflict_count, 1);
        // Total users = 1 (exactly one of race-a / race-b).
        assert_eq!(
            shared
                .app
                .lock()
                .await
                .v2_read_sync(v2::Method::UsersList, &serde_json::json!({}))
                .unwrap()["total"],
            1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hub_v2_mid_commit_crash_recovers_outcome_unknown_without_duplicate_credentials() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("ftlnav-hub-crash-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let cfg = make_test_config(&dir);
        let hub_id = cfg.hub_id.to_string();

        // Phase 1: Plan, persist write-ahead `running` intent, commit SQLite domain write,
        // then drop process state WITHOUT calling `record_outcome` (simulated mid-commit crash).
        let (plan_id, op_id, rev0) = {
            let mut app = App::open(&dir, cfg.clone()).unwrap();
            let mut coord = v2::OperationCoordinator::open(&dir);
            let rev0 = app.state_revision();
            let now = v2::now_unix();
            let p = v2::PlanParams {
                actor_id: "op-crash".into(),
                session_id: "sess-crash".into(),
                action: v2::Action::FederationInvite,
                resource_id: None,
                if_revision: Some(rev0.clone()),
                if_digest: None,
                idempotency_key: "idem-hub-crash-1".into(),
                payload: serde_json::json!({}),
            };
            let impact = app.v2_plan(p.action, None, &p.payload).unwrap();
            let plan = coord.create_plan(&p, &rev0, None, impact, now).unwrap();
            let commit = v2::CommitParams {
                actor_id: "op-crash".into(),
                session_id: "sess-crash".into(),
                plan_id: plan.plan_id.clone(),
                idempotency_key: "idem-hub-crash-1".into(),
                expected_revision: Some(rev0.clone()),
                expected_digest: None,
                confirm: true,
            };
            let v2::CommitReady::Execute(ticket) =
                coord.prepare_commit(&commit, &rev0, None, now).unwrap()
            else {
                panic!("expected execute");
            };
            // Domain write succeeds in SQLite, then process dies before `record_outcome`!
            let (_summary, delivery, _) = app
                .v2_execute_sync(ticket.action, None, &ticket.payload)
                .unwrap();
            assert!(delivery.is_some());
            (plan.plan_id, ticket.operation_id.clone(), rev0)
        };

        // Phase 2: Service restarts. Coordinator recovers `running` -> `outcome_unknown`.
        let shared = make_test_shared(&dir, cfg);
        let get_resp = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsGet,
                serde_json::json!({"id": op_id}),
            ),
        )
        .await;
        let op = get_resp.result.expect("operation visible after crash");
        assert_eq!(op["state"], "outcome_unknown");
        assert_eq!(op["error"]["code"], "outcome_unknown");

        // Retrying commit with same idempotency_key replays `outcome_unknown` and NEVER
        // creates a second user, device, subscription, or credential set.
        let retry_resp = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsCommit,
                serde_json::json!({
                    "actor_id": "op-crash",
                    "session_id": "sess-crash",
                    "plan_id": plan_id,
                    "idempotency_key": "idem-hub-crash-1",
                    "expected_revision": rev0,
                    "confirm": true
                }),
            ),
        )
        .await;
        let replayed = retry_resp.result.expect("idempotent replay");
        assert_eq!(replayed["operation_id"], op_id);
        assert_eq!(replayed["state"], "outcome_unknown");

        let app = shared.app.lock().await;
        let pairs_view = app
            .v2_read_sync(v2::Method::FederationPairs, &serde_json::json!({}))
            .unwrap();
        assert_eq!(pairs_view["invitations"].as_array().unwrap().len(), 1);
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hub_telemetry_ingest_enforces_grant_isolation_and_idempotent_dedup() {
        use ftlnav_ops::telemetry::{BucketRecord, Direction};
        use ftlnav_spec::{
            ClientParameters, Endpoint, EndpointHealth, Grant, PairBegin, PairConfirm, Protocol,
            SyncRequest,
        };
        use std::os::unix::fs::DirBuilderExt;

        let dir = std::env::temp_dir().join(format!("ftlnav-hub-telem-{}", Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let cfg = make_test_config(&dir);
        let hub_id = cfg.hub_id;
        let shared = make_test_shared(&dir, cfg);

        let outpost_id = Uuid::new_v4();
        let ep_allowed = Uuid::new_v4();
        let ep_forbidden = Uuid::new_v4();
        let grant_id = Uuid::new_v4();
        let pair_secret = crate::federation::new_token().unwrap();
        let token_digest = hex::encode(crate::federation::token_digest(&pair_secret.0).unwrap());
        let now_ts = crate::federation::now();

        let (pair_id, authz_id, user_id, device_id) = {
            let mut app = shared.app.lock().await;
            let inv = app.admin(Command::Invite).unwrap()["invitation"]
                .as_str()
                .unwrap()
                .to_owned();
            let began = app
                .begin(PairBegin {
                    version: VERSION,
                    hub_id,
                    outpost_id,
                    attempt_id: Uuid::new_v4(),
                    invitation: ftlnav_spec::Secret(inv),
                    token_digest,
                    protocols: vec![Protocol::Hysteria2],
                })
                .unwrap();
            let grant = Grant {
                grant_id,
                pair_id: began.pair_id,
                revision: 1,
                enabled: true,
                allowed_endpoint_ids: vec![ep_allowed],
                max_authorizations: 16,
                expires_at: now_ts + 3600,
            };
            let ep = Endpoint {
                endpoint_id: ep_allowed,
                display_name: "hy2-1".into(),
                advertise_host: "outpost.example.test".into(),
                advertise_port: 8443,
                enabled: true,
                health: EndpointHealth::Ready,
                parameters: ClientParameters::Hysteria2 {
                    server_name: "outpost.example.test".into(),
                },
            };
            app.confirm(
                began.pair_id,
                &pair_secret.0,
                PairConfirm {
                    version: VERSION,
                    hub_id,
                    outpost_id,
                    grant: grant.clone(),
                    endpoints: vec![ep.clone()],
                },
            )
            .unwrap();
            app.admin(Command::Approve {
                id: began.pair_id,
                code: began.comparison_code.clone(),
            })
            .unwrap();
            app.sync(
                began.pair_id,
                &pair_secret.0,
                SyncRequest {
                    version: VERSION,
                    hub_id,
                    outpost_id,
                    pair_id: began.pair_id,
                    activate: true,
                    terminated: false,
                    endpoint_revision: 1,
                    acknowledged_revision: 0,
                    grant,
                    endpoints: vec![ep],
                    applied: vec![],
                },
            )
            .unwrap();

            let user_val = app
                .admin(Command::UserAdd {
                    name: "alice".into(),
                })
                .unwrap();
            let user_id: Uuid = user_val["id"].as_str().unwrap().parse().unwrap();
            let dev_val = app
                .admin(Command::DeviceAdd {
                    user: user_id,
                    name: "alice-laptop".into(),
                })
                .unwrap();
            let device_id: Uuid = dev_val["id"].as_str().unwrap().parse().unwrap();
            let _sub = app
                .admin(Command::SubCreate {
                    device: device_id,
                    profile: crate::subscriptions::ProfileEdit {
                        scope: Some(vec![crate::subscriptions::Scope {
                            pair: began.pair_id,
                            endpoint: ep_allowed,
                        }]),
                        ..Default::default()
                    },
                })
                .unwrap();
            let attr = app.telemetry_attribution_index();
            let authz_id = attr.keys().next().unwrap().clone();
            (
                began.pair_id,
                authz_id,
                user_id.to_string(),
                device_id.to_string(),
            )
        };

        let mut auth_headers = HeaderMap::new();
        auth_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", pair_secret.0)).unwrap(),
        );
        let bucket_ts = (now_ts / 60) * 60;
        let valid_batch = FederationTelemetryBatch {
            version: TELEMETRY_FEDERATION_VERSION,
            outpost_instance_id: outpost_id.to_string(),
            pair_id: pair_id.to_string(),
            grant_id: grant_id.to_string(),
            sent_at: now_ts,
            seq: 1,
            buckets: vec![
                BucketRecord {
                    outpost_instance_id: outpost_id.to_string(),
                    endpoint_id: ep_allowed.to_string(),
                    protocol: "hysteria2".into(),
                    authorization_id: authz_id.clone(),
                    direction: Direction::Upload,
                    counter_epoch: 1,
                    bucket_ts,
                    delta_bytes: 524_487,
                    samples_observed: 3,
                    samples_expected: 12,
                    peak_rate_bps: 104_897.4,
                    gap_count: 0,
                    reset_count: 0,
                    last_seq: 10,
                },
                BucketRecord {
                    outpost_instance_id: outpost_id.to_string(),
                    endpoint_id: ep_allowed.to_string(),
                    protocol: "hysteria2".into(),
                    authorization_id: authz_id.clone(),
                    direction: Direction::Download,
                    counter_epoch: 1,
                    bucket_ts,
                    delta_bytes: 32_904,
                    samples_observed: 3,
                    samples_expected: 12,
                    peak_rate_bps: 6_580.8,
                    gap_count: 0,
                    reset_count: 0,
                    last_seq: 11,
                },
            ],
            events: vec![],
        };

        // 1. Valid ingestion succeeds, and replay is 100% idempotent (zero double count).
        for round in 0..3 {
            let resp = telemetry_ingest(
                State(shared.clone()),
                Ok(RoutePath(pair_id)),
                auth_headers.clone(),
                Ok(Json(valid_batch.clone())),
            )
            .await
            .expect("valid batch accepted");
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let ack: FederationTelemetryAck = serde_json::from_slice(&bytes).unwrap();
            if round == 0 {
                assert_eq!(ack.accepted_buckets, 2);
                assert_eq!(ack.duplicate_buckets, 0);
            } else {
                assert_eq!(ack.accepted_buckets, 0);
                assert_eq!(ack.duplicate_buckets, 2);
            }
        }

        // 2. Cross-Hub / ungranted endpoint / unknown authorization batch is REJECTED with 403.
        let cross_hub_batch = FederationTelemetryBatch {
            version: TELEMETRY_FEDERATION_VERSION,
            outpost_instance_id: outpost_id.to_string(),
            pair_id: pair_id.to_string(),
            grant_id: grant_id.to_string(),
            sent_at: now_ts,
            seq: 2,
            buckets: vec![BucketRecord {
                outpost_instance_id: outpost_id.to_string(),
                endpoint_id: ep_forbidden.to_string(),
                protocol: "hysteria2".into(),
                authorization_id: Uuid::new_v4().to_string(),
                direction: Direction::Upload,
                counter_epoch: 1,
                bucket_ts,
                delta_bytes: 9_999_999,
                samples_observed: 1,
                samples_expected: 12,
                peak_rate_bps: 1_000.0,
                gap_count: 0,
                reset_count: 0,
                last_seq: 99,
            }],
            events: vec![],
        };
        let err = telemetry_ingest(
            State(shared.clone()),
            Ok(RoutePath(pair_id)),
            auth_headers.clone(),
            Ok(Json(cross_hub_batch)),
        )
        .await
        .unwrap_err();
        assert_eq!(err.into_response().status(), StatusCode::FORBIDDEN);

        // 3. Snapshot attributes exact bytes to Alice & alice-laptop (no double count, no leaked bytes).
        let snap = handle_v2(
            &shared,
            v2_req(
                &hub_id.to_string(),
                v2::Method::TelemetrySnapshot,
                serde_json::json!({}),
            ),
        )
        .await
        .result
        .expect("hub telemetry.snapshot");
        assert_eq!(snap["totals_bytes"]["1h"]["upload"], 524_487);
        assert_eq!(snap["totals_bytes"]["1h"]["download"], 32_904);
        assert_eq!(snap["by_user"][0]["user_id"], user_id);
        assert_eq!(snap["by_user"][0]["upload_bytes_24h"], 524_487);
        assert_eq!(snap["by_device"][0]["device_id"], device_id);
        assert_eq!(
            snap["by_device"][0]["attribution_scope"],
            "logical_device_authorization"
        );
        assert_eq!(snap["unattributed_bytes_24h"]["total"], 0);

        // 4. Series filtered by user_id returns exact points; unknown user returns empty.
        let s_ok = handle_v2(
            &shared,
            v2_req(
                &hub_id.to_string(),
                v2::Method::TelemetrySeries,
                serde_json::json!({ "resolution": "minute", "user_id": user_id }),
            ),
        )
        .await
        .result
        .unwrap();
        assert_eq!(s_ok["points"].as_array().unwrap().len(), 1);
        let s_none = handle_v2(
            &shared,
            v2_req(
                &hub_id.to_string(),
                v2::Method::TelemetrySeries,
                serde_json::json!({ "resolution": "minute", "user_id": Uuid::new_v4().to_string() }),
            ),
        )
        .await
        .result
        .unwrap();
        assert_eq!(s_none["points"].as_array().unwrap().len(), 0);

        // 5. Revoking pair immediately blocks further telemetry push with 403/401.
        shared
            .app
            .lock()
            .await
            .admin(Command::RevokePair {
                id: pair_id,
                immediate: false,
            })
            .unwrap();
        let err = telemetry_ingest(
            State(shared.clone()),
            Ok(RoutePath(pair_id)),
            auth_headers,
            Ok(Json(valid_batch)),
        )
        .await
        .unwrap_err();
        let status = err.into_response().status();
        assert!(matches!(
            status,
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn delivery_v1_reveal_export_binding_replay_rate_limit_and_canary_audit() {
        let dir = std::env::temp_dir().join(format!("ftlnav-hub-dlv-svc-{}", Uuid::new_v4()));
        store::create_directory(&dir).unwrap();
        let mut cfg = make_test_config(&dir);
        cfg.set_delivery_mode(crate::config::DeliveryMode::Managed, true);
        let hub_id = cfg.hub_id.to_string();
        let shared = make_test_shared(&dir, cfg);

        let (sub_id, orig_url, orig_token) = {
            let mut app = shared.app.lock().await;
            app.initialize_vault_if_managed().unwrap();
            let u = app.admin(Command::UserAdd { name: "Bob".into() }).unwrap();
            let uid: Uuid = serde_json::from_value(u["id"].clone()).unwrap();
            let d = app
                .admin(Command::DeviceAdd {
                    user: uid,
                    name: "Phone".into(),
                })
                .unwrap();
            let did: Uuid = serde_json::from_value(d["id"].clone()).unwrap();
            let s = app
                .admin(Command::SubCreate {
                    device: did,
                    profile: crate::subscriptions::ProfileEdit::default(),
                })
                .unwrap();
            let sid: Uuid = serde_json::from_value(s["subscription_id"].clone()).unwrap();
            let url = s["url"].as_str().unwrap().to_owned();
            let tok = url.rsplit('/').next().unwrap().to_owned();
            (sid, url, tok)
        };

        let no_confirm = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::SubscriptionDeliveryReveal,
                serde_json::json!({
                    "actor_id": "op-1",
                    "session_id": "sess-1",
                    "subscription_id": sub_id,
                    "confirm": false
                }),
            ),
        )
        .await;
        assert_eq!(
            no_confirm.error.unwrap().code,
            v2::ErrorCode::ValidationFailed
        );

        let rev_before = shared.app.lock().await.state_revision();
        let rev_resp = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::SubscriptionDeliveryReveal,
                serde_json::json!({
                    "actor_id": "op-1",
                    "session_id": "sess-1",
                    "subscription_id": sub_id,
                    "expected_url_generation": 1,
                    "include_yaml": true,
                    "confirm": true
                }),
            ),
        )
        .await;
        assert_eq!(rev_resp.revision, rev_before);
        let ticket = rev_resp.result.expect("reveal ticket");
        assert!(
            !serde_json::to_string(&ticket)
                .unwrap()
                .contains(&orig_token)
        );
        assert_eq!(ticket["yaml_included"], false);
        let dlv_id = ticket["delivery_id"].as_str().unwrap().to_owned();

        let wrong = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsDelivery,
                serde_json::json!({"actor_id": "op-1", "session_id": "sess-wrong", "operation_id": dlv_id}),
            ),
        )
        .await;
        assert_eq!(wrong.error.unwrap().code, v2::ErrorCode::Forbidden);

        let ok = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsDelivery,
                serde_json::json!({"actor_id": "op-1", "session_id": "sess-1", "operation_id": dlv_id}),
            ),
        )
        .await;
        assert_eq!(ok.result.unwrap()["content"]["url"], orig_url);

        let replay = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsDelivery,
                serde_json::json!({"actor_id": "op-1", "session_id": "sess-1", "operation_id": dlv_id}),
            ),
        )
        .await;
        assert_eq!(replay.error.unwrap().code, v2::ErrorCode::PlanConsumed);

        let r2 = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::SubscriptionDeliveryReveal,
                serde_json::json!({
                    "actor_id": "op-1",
                    "session_id": "sess-1",
                    "subscription_id": sub_id,
                    "confirm": true
                }),
            ),
        )
        .await
        .result
        .unwrap();
        let dlv2 = r2["delivery_id"].as_str().unwrap().to_owned();
        let rotated = shared
            .app
            .lock()
            .await
            .admin(Command::SubRotateUrl { id: sub_id })
            .unwrap();
        let new_token = rotated["url"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();
        let stale_consume = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::OperationsDelivery,
                serde_json::json!({"actor_id": "op-1", "session_id": "sess-1", "operation_id": dlv2}),
            ),
        )
        .await;
        assert_eq!(
            stale_consume.error.unwrap().code,
            v2::ErrorCode::RevisionConflict
        );

        let pending_yaml = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::SubscriptionDeliveryExport,
                serde_json::json!({
                    "actor_id": "op-1",
                    "session_id": "sess-1",
                    "subscription_id": sub_id,
                    "format": "yaml",
                    "confirm": true
                }),
            ),
        )
        .await;
        assert_eq!(pending_yaml.error.unwrap().code, v2::ErrorCode::Unavailable);

        let mut hit_rate_limit = false;
        for _ in 0..25 {
            let r = handle_v2(
                &shared,
                v2_req(
                    &hub_id,
                    v2::Method::SubscriptionDeliveryReveal,
                    serde_json::json!({
                        "actor_id": "op-1",
                        "session_id": "sess-1",
                        "subscription_id": sub_id,
                        "confirm": true
                    }),
                ),
            )
            .await;
            if r.error
                .as_ref()
                .is_some_and(|e| e.code == v2::ErrorCode::RateLimited)
            {
                hit_rate_limit = true;
                break;
            }
        }
        assert!(hit_rate_limit);

        let audit_text = std::fs::read_to_string(dir.join("delivery-audit.jsonl")).unwrap();
        let diag = handle_v2(
            &shared,
            v2_req(
                &hub_id,
                v2::Method::DiagnosticsSummary,
                serde_json::json!({}),
            ),
        )
        .await
        .result
        .unwrap();
        let diag_text = serde_json::to_string(&diag).unwrap();
        for tok in [&orig_token, &new_token] {
            assert!(!audit_text.contains(tok));
            assert!(!diag_text.contains(tok));
        }
        assert!(diag["delivery_audit"]["count"].as_u64().unwrap() >= 5);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
