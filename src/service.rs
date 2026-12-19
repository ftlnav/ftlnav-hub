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
};
use ftlnav_spec::{
    BEGIN_PATH, CONFIRM_PATH, ErrorCode, MAX_BODY_BYTES, PAIR_PATH, PairBegin, PairConfirm,
    Problem, RULE_SET_PATH, SUBSCRIPTION_PATH, SYNC_PATH, SyncRequest, VERSION,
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

struct Shared {
    root: PathBuf,
    app: Mutex<App>,
    coordinator: Mutex<v2::OperationCoordinator>,
    rules_write: Mutex<()>,
    public_requests: Semaphore,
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
    let shared = Arc::new(Shared {
        root: root.to_owned(),
        app: Mutex::new(app),
        coordinator: Mutex::new(v2::OperationCoordinator::open(root)),
        rules_write: Mutex::new(()),
        public_requests: Semaphore::new(64),
    });
    let mut terminate = signal(SignalKind::terminate())?;
    let interrupt = tokio::signal::ctrl_c();
    let public = axum::serve(tls, routes(shared.clone())).with_graceful_shutdown(async move {
        tokio::select! { _ = interrupt => {}, _ = terminate.recv() => {} }
    });
    tokio::select! {
        result = public => result.context("Hub HTTPS listener exited"),
        result = local_loop(unix, shared) => result.context("Hub local listener exited"),
    }
}

fn routes(shared: Arc<Shared>) -> Router {
    Router::new()
        .route(BEGIN_PATH, post(begin))
        .route(CONFIRM_PATH, post(confirm))
        .route(PAIR_PATH, get(pair))
        .route(SYNC_PATH, post(sync))
        .route(SUBSCRIPTION_PATH, get(subscription))
        .route(RULE_SET_PATH, get(rule))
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

async fn subscription(
    State(shared): State<Arc<Shared>>,
    path: Result<RoutePath<String>, PathRejection>,
) -> ApiResult {
    let secret = parameter(path)?;
    let yaml = shared.app.lock().await.profile(&secret)?;
    Ok(([(header::CONTENT_TYPE, "application/yaml")], yaml).into_response())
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
            let (default_policy, overrides) = shared
                .app
                .lock()
                .await
                .routing(sub_id)
                .map_err(domain_err)?;
            rules::query::explain(
                &shared.root,
                &p.target,
                explicit_policy.unwrap_or(default_policy),
                &overrides,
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
            let p: CommitParams = parse_params(&request.params)?;
            let current_rev = shared.app.lock().await.state_revision();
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
            let exec = match ticket.action {
                Action::RulesRefresh => {
                    let _writer = shared.rules_write.try_lock().map_err(|_| {
                        ErrorBody::new(ErrorCode::RateLimited, "another rule operation is running")
                    })?;
                    timeout(RULE_WRITE_TIMEOUT, rules::refresh(&shared.root))
                        .await
                        .map_err(|_| ErrorBody::new(ErrorCode::Timeout, "rule refresh timed out"))?
                        .map_err(domain_err)
                        .and_then(|v| {
                            serde_json::to_value(v).map(|val| (val, None)).map_err(|_| {
                                ErrorBody::new(ErrorCode::Unavailable, "encode rules failed")
                            })
                        })
                }
                Action::RulesStage => {
                    let sp: RulesStagePayload = parse_params(&ticket.payload)?;
                    let _writer = shared.rules_write.try_lock().map_err(|_| {
                        ErrorBody::new(ErrorCode::RateLimited, "another rule operation is running")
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
                    .map_err(|_| ErrorBody::new(ErrorCode::Timeout, "rule staging timed out"))?
                    .map(|val| (val, None))
                    .map_err(domain_err)
                }
                Action::RulesActivate => {
                    let ap: RulesActivatePayload = parse_params(&ticket.payload)?;
                    let _writer = shared.rules_write.try_lock().map_err(|_| {
                        ErrorBody::new(ErrorCode::RateLimited, "another rule operation is running")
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
                        ErrorBody::new(ErrorCode::RateLimited, "another rule operation is running")
                    })?;
                    timeout(
                        RULE_WRITE_TIMEOUT,
                        rules::rollback(&shared.root, rp.expected_id),
                    )
                    .await
                    .map_err(|_| ErrorBody::new(ErrorCode::Timeout, "rule rollback timed out"))?
                    .map(|val| (val, None))
                    .map_err(domain_err)
                }
                Action::CertificateRenew => {
                    let host = shared.app.lock().await.origin_host();
                    let layout = ftlnav_ops::instance::Layout::resolve(
                        ftlnav_ops::instance::Product::Hub,
                        None,
                        Some(shared.root.clone()),
                    )
                    .map_err(domain_err)?;
                    let certs = ftlnav_ops::certificate::Certificates::new(&layout);
                    match certs.renew_for(true, host.as_deref()).await {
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
                    let services =
                        ftlnav_ops::lifecycle::Services::new(&layout).map_err(domain_err)?;
                    let timer = services.install_renewal().await.map_err(domain_err)?;
                    Ok((serde_json::json!({"timer": timer}), None))
                }
                _ => {
                    let mut app = shared.app.lock().await;
                    app.v2_execute_sync(
                        ticket.action,
                        ticket.resource_id.as_deref(),
                        &ticket.payload,
                    )
                }
            };
            let rev_after = shared.app.lock().await.state_revision();
            let outcome = match exec {
                Ok((summary, delivery)) => CommitOutcome {
                    state: OperationState::Succeeded,
                    revision_after: rev_after,
                    summary: Some(summary),
                    error: None,
                    delivery,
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
            let mut coord = shared.coordinator.lock().await;
            let delivered = coord.consume_delivery(&p, v2::now_unix())?;
            serde_json::to_value(delivered)
                .map_err(|_| ErrorBody::new(ErrorCode::Unavailable, "encode delivery failed"))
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
}
