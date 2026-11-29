use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::error::CandyBarError;
use crate::network::WifiSecurity;
use crate::portal::assets::serve_embedded_asset;
use crate::state::{
    validate_connect_inputs, ConnectCommand, FsmCommand, PortalSharedState, ScanTriggerResult,
    ServiceState,
};

#[derive(Clone)]
pub struct ApiContext {
    pub shared: PortalSharedState,
}

#[derive(Default)]
pub struct RateLimiterState {
    pub last_scan_trigger: Option<Instant>,
    pub connect_timestamps: Vec<Instant>,
}

#[derive(Serialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<&'static str>,
}

fn json_error(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    field: Option<&'static str>,
) -> Response {
    let mut res = (
        status,
        Json(ErrorEnvelope {
            error: ErrorBody {
                code,
                message: message.into(),
                field,
            },
        }),
    )
        .into_response();
    attach_api_security_headers(res.headers_mut());
    res
}

fn attach_api_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn portal_base_url(ctx: &ApiContext) -> String {
    let gw = ctx.shared.config.ap.gateway;
    let port = ctx.shared.config.portal.port;
    if port == 80 {
        format!("http://{gw}/")
    } else {
        format!("http://{gw}:{port}/")
    }
}

/// Strictly parse an authority (`host[:port]`) without userinfo/path/query and verify
/// both hostname and port match CandyBar's AP gateway or configured mDNS hostname.
pub fn is_portal_host(host_header: &str, ctx: &ApiContext) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() || trimmed.contains('@') || trimmed.contains('/') || trimmed.contains('?')
    {
        return false;
    }

    let Ok(uri) = format!("http://{trimmed}/").parse::<Uri>() else {
        return false;
    };
    let Some(auth) = uri.authority() else {
        return false;
    };
    // Reject embedded userinfo
    if auth.as_str().contains('@') {
        return false;
    }

    let expected_port = ctx.shared.config.portal.port;
    let port = auth.port_u16().unwrap_or(80);
    if port != expected_port {
        return false;
    }

    let host_only = auth.host().to_ascii_lowercase();
    let gw = ctx.shared.config.ap.gateway.to_string();
    let fqdn = ctx.shared.config.device.fqdn().to_ascii_lowercase();
    let bare = ctx.shared.config.device.hostname.to_ascii_lowercase();
    host_only == gw || host_only == fqdn || host_only == bare
}

/// Strictly validate `Host` on API `GET` endpoints to block DNS-rebinding exfiltration
/// of nearby SSIDs and saved network names from pre-opened browser tabs.
fn validate_api_host(headers: &HeaderMap, ctx: &ApiContext) -> Option<Response> {
    let Some(raw_host) = headers.get(header::HOST) else {
        return Some(json_error(
            StatusCode::FORBIDDEN,
            "MISSING_HOST",
            "Missing Host header.",
            None,
        ));
    };
    let Ok(host_str) = raw_host.to_str() else {
        return Some(json_error(
            StatusCode::FORBIDDEN,
            "INVALID_HOST",
            "Malformed Host header.",
            None,
        ));
    };
    if !is_portal_host(host_str, ctx) {
        return Some(json_error(
            StatusCode::FORBIDDEN,
            "INVALID_HOST",
            "Forbidden Host header for provisioning API.",
            None,
        ));
    }
    None
}

/// Protect mutating `POST /api/v1/*` endpoints against DNS rebinding and cross-origin CSRF:
/// - Mandatory valid `Host` matching AP gateway IP or `<hostname>.local` (+ exact port)
/// - Strict `Origin` URI validation (when present: `http://<portal_host>[:port]`, no userinfo/path/query)
/// - Mandatory `Content-Type: application/json`
/// - Mandatory `X-CandyBar-Request: 1` custom header
fn check_csrf_and_host(headers: &HeaderMap, ctx: &ApiContext) -> Option<Response> {
    if let Some(err_resp) = validate_api_host(headers, ctx) {
        return Some(err_resp);
    }

    if let Some(raw_origin) = headers.get(header::ORIGIN) {
        let Ok(origin_str) = raw_origin.to_str() else {
            return Some(json_error(
                StatusCode::FORBIDDEN,
                "INVALID_ORIGIN",
                "Malformed Origin header.",
                None,
            ));
        };
        let Ok(uri) = origin_str.trim().parse::<Uri>() else {
            return Some(json_error(
                StatusCode::FORBIDDEN,
                "INVALID_ORIGIN",
                "Invalid Origin URI.",
                None,
            ));
        };
        let valid_scheme = uri.scheme_str() == Some("http");
        let no_extra = uri
            .path_and_query()
            .map(|pq| pq.as_str() == "/")
            .unwrap_or(true);
        let auth_ok = uri
            .authority()
            .map(|a| is_portal_host(a.as_str(), ctx))
            .unwrap_or(false);
        if !valid_scheme || !no_extra || !auth_ok {
            return Some(json_error(
                StatusCode::FORBIDDEN,
                "INVALID_ORIGIN",
                "Cross-origin requests are not permitted.",
                None,
            ));
        }
    }

    let custom_hdr_ok = headers
        .get("x-candybar-request")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim() == "1")
        .unwrap_or(false);
    if !custom_hdr_ok {
        return Some(json_error(
            StatusCode::FORBIDDEN,
            "MISSING_CSRF_HEADER",
            "Missing required X-CandyBar-Request header.",
            None,
        ));
    }

    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().starts_with("application/json"))
        .unwrap_or(false);
    if !is_json {
        return Some(json_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "INVALID_CONTENT_TYPE",
            "Content-Type must be application/json.",
            None,
        ));
    }

    None
}

/// Build an OS-safe captive portal `302 Found` redirect to `http://<gateway>/`.
/// Never uses 301/308 (avoids permanent browser cache poisoning) and never includes "Success".
pub fn captive_portal_redirect(ctx: &ApiContext) -> Response {
    let target = portal_base_url(ctx);
    let body = format!(
        "<!doctype html><html><head><title>CandyBar Wi-Fi Setup</title></head><body>Redirecting to <a href=\"{target}\">CandyBar Wi-Fi Setup</a>...</body></html>"
    );
    let mut res = (StatusCode::FOUND, body).into_response();
    let headers = res.headers_mut();
    if let Ok(loc) = HeaderValue::from_str(&target) {
        headers.insert(header::LOCATION, loc);
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, max-age=0"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    res
}

/// Root and asset handler that first intercepts any foreign `Host` header (OS captive portal probes).
pub async fn index_or_redirect(State(ctx): State<ApiContext>, req: Request) -> Response {
    match req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        Some(host) if is_portal_host(host, &ctx) => serve_embedded_asset("index.html"),
        _ => captive_portal_redirect(&ctx),
    }
}

pub async fn static_asset(State(ctx): State<ApiContext>, req: Request) -> Response {
    match req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        Some(host) if is_portal_host(host, &ctx) => serve_embedded_asset(req.uri().path()),
        _ => captive_portal_redirect(&ctx),
    }
}

/// Explicit captive portal probe endpoints (Android, iOS/macOS CNA, Windows NCSI, Linux NM, Firefox)
/// plus catch-all fallback for any unknown URL in AP mode.
pub async fn captive_fallback(State(ctx): State<ApiContext>, _req: Request) -> Response {
    captive_portal_redirect(&ctx)
}

/// `GET /api/v1/captive-portal` (RFC 8908 Captive Portal API).
pub async fn get_captive_portal_api(State(ctx): State<ApiContext>) -> Response {
    let snap = ctx.shared.status_rx.borrow().clone();
    let is_captive = matches!(
        snap.fsm_state,
        ServiceState::ApMode | ServiceState::ApStarting | ServiceState::Connecting
    );
    let url = portal_base_url(&ctx);

    let payload = if is_captive {
        serde_json::json!({
            "captive": true,
            "user-portal-url": url,
            "venue-info-url": url,
            "can-extend-session": false
        })
    } else {
        serde_json::json!({
            "captive": false
        })
    };

    let mut res = (StatusCode::OK, serde_json::to_string(&payload).unwrap()).into_response();
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/captive+json"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    res
}

/// `GET /healthz`
pub async fn get_healthz(State(ctx): State<ApiContext>) -> Response {
    let snap = ctx.shared.status_rx.borrow().clone();
    let body = serde_json::json!({
        "ok": true,
        "state": snap.fsm_state.api_state(),
        "fsm_state": snap.fsm_state,
        "uptime_sec": snap.started_at.elapsed().as_secs(),
    });
    let mut res = (StatusCode::OK, Json(body)).into_response();
    attach_api_security_headers(res.headers_mut());
    res
}

/// `GET /api/v1/status`
pub async fn get_status(State(ctx): State<ApiContext>, headers: HeaderMap) -> Response {
    if let Some(resp) = validate_api_host(&headers, &ctx) {
        return resp;
    }

    let snap = ctx.shared.status_rx.borrow().clone();
    let last_scan_age = snap.last_scan_at.map(|t| t.elapsed().as_secs());

    let cooldown_remaining = {
        let rl = ctx.shared.rate_limiter.lock().await;
        if let Some(last) = rl.last_scan_trigger {
            let cooldown = Duration::from_secs(ctx.shared.config.portal.scan_cooldown_secs);
            cooldown.saturating_sub(last.elapsed()).as_secs()
        } else {
            0
        }
    };

    let last_error_json = snap.last_error.as_ref().map(|e| {
        serde_json::json!({
            "attempt_id": e.attempt_id,
            "ssid": e.ssid,
            "hidden": e.hidden,
            "security": e.security,
            "code": e.code,
            "message": e.message,
            "occurred_ago_sec": e.occurred_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
        })
    });

    let body = serde_json::json!({
        "state": snap.fsm_state.api_state(),
        "fsm_state": snap.fsm_state,
        "hostname_conflict": snap.hostname_conflict,
        "active_fqdn": snap.active_fqdn,
        "device": {
            "name": snap.device_name,
            "hostname": snap.hostname_fqdn,
            "target_url": snap.target_url,
            "ap_ssid": snap.ap_ssid,
            "ap_ip": snap.ap_ip.to_string(),
            "firmware_version": env!("CARGO_PKG_VERSION"),
        },
        "scan": {
            "in_progress": snap.scan_in_progress,
            "last_scan_age_sec": last_scan_age,
            "cooldown_remaining_sec": cooldown_remaining,
        },
        "connection": {
            "ssid": snap.connected_ssid,
            "ip_address": snap.connected_ip.map(|ip| ip.to_string()),
            "attempt_id": snap.active_attempt_id,
        },
        "last_error": last_error_json,
    });

    let mut res = (StatusCode::OK, Json(body)).into_response();
    attach_api_security_headers(res.headers_mut());
    res
}

/// `GET /api/v1/networks`
pub async fn get_networks(State(ctx): State<ApiContext>, headers: HeaderMap) -> Response {
    if let Some(resp) = validate_api_host(&headers, &ctx) {
        return resp;
    }

    let snap = ctx.shared.status_rx.borrow().clone();
    let nets = ctx.shared.networks.read().await.clone();
    let body = serde_json::json!({
        "scanning": snap.scan_in_progress,
        "scanned_age_sec": snap.last_scan_at.map(|t| t.elapsed().as_secs()),
        "networks": nets,
    });
    let mut res = (StatusCode::OK, Json(body)).into_response();
    attach_api_security_headers(res.headers_mut());
    res
}

/// `POST /api/v1/scan`
pub async fn post_scan(State(ctx): State<ApiContext>, headers: HeaderMap) -> Response {
    if let Some(resp) = check_csrf_and_host(&headers, &ctx) {
        return resp;
    }

    let snap = ctx.shared.status_rx.borrow().clone();
    if snap.fsm_state != ServiceState::ApMode || ctx.shared.connect_in_flight.load(Ordering::SeqCst)
    {
        return json_error(
            StatusCode::CONFLICT,
            "CONNECT_IN_PROGRESS",
            "Cannot scan while a connection transition is active.",
            None,
        );
    }

    {
        let mut rl = ctx.shared.rate_limiter.lock().await;
        let cooldown = Duration::from_secs(ctx.shared.config.portal.scan_cooldown_secs);
        if let Some(last) = rl.last_scan_trigger {
            let elapsed = last.elapsed();
            if elapsed < cooldown {
                let wait = (cooldown - elapsed).as_secs().max(1);
                let mut resp = json_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "SCAN_COOLDOWN",
                    format!("Please wait {wait} seconds before scanning again."),
                    None,
                );
                if let Ok(val) = HeaderValue::from_str(&wait.to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, val);
                }
                return resp;
            }
        }
        rl.last_scan_trigger = Some(Instant::now());
    }

    let (reply_tx, reply_rx) = oneshot::channel();
    if ctx
        .shared
        .cmd_tx
        .try_send(FsmCommand::RequestScan { reply: reply_tx })
        .is_err()
    {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_BUSY",
            "Provisioning service is currently transitioning.",
            None,
        );
    }

    match reply_rx.await {
        Ok(Ok(ScanTriggerResult::Completed(networks))) => {
            let mut res = (
                StatusCode::OK,
                Json(serde_json::json!({
                    "scanning": false,
                    "scanned_age_sec": 0,
                    "networks": networks,
                })),
            )
                .into_response();
            attach_api_security_headers(res.headers_mut());
            res
        }
        Ok(Ok(ScanTriggerResult::StartedAsync {
            estimated_duration_ms,
        })) => {
            let mut res = (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "scanning": true,
                    "estimated_duration_ms": estimated_duration_ms,
                })),
            )
                .into_response();
            attach_api_security_headers(res.headers_mut());
            res
        }
        Ok(Err(e)) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SCAN_FAILED",
            e.to_string(),
            None,
        ),
        Err(_) => json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SCAN_CANCELLED",
            "Scan request could not be completed.",
            None,
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectRequestPayload {
    pub ssid: String,
    #[serde(default)]
    pub password: SecretString,
    #[serde(default = "default_security")]
    pub security: WifiSecurity,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default = "default_true")]
    pub auto_connect: bool,
    #[serde(default)]
    pub use_saved: bool,
}

fn default_security() -> WifiSecurity {
    WifiSecurity::Wpa2
}

fn default_true() -> bool {
    true
}

/// `POST /api/v1/connect`
pub async fn post_connect(
    State(ctx): State<ApiContext>,
    headers: HeaderMap,
    Json(payload): Json<ConnectRequestPayload>,
) -> Response {
    if let Some(resp) = check_csrf_and_host(&headers, &ctx) {
        return resp;
    }

    // 1. Validate inputs FIRST so form typos never consume rate-limit quota or single-flight lock
    if let Err(err) = validate_connect_inputs(
        &payload.ssid,
        payload.password.expose_secret(),
        payload.security,
        payload.use_saved,
    ) {
        return match err {
            CandyBarError::Validation {
                code,
                message,
                field,
            } => json_error(StatusCode::BAD_REQUEST, code, message, field),
            other => json_error(
                StatusCode::BAD_REQUEST,
                "INVALID_REQUEST",
                other.to_string(),
                None,
            ),
        };
    }

    // 2. Persistent rate limit across AP restarts (max 5 valid attempts per 60s)
    {
        let mut rl = ctx.shared.rate_limiter.lock().await;
        let now = Instant::now();
        rl.connect_timestamps
            .retain(|t| now.duration_since(*t) < Duration::from_secs(60));
        if rl.connect_timestamps.len() >= 5 {
            return json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "Too many connection attempts. Please wait a moment and try again.",
                None,
            );
        }
        rl.connect_timestamps.push(now);
    }

    // 3. Atomic single-flight lock BEFORE enqueuing prevents TOCTOU race and stale queued commands
    let snap = ctx.shared.status_rx.borrow().clone();
    if snap.fsm_state != ServiceState::ApMode {
        return json_error(
            StatusCode::CONFLICT,
            "CONNECT_IN_PROGRESS",
            "A connection attempt is already in progress.",
            None,
        );
    }
    if ctx
        .shared
        .connect_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return json_error(
            StatusCode::CONFLICT,
            "CONNECT_IN_PROGRESS",
            "A connection attempt is already in progress.",
            None,
        );
    }

    let attempt_id = format!("att_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let secret_pass = if payload.security == WifiSecurity::Open || payload.use_saved {
        None
    } else {
        Some(payload.password)
    };

    let (reply_tx, reply_rx) = oneshot::channel();
    let cmd = FsmCommand::Connect(ConnectCommand {
        attempt_id,
        ssid: payload.ssid,
        password: secret_pass,
        security: payload.security,
        hidden: payload.hidden,
        auto_connect: payload.auto_connect,
        use_saved: payload.use_saved,
        reply: reply_tx,
    });

    if ctx.shared.cmd_tx.try_send(cmd).is_err() {
        ctx.shared.connect_in_flight.store(false, Ordering::SeqCst);
        return json_error(
            StatusCode::CONFLICT,
            "CONNECT_IN_PROGRESS",
            "Provisioning service is already transitioning.",
            None,
        );
    }

    match reply_rx.await {
        Ok(Ok(info)) => {
            let mut res = (StatusCode::ACCEPTED, Json(info)).into_response();
            attach_api_security_headers(res.headers_mut());
            res
        }
        Ok(Err(CandyBarError::Validation {
            code,
            message,
            field,
        })) => {
            ctx.shared.connect_in_flight.store(false, Ordering::SeqCst);
            json_error(StatusCode::BAD_REQUEST, code, message, field)
        }
        Ok(Err(e)) => {
            ctx.shared.connect_in_flight.store(false, Ordering::SeqCst);
            json_error(
                StatusCode::CONFLICT,
                "CONNECT_REJECTED",
                e.to_string(),
                None,
            )
        }
        Err(_) => {
            ctx.shared.connect_in_flight.store(false, Ordering::SeqCst);
            json_error(
                StatusCode::CONFLICT,
                "CONNECT_IN_PROGRESS",
                "Provisioning request could not be accepted.",
                None,
            )
        }
    }
}
