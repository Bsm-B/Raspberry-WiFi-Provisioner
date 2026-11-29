use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use tokio::sync::{mpsc, watch, Mutex, RwLock};
use tower::ServiceExt;

use candybar_wifi::config::Config;
use candybar_wifi::portal::build_router;
use candybar_wifi::portal::handlers::RateLimiterState;
use candybar_wifi::state::{PortalSharedState, ServiceSnapshot, ServiceState};

fn make_portal_router(
    state: ServiceState,
) -> (
    axum::Router,
    mpsc::Receiver<candybar_wifi::state::FsmCommand>,
) {
    let cfg = Arc::new(Config::default());
    let mut snap = ServiceSnapshot::from_config(&cfg);
    snap.fsm_state = state;
    let (_tx, rx) = watch::channel(snap);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let shared = PortalSharedState {
        config: cfg,
        status_rx: rx,
        networks: Arc::new(RwLock::new(vec![])),
        cmd_tx,
        rate_limiter: Arc::new(Mutex::new(RateLimiterState::default())),
        connect_in_flight: Arc::new(AtomicBool::new(false)),
    };
    (build_router(shared), cmd_rx)
}

#[tokio::test]
async fn intercepts_all_os_captive_portal_probes_with_302_and_never_returns_success() {
    let (router, _rx) = make_portal_router(ServiceState::ApMode);

    let probes = [
        ("connectivitycheck.gstatic.com", "/generate_204"),
        ("clients3.google.com", "/gen_204"),
        ("captive.apple.com", "/hotspot-detect.html"),
        ("www.apple.com", "/library/test/success.html"),
        ("www.msftconnecttest.com", "/connecttest.txt"),
        ("www.msftconnecttest.com", "/redirect"),
        ("www.msftncsi.com", "/ncsi.txt"),
        ("connectivity-check.ubuntu.com", "/"),
        ("nmcheck.gnome.org", "/check_network_status.txt"),
        ("fedoraproject.org", "/static/hotspot.txt"),
        ("detectportal.firefox.com", "/canonical.html"),
        ("example.com", "/some/random/page"),
    ];

    for (host, path) in probes {
        let req = Request::builder()
            .uri(path)
            .header(header::HOST, host)
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FOUND,
            "probe {host}{path} must return 302 Found (never 301)"
        );
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "http://192.168.4.1/",
            "probe {host}{path} must redirect to IP gateway to avoid .local CNA stalls"
        );
        let cc = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cc.contains("no-store"));

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(
            !text.contains("Success"),
            "probe response for {host}{path} must NEVER contain 'Success' (triggers iOS CNA dismissal)"
        );
    }
}

#[tokio::test]
async fn serves_portal_ui_on_both_ip_and_mdns_hostname_with_strict_csp() {
    let (router, _rx) = make_portal_router(ServiceState::ApMode);

    for host in ["192.168.4.1", "candybar.local"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "Host {host} should serve UI");
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&body);
        assert!(html.contains("CandyBar Wi-Fi Setup"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("http://cdn"));
    }
}

#[tokio::test]
async fn rfc8908_captive_portal_api_returns_spec_compliant_json() {
    let (router, _rx) = make_portal_router(ServiceState::ApMode);
    let resp = router
        .oneshot(
            Request::builder()
                .uri("/api/v1/captive-portal")
                .header(header::HOST, "192.168.4.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/captive+json"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["captive"], true);
    assert_eq!(json["user-portal-url"], "http://192.168.4.1/");
}

#[tokio::test]
async fn security_blocks_dns_rebinding_origin_bypasses_csrf_and_invalid_inputs() {
    let (router, _rx) = make_portal_router(ServiceState::ApMode);

    // 1. DNS rebinding on GET /api/v1/networks & /api/v1/status (foreign or missing Host) -> 403
    for uri in ["/api/v1/networks", "/api/v1/status"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "evil.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "foreign Host on {uri}"
        );

        let resp_no_host = router
            .clone()
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp_no_host.status(),
            StatusCode::FORBIDDEN,
            "missing Host on {uri}"
        );
    }

    // 2. Origin userinfo bypass (`http://192.168.4.1:80@evil.com`), wrong port, 127.0.0.1 -> 403
    for bad_origin in [
        "http://evil.example.com",
        "http://192.168.4.1:80@evil.com",
        "http://192.168.4.1:9999",
        "http://127.0.0.1",
        "https://192.168.4.1",
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/connect")
                    .header(header::HOST, "192.168.4.1")
                    .header(header::ORIGIN, bad_origin)
                    .header("x-candybar-request", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"ssid":"Home","password":"password123"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "Origin {bad_origin} must be blocked"
        );
    }

    // 3. Missing X-CandyBar-Request CSRF header -> 403
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/connect")
                .header(header::HOST, "192.168.4.1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"ssid":"Home","password":"password123"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4. Oversized payload (> 4 KiB) -> 413 Payload Too Large
    let big = format!(
        "{{\"ssid\":\"{}\",\"password\":\"12345678\"}}",
        "A".repeat(5000)
    );
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/connect")
                .header(header::HOST, "192.168.4.1")
                .header("x-candybar-request", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(big))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 5. Validation typos do NOT consume rate-limit quota (send 7 short-password attempts -> all 400, never 429)
    for _ in 0..7 {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/connect")
                    .header(header::HOST, "candybar.local")
                    .header("x-candybar-request", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"ssid":"Home","password":"short","security":"wpa2"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 6. Unknown fields rejected (serde deny_unknown_fields)
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/connect")
                .header(header::HOST, "192.168.4.1")
                .header("x-candybar-request", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"ssid":"Home","password":"password123","injected":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 7. Single-flight conflict when already connecting -> 409 Conflict
    let (busy_router, _rx2) = make_portal_router(ServiceState::Connecting);
    let resp = busy_router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/connect")
                .header(header::HOST, "192.168.4.1")
                .header("x-candybar-request", "1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"ssid":"Home","password":"password123","security":"wpa2"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}
