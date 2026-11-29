pub mod assets;
pub mod handlers;

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tracing::{info, warn};

use crate::error::CandyBarError;
use crate::portal::handlers::{
    captive_fallback, get_captive_portal_api, get_healthz, get_networks, get_status,
    index_or_redirect, post_connect, post_scan, static_asset, ApiContext,
};
use crate::state::PortalSharedState;

/// Build the complete Axum router (reused directly in integration tests via `tower::ServiceExt::oneshot`).
pub fn build_router(shared: PortalSharedState) -> Router {
    let ctx = ApiContext { shared };

    Router::new()
        // Portal UI & embedded static assets
        .route("/", get(index_or_redirect))
        .route("/app.css", get(static_asset))
        .route("/app.js", get(static_asset))
        .route("/favicon.ico", get(static_asset))
        // Provisioning JSON API
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/networks", get(get_networks))
        .route("/api/v1/scan", post(post_scan))
        .route("/api/v1/connect", post(post_connect))
        .route("/api/v1/captive-portal", get(get_captive_portal_api))
        .route("/healthz", get(get_healthz))
        // Explicit OS Captive Portal probe routes (Android, Apple CNA, Windows NCSI, Linux NM, Firefox)
        .route("/generate_204", get(captive_fallback))
        .route("/gen_204", get(captive_fallback))
        .route("/mobile/status.php", get(captive_fallback))
        .route("/hotspot-detect.html", get(captive_fallback))
        .route("/library/test/success.html", get(captive_fallback))
        .route("/connecttest.txt", get(captive_fallback))
        .route("/ncsi.txt", get(captive_fallback))
        .route("/redirect", get(captive_fallback))
        .route("/canonical.html", get(captive_fallback))
        .route("/success.txt", get(captive_fallback))
        .route("/check_network_status.txt", get(captive_fallback))
        .route("/static/hotspot.txt", get(captive_fallback))
        .route("/connectivity-check.html", get(captive_fallback))
        // Catch-all redirects any unknown browser URL to http://<gateway>/
        .fallback(captive_fallback)
        .layer(ConcurrencyLimitLayer::new(32))
        .layer(DefaultBodyLimit::max(4096))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(10),
        ))
        .with_state(ctx)
}

/// Handle to a running AP-bound captive portal HTTP server.
pub struct PortalServerHandle {
    shutdown_tx: Option<oneshot::Sender<()>>,
    join_handle: JoinHandle<()>,
    bound_addr: SocketAddr,
}

impl PortalServerHandle {
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), self.join_handle).await;
        info!(addr = %self.bound_addr, "Captive portal HTTP server stopped");
    }
}

/// Bind and launch the HTTP server strictly on `bind_addr` (e.g., `192.168.4.1:80`).
pub async fn start_portal_server(
    bind_addr: SocketAddr,
    shared: PortalSharedState,
) -> Result<PortalServerHandle, CandyBarError> {
    let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
        CandyBarError::Io(std::io::Error::new(
            e.kind(),
            format!("failed to bind captive portal HTTP listener on {bind_addr}: {e}"),
        ))
    })?;
    let actual_addr = listener.local_addr()?;
    let app = build_router(shared);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let join_handle = tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async {
            let _ = shutdown_rx.await;
        });
        if let Err(e) = server.await {
            warn!(error = %e, "Captive portal HTTP server terminated with error");
        }
    });

    info!(addr = %actual_addr, "Captive portal HTTP server listening");
    Ok(PortalServerHandle {
        shutdown_tx: Some(shutdown_tx),
        join_handle,
        bound_addr: actual_addr,
    })
}
