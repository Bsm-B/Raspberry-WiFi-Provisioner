use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "web/"]
struct WebAssets;

const FAVICON_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 38 38"><rect width="38" height="38" rx="10" fill="#C93647"/><rect x="8" y="10" width="9" height="8" rx="2" fill="#FFF"/><rect x="20" y="10" width="9" height="8" rx="2" fill="#FFF" fill-opacity=".82"/><rect x="8" y="21" width="9" height="8" rx="2" fill="#FFF" fill-opacity=".82"/><rect x="20" y="21" width="9" height="8" rx="2" fill="#FFF"/></svg>"##;

const STRICT_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

pub fn serve_embedded_asset(path: &str) -> Response {
    let trimmed = path.trim_start_matches('/');
    let file_name = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    if file_name == "favicon.ico" {
        return build_asset_response("image/svg+xml", FAVICON_SVG.to_vec());
    }

    match WebAssets::get(file_name) {
        Some(content) => {
            let mime = match file_name {
                "index.html" => "text/html; charset=utf-8",
                "app.css" => "text/css; charset=utf-8",
                "app.js" => "application/javascript; charset=utf-8",
                _ => "application/octet-stream",
            };
            build_asset_response(mime, content.data.into_owned())
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn build_asset_response(content_type: &'static str, body: Vec<u8>) -> Response {
    let mut res = (StatusCode::OK, body).into_response();
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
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
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
    );
    res
}
