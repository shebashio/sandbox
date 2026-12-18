//! The browser app, embedded at build time (see build.rs). Any path that is
//! not a file and does not look like one gets `index.html`, so the app's own
//! routes (`/sandboxes/demo`) survive a reload.

use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use include_dir::{Dir, File, include_dir};

static DIST: Dir<'_> = include_dir!("$OUT_DIR/dist");

/// Whether this binary carries the real app rather than the stub page.
pub const BUILT: bool = cfg!(web_ui_built);

fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn respond(path: &str, file: &'static File<'static>) -> Response {
    // Vite names files under assets/ by their content hash.
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (header::CONTENT_TYPE, content_type(path)),
            (header::CACHE_CONTROL, cache),
        ],
        file.contents(),
    )
        .into_response()
}

/// Serves `uri` from the embedded app.
pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if let Some(f) = DIST.get_file(path).filter(|_| !path.is_empty()) {
        return respond(path, f);
    }
    let last = path.rsplit('/').next().unwrap_or_default();
    if path.starts_with("api/") || last.contains('.') {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    match DIST.get_file("index.html") {
        Some(f) => respond("index.html", f),
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[tokio::test]
    async fn app_routes_get_the_index_and_missing_files_do_not() {
        let r = serve("/sandboxes/demo".parse().unwrap()).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(
            serve("/nope.js".parse().unwrap()).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            serve("/api/v1/x".parse().unwrap()).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            serve("/../Cargo.toml".parse().unwrap()).await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn content_types_by_extension() {
        assert_eq!(
            content_type("assets/index-abc.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type("fonts/x.ttf"), "font/ttf");
        assert_eq!(content_type("blob"), "application/octet-stream");
    }
}
