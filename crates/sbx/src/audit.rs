//! `sbx audit`: the daemon's hash-chained audit log. Read straight from the
//! state directory; no daemon needed.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use clap::Subcommand;
use sbx_audit::explorer::{Search, SearchError, search};

#[derive(Debug, Subcommand)]
pub enum AuditCmd {
    /// Search verified, redacted events, newest first.
    Search {
        /// Case-insensitive substring of a displayed field.
        #[arg(long, default_value = "")]
        q: String,
        /// Sandbox ID prefix.
        #[arg(long, default_value = "")]
        sandbox: String,
        #[arg(long, default_value = "")]
        kind: String,
        #[arg(long, default_value = "")]
        level: String,
        /// Inclusive UTC timestamp (RFC3339 ending in Z).
        #[arg(long, default_value = "")]
        since: String,
        /// Inclusive UTC timestamp (RFC3339 ending in Z).
        #[arg(long, default_value = "")]
        until: String,
        /// Only sequences below this cursor.
        #[arg(long)]
        before: Option<u64>,
        /// Page size (1–200).
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Check that no line of the audit log was changed, removed, inserted or
    /// reordered. Exits 1 if the chain is broken.
    Verify {
        #[arg(long)]
        json: bool,
    },
}

/// The audit log directory of the daemon state directory `home` (or the
/// default one).
pub fn dir_for(home: Option<&Path>) -> Result<PathBuf> {
    let home = match home {
        Some(h) => h.to_owned(),
        None => sbx_proto::local::default_home()
            .context("cannot find the user data directory; set SBX_HOME")?,
    };
    Ok(home.join("audit"))
}

pub fn run(dir: &Path, cmd: AuditCmd) -> Result<i32> {
    match cmd {
        AuditCmd::Search {
            q,
            sandbox,
            kind,
            level,
            since,
            until,
            before,
            limit,
            json,
        } => {
            let page = search(
                dir,
                Search {
                    q,
                    sandbox,
                    kind,
                    level,
                    since,
                    until,
                    before,
                    limit: Some(limit),
                },
            )?;
            if json {
                println!("{}", serde_json::to_string(&page)?);
            } else {
                println!(
                    "Verified {} records{}",
                    page.verified_records,
                    if page.from_genesis {
                        ""
                    } else {
                        " (older history missing)"
                    }
                );
                for e in page.entries {
                    println!(
                        "{} {} {} {} {}",
                        e.seq,
                        e.ts,
                        e.level,
                        e.kind,
                        e.sandbox.as_deref().unwrap_or("-")
                    );
                }
                if let Some(cursor) = page.next_before {
                    println!("More matches available with --before {cursor}");
                }
            }
            Ok(0)
        }
        AuditCmd::Verify { json } => verify(dir, json),
    }
}

fn verify(dir: &Path, json: bool) -> Result<i32> {
    if !dir.join(sbx_audit::CURRENT).exists() {
        anyhow::bail!(
            "no audit log in {} (has sbxd run with this home?)",
            dir.display()
        );
    }
    let result = sbx_audit::verify(dir);
    if json {
        let v = match &result {
            Ok(r) => serde_json::json!({
                "ok": true,
                "files": r.files,
                "records": r.records,
                "first_seq": r.first_seq,
                "last_seq": r.last_seq,
                "last_hash": r.last_hash,
                "from_genesis": r.from_genesis,
            }),
            Err(e) => serde_json::json!({
                "ok": false,
                "file": e.file,
                "line": e.line,
                "reason": e.reason,
            }),
        };
        println!("{v}");
    } else {
        match &result {
            Ok(r) => {
                println!(
                    "audit log intact: {} events (seq {}-{}) in {} file{}",
                    r.records,
                    r.first_seq,
                    r.last_seq,
                    r.files,
                    if r.files == 1 { "" } else { "s" }
                );
                println!("last hash {}", r.last_hash);
                if !r.from_genesis {
                    println!(
                        "note: the log starts at seq {}; older files were removed",
                        r.first_seq
                    );
                }
            }
            Err(e) => eprintln!("sbx: audit log broken at {e}"),
        }
    }
    Ok(if result.is_ok() { 0 } else { 1 })
}

pub(crate) fn routes(dir: PathBuf, state: std::sync::Arc<sbx_web::AppState>) -> Router {
    Router::new()
        .route("/api/v1/audit/search", post(search_api))
        .with_state(dir)
        .layer(axum::extract::DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn_with_state(
            state,
            sbx_web::require_principal,
        ))
}

async fn search_api(
    axum::extract::State(dir): axum::extract::State<PathBuf>,
    input: Result<Json<Search>, axum::extract::rejection::JsonRejection>,
) -> Response {
    static SCANS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let error = |status: StatusCode, message: String| {
        (status, Json(serde_json::json!({"message":message}))).into_response()
    };
    let Ok(Json(filters)) = input else {
        return error(StatusCode::BAD_REQUEST, SearchError::Invalid.to_string());
    };
    let Ok(permit) = SCANS.try_acquire() else {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "Audit search in progress. Retry shortly.".into(),
        );
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        search(&dir, filters)
    })
    .await
    .unwrap_or(Err(SearchError::Verification));
    match result {
        Ok(page) => Json(page).into_response(),
        Err(e) => error(
            match e {
                SearchError::Invalid => StatusCode::BAD_REQUEST,
                SearchError::Missing => StatusCode::NOT_FOUND,
                SearchError::Verification => StatusCode::INTERNAL_SERVER_ERROR,
            },
            e.to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use sbx_web::{Authenticator, Guard, LocalBackend, LocalToken, Server};
    use std::sync::Arc;
    use tonic::codegen::Service;

    #[tokio::test]
    async fn audit_route_requires_a_session_and_redacts_fields() {
        let dir = tempfile::tempdir().unwrap();
        let log = sbx_audit::AuditLog::open(dir.path()).unwrap();
        let mut fields = serde_json::Map::new();
        fields.insert("program".into(), "private-value".into());
        log.append(sbx_audit::Event::internal("sandbox.exec", fields))
            .unwrap();
        let auth = Arc::new(LocalToken::generate().unwrap());
        let session = auth.exchange(auth.token()).unwrap();
        let server = Server::new(
            auth,
            Arc::new(LocalBackend::new(dir.path().join("socket"))),
            Guard::new(vec!["localhost".into()], false),
            "test",
        );
        let audit = routes(dir.path().to_owned(), server.state().clone());
        let server = server.with_routes(audit);
        let mut app = server.router();
        let request = |cookie: &str, body: &'static str| {
            Request::post("/api/v1/audit/search")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .header("x-sbx-request", "1")
                .header("cookie", cookie)
                .body(Body::from(body))
                .unwrap()
        };
        assert_eq!(
            app.call(request("", "{}")).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let cookie = format!("sbx_session={session}");
        assert_eq!(
            app.call(request(&cookie, r#"{"limit":201}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        let response = app.call(request(&cookie, "{}")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 4096).await.unwrap();
        let body = std::str::from_utf8(&bytes).unwrap();
        assert!(body.contains("sandbox.exec"));
        assert!(!body.contains("private-value"));
    }
}
