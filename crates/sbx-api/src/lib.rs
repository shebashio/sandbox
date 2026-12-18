//! sbx-api: the hosted control plane. It serves the same web UI and API as
//! `sbx web` (crate `sbx-web`), behind Cloudflare Access, to many people:
//! each signed-in email maps to a tenant, served by its own sbxd running as
//! its own Linux user. sbx-api adds sign-in ([`access`]), routing and the
//! checks a shared host needs ([`backend`], [`quota`]), metering
//! ([`meter`]), an audit trail ([`audit`]), the admin API ([`admin`]) and
//! metrics ([`metrics`]). Making tenants needs root and is the CLI's job
//! ([`provision`]).
//!
//! The server listens on plain HTTP on loopback: cloudflared is the only
//! way in, and terminates TLS at the edge (docs/hosting.md).

#![deny(unsafe_code)] // allowed only in `privsep`, for pre_exec and fd 3

pub mod access;
pub mod admin;
pub mod audit;
pub mod backend;
pub mod keys;
pub mod meter;
pub mod metrics;
pub mod privsep;
pub mod provision;
pub mod quota;
pub mod store;

#[cfg(test)]
mod e2e;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::routing::get;
use clap::Args;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::access::{AccessApp, CfAccess};
use crate::backend::Tenants;
use crate::keys::{FileKeys, HttpsKeys, KeySource};
use crate::meter::Meter;
use crate::metrics::Metrics;
use crate::store::Store;

/// Where the host keeps sbx-api's and the tenants' state. Shared by the
/// server and the `tenant` commands.
#[derive(Debug, Clone, Args)]
pub struct Layout {
    /// The tenant store.
    #[arg(
        long,
        env = "SBX_API_DB",
        default_value = "/var/lib/sbx-api/sbx-api.db"
    )]
    pub db: PathBuf,
    /// sbx-api's audit log directory.
    #[arg(
        long,
        env = "SBX_API_AUDIT_DIR",
        default_value = "/var/lib/sbx-api/audit"
    )]
    pub audit_dir: PathBuf,
    /// Where each tenant's sbxd socket is: `<dir>/<n>/sbxd.sock`.
    #[arg(long, env = "SBX_API_RUNTIME_DIR", default_value = "/run/sbx/tenants")]
    pub runtime_dir: PathBuf,
    /// Where each tenant's home is: `<dir>/<n>`.
    #[arg(
        long,
        env = "SBX_API_TENANT_ROOT",
        default_value = "/var/lib/sbx/tenants"
    )]
    pub tenant_root: PathBuf,
}

#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    #[command(flatten)]
    pub layout: Layout,
    /// Where to listen: loopback, for cloudflared to reach.
    #[arg(long, env = "SBX_API_LISTEN", default_value = "127.0.0.1:8080")]
    pub listen: SocketAddr,
    /// Where `/metrics` is served: keep it off the public hostname.
    #[arg(long, env = "SBX_API_METRICS_LISTEN", default_value = "127.0.0.1:9464")]
    pub metrics_listen: SocketAddr,
    /// Terminals open at once across every tenant (each tenant may have
    /// 8 of them).
    #[arg(long, env = "SBX_API_MAX_TERMINALS", default_value_t = 512)]
    pub max_terminals: usize,
    /// The public hostname people use (`sbx.example.com`); requests naming
    /// any other host are refused.
    #[arg(long, env = "SBX_API_PUBLIC_HOST")]
    pub public_host: String,
    /// The Cloudflare Access team: `<team>` of `<team>.cloudflareaccess.com`.
    #[arg(
        long,
        env = "SBX_API_ACCESS_TEAM",
        required_unless_present = "insecure_test_issuer"
    )]
    pub access_team: Option<String>,
    /// The Access application's AUD tag.
    #[arg(long, env = "SBX_API_ACCESS_AUD")]
    pub access_aud: String,
    /// Admins' emails (repeat, or comma-separate in the variable).
    #[arg(long = "admin", env = "SBX_API_ADMINS", value_delimiter = ',')]
    pub admins: Vec<String>,
    /// TESTING ONLY: accept tokens from this issuer, verified with the keys
    /// in `--test-jwks`, instead of Cloudflare Access; plain-http origins
    /// are accepted too. Never use it where people sign in.
    #[arg(
        long,
        value_name = "ISSUER",
        requires = "test_jwks",
        conflicts_with = "access_team"
    )]
    pub insecure_test_issuer: Option<String>,
    /// TESTING ONLY: the key set for `--insecure-test-issuer`.
    #[arg(long, value_name = "FILE", requires = "insecure_test_issuer")]
    pub test_jwks: Option<PathBuf>,
}

/// `https://<team>.cloudflareaccess.com`, from a team name or that host.
pub fn access_issuer(team: &str) -> Result<String> {
    let team = team
        .trim()
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .trim_end_matches(".cloudflareaccess.com");
    anyhow::ensure!(
        !team.is_empty() && team.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
        "access team {team:?} is not a team name"
    );
    Ok(format!("https://{team}.cloudflareaccess.com"))
}

/// Runs the server until `signal`.
pub async fn serve(
    args: ServeArgs,
    version: &str,
    signal: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let store = Arc::new(
        Store::open(&args.layout.db)
            .with_context(|| format!("opening the tenant store {}", args.layout.db.display()))?,
    );
    let audit = Arc::new(audit::Audit::open(&args.layout.audit_dir)?);

    let (issuer, source, https): (String, Box<dyn KeySource>, bool) = match (
        &args.insecure_test_issuer,
        &args.test_jwks,
        &args.access_team,
    ) {
        (Some(issuer), Some(jwks), _) => {
            warn!(
                event = "api.insecure_test_issuer",
                issuer = %issuer,
                "TESTING ONLY: tokens from a local key set are accepted; never expose this server"
            );
            (issuer.clone(), Box::new(FileKeys(jwks.clone())), false)
        }
        (_, _, Some(team)) => {
            let issuer = access_issuer(team)?;
            let keys = HttpsKeys::new(&format!("{issuer}/cdn-cgi/access/certs"))?;
            (issuer, Box::new(keys), true)
        }
        _ => anyhow::bail!("--access-team is required"),
    };
    let access = Arc::new(CfAccess::new(
        AccessApp {
            issuer,
            audience: args.access_aud.clone(),
        },
        source,
        store.clone(),
        args.admins.clone(),
    ));
    // A bad team or network shows now, not at the first sign-in; the
    // server still starts, and keys are fetched again when needed.
    if let Err(e) = access.refresh().await {
        warn!(event = "access.keys_failed", error = %e, "cannot fetch Access keys yet");
    }

    let tenants = Tenants::new(
        store.clone(),
        args.layout.runtime_dir.clone(),
        Some(audit.clone()),
    );
    let guard = sbx_web::Guard::new([args.public_host.to_ascii_lowercase()], https);
    let server = sbx_web::Server::new(access, tenants.clone(), guard, version)
        .with_max_terminals(args.max_terminals);
    let meter = Arc::new(Meter::default());
    let admin = admin::Admin {
        store: store.clone(),
        meter: meter.clone(),
        tenants: tenants.clone(),
        audit: Some(audit.clone()),
    };
    let web_state = server.state().clone();
    let server = server.with_routes(admin::routes(admin, web_state));
    let metrics = Arc::new(Metrics::default());
    let app = server.router().layer(axum::middleware::from_fn({
        let m = metrics.clone();
        move |req, next| Metrics::count(m.clone(), req, next)
    }));

    let (stop_tx, stop_rx) = watch::channel(false);
    let stop_tx = Arc::new(stop_tx);
    let metering = tokio::spawn(
        meter
            .clone()
            .run(store.clone(), tenants.clone(), stop_rx.clone()),
    );

    let metrics_app = axum::Router::new().route(
        "/metrics",
        get({
            let (m, meter, state) = (metrics.clone(), meter.clone(), server.state().clone());
            move || async move { metrics::response(m.render(&meter, state.terminals_open())) }
        }),
    );
    let metrics_listener = tokio::net::TcpListener::bind(args.metrics_listen)
        .await
        .with_context(|| format!("binding {}", args.metrics_listen))?;
    let mut metrics_stop = stop_rx.clone();
    let metrics_server = tokio::spawn(async move {
        axum::serve(metrics_listener, metrics_app)
            .with_graceful_shutdown(async move {
                let _ = metrics_stop.wait_for(|s| *s).await;
            })
            .await
    });

    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("binding {}", args.listen))?;
    info!(
        event = "api.start",
        listen = %args.listen,
        metrics = %args.metrics_listen,
        host = %args.public_host,
        version,
    );
    let stop = stop_tx.clone();
    let result = server
        .serve_router(app, listener, async move {
            signal.await;
            let _ = stop.send(true);
        })
        .await;
    // Also when the server failed without being asked to stop.
    let _ = stop_tx.send(true);
    let _ = metering.await;
    let _ = metrics_server.await;
    let a = audit.clone();
    let _ = tokio::task::spawn_blocking(move || a.shutdown()).await;
    info!(event = "api.stopped");
    result.context("the web server failed")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn issuers_from_team_names() {
        assert_eq!(
            access_issuer("shebash").unwrap(),
            "https://shebash.cloudflareaccess.com"
        );
        assert_eq!(
            access_issuer("https://shebash.cloudflareaccess.com/").unwrap(),
            "https://shebash.cloudflareaccess.com"
        );
        assert!(access_issuer("evil.com/x").is_err());
        assert!(access_issuer("").is_err());
    }
}
