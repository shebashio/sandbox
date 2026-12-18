//! Prometheus metrics, in the text exposition format, on their own
//! listener (loopback by default): never behind the public hostname.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::meter::Meter;
use crate::store::tenant_id;

#[derive(Debug, Default)]
pub struct Metrics {
    /// HTTP responses by status class: 1xx..5xx.
    responses: [AtomicU64; 5],
}

impl Metrics {
    /// Counts a response.
    pub async fn count(metrics: Arc<Self>, req: Request, next: Next) -> Response {
        let resp = next.run(req).await;
        let class = usize::from(resp.status().as_u16() / 100).clamp(1, 5) - 1;
        metrics.responses[class].fetch_add(1, Ordering::Relaxed);
        resp
    }

    /// The exposition text.
    pub fn render(&self, meter: &Meter, terminals_open: usize) -> String {
        let mut out = String::new();
        let mut put = |name: &str, help: &str, kind: &str, lines: &[(String, u64)]| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (labels, v) in lines {
                let _ = writeln!(out, "{name}{labels} {v}");
            }
        };
        put(
            "sbx_api_http_responses_total",
            "HTTP responses by status class.",
            "counter",
            &(1..=5)
                .map(|c| {
                    (
                        format!("{{code=\"{c}xx\"}}"),
                        self.responses[c - 1].load(Ordering::Relaxed),
                    )
                })
                .collect::<Vec<_>>(),
        );
        put(
            "sbx_api_terminals_open",
            "Terminal sessions open now.",
            "gauge",
            &[(String::new(), terminals_open as u64)],
        );
        put(
            "sbx_api_meter_errors_total",
            "Tenants the meter could not read, and store failures.",
            "counter",
            &[(String::new(), meter.errors.load(Ordering::Relaxed))],
        );
        let mut latest: Vec<_> = meter.latest().into_iter().collect();
        latest.sort_by_key(|(n, _)| *n);
        let per = |f: &dyn Fn(&crate::quota::Current) -> u64| {
            latest
                .iter()
                .map(|(n, c)| (format!("{{tenant=\"{}\"}}", tenant_id(*n)), f(c)))
                .collect::<Vec<_>>()
        };
        put(
            "sbx_api_tenant_sandboxes",
            "Sandboxes per tenant, as last metered.",
            "gauge",
            &per(&|c| u64::from(c.sandboxes)),
        );
        put(
            "sbx_api_tenant_running_sandboxes",
            "Running sandboxes per tenant, as last metered.",
            "gauge",
            &per(&|c| u64::from(c.running)),
        );
        put(
            "sbx_api_tenant_running_cpus",
            "vCPUs of running sandboxes per tenant, as last metered.",
            "gauge",
            &per(&|c| u64::from(c.cpus)),
        );
        out
    }
}

/// `GET /metrics`.
pub fn response(text: String) -> Response {
    (
        [(
            http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        text,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn renders_the_exposition_format() {
        let m = Metrics::default();
        m.responses[1].fetch_add(3, Ordering::Relaxed);
        let text = m.render(&Meter::default(), 2);
        assert!(text.contains("# TYPE sbx_api_http_responses_total counter\n"));
        assert!(text.contains("sbx_api_http_responses_total{code=\"2xx\"} 3\n"));
        assert!(text.contains("sbx_api_terminals_open 2\n"));
        assert!(text.ends_with('\n'));
    }
}
