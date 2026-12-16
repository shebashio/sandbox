//! Exports audit records as OpenTelemetry log records over OTLP
//! (HTTP/protobuf), so a copy leaves the machine as each line is written.
//!
//! Each record becomes one log record: body = the kind, severity from the
//! level, attributes = the event's fields plus `audit.seq`, `audit.hash`,
//! `audit.prev`, `audit.ts` and `audit.target`, so the receiving side can
//! check the chain too. The SDK batches and exports from its own thread;
//! export failures never block or fail sbxd.

use std::time::Duration;

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry_otlp::{LogExporter, Protocol, WithExportConfig as _};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::{SdkLogger, SdkLoggerProvider};
use serde_json::Value;

use crate::{Error, Record, Sink};

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// An OTLP log exporter for audit records.
#[derive(Debug)]
pub struct OtlpSink {
    provider: SdkLoggerProvider,
    logger: SdkLogger,
}

impl OtlpSink {
    /// Exports to `endpoint` (the full logs URL, e.g.
    /// `http://collector:4318/v1/logs`), or, with `None`, to where the
    /// standard `OTEL_EXPORTER_OTLP_*` variables say. Headers come from
    /// `OTEL_EXPORTER_OTLP_HEADERS` / `OTEL_EXPORTER_OTLP_LOGS_HEADERS`.
    pub fn new(endpoint: Option<&str>, service_version: &'static str) -> Result<Self, Error> {
        let mut builder = LogExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary);
        if let Some(url) = endpoint {
            builder = builder.with_endpoint(url);
        }
        let exporter = builder.build().map_err(|e| Error::Otlp(e.to_string()))?;
        let resource = Resource::builder()
            .with_service_name("sbxd")
            .with_attribute(opentelemetry::KeyValue::new(
                "service.version",
                service_version,
            ))
            .build();
        let provider = SdkLoggerProvider::builder()
            .with_resource(resource)
            .with_batch_exporter(exporter)
            .build();
        let logger = provider.logger("sbx-audit");
        Ok(Self { provider, logger })
    }
}

fn severity(level: &str) -> (Severity, &'static str) {
    match level {
        "ERROR" => (Severity::Error, "ERROR"),
        "WARN" => (Severity::Warn, "WARN"),
        "DEBUG" => (Severity::Debug, "DEBUG"),
        "TRACE" => (Severity::Trace, "TRACE"),
        _ => (Severity::Info, "INFO"),
    }
}

fn any_value(v: &Value) -> AnyValue {
    match v {
        Value::Bool(b) => AnyValue::Boolean(*b),
        Value::Number(n) => n
            .as_i64()
            .map(AnyValue::Int)
            .or_else(|| n.as_f64().map(AnyValue::Double))
            .unwrap_or_else(|| AnyValue::from(n.to_string())),
        Value::String(s) => AnyValue::from(s.clone()),
        other => AnyValue::from(other.to_string()),
    }
}

impl Sink for OtlpSink {
    fn export(&self, r: &Record) {
        let mut lr = self.logger.create_log_record();
        let (number, text) = severity(&r.level);
        lr.set_severity_number(number);
        lr.set_severity_text(text);
        lr.set_timestamp(std::time::SystemTime::now());
        lr.set_body(AnyValue::from(r.kind.clone()));
        lr.add_attribute("audit.seq", AnyValue::Int(r.seq as i64));
        lr.add_attribute("audit.ts", AnyValue::from(r.ts.clone()));
        lr.add_attribute("audit.hash", AnyValue::from(r.hash.clone()));
        lr.add_attribute("audit.prev", AnyValue::from(r.prev.clone()));
        lr.add_attribute("audit.target", AnyValue::from(r.target.clone()));
        for (k, v) in &r.fields {
            lr.add_attribute(k.clone(), any_value(v));
        }
        self.logger.emit(lr);
    }

    fn shutdown(&self) {
        let _ = self.provider.shutdown_with_timeout(SHUTDOWN_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_keep_their_types() {
        assert_eq!(any_value(&Value::from(7)), AnyValue::Int(7));
        assert_eq!(any_value(&Value::from(true)), AnyValue::Boolean(true));
        assert_eq!(any_value(&Value::from(1.5)), AnyValue::Double(1.5));
        assert_eq!(any_value(&Value::from("x")), AnyValue::from("x".to_owned()));
        assert_eq!(severity("WARN").0, Severity::Warn);
        assert_eq!(severity("anything").1, "INFO");
    }
}
