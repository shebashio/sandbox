//! Network broker actions are private to the shared policy RPCs and stream.
//! They are intentionally absent from the public Kubernetes action dispatcher.
use std::{net::IpAddr, sync::Arc};

use axum::{
    Extension, Json,
    extract::{RawQuery, State},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Profile, authorize, check_http, profiles, transport, wire};
use crate::{ApiError, AppState, Call, Params, Principal, rpc};

const CALL: Call = Call {
    service: "Kubernetes",
    method: "network",
    mutates: false,
};
const LEGACY: &str = "Destination unavailable (legacy gateway)";
const REDACTED: &str = "Destination redacted";

fn invalid() -> ApiError {
    ApiError::bad_request("Invalid network log request")
}

#[derive(Serialize)]
#[serde(tag = "action", rename = "network")]
struct Request {
    sandbox: String,
    limit: u32,
}

impl Request {
    fn line(&self) -> Result<Vec<u8>, ApiError> {
        if !(1..=5000).contains(&self.limit)
            || (!self.sandbox.is_empty() && !wire::valid_id(&self.sandbox))
        {
            return Err(invalid());
        }
        let mut line = serde_json::to_vec(self).map_err(|_| invalid())?;
        line.push(b'\n');
        Ok(line)
    }

    fn response(&self, bytes: &[u8]) -> Result<Value, ApiError> {
        wire::decode(bytes, |log: &LogResponse| {
            log.entries.len() <= self.limit as usize
                && log.entries.iter().all(|e| e.valid(&self.sandbox))
        })
    }
}

// Unlike protobuf's permissive decoder, require explicit fields, canonical
// decimal strings and no secrets (even an empty list).
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LogResponse {
    entries: Vec<LogEntry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct LogEntry {
    sandbox_id: String,
    sandbox_name: String,
    host: String,
    port: u16,
    sni: String,
    allowed: bool,
    rule_id: String,
    rule: String,
    reason: String,
    count: String,
    first_seen_ms: String,
    last_seen_ms: String,
    bytes_up: String,
    bytes_down: String,
    duration_ms: String,
}

fn decimal(s: &str) -> Option<u64> {
    if s.starts_with('+') || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

fn text(s: &str, max: usize, punctuation: &[u8]) -> bool {
    s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
}

// Match the gateway's IP literals and sbx-policy host labels, including
// underscore-prefixed DNS service labels. A numeric suffix requires a real IP.
fn host(s: &str) -> bool {
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    let name = s.strip_suffix('.').unwrap_or(s);
    name.len() <= 253
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        && name.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && text(label, 63, b"-_")
        })
}

impl LogEntry {
    fn valid(&self, sandbox: &str) -> bool {
        let (Some(first), Some(last)) = (decimal(&self.first_seen_ms), decimal(&self.last_seen_ms))
        else {
            return false;
        };
        let destination = if self.host.is_empty() {
            matches!(self.reason.as_str(), LEGACY | REDACTED)
                && self.sni.is_empty()
                && self.rule_id.is_empty()
                && self.rule.is_empty()
        } else {
            !matches!(self.reason.as_str(), LEGACY | REDACTED)
                && host(&self.host)
                && (self.sni.is_empty() || host(&self.sni))
        };
        destination
            && wire::valid_id(&self.sandbox_id)
            && (sandbox.is_empty() || sandbox == self.sandbox_id)
            && wire::valid_name(&self.sandbox_name)
            && text(&self.rule_id, 64, b"_-")
            && text(&self.rule, 264, b"._:*-")
            && text(&self.reason, 512, b" .,:()_[]*-")
            && first <= last
            && last <= 253_402_300_799_999
            && decimal(&self.count).is_some_and(|count| count > 0)
            && [&self.bytes_up, &self.bytes_down, &self.duration_ms]
                .into_iter()
                .all(|s| decimal(s).is_some())
    }
}

pub(crate) struct Network {
    app: Arc<AppState>,
    principal: Principal,
    headers: HeaderMap,
    profile: Profile,
    request: Request,
    line: Vec<u8>,
}

impl Network {
    pub(crate) async fn open(
        app: Arc<AppState>,
        principal: Principal,
        headers: HeaderMap,
        cluster: &str,
        sandbox: String,
        limit: u32,
    ) -> Result<Self, ApiError> {
        check_http(&app, &principal, None)?;
        if !profiles::valid_cluster(cluster) {
            return Err(invalid());
        }
        let request = Request { sandbox, limit };
        let line = request.line()?;
        let visible = profiles::load(&principal).await?;
        let profile = authorize(&visible, cluster, CALL)?.clone();
        Ok(Self {
            app,
            principal,
            headers,
            profile,
            request,
            line,
        })
    }

    // Pin the exact identity and destination for this stream. Recheck after
    // SSH as well, so revocation while a request is in flight drops its data.
    async fn recheck(&self) -> Result<(), ApiError> {
        let current = self.app.auth.authenticate(&self.headers).await?;
        if current != self.principal
            || authorize(&profiles::load(&current).await?, &self.profile.name, CALL)?
                != &self.profile
        {
            return Err(ApiError::forbidden("Network log access changed"));
        }
        Ok(())
    }

    pub(crate) async fn snapshot(&self) -> Result<Value, ApiError> {
        self.recheck().await?;
        let _hold = self
            .app
            .backend
            .prepare(&self.principal, CALL, &Params::new(), &mut ())
            .await?;
        let reply = transport::send(&self.profile, self.line.clone()).await?;
        let result = self.request.response(&reply)?;
        self.recheck().await?;
        Ok(result)
    }
}

// Only an absent query on a mixed server selects the daemon. Keep the raw
// query strict so unknown, repeated or encoded selectors cannot change scope.
pub(super) fn policy_cluster<const STANDALONE: bool>(
    query: Option<&str>,
) -> Result<Option<&str>, ApiError> {
    if !STANDALONE && query.is_none() {
        return Ok(None);
    }
    let cluster = query
        .and_then(|q| q.strip_prefix("cluster="))
        .filter(|name| profiles::valid_cluster(name))
        .ok_or_else(|| ApiError::bad_request("Expected one Kubernetes cluster"))?;
    Ok(Some(cluster))
}

pub(super) async fn daemon_policy(
    app: &AppState,
    p: &Principal,
    method: &str,
    body: &[u8],
) -> Result<Response, ApiError> {
    let bytes = rpc::invoke(app, p, "Policies", method, &Params::new(), body, None).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

pub(crate) async fn log<const STANDALONE: bool>(
    State(app): State<Arc<AppState>>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Some(cluster) = policy_cluster::<STANDALONE>(query.as_deref())? else {
        return daemon_policy(&app, &p, "Log", &body).await;
    };
    let req: sbx_proto::v1::LogRequest = rpc::decode(&body).map_err(|_| invalid())?;
    let limit = if req.limit == 0 { 200 } else { req.limit };
    let log = Network::open(app, p, headers, cluster, req.sandbox, limit).await?;
    Ok(Json(log.snapshot().await?).into_response())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use http::StatusCode;
    use serde_json::json;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn entry() -> Value {
        json!({
            "sandboxId": ID, "sandboxName": "agent-1", "host": "_service.example",
            "port": 443, "sni": "_service.example", "allowed": true,
            "ruleId": "11223344-5566-7788-9900-aabbccddeeff", "rule": "_service.example:443",
            "reason": "allowed by rule", "count": "2", "firstSeenMs": "1200",
            "lastSeenMs": "1300", "bytesUp": "18446744073709551615",
            "bytesDown": "0", "durationMs": "5"
        })
    }

    fn reply(entries: Value) -> Vec<u8> {
        format!("{}\n", json!({"result":{"entries":entries}})).into_bytes()
    }

    #[test]
    fn network_private_read_and_log_shape() {
        const { assert!(!CALL.mutates) };
        for (sandbox, limit) in [("", 5000), (ID, 1)] {
            let request = Request {
                sandbox: sandbox.into(),
                limit,
            };
            let line = request.line().unwrap();
            assert_eq!(line.last(), Some(&b'\n'));
            assert_eq!(
                serde_json::from_slice::<Value>(&line).unwrap(),
                json!({"action":"network","sandbox":sandbox,"limit":limit})
            );
            assert!(serde_json::from_slice::<wire::Request>(&line).is_err());
            for entries in [json!([]), json!([entry()])] {
                let response = request.response(&reply(entries.clone())).unwrap();
                assert_eq!(response, json!({"entries":entries}));
                let _: sbx_proto::v1::LogResponse = serde_json::from_value(response).unwrap();
            }
        }
        for (sandbox, limit) in [("", 0), ("", 5001), ("guest", 1), ("../x", 1)] {
            assert!(
                Request {
                    sandbox: sandbox.into(),
                    limit
                }
                .line()
                .is_err()
            );
        }
    }

    #[test]
    fn network_rejects_bad_or_out_of_scope_entries() {
        let request = Request {
            sandbox: ID.into(),
            limit: 1,
        };
        let reject = |entries| {
            let err = request.response(&reply(entries)).unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_GATEWAY);
            assert_eq!(err.message, "Invalid Kubernetes response");
        };
        reject(json!([entry(), entry()]));
        for (field, value) in [
            ("sandboxId", json!("a".repeat(32))),
            ("sandboxId", json!("xyz")),
            ("sandboxName", json!("../bad")),
            ("port", json!(65536)),
            ("port", json!("443")),
            ("host", json!("")),
            ("host", json!("a..test")),
            ("host", json!("999.0.0.1")),
            ("sni", json!("https://bad")),
            ("reason", json!("private\ntext")),
            ("reason", json!(LEGACY)),
            ("rule", json!("user@host")),
            ("ruleId", json!("bad/path")),
            ("secrets", json!([])),
            ("allowed", json!(1)),
            ("count", json!("0")),
            ("count", json!(2)),
            ("firstSeenMs", json!("1301")),
            ("lastSeenMs", json!("253402300800000")),
            ("bytesUp", json!("18446744073709551616")),
            ("bytesDown", json!("-1")),
            ("durationMs", json!("01")),
        ] {
            let mut bad = entry();
            bad[field] = value;
            reject(json!([bad]));
        }
        for key in entry().as_object().unwrap().keys() {
            let mut missing = entry();
            missing.as_object_mut().unwrap().remove(key);
            reject(json!([missing]));
        }
    }

    #[test]
    fn network_redaction_is_all_or_nothing() {
        let request = Request {
            sandbox: String::new(),
            limit: 200,
        };
        for reason in [LEGACY, REDACTED] {
            let mut row = entry();
            for field in ["host", "sni", "rule", "ruleId"] {
                row[field] = json!("");
            }
            row["reason"] = json!(reason);
            row["port"] = json!(0);
            row["allowed"] = json!(false);
            assert_eq!(
                request.response(&reply(json!([row]))).unwrap(),
                json!({"entries":[row]})
            );
            for field in ["host", "sni", "rule", "ruleId", "reason"] {
                let mut bad = row.clone();
                bad[field] = json!("other");
                assert!(request.response(&reply(json!([bad]))).is_err());
            }
        }
    }
}
