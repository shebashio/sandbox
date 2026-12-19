//! Sequential fan-out through the ordinary guarded unary calls.
use crate::{AppState, auth::Principal, backend::Params, error::ApiError, rpc};
use axum::{
    Json,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashSet, sync::Arc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: Action,
    ids: Vec<String>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Action {
    Start,
    Stop,
    Checkpoint,
}

pub fn validate_ids(ids: &[String]) -> Result<(), &'static str> {
    if !(1..=25).contains(&ids.len()) {
        return Err("select 1 to 25 sandboxes");
    }
    let mut seen = HashSet::new();
    for id in ids {
        if id.len() != 12 || !id.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')) {
            return Err("use full 12-character lowercase hexadecimal sandbox IDs");
        }
        if !seen.insert(id) {
            return Err("duplicate sandbox ID");
        }
    }
    Ok(())
}

pub(crate) async fn handle(
    app: Arc<AppState>,
    p: Principal,
    params: Params,
    body: &[u8],
) -> Response {
    let Ok(Request { action, ids }) = serde_json::from_slice(body) else {
        return ApiError::bad_request("expected action (start, stop or checkpoint) and ids")
            .into_response();
    };
    if !params.is_empty() {
        return ApiError::bad_request("bulk takes no query parameters").into_response();
    }
    if let Err(e) = validate_ids(&ids) {
        return ApiError::bad_request(e).into_response();
    }
    let method = match action {
        Action::Start => "Start",
        Action::Stop => "Stop",
        Action::Checkpoint => "CreateCheckpoint",
    };
    let mut results = Vec::with_capacity(ids.len());
    for id in ids {
        let body = json!({"sandbox":id}).to_string();
        let result = rpc::invoke(
            &app,
            &p,
            "Sandboxes",
            method,
            &params,
            body.as_bytes(),
            Some(&id),
        )
        .await;
        results.push(match result {
            Ok(_) => json!({"id":id,"ok":true}),
            Err(e) => json!({"id":id,"ok":false,"code":e.code,"message":e.message}),
        });
    }
    Json(json!({"results":results})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_whole_selection() {
        let ids: Vec<_> = (0..26).map(|i| format!("{i:012x}")).collect();
        assert!(validate_ids(&ids[..25]).is_ok());
        assert!(validate_ids(&ids).is_err());
        assert!(validate_ids(&[]).is_err());
        assert!(validate_ids(&[ids[0].clone(), ids[0].clone()]).is_err());
        assert!(validate_ids(&[ids[0].clone(), "abc".into()]).is_err());
        assert!(
            serde_json::from_str::<Request>(r#"{"action":"stop","ids":[],"all":true}"#).is_err()
        );
    }
}
