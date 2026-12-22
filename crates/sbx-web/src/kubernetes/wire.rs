//! Closed Kubernetes wire types. Never include serde errors, request data, or raw
//! transport output in an ApiError.
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tonic::Code;

use super::{
    invalid,
    transport::{MAX_RESPONSE, invalid_reply},
};
use crate::{ApiError, Call, error::http_for};

// The forced-command relay counts the trailing newline in its limit.
pub(super) const MAX_REQUEST: usize = 32 * 1024;
const COMPUTE_SLOTS: usize = 2;
const TEMPLATES: [&str; 4] = ["base", "claude", "codex", "gemini"];

fn valid_template(template: &str) -> bool {
    template == "ubuntu-24.04" || TEMPLATES.contains(&template)
}

// Only installed agents are advertised, in canonical order. A previously
// created sandbox may still name a template that is no longer offered.
fn valid_templates(templates: &[String]) -> bool {
    let mut allowed = TEMPLATES.into_iter();
    templates.first().is_some_and(|name| name == "base")
        && templates
            .iter()
            .all(|name| allowed.any(|candidate| candidate == name))
}

// An omitted field keeps the P1 wire format. Explicit null is not a template.
fn template<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Request {
    List {},
    Create {
        name: String,
        request_id: String,
        #[serde(
            default,
            deserialize_with = "template",
            skip_serializing_if = "Option::is_none"
        )]
        template: Option<String>,
    },
    Start {
        id: String,
        request_id: String,
    },
    Stop {
        id: String,
        request_id: String,
    },
    Save {
        id: String,
        request_id: String,
    },
    Resume {
        id: String,
        request_id: String,
    },
    Remove {
        id: String,
        request_id: String,
    },
    Restore {
        id: String,
        request_id: String,
    },
    Operation {
        id: String,
    },
    Exec {
        id: String,
        argv: Vec<String>,
    },
    Events {
        id: String,
    },
}

pub(super) fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub(super) fn valid_name(s: &str) -> bool {
    s.len() <= 32
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn plain(s: &str) -> bool {
    s.chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r'))
}

// Match the broker and UI's compact UTF-8 JSON encoding.
fn valid_argv(argv: &[String]) -> bool {
    if argv.len() > 256
        || argv.first().is_none_or(String::is_empty)
        || argv.iter().any(|s| s.len() > 8192 || s.contains('\0'))
    {
        return false;
    }
    serde_json::to_vec(argv).is_ok_and(|bytes| bytes.len() <= 8192)
}

impl Request {
    pub(super) fn call(&self) -> Call {
        let method = match self {
            Self::List {} => "list",
            Self::Create { .. } => "create",
            Self::Start { .. } => "start",
            Self::Stop { .. } => "stop",
            Self::Save { .. } => "save",
            Self::Resume { .. } => "resume",
            Self::Remove { .. } => "remove",
            Self::Restore { .. } => "restore",
            Self::Operation { .. } => "operation",
            Self::Exec { .. } => "exec",
            Self::Events { .. } => "events",
        };
        Call {
            service: "Kubernetes",
            method,
            mutates: !matches!(
                self,
                Self::List {} | Self::Operation { .. } | Self::Events { .. }
            ),
        }
    }

    pub(super) fn line(&self) -> Result<Vec<u8>, ApiError> {
        let valid = match self {
            Self::List {} => true,
            Self::Create {
                name,
                request_id,
                template,
            } => {
                valid_name(name)
                    && valid_id(request_id)
                    && template.as_deref().is_none_or(valid_template)
            }
            Self::Start { id, request_id }
            | Self::Stop { id, request_id }
            | Self::Save { id, request_id }
            | Self::Resume { id, request_id }
            | Self::Remove { id, request_id }
            | Self::Restore { id, request_id } => valid_id(id) && valid_id(request_id),
            Self::Events { id } | Self::Operation { id } => valid_id(id),
            Self::Exec { id, argv } => valid_id(id) && valid_argv(argv),
        };
        if !valid {
            return Err(invalid());
        }
        let mut line = serde_json::to_vec(self).map_err(|_| invalid())?;
        line.push(b'\n');
        if line.len() > MAX_REQUEST {
            return Err(invalid());
        }
        Ok(line)
    }

    pub(super) fn response(&self, bytes: &[u8]) -> Result<Value, ApiError> {
        match self {
            Self::List {} => decode(bytes, Inventory::valid),
            Self::Exec { .. } => decode(bytes, |r: &Execution| plain(&r.output)),
            Self::Events { .. } => decode(bytes, |r: &Events| {
                r.events.iter().all(|e| {
                    !e.kind.is_empty() && plain(&e.kind) && plain(&e.message) && valid_time(e.at)
                })
            }),
            _ => decode(bytes, |op: &Operation| {
                op.valid()
                    && match self {
                        Self::Operation { id } => &op.id == id,
                        Self::Create { .. } => op.action == "create",
                        Self::Start { id, .. }
                        | Self::Stop { id, .. }
                        | Self::Save { id, .. }
                        | Self::Resume { id, .. }
                        | Self::Remove { id, .. }
                        | Self::Restore { id, .. } => {
                            &op.sandbox_id == id && op.action == self.call().method
                        }
                        _ => false,
                    }
            }),
        }
    }
}

fn valid_time(seconds: u64) -> bool {
    seconds <= 253_402_300_799 // Last Unix second in year 9999, not milliseconds.
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Inventory {
    sandboxes: Vec<Sandbox>,
    capacity: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    available: Option<usize>,
    policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    save_mode: Option<String>,
    template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    templates: Option<Vec<String>>,
    retention: String,
    operations: Vec<Operation>,
}

impl Inventory {
    fn valid_limits(&self) -> bool {
        let Some(remaining) = self.capacity.checked_sub(self.sandboxes.len()) else {
            return false;
        };
        match (
            self.capacity,
            self.policy.as_str(),
            self.save_mode.as_deref(),
            self.available,
        ) {
            (2, "deny-all", None, None) => true,
            (3, "agent-https", Some("disk"), Some(available)) => {
                // Only the broker knows which slots are reserved during transitions.
                available <= COMPUTE_SLOTS.min(remaining)
            }
            _ => false,
        }
    }

    fn valid(&self) -> bool {
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        let mut operations = std::collections::HashSet::new();
        self.valid_limits()
            && self.template == "ubuntu-24.04"
            && self.templates.as_deref().is_none_or(valid_templates)
            && self.retention == "workspace"
            && self.sandboxes.iter().all(|s| {
                valid_id(&s.id)
                    && valid_name(&s.name)
                    && s.template.as_deref().is_none_or(valid_template)
                    && s.valid_capabilities(self.save_mode.is_some())
                    && ids.insert(&s.id)
                    && names.insert(&s.name)
                    && valid_time(s.created_at)
            })
            && self
                .operations
                .iter()
                .all(|op| op.valid() && operations.insert(&op.id))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Sandbox {
    id: String,
    name: String,
    state: SandboxState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    save_mode: Option<String>,
    created_at: u64,
}

impl Sandbox {
    fn valid_capabilities(&self, upgraded: bool) -> bool {
        match (upgraded, self.policy.as_deref(), self.save_mode.as_deref()) {
            (false, None, None) | (true, Some("deny-all"), Some("disk" | "ram")) => true,
            (true, Some("agent-https"), Some("disk")) => {
                matches!(
                    self.template.as_deref(),
                    Some("claude" | "codex" | "gemini")
                )
            }
            _ => false,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SandboxState {
    Creating,
    Running,
    Saving,
    Saved,
    Resuming,
    Stopping,
    Stopped,
    Starting,
    Removing,
    Retained,
    Restoring,
    Failed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Operation {
    id: String,
    sandbox_id: String,
    action: String,
    state: OperationState,
    message: String,
    created_at: u64,
}

impl Operation {
    fn valid(&self) -> bool {
        valid_id(&self.id)
            && valid_id(&self.sandbox_id)
            && matches!(
                self.action.as_str(),
                "create" | "start" | "stop" | "save" | "resume" | "remove" | "restore"
            )
            && plain(&self.message)
            && valid_time(self.created_at)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum OperationState {
    Queued,
    Running,
    Succeeded,
    Failed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Execution {
    exit_code: u8,
    output: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Events {
    events: Vec<Event>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    at: u64,
    kind: String,
    message: String,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Reply<T> {
    Success { result: T },
    Failure { error: Failure },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Failure {
    code: String,
    message: String,
}

impl Failure {
    fn api_error(self) -> ApiError {
        use Code::*;
        let codes = [
            InvalidArgument,
            OutOfRange,
            Unauthenticated,
            PermissionDenied,
            NotFound,
            AlreadyExists,
            Aborted,
            FailedPrecondition,
            ResourceExhausted,
            Unavailable,
            DeadlineExceeded,
            Cancelled,
            Unimplemented,
            DataLoss,
            Internal,
        ];
        let Some(code) = codes.into_iter().find(|c| http_for(*c).1 == self.code) else {
            return invalid_reply();
        };
        if self.message.len() > 1024 || self.message.chars().any(char::is_control) {
            return invalid_reply();
        }
        let (status, label) = http_for(code);
        ApiError::new(status, label, self.message)
    }
}

pub(super) fn decode<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    valid: impl FnOnce(&T) -> bool,
) -> Result<Value, ApiError> {
    let line = bytes.strip_suffix(b"\n").ok_or_else(invalid_reply)?;
    if bytes.len() > MAX_RESPONSE || line.iter().any(|b| matches!(b, b'\n' | b'\r')) {
        return Err(invalid_reply());
    }
    let reply = serde_json::from_slice::<Reply<T>>(line).map_err(|_| invalid_reply())?;
    // Serde also accepts positional arrays for structs and object-shaped
    // unit variants. Only the exact named JSON representation is supported.
    let mut shape = serde_json::to_value(&reply).map_err(|_| invalid_reply())?;
    if shape != serde_json::from_slice::<Value>(line).map_err(|_| invalid_reply())? {
        return Err(invalid_reply());
    }
    match reply {
        Reply::Success { result } if valid(&result) => Ok(shape["result"].take()),
        Reply::Success { .. } => Err(invalid_reply()),
        Reply::Failure { error } => Err(error.api_error()),
    }
}
