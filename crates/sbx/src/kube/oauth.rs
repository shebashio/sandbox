//! One device grant, one user-selected resource origin and cluster. Keep all
//! three in the same keychain item so a file cannot retarget a saved bearer.
mod marker;
mod store;

pub use marker::DefaultMode;

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Args;
use reqwest::{Client, RequestBuilder, Response, StatusCode, Url};
use sbx_web::ApiError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};

use super::{api_error, check_cluster};

const SCOPE: &str = "sbx:manage";
const MAX_LIFETIME: u32 = 300;
const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const LOGIN: &str = "run `sbx login` or explicitly select `sbx --local`";
const EXPIRED: &str = "OAuth login expired. Run `sbx login` again";
const INDEX: &str = "/api/v1/kubernetes";

#[derive(Debug, Args)]
pub struct Login {
    /// Trusted SBX HTTPS origin, without a path. Only this origin receives the bearer.
    #[arg(long)]
    origin: String,
    /// OAuth issuer identifier, including any tenant path and trailing slash.
    #[arg(long)]
    issuer: String,
    /// Public OAuth client registered for device authorization.
    #[arg(long)]
    client_id: String,
    /// SBX API audience registered with the issuer.
    #[arg(long)]
    audience: String,
}

#[derive(Deserialize)]
struct Metadata {
    issuer: String,
    device_authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Deserialize)]
struct Device {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u32,
    interval: Option<u32>,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    token_type: String,
    expires_in: u32,
    scope: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Credential {
    origin: String,
    cluster: String,
    access_token: String,
    expires_at: i64,
}

pub struct Session {
    http: Client,
    credential: Credential,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

fn client() -> reqwest::ClientBuilder {
    Client::builder()
        .http1_only()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(45))
}

fn https(raw: &str) -> Result<Url> {
    // Reject ambiguous spellings before the URL parser can normalize them.
    let invalid = "expected an HTTPS URL without userinfo or fragment";
    let rest = raw.strip_prefix("https://").context(invalid)?;
    let authority = rest.split(['/', '?', '#']).next().context(invalid)?;
    ensure!(
        !authority.is_empty()
            && !authority.contains(['@', '%'])
            && !raw.contains('\\')
            && raw.bytes().all(|b| b.is_ascii_graphic()),
        invalid
    );
    let url = Url::parse(raw).map_err(|_| anyhow!(invalid))?;
    ensure!(
        url.has_host() && url.fragment().is_none() && url.port() != Some(0),
        invalid
    );
    Ok(url)
}

fn origin(raw: &str) -> Result<String> {
    let url = https(raw)?;
    ensure!(
        !raw.strip_suffix('/').unwrap_or(raw)["https://".len()..].contains(['/', '?']),
        "--origin must contain only the HTTPS scheme, host and optional port"
    );
    Ok(url.origin().ascii_serialization())
}

// Never include provider responses, URLs with query parameters, or request
// bodies in diagnostics. Limit decoded bytes even without a Content-Length.
async fn read_json<T: DeserializeOwned>(mut response: Response) -> Result<T> {
    let mut bytes = Vec::new();
    while let Some(part) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("HTTPS read failed"))?
    {
        ensure!(
            bytes.len() + part.len() <= 512 * 1024,
            "HTTPS response too large"
        );
        bytes.extend_from_slice(&part);
    }
    serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid JSON response"))
}

async fn send(request: RequestBuilder) -> Result<Response> {
    request
        .send()
        .await
        .map_err(|_| anyhow!("HTTPS request failed. Check connectivity and TLS trust"))
}

async fn success<T: DeserializeOwned>(response: Response) -> Result<T> {
    ensure!(
        response.status() == StatusCode::OK,
        "unexpected HTTP status {}",
        response.status().as_u16()
    );
    read_json(response).await
}

impl Login {
    async fn discover(&self, http: &Client) -> Result<(Url, Url)> {
        let issuer = https(&self.issuer)?;
        ensure!(issuer.query().is_none(), "issuer cannot contain a query");
        // RFC 8414 inserts the well-known path before an issuer's tenant path.
        let base = issuer.origin().ascii_serialization();
        let path = issuer.path().trim_end_matches('/');
        let mut response = send(http.get(format!(
            "{base}/.well-known/oauth-authorization-server{path}"
        )))
        .await?;
        if response.status() == StatusCode::NOT_FOUND {
            response =
                send(http.get(format!("{base}{path}/.well-known/openid-configuration"))).await?;
        }
        let meta: Metadata = success(response).await?;
        ensure!(
            meta.issuer == self.issuer,
            "OAuth discovery issuer mismatch"
        );
        Ok((
            https(&meta.device_authorization_endpoint)?,
            https(&meta.token_endpoint)?,
        ))
    }

    async fn authorize(&self, http: &Client) -> Result<CredentialToken> {
        ensure!(
            self.client_id != self.audience
                && [&self.client_id, &self.audience].iter().all(
                    |v| (1..=512).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic())
                ),
            "expected distinct nonempty client ID and audience"
        );
        let (device_url, token_url) = self
            .discover(http)
            .await
            .context("OAuth discovery failed")?;
        let request = http.post(device_url).form(&[
            ("client_id", self.client_id.as_str()),
            ("audience", &self.audience),
            ("scope", SCOPE),
        ]);
        let start = tokio::time::Instant::now();
        let device: Device = success(send(request).await?)
            .await
            .context("device authorization failed")?;
        let verification = https(&device.verification_uri)?;
        ensure!(
            !device.device_code.is_empty()
                && (1..=128).contains(&device.user_code.len())
                && device.user_code.bytes().all(|b| b.is_ascii_graphic())
                && device.expires_in > 0,
            "invalid device authorization"
        );
        eprintln!(
            "Open {verification} and enter code {}. Approve only your own request.",
            device.user_code
        );
        let deadline = start + Duration::from_secs(device.expires_in.into());
        tokio::time::timeout_at(deadline, self.poll(http, token_url, device))
            .await
            .context("device code expired. Run `sbx login` again")?
    }

    async fn poll(&self, http: &Client, url: Url, device: Device) -> Result<CredentialToken> {
        let mut interval = device.interval.unwrap_or(5).max(1);
        loop {
            tokio::time::sleep(Duration::from_secs(interval.into())).await;
            let request = http.post(url.clone()).form(&[
                ("grant_type", GRANT),
                ("device_code", &device.device_code),
                ("client_id", &self.client_id),
            ]);
            let now = crate::unix_now();
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) if error.is_timeout() => {
                    interval = interval.saturating_mul(2);
                    continue;
                }
                Err(_) => bail!("token request failed. Check connectivity and TLS trust"),
            };
            if response.status() == StatusCode::OK {
                let token: Token = read_json(response).await?;
                ensure!(
                    token.token_type.eq_ignore_ascii_case("bearer")
                        && token
                            .scope
                            .as_ref()
                            .is_none_or(|s| s.split_ascii_whitespace().any(|v| v == SCOPE))
                        && (1..=MAX_LIFETIME).contains(&token.expires_in),
                    "expected a sbx:manage bearer token valid for at most 300 seconds"
                );
                return Ok(CredentialToken {
                    access_token: token.access_token,
                    expires_at: now + i64::from(token.expires_in),
                });
            }
            ensure!(
                response.status().is_client_error(),
                "OAuth token endpoint failed"
            );
            let body: Value = read_json(response).await?;
            match body["error"].as_str() {
                Some("authorization_pending") => {}
                Some("slow_down") => interval = interval.saturating_add(5),
                Some("access_denied") => bail!("device authorization denied"),
                Some("expired_token") => bail!("device code expired. Run `sbx login` again"),
                _ => bail!("device authorization failed"),
            }
        }
    }

    async fn authenticate(&self, http: Client, cluster: String) -> Result<Session> {
        check_cluster(&cluster)?;
        let origin = origin(&self.origin)?;
        let token = self.authorize(&http).await?;
        let session = Session::new(
            http,
            Credential {
                origin,
                cluster,
                access_token: token.access_token,
                expires_at: token.expires_at,
            },
        )?;
        let index = session.clusters().await.map_err(api_error)?;
        ensure!(
            index["clusters"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item["name"] == session.cluster())),
            "selected cluster is unavailable for this account"
        );
        Ok(session)
    }

    pub async fn run(self, cluster: Option<String>) -> Result<i32> {
        let cluster = cluster.context("login requires --cluster NAME")?;
        let session = self.authenticate(client().build()?, cluster).await?;
        let credential = serde_json::to_vec(&session.credential)?;
        marker::Marker::current()?.login(|| store::save(&credential))?;
        eprintln!(
            "Signed in to {} ({})",
            session.credential.origin,
            session.cluster()
        );
        Ok(0)
    }
}

struct CredentialToken {
    access_token: String,
    expires_at: i64,
}

pub fn logout() -> Result<i32> {
    if marker::Marker::current()?.logout(store::clear)? {
        eprintln!("Signed out of SBX. Cluster mode remains selected. Use --local for local access");
    } else {
        eprintln!("No SBX cluster login configured");
    }
    Ok(0)
}

impl Session {
    fn new(http: Client, credential: Credential) -> Result<Self> {
        check_cluster(&credential.cluster)?;
        ensure!(
            origin(&credential.origin)? == credential.origin,
            "invalid stored SBX origin"
        );
        let token = &credential.access_token;
        ensure!(
            (1..=8192).contains(&token.len())
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b)),
            "invalid bearer token"
        );
        let remaining = credential.expires_at.saturating_sub(crate::unix_now());
        ensure!((1..=i64::from(MAX_LIFETIME)).contains(&remaining), EXPIRED);
        Ok(Self { http, credential })
    }

    pub fn load() -> Result<Self> {
        let bytes = store::load().context(LOGIN)?;
        let credential = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow!("invalid stored login. Run `sbx login` again"))?;
        Self::new(client().build()?, credential)
    }

    pub(super) fn cluster(&self) -> &str {
        &self.credential.cluster
    }

    pub(super) async fn clusters(&self) -> Result<Value, ApiError> {
        self.request(self.http.get(format!("{}{INDEX}", self.credential.origin)))
            .await
    }

    pub(super) async fn invoke(&self, cluster: &str, body: Value) -> Result<Value, ApiError> {
        if cluster != self.cluster() {
            return Err(ApiError::forbidden("cluster differs from the login target"));
        }
        self.request(
            self.http
                .post(format!("{}{INDEX}/{cluster}", self.credential.origin))
                .json(&body),
        )
        .await
    }

    pub(super) async fn policy(
        &self,
        cluster: &str,
        method: &str,
        body: Value,
        replace_id: Option<&str>,
    ) -> Result<Value, ApiError> {
        if cluster != self.cluster() {
            return Err(ApiError::forbidden("cluster differs from the login target"));
        }
        if !matches!(method, "Get" | "AddRules" | "RemoveRules")
            || replace_id.is_some_and(|id| method != "AddRules" || !super::valid_id(id))
        {
            return Err(ApiError::bad_request("invalid cluster policy operation"));
        }
        let mut url = Url::parse(&format!(
            "{}/api/v1/rpc/Policies/{method}",
            self.credential.origin
        ))
        .map_err(|_| ApiError::internal("invalid SBX origin"))?;
        url.query_pairs_mut().append_pair("cluster", cluster);
        if let Some(id) = replace_id {
            url.query_pairs_mut().append_pair("replaceId", id);
        }
        // Do not expose arbitrary response bodies, even for operator errors.
        self.request(self.http.post(url).json(&body)).await.map_err(|err| match err.status {
            StatusCode::NOT_FOUND if method != "Get" => ApiError::not_found(
                "Sandbox or override not found. Run `sbx policy ls SANDBOX` to check the current rules.",
            ),
            StatusCode::CONFLICT => ApiError::new(
                err.status, "ALREADY_EXISTS", "Another override already uses this host",
            ),
            StatusCode::PRECONDITION_FAILED => ApiError::new(
                err.status, "FAILED_PRECONDITION", "Check the sandbox state and public HTTPS destination before retrying.",
            ),
            _ => err,
        })
    }

    async fn authenticated(&self, request: RequestBuilder) -> Result<Response, ApiError> {
        if self.credential.expires_at <= crate::unix_now() {
            return Err(ApiError::unauthenticated(EXPIRED));
        }
        let response = request
            .bearer_auth(&self.credential.access_token)
            .header("X-SBX-Request", "1")
            .send()
            .await
            .map_err(|_| ApiError::unavailable("SBX HTTPS request failed"))?;
        let status = response.status();
        match status {
            StatusCode::OK | StatusCode::SWITCHING_PROTOCOLS => Ok(response),
            StatusCode::UNAUTHORIZED => Err(ApiError::unauthenticated(
                "SBX rejected the login. Run `sbx login` again",
            )),
            StatusCode::FORBIDDEN => {
                Err(ApiError::forbidden("SBX denied access to this operation"))
            }
            StatusCode::NOT_FOUND => Err(ApiError::not_found("SBX cluster or resource not found")),
            _ if status.is_server_error() => Err(ApiError::unavailable("SBX unavailable")),
            _ => Err(ApiError::new(
                status,
                "REQUEST_FAILED",
                format!("SBX returned HTTP {}", status.as_u16()),
            )),
        }
    }

    async fn request(&self, request: RequestBuilder) -> Result<Value, ApiError> {
        success(self.authenticated(request).await?)
            .await
            .map_err(|_| ApiError::internal("invalid SBX response"))
    }

    pub(super) fn remaining(&self) -> Duration {
        Duration::from_secs((self.credential.expires_at - crate::unix_now()).max(0) as u64)
    }

    // Use the same TLS policy and exact authenticated origin for the HTTP/1.1
    // upgrade. Do not accept an extension, subprotocol or redirect.
    pub(super) async fn terminal(
        &self,
        cluster: &str,
        id: &str,
    ) -> Result<WebSocketStream<reqwest::Upgraded>> {
        ensure!(
            cluster == self.cluster(),
            "cluster differs from the login target"
        );
        super::checked_id(id)?;
        let key = generate_key();
        let url = format!("{}{INDEX}/{cluster}/terminal/{id}", self.credential.origin);
        let request = self
            .http
            .get(url)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key);
        let response = self.authenticated(request).await.map_err(api_error)?;
        let headers = response.headers();
        let one = |name| {
            let mut values = headers.get_all(name).iter();
            let first = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(first)
        };
        ensure!(
            response.status() == StatusCode::SWITCHING_PROTOCOLS
                && one("upgrade").is_some_and(|s| s.eq_ignore_ascii_case("websocket"))
                && one("connection").is_some_and(|s| s.eq_ignore_ascii_case("upgrade"))
                && one("sec-websocket-accept") == Some(derive_accept_key(key.as_bytes()).as_str())
                && !headers.contains_key("sec-websocket-extensions")
                && !headers.contains_key("sec-websocket-protocol"),
            "SBX refused the terminal upgrade"
        );
        let stream = response
            .upgrade()
            .await
            .map_err(|_| anyhow!("terminal upgrade failed"))?;
        let config = WebSocketConfig::default()
            .max_message_size(Some(8192))
            .max_frame_size(Some(8192));
        Ok(WebSocketStream::from_raw_socket(stream, Role::Client, Some(config)).await)
    }
}

#[cfg(test)]
mod tests;
