//! Ephemeral signing keys only. Exercise the actual standalone router.
use super::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, get_current_timestamp, jwk::Jwk};
use std::{fs, path::PathBuf};

const POST: &str = "/api/v1/kubernetes/workbench";

struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    key: EncodingKey,
    config: Value,
    header: Header,
    claims: Value,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oauth.json");
        let pair = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
        let key = EncodingKey::from_rsa_pem(pair.serialize_pem().as_bytes()).unwrap();
        let mut jwk = json!(Jwk::from_encoding_key(&key, Algorithm::RS256).unwrap());
        jwk["kid"] = json!("one");
        jwk["use"] = json!("sig");
        let config = json!({
            "issuer":"https://issuer.example/lab", "audience":"urn:sbx",
            "operatorSubject":"operator-1", "clientId":"sbx-cli", "jwks":{"keys":[jwk]}
        });
        fs::write(&path, config.to_string()).unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.typ = Some("at+jwt".into());
        header.kid = Some("one".into());
        let now = get_current_timestamp();
        let claims = json!({
            "iss":config["issuer"], "aud":config["audience"], "sub":config["operatorSubject"],
            "client_id":"sbx-cli", "scope":"read sbx:manage", "iat":now, "exp":now+300
        });
        Self {
            _dir: dir,
            path,
            key,
            config,
            header,
            claims,
        }
    }

    fn authelia() -> Self {
        let mut f = Self::new();
        f.claims.as_object_mut().unwrap().remove("scope");
        f.claims["scp"] = json!(["sbx:manage"]);
        f.claims["aud"] = json!(["urn:sbx"]);
        f.claims["nbf"] = f.claims["iat"].clone();
        f
    }

    fn verifier(&self) -> oauth::Verifier {
        oauth::Verifier::load(self.path.clone()).unwrap().unwrap()
    }

    fn sign(&self, header: &Header, claims: &Value) -> String {
        format!("Bearer {}", encode(header, claims, &self.key).unwrap())
    }

    fn bearer(&self) -> String {
        self.sign(&self.header, &self.claims)
    }
}

fn headers(auth: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, auth.parse().unwrap());
    headers
}

#[test]
fn only_absent_policy_opts_out_and_only_pinned_public_keys_load() {
    let f = Fixture::new();
    let load = || oauth::Verifier::load(f.path.clone());
    assert!(load().unwrap().is_some());
    for (field, invalid) in [
        ("/issuer", json!("http://issuer.example")),
        ("/issuer", json!("https://issuer.example?query")),
        ("/audience", json!("sbx-cli")),
        ("/operatorSubject", json!("")),
        ("/clientId", json!(" ")),
        ("/jwks/keys", json!([])),
        ("/jwks/keys/0/kid", json!("")),
        ("/jwks/keys/0/alg", json!("HS256")),
        ("/jwks/keys/0/use", json!("enc")),
        ("/jwks/keys/0/kty", json!("oct")),
        ("/jwks/keys/0/n", json!("AQAB")),
        ("/jwks/keys/0/e", json!("AA")),
    ] {
        let mut config = f.config.clone();
        *config.pointer_mut(field).unwrap() = invalid;
        fs::write(&f.path, config.to_string()).unwrap();
        assert!(load().is_err(), "{field}");
    }
    let mut config = f.config.clone();
    config["jwks"]["keys"][0]["d"] = json!("forbidden");
    fs::write(&f.path, config.to_string()).unwrap();
    assert!(load().is_err());
    let mut config = f.config;
    let keys = config["jwks"]["keys"].as_array_mut().unwrap();
    keys.push(keys[0].clone());
    fs::write(&f.path, config.to_string()).unwrap();
    assert!(load().is_err());
    fs::write(&f.path, "{").unwrap();
    assert!(load().is_err());
    fs::remove_file(&f.path).unwrap();
    assert!(load().unwrap().is_none());
    std::os::unix::fs::symlink("missing", &f.path).unwrap();
    assert!(load().is_err());
}

#[tokio::test]
async fn rotation_requires_a_fresh_policy_and_the_matching_kid() {
    let mut old = Fixture::new();
    let mut new = Fixture::new();
    let before = old.verifier();
    let first = headers(&old.bearer());
    assert!(before.accepts(&first).await);
    let wrong_kid = headers(&new.bearer());
    new.header.kid = Some("two".into());
    new.claims["aud"] = json!(["urn:sbx"]);
    new.claims["azp"] = json!("sbx-cli");
    new.claims["token_use"] = json!("access");
    new.header.typ = Some("application/at+jwt".into());
    let second = headers(&new.bearer());
    let mut key = new.config["jwks"]["keys"][0].clone();
    key["kid"] = json!("two");
    old.config["jwks"]["keys"].as_array_mut().unwrap().push(key);
    fs::write(&old.path, old.config.to_string()).unwrap();
    assert!(!before.accepts(&first).await);
    let overlap = old.verifier();
    assert!(overlap.accepts(&first).await);
    assert!(overlap.accepts(&second).await);
    assert!(!overlap.accepts(&wrong_kid).await);
    old.config["jwks"]["keys"].as_array_mut().unwrap().remove(0);
    fs::write(&old.path, old.config.to_string()).unwrap();
    assert!(!overlap.accepts(&first).await);
    let after = old.verifier();
    assert!(!after.accepts(&first).await);
    assert!(after.accepts(&second).await);
    fs::remove_file(&old.path).unwrap();
    assert!(!after.accepts(&second).await);
}

#[tokio::test]
async fn requires_signed_access_token_for_this_operator_client_resource_and_scope() {
    let f = Fixture::new();
    let verifier = f.verifier();
    assert!(verifier.accepts(&headers(&f.bearer())).await);
    let now = get_current_timestamp();
    for (field, value) in [
        ("iss", json!("https://other.example")),
        ("iss", json!([f.config["issuer"]])),
        ("aud", json!(["urn:sbx", "other"])),
        ("aud", json!("other")),
        ("sub", json!("guest")),
        ("client_id", json!("browser")),
        ("azp", json!("browser")),
        ("azp", json!(null)),
        ("token_use", json!("id")),
        ("token_use", json!(null)),
        ("scope", json!("sbx:manage:extra")),
        ("scope", json!("sbx:manage read\n")),
        ("scope", json!(["sbx:manage"])),
        ("nbf", json!(now + 60)),
        ("nbf", json!(null)),
        ("iat", json!(now + 60)),
        ("iat", json!(now - 301)),
        ("exp", json!(now)),
        ("exp", json!(now - 1)),
        ("exp", json!(now + 3600)),
    ] {
        let mut claims = f.claims.clone();
        claims[field] = value;
        assert!(
            !verifier
                .accepts(&headers(&f.sign(&f.header, &claims)))
                .await,
            "{field}"
        );
    }
    for field in ["iss", "aud", "sub", "client_id", "scope", "iat", "exp"] {
        let mut claims = f.claims.clone();
        claims.as_object_mut().unwrap().remove(field);
        assert!(
            !verifier
                .accepts(&headers(&f.sign(&f.header, &claims)))
                .await,
            "{field}"
        );
    }
    for field in [
        "typ",
        "kid",
        "alg",
        "jku",
        "crit",
        "missing kid",
        "missing typ",
    ] {
        let mut header = f.header.clone();
        match field {
            "typ" => header.typ = Some("JWT".into()),
            "kid" => header.kid = Some("unknown".into()),
            "alg" => header.alg = Algorithm::RS384,
            "jku" => header.jku = Some("https://other.example/keys".into()),
            "crit" => header.crit = Some(vec!["b64".into()]),
            "missing kid" => header.kid = None,
            _ => header.typ = None,
        }
        assert!(
            !verifier
                .accepts(&headers(&f.sign(&header, &f.claims)))
                .await,
            "{field}"
        );
    }
    assert!(!verifier.accepts(&headers(&Fixture::new().bearer())).await);
}

#[tokio::test]
async fn authelia_requires_the_same_single_resource_audience() {
    let mut f = Fixture::authelia();
    let verifier = f.verifier();
    assert!(verifier.accepts(&headers(&f.bearer())).await);
    f.claims["scp"] = json!(["read", "sbx:manage", "write"]);
    f.claims["aud"] = json!("urn:sbx");
    assert!(verifier.accepts(&headers(&f.bearer())).await);
    for aud in [
        json!("sbx-cli"),
        json!(["other"]),
        json!(["urn:sbx", "sbx-cli"]),
        json!(["urn:sbx", "urn:sbx"]),
        json!(["urn:sbx", null]),
        json!([]),
        json!(null),
    ] {
        f.claims["aud"] = aud;
        assert!(!verifier.accepts(&headers(&f.bearer())).await);
    }
    f.claims.as_object_mut().unwrap().remove("aud");
    assert!(!verifier.accepts(&headers(&f.bearer())).await);
}

#[tokio::test]
async fn requires_exactly_one_well_formed_scope_claim() {
    let f = Fixture::new();
    let verifier = f.verifier();
    for fields in [
        json!({}),
        json!({"scope":null}),
        json!({"scope":"sbx:manage", "scp":null}),
        json!({"scope":null, "scp":["sbx:manage"]}),
        json!({"scope":"sbx:manage", "scp":["sbx:manage"]}),
        json!({"scope":"read", "scp":["sbx:manage"]}),
        json!({"scope":"sbx:manage", "scp":["read"]}),
        json!({"scope":"sbx:manage", "scp":"sbx:manage"}),
        json!({"scope":"sbx:manage  read"}),
        json!({"scope":"sbx:manage sbx:manage"}),
        json!({"scp":null}),
        json!({"scp":"sbx:manage"}),
        json!({"scp":[]}),
        json!({"scp":{"sbx:manage":true}}),
        json!({"scp":["sbx:manage:extra","SBX:MANAGE"]}),
        json!({"scp":["read sbx:manage"]}),
        json!({"scp":["sbx:manage",""]}),
        json!({"scp":["sbx:manage",null]}),
        json!({"scp":["sbx:manage",1]}),
        json!({"scp":["sbx:manage",["read"]]}),
        json!({"scp":["sbx:manage","read write"]}),
        json!({"scp":["sbx:manage","read\n"]}),
        json!({"scp":["sbx:manage","a\"b"]}),
        json!({"scp":["sbx:manage","a\\b"]}),
        json!({"scp":["sbx:manage","é"]}),
        json!({"scp":["sbx:manage","sbx:manage"]}),
        json!({"scp":["read","sbx:manage","read"]}),
    ] {
        let mut claims = f.claims.clone();
        let values = claims.as_object_mut().unwrap();
        values.remove("scope");
        values.extend(fields.as_object().unwrap().clone());
        let auth = f.sign(&f.header, &claims);
        assert!(!verifier.accepts(&headers(&auth)).await, "{fields}");
    }
}

#[tokio::test]
async fn duplicate_signed_fields_are_rejected_before_normalization() {
    // Serialize directly into the JWT so a JSON map cannot collapse duplicate keys.
    #[derive(serde::Serialize)]
    struct Duplicate<'a> {
        #[serde(flatten)]
        claims: &'a Value,
        #[serde(flatten)]
        repeated: Value,
    }
    for (f, field) in [
        (Fixture::new(), "scope"),
        (Fixture::authelia(), "scp"),
        (web_fixture(), "client_id"),
    ] {
        let verifier = f.verifier();
        let claims = Duplicate {
            claims: &f.claims,
            repeated: json!({(field): f.claims[field]}),
        };
        let token = encode(&f.header, &claims, &f.key).unwrap();
        assert!(!verifier.accepts(&headers(&format!("Bearer {token}"))).await);
    }
}

#[tokio::test]
async fn bearer_routes_and_rechecks_are_bound_to_the_tls_mode() {
    let f = Fixture::authelia();
    let identity = test_tls().identity;
    let (server, app) = application(HOST, identity.clone(), Some(f.verifier())).unwrap();
    let token = f.bearer();
    let cli = |method, path| {
        request(method, path)
            .header(header::AUTHORIZATION, &token)
            .header("x-sbx-request", "1")
    };
    let pinned = app.clone().layer(Extension(tls::Peer::Pinned));
    let anonymous = app.clone().layer(Extension(tls::Peer::NoCertificate));
    let (_, disabled) = application(HOST, identity, None).unwrap();
    for router in [
        &app,
        &pinned,
        &disabled.layer(Extension(tls::Peer::NoCertificate)),
    ] {
        assert_eq!(
            send(router, cli("GET", KUBE), "").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        send(&pinned, request("GET", ME), "").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&pinned, request("GET", TERMINAL), "").await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &pinned,
            request("GET", ME).header(header::AUTHORIZATION, "Bearer bad"),
            ""
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    for bad in [
        request("GET", KUBE)
            .header("x-forwarded-authorization", &token)
            .header("x-forwarded-client-cert", "pinned")
            .header("cf-access-jwt-assertion", &token)
            .header("x-sbx-request", "1"),
        cli("GET", KUBE).header(header::AUTHORIZATION, &token),
        request("GET", TERMINAL)
            .header(header::AUTHORIZATION, "Bearer invalid")
            .header("x-sbx-request", "1"),
        request("POST", POST)
            .header(header::AUTHORIZATION, "Basic invalid")
            .header("x-sbx-request", "1"),
    ] {
        let r = send(&anonymous, bad, "").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers()[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    }
    for bad in [
        cli("GET", "/"),
        cli("GET", "/healthz"),
        cli("GET", "/readyz"),
        cli("GET", ME),
        cli("GET", "/api/v1/kubernetes-extra"),
        cli("GET", "/api/v1/kubernetes?x=1"),
        cli("GET", "/api/v1/kubernetes/workbench/terminal/x/other"),
        cli("HEAD", KUBE),
        cli("GET", POST),
        cli("POST", KUBE),
        cli("POST", TERMINAL),
        cli("GET", KUBE).header("x-sbx-request", "1"),
        request("GET", KUBE).header(header::AUTHORIZATION, &token),
        cli("GET", TERMINAL).header(header::ORIGIN, format!("https://{HOST}")),
        cli("POST", POST).header(header::ORIGIN, "https://other.example"),
        cli("GET", KUBE).header(header::HOST, HOST),
        http::Request::get(KUBE)
            .header(header::HOST, "other.example")
            .header("x-forwarded-host", HOST)
            .header(header::AUTHORIZATION, &token)
            .header("x-sbx-request", "1"),
    ] {
        assert_eq!(
            send(&anonymous, bad, "").await.status(),
            StatusCode::FORBIDDEN
        );
    }
    for path in [
        POST,
        "/api/v1/rpc/Policies/Get?cluster=workbench",
        "/api/v1/rpc/Policies/AddRules?cluster=workbench",
        "/api/v1/rpc/Policies/RemoveRules?cluster=workbench",
    ] {
        assert_eq!(
            send(&anonymous, cli("POST", path), "{}").await.status(),
            StatusCode::BAD_REQUEST
        );
    }
    let saved = headers(&token);
    let p = server.state().auth.authenticate(&saved).await.unwrap();
    assert_eq!(p.tenant.as_deref(), Some("t1"));
    assert!(!p.admin);
    assert_ne!(p.id, principal().id);
    fs::write(&f.path, "{}").unwrap();
    assert!(server.state().auth.authenticate(&saved).await.is_err());
    assert_eq!(
        send(&anonymous, cli("GET", KUBE), "").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&pinned, request("GET", ME), "").await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn optional_tls_never_downgrades_a_presented_certificate() {
    let (root, issuer) = ca();
    let (_, foreign) = ca();
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&server_key)
        .unwrap()
        .der()
        .clone();
    let key = KeyPair::generate().unwrap();
    let leaf = client_cert(&issuer, &key, 1);
    let tls = tls::Pinned::new(
        server.clone(),
        server_key.serialize_der(),
        root,
        leaf.clone(),
        None,
        true,
    )
    .unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    for bad in [
        client_cert(&issuer, &key, 2),
        client_cert(&foreign, &key, 3),
    ] {
        let conn = connector(server.clone(), Some((bad, &key)));
        let (a, b) = duplex(65536);
        let (accepted, _) = tokio::join!(tls.accept(a), conn.connect(name.clone(), b));
        assert!(accepted.is_err());
    }

    let f = Fixture::new();
    let (_server, app) = application(HOST, tls.identity.clone(), Some(f.verifier())).unwrap();
    let pinned = connector(server.clone(), Some((leaf, &key)));
    let cli = connector(server, None);
    let get = async |conn: &TlsConnector, path: &str, extra: &str| {
        let (a, b) = duplex(65536);
        let task = tokio::spawn(https(a, tls.clone(), app.clone()));
        let mut client = conn.connect(name.clone(), b).await.unwrap();
        let wire =
            format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nX-SBX-Request: 1\r\n{extra}\r\n");
        client.write_all(wire.as_bytes()).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        task.await.unwrap();
        response
    };
    let auth = format!("Authorization: {}\r\n", f.bearer());
    assert!(get(&pinned, ME, "").await.starts_with("HTTP/1.1 200 "));
    assert!(get(&pinned, KUBE, &auth).await.starts_with("HTTP/1.1 401 "));
    assert!(get(&cli, KUBE, "").await.starts_with("HTTP/1.1 401 "));
    assert!(get(&cli, ME, &auth).await.starts_with("HTTP/1.1 403 "));
    let upgrade = format!(
        "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WS_NONCE}\r\n"
    );
    assert!(
        get(&cli, TERMINAL, &upgrade)
            .await
            .starts_with("HTTP/1.1 401 ")
    );
    if env::var_os("SBX_KUBE_PROFILES").is_none() {
        let inventory = get(&cli, KUBE, &auth).await;
        assert!(inventory.starts_with("HTTP/1.1 200 "));
        assert!(inventory.ends_with(r#"{"clusters":[]}"#));
        // The real WebSocket extractor and origin checks pass. No profile
        // means admission stops at the operator lookup, before any SSH.
        let terminal = get(&cli, TERMINAL, &format!("{auth}{upgrade}")).await;
        assert!(terminal.starts_with("HTTP/1.1 404 "));
        assert!(terminal.contains("Unknown Kubernetes cluster"));
        let reply = send(
            &app.layer(Extension(tls::Peer::NoCertificate)),
            request("POST", POST)
                .header(header::AUTHORIZATION, f.bearer())
                .header("x-sbx-request", "1"),
            r#"{"action":"list"}"#,
        )
        .await;
        assert_eq!(reply.status(), StatusCode::NOT_FOUND);
    }
}

fn web_fixture() -> Fixture {
    let mut f = Fixture::authelia();
    f.config["webClientId"] = json!("sbx-web");
    fs::write(&f.path, f.config.to_string()).unwrap();
    f
}

#[test]
fn web_client_requires_a_distinct_explicit_id() {
    let mut f = web_fixture();
    let duplicate = f
        .config
        .to_string()
        .replacen('{', r#"{"webClientId":"sbx-web","#, 1);
    fs::write(&f.path, duplicate).unwrap();
    assert!(oauth::Verifier::load(f.path.clone()).is_err());
    for bad in [
        json!(null),
        json!(""),
        json!("a b"),
        json!("sbx-cli"),
        json!("urn:sbx"),
        json!(1),
    ] {
        f.config["webClientId"] = bad;
        fs::write(&f.path, f.config.to_string()).unwrap();
        assert!(oauth::Verifier::load(f.path.clone()).is_err());
    }
}

#[tokio::test]
async fn web_bearer_is_bound_to_its_client_even_for_assets_and_rechecks() {
    let mut f = web_fixture();
    let cli = f.bearer();
    f.claims["client_id"] = json!("sbx-web");
    let token = f.bearer();
    let web = |path| {
        request("GET", path)
            .header("x-sbx-web", "1")
            .header(header::AUTHORIZATION, &token)
    };
    let (server, app) = application(HOST, test_tls().identity, Some(f.verifier())).unwrap();
    let app = app.layer(Extension(tls::Peer::NoCertificate));
    let mut paths = vec!["/", "/index.html", "/kubernetes", ME];
    if sbx_web::assets::BUILT {
        paths.push("/favicon.svg");
    }
    for path in paths {
        let r = send(&app, web(path), "").await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "private, no-store");
        assert!(r.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    }
    for path in ["/", "/assets/app.js", ME, KUBE] {
        for bad in [
            request("GET", path)
                .header("x-sbx-web", "1")
                .header("x-forwarded-user", "admin")
                .header("cf-access-jwt-assertion", &token),
            request("GET", path)
                .header("x-sbx-web", "1")
                .header(header::AUTHORIZATION, "Bearer invalid"),
            request("GET", path)
                .header("x-sbx-web", "1")
                .header(header::AUTHORIZATION, &cli),
            request("GET", path)
                .header("x-sbx-web", "0")
                .header(header::AUTHORIZATION, &token),
            web(path).header("x-sbx-web", "1"),
            web(path).header(header::AUTHORIZATION, &token),
        ] {
            assert_eq!(
                send(&app, bad, "").await.status(),
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
    }
    let as_cli = |auth: &str| {
        request("POST", POST)
            .header("x-sbx-request", "1")
            .header(header::AUTHORIZATION, auth)
    };
    assert_eq!(
        send(&app, as_cli(&token), "{}").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&app, as_cli(&cli), "{}").await.status(),
        StatusCode::BAD_REQUEST
    );
    let mut saved = headers(&token);
    saved.insert("x-sbx-web", HeaderValue::from_static("1"));
    assert!(server.state().auth.authenticate(&saved).await.is_ok());
    for (field, wrong) in [
        ("client_id", json!("other")),
        ("azp", json!("sbx-cli")),
        ("aud", json!(["urn:sbx", "sbx-web"])),
        ("sub", json!("guest")),
        ("scp", json!(["read"])),
        ("exp", json!(1)),
    ] {
        let mut claims = f.claims.clone();
        claims[field] = wrong;
        let bad = request("GET", "/")
            .header("x-sbx-web", "1")
            .header(header::AUTHORIZATION, f.sign(&f.header, &claims));
        assert_eq!(
            send(&app, bad, "").await.status(),
            StatusCode::UNAUTHORIZED,
            "{field}"
        );
    }
    f.config.as_object_mut().unwrap().remove("webClientId");
    fs::write(&f.path, f.config.to_string()).unwrap();
    assert!(server.state().auth.authenticate(&saved).await.is_err());
    assert_eq!(
        send(&app, web("/"), "").await.status(),
        StatusCode::UNAUTHORIZED
    );
    let (_, disabled) = application(HOST, test_tls().identity, Some(f.verifier())).unwrap();
    let disabled = disabled.layer(Extension(tls::Peer::NoCertificate));
    assert_eq!(
        send(&disabled, web("/"), "").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&disabled, as_cli(&cli).header("x-sbx-web", "1"), "{}")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn web_bearer_preserves_browser_guards_and_standalone_routes() {
    let mut f = web_fixture();
    f.claims["client_id"] = json!("sbx-web");
    f.claims["azp"] = json!("sbx-web");
    let token = f.bearer();
    let (_server, app) = application(HOST, test_tls().identity, Some(f.verifier())).unwrap();
    let app = app.layer(Extension(tls::Peer::NoCertificate));
    let web = |method, path| {
        request(method, path)
            .header("x-sbx-web", "1")
            .header(header::AUTHORIZATION, &token)
    };
    let origin = format!("https://{HOST}");
    for bad in [
        web("GET", "/hosts"),
        web("GET", "/inventory"),
        web("GET", "/healthz"),
        web("GET", "/readyz"),
        web("GET", "/api/v1/terminal/id"),
        web("GET", "/api/v1/stream/stats"),
        web("POST", "/api/v1/session").header("x-sbx-request", "1"),
        web("POST", "/api/v1/rpc/Sandboxes/List").header("x-sbx-request", "1"),
        web("GET", ME).header(header::HOST, HOST),
        web("GET", "/").header(header::ORIGIN, "https://other.example"),
        web("POST", POST).header(header::ORIGIN, &origin),
        web("POST", POST)
            .header("x-sbx-request", "1")
            .header(header::ORIGIN, "https://other.example"),
        web("GET", TERMINAL).header("x-sbx-request", "1"),
        web("GET", TERMINAL).header(header::ORIGIN, "http://localhost:8443"),
        web("GET", TERMINAL)
            .header(header::ORIGIN, &origin)
            .header(header::ORIGIN, &origin),
    ] {
        assert_eq!(send(&app, bad, "{}").await.status(), StatusCode::FORBIDDEN);
    }
    // Reach body and WebSocket validation without invoking a broker.
    let post = web("POST", POST)
        .header("x-sbx-request", "1")
        .header(header::ORIGIN, &origin);
    assert_eq!(
        send(&app, post, "{}").await.status(),
        StatusCode::BAD_REQUEST
    );
    let terminal = web("GET", TERMINAL).header(header::ORIGIN, &origin);
    assert_eq!(
        send(&app, terminal, "").await.status(),
        StatusCode::BAD_REQUEST
    );
    if env::var_os("SBX_KUBE_PROFILES").is_none() {
        assert_eq!(
            send(&app, web("GET", KUBE), "").await.status(),
            StatusCode::OK
        );
    }
}

#[tokio::test]
async fn network_assets_and_exact_rpcs_require_valid_scoped_access() {
    const STREAM: &str = "/api/v1/stream/network?cluster=workbench&limit=200";
    const LOG: &str = "/api/v1/rpc/Policies/Log?cluster=workbench";
    const GET: &str = "/api/v1/rpc/Policies/Get?cluster=workbench";
    const ADD: &str = "/api/v1/rpc/Policies/AddRules?cluster=workbench";
    const EDIT: &str = "/api/v1/rpc/Policies/AddRules?cluster=workbench&replaceId=abcdef0123456789abcdef0123456789";
    const REMOVE: &str = "/api/v1/rpc/Policies/RemoveRules?cluster=workbench";
    let sandbox = r#"{"sandbox":"0123456789abcdef0123456789abcdef"}"#;
    let removal = r#"{"sandbox":"0123456789abcdef0123456789abcdef","resource":"example.com"}"#;
    let rule = r#"{
        "sandbox":"0123456789abcdef0123456789abcdef",
        "decision":"DECISION_ALLOW", "resources":["example.com"]
    }"#;
    let mut f = web_fixture();
    f.claims["client_id"] = json!("sbx-web");
    let token = f.bearer();
    let (server, app) = application(HOST, test_tls().identity, Some(f.verifier())).unwrap();
    let pinned = app.clone().layer(Extension(tls::Peer::Pinned));
    let app = app.layer(Extension(tls::Peer::NoCertificate));
    let web = |method, path: &str| {
        request(method, path)
            .header("x-sbx-web", "1")
            .header(header::AUTHORIZATION, &token)
    };
    for path in [
        "/network?cluster=workbench",
        "/network/",
        "/sandboxes/agent-1",
        "/sandboxes/0123456789abcdef0123456789abcdef/network?cluster=workbench",
        "/sandboxes/test.dev_2/network",
        "/sandboxes/agent/overview",
        "/sandboxes/agent/terminal",
        "/sandboxes/agent/logs",
        "/sandboxes/agent/activity",
        "/sandboxes/agent/ports",
        "/sandboxes/agent/checkpoints",
        "/sandboxes/agent/settings",
    ] {
        let r = send(&app, web("GET", path), "").await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert_eq!(r.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
    }
    for bad in [
        web("GET", "/sandboxes/../network"),
        web("GET", "/sandboxes/%2f/network"),
        web("GET", "/sandboxes//logs"),
        web("GET", "/sandboxes/a/network/x"),
        web("GET", "/sandboxes/demo/unknown"),
        web("GET", "/network/x"),
        web("GET", STREAM).header(header::ORIGIN, "https://other.example"),
        web("GET", STREAM).header(header::UPGRADE, "websocket"),
        web("POST", STREAM).header("x-sbx-request", "1"),
        web("GET", LOG),
        web("POST", LOG),
        web("GET", ADD),
        web("POST", ADD)
            .header("x-sbx-request", "1")
            .header(header::ORIGIN, "https://other.example"),
        web("POST", ADD)
            .header("x-sbx-request", "1")
            .header(header::UPGRADE, "websocket"),
        web("GET", GET),
        web("GET", REMOVE),
        web("POST", REMOVE)
            .header("x-sbx-request", "1")
            .header(header::UPGRADE, "websocket"),
        web("POST", "/api/v1/rpc/Policies/UsePolicy?cluster=workbench")
            .header("x-sbx-request", "1"),
    ] {
        assert_eq!(send(&app, bad, "{}").await.status(), StatusCode::FORBIDDEN);
    }
    for (path, body) in [(GET, sandbox), (ADD, rule), (EDIT, rule), (REMOVE, removal)] {
        for (router, req) in [(&app, web("POST", path)), (&pinned, request("POST", path))] {
            assert_eq!(
                send(router, req, body).await.status(),
                StatusCode::FORBIDDEN
            );
        }
    }
    for (method, path, body) in [
        ("GET", "/api/v1/stream/network?limit=200", "{}"),
        ("POST", "/api/v1/rpc/Policies/Log", "{}"),
        (
            "POST",
            "/api/v1/rpc/Policies/Log?cluster=workbench&cluster=x",
            "{}",
        ),
        ("POST", "/api/v1/rpc/Policies/Get", sandbox),
        ("POST", "/api/v1/rpc/Policies/RemoveRules", removal),
        (
            "POST",
            "/api/v1/rpc/Policies/Get?cluster=workbench&replaceId=abcdef0123456789abcdef0123456789",
            sandbox,
        ),
        (
            "POST",
            "/api/v1/rpc/Policies/RemoveRules?cluster=workbench&replaceId=abcdef0123456789abcdef0123456789",
            removal,
        ),
        (
            "POST",
            "/api/v1/rpc/Policies/AddRules?replaceId=abcdef0123456789abcdef0123456789",
            rule,
        ),
        ("POST", "/api/v1/rpc/Policies/AddRules", rule),
        (
            "POST",
            "/api/v1/rpc/Policies/AddRules?cluster=workbench&cluster=x",
            rule,
        ),
        (
            "POST",
            "/api/v1/rpc/Policies/AddRules?cluster=workbench&policy=default",
            rule,
        ),
    ] {
        for (router, req) in [(&app, web(method, path)), (&pinned, request(method, path))] {
            let r = send(router, req.header("x-sbx-request", "1"), body).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{path}");
        }
    }
    if env::var_os("SBX_KUBE_PROFILES").is_none() {
        for (method, path, body) in [
            ("GET", STREAM, "{}"),
            ("POST", LOG, "{}"),
            ("POST", GET, sandbox),
            ("POST", ADD, rule),
            ("POST", EDIT, rule),
            ("POST", REMOVE, removal),
        ] {
            let r = send(&app, web(method, path).header("x-sbx-request", "1"), body).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND);
            assert!(
                String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes())
                    .contains("Unknown Kubernetes cluster")
            );
        }
    }
    let mut saved = headers(&token);
    saved.insert("x-sbx-web", HeaderValue::from_static("1"));
    assert_eq!(
        server.state().auth.stream_expiry(&saved),
        Some(std::time::UNIX_EPOCH + Duration::from_secs(f.claims["exp"].as_u64().unwrap()))
    );
    f.claims["exp"] = json!(get_current_timestamp() + 1);
    let expiring = request("GET", STREAM)
        .header("x-sbx-web", "1")
        .header(header::AUTHORIZATION, f.bearer());
    assert_eq!(
        send(&app, expiring, "").await.status(),
        StatusCode::UNAUTHORIZED
    );
    fs::write(&f.path, "{}").unwrap();
    let revoked = web("POST", ADD).header("x-sbx-request", "1");
    assert_eq!(
        send(&app, revoked, rule).await.status(),
        StatusCode::UNAUTHORIZED
    );
    for path in [STREAM, "/network", "/sandboxes/agent/network"] {
        assert_eq!(
            send(&app, web("GET", path), "").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
