use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

const A: &str = "0123456789abcdef0123456789abcdef";
const B: &str = "fedcba9876543210fedcba9876543210";
const FIRST: &str =
    "allow first.example 8.8.8.8\nallow first.example 8.8.4.4\nallow second.example 8.8.8.8\n";
const SECOND: &str = "deny first.example\nallow second.example 8.8.8.8\n";

fn directory(name: &str) -> io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("kiri-policy-{}-{name}", std::process::id()));
    fs::create_dir(&dir)?;
    Ok(dir)
}

fn stage(dir: &Path, revision: &str, directives: &str) -> io::Result<()> {
    let tmp = dir.join("next");
    fs::write(&tmp, format!("{revision}\n{directives}"))?;
    fs::rename(tmp, dir.join("policy"))
}

#[test]
fn strict_complete_file_and_exact_names() -> Result<()> {
    for bad in [
        "",
        "1",
        &A[..31],
        &format!("{A}0"),
        &A.to_uppercase(),
        &format!("{A}\r\n"),
    ] {
        assert!(Snapshot::parse(bad).is_err());
    }
    for bad in [
        "\n",
        "deny",
        "allow",
        "deny  foo.com",
        "deny foo.com 8.8.8.8",
        "allow foo.com",
        "allow foo.com 8.8.8.8 ",
        "allow foo.com  8.8.8.8",
        "allow foo.com 8.8.8.8\nallow foo.com 8.8.8.8",
        "deny foo.com\ndeny foo.com",
        "deny foo.com\nallow foo.com 8.8.8.8",
        "allow foo.com 8.8.8.8\ndeny foo.com",
        "allow x.localhost 8.8.8.8",
        "allow host.docker.internal 8.8.8.8",
    ] {
        assert!(Snapshot::parse(&format!("{A}\n{bad}")).is_err());
    }
    let longest = format!("{}.{}.ab", "a".repeat(63), "b".repeat(61));
    assert_eq!(longest.len(), 128);
    assert!(exact(&longest));
    assert!(exact("3-4.lab.t1"));
    for bad in [
        "a",
        "x.a.",
        ".a.b",
        "a..b",
        "A.b",
        "a.1",
        "1.2.3.4",
        "*.a",
        "**.b",
        "a.é",
        "-a.a",
        "a-.a",
        "a.a-",
        "a._b",
        "a.b:443",
        "a.b/2",
        "a@b.c",
        "a.b\0",
        &format!("{}.b", "a".repeat(64)),
        &format!("{longest}c"),
    ] {
        for rule in [format!("allow {bad} 8.8.8.8"), format!("deny {bad}")] {
            assert!(Snapshot::parse(&format!("{A}\n{rule}")).is_err());
        }
    }
    for ip in [
        "127.0.0.1",
        "10.1.1.1",
        "169.254.169.254",
        "192.0.2.1",
        "192.88.99.1",
        "168.63.129.16",
        "224.0.0.1",
        "8.8.8.8:443",
        "8.8.8.8/32",
        "::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(Snapshot::parse(&format!("{A}\nallow foo.com {ip}")).is_err());
    }
    let full: String = (0..384).map(|n| format!("deny n{n}.example\n")).collect();
    assert!(Snapshot::parse(&format!("{A}\n{full}")).is_ok());
    assert!(Snapshot::parse(&format!("{A}\n{full}deny extra.example")).is_err());
    let empty = Snapshot::parse(A)?;
    assert!(empty.pins.is_empty());
    assert!(!empty.rules.resolves("api.openai.com", None));
    Ok(())
}

#[tokio::test]
async fn only_valid_atomic_replacements_change_both_rules_and_pins() -> Result<()> {
    let dir = directory("file")?;
    let file = dir.join("policy");
    let applied = dir.join("applied");
    assert!(start(&dir, "a", "base").is_err());
    fs::create_dir(&file)?;
    assert!(start(&dir, "a", "base").is_err());
    fs::remove_dir(&file)?;
    let target = dir.join("elsewhere");
    fs::write(&target, A)?;
    symlink(&target, &file)?;
    assert!(start(&dir, "a", "base").is_err());
    stage(&dir, A, FIRST)?;
    assert!(start(&dir, "c", "base").is_err());
    assert!(start(&dir, "b", "unknown").is_err());
    assert!(!applied.exists());
    let (cfg, mut changes) = start(&dir, "b", "claude")?;
    assert!(cfg.interception.is_none());
    let held = File::open(&applied)?;
    assert_eq!(held.metadata()?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_to_string(&applied)?, A);
    let rules = cfg.policy.current();
    let host = "first.example";
    let dest = Destination::parse(host)?;
    assert_eq!(rules.rules_for(None).count(), 2);
    assert!(!rules.resolves("api.anthropic.com", None));
    assert!(rules.resolves(host, None));
    assert!(rules.check(&dest, 443, None).allowed);
    assert!(!rules.check(&dest, 80, None).allowed);
    let expected: [SocketAddr; 2] = ["8.8.8.8:443".parse()?, "8.8.4.4:443".parse()?];
    let net = &cfg.upstream;
    assert!(net.resolve(host, 80).await.is_err());
    for target in ["1.1.1.1:443", "8.8.8.8:80", "127.0.0.1:443", "[::1]:443"] {
        assert!(
            matches!(net.connect(target.parse()?).await, Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
    }
    for invalid in [
        "deny first.example\nallow bad.example 10.0.0.1",
        &"x".repeat(65536),
    ] {
        stage(&dir, B, invalid)?;
        changes.poll(&dir)?;
    }
    stage(&dir, A, SECOND)?;
    changes.poll(&dir)?;
    fs::remove_file(&file)?;
    symlink(&target, &file)?;
    changes.poll(&dir)?;
    assert_eq!(fs::read_to_string(&applied)?, A);
    assert_eq!(held.metadata()?.ino(), applied.metadata()?.ino());
    assert!(Arc::ptr_eq(&rules, &cfg.policy.current()));
    assert_eq!(net.resolve(host, 443).await?, expected);
    stage(&dir, B, SECOND)?;
    changes.poll(&dir)?;
    assert_ne!(held.metadata()?.ino(), applied.metadata()?.ino());
    assert_eq!(fs::read_to_string(&applied)?, B);
    let rules = cfg.policy.current();
    assert!(!rules.resolves(host, None));
    assert_eq!(rules.check_name(host, None).reason, "denied by rule");
    assert!(!rules.check(&dest, 443, None).allowed);
    assert!(net.resolve(host, 443).await.is_err());
    assert!(net.connect(expected[1]).await.is_err());
    assert_eq!(net.resolve("second.example", 443).await?, expected[..1]);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn queued_decisions_use_the_revision_at_emission() -> Result<()> {
    use sbx_gateway::{ConnEvent, RuleRef};
    let dir = directory("audit")?;
    stage(&dir, A, "")?;
    let (mut cfg, mut changes) = start(&dir, "a", "base")?;
    let writer = crate::audit::start(&dir, &mut cfg)?;
    let host = "first.example";
    for (revision, directives) in [(B, FIRST), (A, SECOND)] {
        stage(&dir, revision, directives)?;
        changes.poll(&dir)?;
        let verdict = cfg
            .policy
            .current()
            .check(&Destination::parse(host)?, 443, Some("a"));
        let rule = verdict.rule.ok_or("missing explicit rule")?;
        cfg.events.record(ConnEvent {
            sandbox: "a".into(),
            at: std::time::SystemTime::now(),
            host: host.into(),
            port: Some(443),
            sni: Some(host.into()),
            allowed: verdict.allowed,
            rule: Some(RuleRef {
                id: rule.id,
                resource: rule.resource.to_string(),
            }),
            reason: verdict.reason,
            bytes_up: 0,
            bytes_down: 0,
            duration: Duration::ZERO,
            secrets: Vec::new(),
        });
    }
    drop(cfg);
    writer.finish();
    let log = fs::read_to_string(dir.join("network.jsonl"))?;
    let events: Vec<_> = log.lines().collect();
    assert_eq!(events.len(), 2);
    assert!(events[0].contains(
        r#""allowed":true,"ruleId":"r1","rule":"first.example:443","reason":"allowed by rule""#
    ));
    assert!(events[1].contains(
        r#""allowed":false,"ruleId":"r1","rule":"first.example","reason":"denied by rule""#
    ));
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn hello(host: &'static str) -> Result<Vec<u8>> {
    let cfg = rustls::ClientConfig::builder_with_provider(crate::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut client = rustls::ClientConnection::new(Arc::new(cfg), host.try_into()?)?;
    let mut bytes = Vec::new();
    client.write_tls(&mut bytes)?;
    Ok(bytes)
}

#[tokio::test]
async fn shared_ip_never_keeps_a_stale_sni_or_moves_a_pin() -> Result<()> {
    let dir = directory("sni")?;
    stage(&dir, A, FIRST)?;
    let (_cfg, mut changes) = start(&dir, "a", "base")?;
    let live = Live(changes.tx.subscribe());
    let shared = "8.8.8.8:443".parse()?;
    let stream = |addr| {
        let (conn, peer) = duplex(4096);
        (live.https(addr, Box::new(conn)), peer)
    };
    let first = hello("first.example")?;
    let second = hello("second.example")?;
    let (mut wrong, _) = stream("8.8.4.4:443".parse()?);
    assert!(
        matches!(wrong.write_all(&second).await, Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
    );
    let (mut waiting, mut sink) = stream(shared);
    let (mut open, mut peer) = stream(shared);
    let (mut other, mut second_peer) = stream(shared);
    open.write_all(&first).await?;
    let mut bytes = vec![0; first.len()];
    peer.read_exact(&mut bytes).await?;
    assert_eq!(bytes, first);
    stage(&dir, B, SECOND)?;
    changes.poll(&dir)?;
    assert!(waiting.write_all(&first).await.is_err());
    drop(waiting);
    assert_eq!(sink.read(&mut [0]).await?, 0);
    assert!(open.write_all(b"revoked").await.is_err());
    drop(open);
    assert_eq!(peer.read(&mut [0]).await?, 0);
    other.write_all(&second).await?;
    bytes.resize(second.len(), 0);
    second_peer.read_exact(&mut bytes).await?;
    assert_eq!(bytes, second);
    stage(&dir, A, "allow second.example 8.8.4.4\n")?;
    changes.poll(&dir)?;
    second_peer.write_all(b"old address").await?;
    assert_eq!(other.read(&mut [0]).await?, 0);
    assert!(other.write_all(b"old address").await.is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}
