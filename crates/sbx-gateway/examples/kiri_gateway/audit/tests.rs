use super::*;
use crate::{Result, agent, offline};
use sbx_gateway::{GATEWAY_IP, GATEWAY_MAC, GUEST_IP, Gateway, RuleRef};
use std::os::unix::fs::{PermissionsExt, symlink};

fn directory(name: &str) -> io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("kiri-audit-{}-{name}", std::process::id()));
    fs::create_dir(&dir)?;
    Ok(dir)
}

fn refusal() -> ConnEvent {
    ConnEvent {
        sandbox: "b".into(),
        at: UNIX_EPOCH + Duration::from_micros(1234567),
        host: "denied.example".into(),
        port: None,
        sni: None,
        allowed: false,
        rule: None,
        reason: "no matching allow rule (default deny)".into(),
        bytes_up: 0,
        bytes_down: 0,
        duration: Duration::ZERO,
        secrets: vec!["must-never-appear".into()],
    }
}

#[test]
fn agent_records_exact_decisions_and_drains_on_close() -> Result<()> {
    let dir = directory("agent")?;
    fs::write(
        dir.join("upstream"),
        "api.openai.com 8.8.8.8\nauth.openai.com 1.1.1.1\nchatgpt.com 1.1.1.1\n",
    )?;
    let mut cfg = agent::config(&dir, "b", "codex")?;
    let writer = start(&dir, &mut cfg)?;
    cfg.events.record(ConnEvent {
        sandbox: "a".into(),
        ..refusal()
    });
    cfg.events.record(refusal());
    let host = "api.openai.com";
    let verdict = cfg
        .policy
        .current()
        .check(&Destination::parse(host)?, 443, Some("b"));
    cfg.events.record(ConnEvent {
        host: host.into(),
        port: Some(443),
        sni: Some(host.into()),
        allowed: verdict.allowed,
        rule: verdict.rule.map(|r| RuleRef {
            id: r.id,
            resource: r.resource.to_string(),
        }),
        reason: verdict.reason,
        bytes_up: 123,
        bytes_down: 456,
        duration: Duration::from_micros(9876),
        ..refusal()
    });
    drop(cfg);
    writer.finish();
    assert_eq!(
        fs::read_to_string(dir.join("network.jsonl"))?,
        concat!(
            r#"{"seq":1,"slot":"b","atMs":1234,"host":"denied.example","sni":"","port":0,"allowed":false,"ruleId":"","rule":"","reason":"no matching allow rule (default deny)","bytesUp":0,"bytesDown":0,"durationMs":0}"#,
            "\n",
            r#"{"seq":2,"slot":"b","atMs":1234,"host":"api.openai.com","sni":"api.openai.com","port":443,"allowed":true,"ruleId":"r1","rule":"api.openai.com:443","reason":"allowed by rule","bytesUp":123,"bytesDown":456,"durationMs":9}"#,
            "\n"
        )
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn dns_frame() -> Result<Vec<u8>> {
    // A single guest IPv4/UDP query. No DNS resolver or external sockets.
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06Denied\x07example\x00\x00\x01\x00\x01";
    let mut frame = Vec::from(GATEWAY_MAC);
    frame.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
    frame.extend_from_slice(&[
        0x45,
        0,
        0,
        (28 + query.len()) as u8,
        0,
        0,
        0,
        0,
        64,
        17,
        0,
        0,
    ]);
    frame.extend_from_slice(&GUEST_IP.octets());
    frame.extend_from_slice(&GATEWAY_IP.octets());
    frame.extend_from_slice(&[0x9c, 0x40, 0, 53, 0, (8 + query.len()) as u8, 0, 0]);
    frame.extend_from_slice(query);
    smoltcp::wire::Ipv4Packet::new_checked(&mut frame[14..])?.fill_checksum();
    Ok(frame)
}

#[tokio::test]
async fn denied_dns_comes_from_the_running_stack() -> Result<()> {
    let dir = directory("dns")?;
    let mut cfg = offline("a")?;
    let writer = start(&dir, &mut cfg)?;
    let (frames, peer) = std::os::unix::net::UnixDatagram::pair()?;
    let gateway = Gateway::spawn(frames.into(), cfg)?;
    let frame = dns_frame()?;
    peer.send(&frame)?;
    let path = dir.join("network.jsonl");
    tokio::time::timeout(Duration::from_secs(2), async {
        while fs::metadata(&path)?.len() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        io::Result::Ok(())
    })
    .await??;
    drop(gateway);
    tokio::task::yield_now().await;
    writer.finish();
    let line = fs::read_to_string(path)?;
    assert!(line.starts_with(r#"{"seq":1,"slot":"a","atMs":"#));
    assert!(line.contains(r#""host":"denied.example","sni":"","port":0,"allowed":false"#));
    assert!(line.contains("no matching allow rule (default deny)"));
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn untrusted_fields_cannot_inject_or_echo_credentials() -> Result<()> {
    let policy = crate::https_policy(&["api.openai.com"])?.0.clone();
    for bad in [
        "<invalid name>",
        "https://user:pass@host/path?q=x",
        "user@host",
        "host:443",
        "evil\n\r\t",
        "bad\\name",
        "bad\"name",
        "sk-proj-example.test",
        "ghp_fake.test",
        "akia0123456789abcdef.example",
        "eyjheader.eyjbody.signature",
        "bad..name",
        &"a".repeat(64),
    ] {
        let event = ConnEvent {
            host: bad.into(),
            sni: Some(bad.into()),
            rule: Some(RuleRef {
                id: bad.into(),
                resource: format!("{bad}:443"),
            }),
            reason: format!("TLS server name {bad}: no matching allow rule (default deny)"),
            ..refusal()
        };
        let line = encode(1, &event, &policy);
        assert!(line.contains(r#""host":"","sni":""#));
        assert!(line.contains(r#""ruleId":"","rule":"","reason":"TLS server name denied""#));
        assert_eq!(line.lines().count(), 1);
    }
    let mut event = ConnEvent {
        host: "api.openai.com".into(),
        rule: Some(RuleRef {
            id: "r1\"\n".into(),
            resource: "api.openai.com:443".into(),
        }),
        reason: "upstream failed: Bearer credential".into(),
        ..refusal()
    };
    assert!(
        encode(1, &event, &policy).contains(r#""ruleId":"","rule":"","reason":"upstream failed""#)
    );
    event.reason = "other free text".into();
    assert_eq!(reason(&event, &event.host, ""), "");
    for host in [
        "localhost",
        "host.docker.internal",
        "169.254.169.254",
        "::1",
        "cloudcode-pa.googleapis.com",
        "asia.example.com",
    ] {
        assert_eq!(destination(host), host);
    }
    event.reason = "always blocked: link-local and cloud metadata".into();
    assert_eq!(reason(&event, "169.254.169.254", ""), event.reason);
    event.reason = "TLS server name denied.example: no matching allow rule (default deny)".into();
    assert_eq!(reason(&event, &event.host, "denied.example"), event.reason);
    Ok(())
}

#[test]
fn rotations_keep_two_private_whole_line_segments() -> Result<()> {
    let dir = directory("rotate")?;
    let mut journal = Journal::new(&dir)?;
    let policy = offline("b")?.policy.current();
    let event = refusal();
    for _ in 0..3200 {
        journal.append(&event, &policy)?;
    }
    assert_eq!(fs::read_dir(&dir)?.count(), 2);
    let mut seq = journal.seq;
    for file in [&journal.current, &journal.previous] {
        let data = fs::read_to_string(file)?;
        assert_eq!(fs::metadata(file)?.permissions().mode() & 0o777, 0o600);
        assert!(data.len() <= LIMIT && data.ends_with('\n'));
        for line in data.lines().rev() {
            assert_eq!(line, encode(seq, &event, &policy).trim_end());
            seq -= 1;
        }
    }
    assert!(seq > 0);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn refuses_existing_files_and_symlinks() -> Result<()> {
    let dir = directory("links")?;
    let target = dir.join("other");
    fs::write(&target, "unchanged")?;
    for name in ["network.jsonl", "network.prev"] {
        let path = dir.join(name);
        symlink(&target, &path)?;
        assert!(Journal::new(&dir).is_err());
        fs::remove_file(&path)?;
        fs::write(&path, "prior boot")?;
        assert!(Journal::new(&dir).is_err());
        assert_eq!(fs::read_to_string(&path)?, "prior boot");
        fs::remove_file(path)?;
    }
    assert_eq!(fs::read_to_string(target)?, "unchanged");
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn full_or_disconnected_queue_never_waits() -> Result<()> {
    let (tx, rx) = mpsc::sync_channel(1);
    let sink = NativeAudit {
        slot: "b".into(),
        policy: offline("b")?.policy,
        tx,
    };
    sink.record(refusal());
    sink.record(ConnEvent {
        host: "dropped.example".into(),
        ..refusal()
    });
    let (first, _) = rx.try_recv()?;
    assert_eq!(first.host, "denied.example");
    assert!(first.secrets.is_empty());
    assert!(rx.try_recv().is_err());
    drop(rx);
    sink.record(refusal());
    Ok(())
}

#[tokio::test]
async fn live_dns_and_audit_follow_the_acknowledged_revision() -> Result<()> {
    let dir = directory("reload")?;
    let policy = dir.join("policy");
    let applied = dir.join("applied");
    fs::write(&policy, "00000000000000000000000000000000\n")?;
    let (mut cfg, changes) = crate::policy::start(&dir, "a", "base")?;
    let writer = start(&dir, &mut cfg)?;
    let (frames, peer) = std::os::unix::net::UnixDatagram::pair()?;
    peer.set_nonblocking(true)?;
    let peer = tokio::net::UnixDatagram::from_std(peer)?;
    let gateway = Gateway::spawn(frames.into(), cfg)?;
    let run = async {
        // Teach the stack the guest MAC before asking for UDP replies.
        let mac = [2, 0, 0, 0, 0, 1];
        let mut arp = vec![255; 6];
        arp.extend_from_slice(&mac);
        arp.extend_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&mac);
        arp.extend_from_slice(&GUEST_IP.octets());
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&GATEWAY_IP.octets());
        peer.send(&arp).await?;
        let mut reply = [0; 512];
        peer.recv(&mut reply).await?;
        assert_eq!(&reply[12..14], &[8, 6]);

        for (i, directive) in ["", "allow denied.example 8.8.8.8", "deny denied.example"]
            .iter()
            .enumerate()
        {
            let revision = format!("{i:032x}");
            if i != 0 {
                let tmp = dir.join("next");
                fs::write(&tmp, format!("{revision}\n{directive}\n"))?;
                fs::rename(tmp, &policy)?;
                while fs::read_to_string(&applied)? != revision {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
            peer.send(&dns_frame()?).await?;
            let n = peer.recv(&mut reply).await?;
            let dns = &reply[42..n];
            assert_eq!(&dns[..2], &[0x12, 0x34]);
            if i == 1 {
                assert_eq!(dns[3] & 15, 0);
                assert_eq!(&dns[6..8], &[0, 1]);
                assert_ne!(&dns[dns.len() - 4..], &[8, 8, 8, 8]);
            } else {
                assert_eq!(dns[3] & 15, 3); // NXDOMAIN
                assert_eq!(&dns[6..8], &[0, 0]);
            }
        }
        Result::Ok(())
    };
    tokio::select! {
        result = changes.watch(&dir) => result?,
        result = tokio::time::timeout(Duration::from_secs(4),run) => result??,
    }
    drop(gateway);
    tokio::task::yield_now().await;
    writer.finish();
    let data = fs::read_to_string(dir.join("network.jsonl"))?;
    let lines: Vec<_> = data.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("no matching allow rule (default deny)"));
    assert!(
        lines[1].contains(r#""ruleId":"r1","rule":"denied.example","reason":"denied by rule""#)
    );
    fs::remove_dir_all(dir)?;
    Ok(())
}
