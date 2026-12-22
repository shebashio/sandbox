use super::*;
use tokio::io::{duplex, split};

#[test]
fn pty_frames_use_standard_padded_base64_with_strict_size_bounds() -> Result<()> {
    assert_eq!(data_frame(b"\xff\xfb\x00\x1b")?, json!({"data":"//sAGw=="}));
    for n in [1, 2, 3, 4094, 4095, 4096] {
        let bytes: Vec<_> = (0..n).map(|i| i as u8).collect();
        let frame = data_frame(&bytes)?;
        assert_eq!(
            decode(frame["data"].as_str().context("missing data")?.into())?,
            bytes
        );
    }
    assert!(data_frame(&[]).is_err());
    assert!(data_frame(&[0; 4097]).is_err());
    for bad in [
        "",
        "A",
        "AB==",
        "AA",
        "A===",
        "-_8=",
        "####",
        &"AAAA".repeat(1366),
    ] {
        assert!(decode(bad.into()).is_err(), "{bad}");
    }
    assert_eq!(resize((0, 600)), json!({"cols":2, "rows":500}));
    assert_eq!(resize((501, 1)), json!({"cols":500, "rows":2}));
    Ok(())
}

async fn line(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<Value> {
    let mut text = String::new();
    reader.read_line(&mut text).await?;
    Ok(serde_json::from_str(&text)?)
}

#[tokio::test]
async fn ready_then_resize_agent_and_binary_input_then_raw_output_and_exit() -> Result<()> {
    for agent in [Some("claude"), Some("codex"), Some("gemini"), None] {
        let (client, relay) = duplex(256);
        let (read, write) = split(client);
        let (reader, mut writer) = split(relay);
        let mut reader = BufReader::new(reader);
        let stdin = [0xff; MAX_DATA + 1];
        let mut stdout = vec![];
        let server = async {
            writer.write_all(b"{\"ready\":true}\n").await?;
            let size = line(&mut reader).await?;
            for key in ["rows", "cols"] {
                assert!((2..=500).contains(&size[key].as_u64().context("missing resize")?));
            }
            if let Some(name) = agent {
                assert_eq!(
                    line(&mut reader).await?,
                    data_frame(format!("exec {name}\r").as_bytes())?
                );
            }
            assert_eq!(line(&mut reader).await?, data_frame(&stdin[..MAX_DATA])?);
            assert_eq!(line(&mut reader).await?, data_frame(&stdin[MAX_DATA..])?);
            assert_eq!(line(&mut reader).await?, data_frame(b"\x04")?);
            writer
                .write_all(b"{\"data\":\"//sAGw==\"}\n{\"exit\":39}\n")
                .await?;
            Ok::<_, anyhow::Error>(())
        };
        let client = session(read, write, || Ok(&stdin[..]), &mut stdout, false, agent);
        let (exit, ()) = timeout(Duration::from_secs(3), async {
            tokio::try_join!(client, server)
        })
        .await??;
        assert_eq!(exit, 39);
        assert_eq!(stdout, b"\xff\xfb\x00\x1b");
    }
    Ok(())
}

#[tokio::test]
async fn invalid_handshake_never_sends_input_and_diagnostics_are_safe() {
    for response in [
        "{\"ready\":false}\n",
        "{\"data\":\"YQ==\"}\n",
        "{\"exit\":0}\n",
        "{\"ready\":true,\"exit\":0}\n",
        "{\"ready\":true,\"ready\":true}\n",
        "{\"ready\":true}",
        "{\"error\":\"denied\\u001b[0m\\n\"}\n",
        "private transport details\n",
        &format!("{}{{\"ready\":true}}\n", " ".repeat(8192)),
    ] {
        let mut sent = vec![];
        let error = session(
            response.as_bytes(),
            &mut sent,
            || Ok(b"id\r".as_slice()),
            tokio::io::sink(),
            false,
            Some("claude"),
        )
        .await
        .err()
        .map(|e| format!("{e:#}"));
        assert!(sent.is_empty());
        assert!(error.is_some_and(|e| !e.contains(char::is_control) && !e.contains("private")));
    }
}

async fn read_output(mut bytes: &[u8]) -> Result<i32> {
    output(async || receive(&mut bytes).await, tokio::io::sink()).await
}

#[tokio::test]
async fn corrupt_frames_and_disconnects_fail_closed() -> Result<()> {
    for response in [
        "",
        "{\"ready\":true}\n",
        "{\"exit\":0}",
        "{\"data\":\"bad\"}\n",
        "{\"exit\":0,\"data\":\"AA==\"}\n",
    ] {
        assert!(read_output(response.as_bytes()).await.is_err());
    }
    for code in [-1, 256] {
        let response = format!("{{\"exit\":{code}}}\n");
        assert_eq!(read_output(response.as_bytes()).await?, 1);
    }
    Ok(())
}
