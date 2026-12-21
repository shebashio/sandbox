//! `sbx web`: the web UI for this machine's sandboxes, served on loopback
//! and opened in the browser.
//!
//! The link carries a one-time launch token in its fragment. The browser is
//! opened through a file in `$SBX_HOME` (mode 0600) that redirects to the
//! link, so the token never appears in another process's arguments, where
//! any local user could read it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sbx_web::{Guard, LocalBackend, LocalToken, Server};
use tokio::net::TcpListener;

#[derive(Debug, clap::Args)]
pub struct WebArgs {
    /// Address to serve on [default: 127.0.0.1 on a free port].
    #[arg(long)]
    listen: Option<SocketAddr>,
    /// Print the link instead of opening a browser.
    #[arg(long)]
    no_open: bool,
    /// Another host name the UI may be reached by (repeatable), such as
    /// the name of a machine you reach over an SSH tunnel.
    #[arg(long = "allow-host", value_name = "HOST[:PORT]")]
    allow_hosts: Vec<String>,
    /// Allow `--listen` on an address other than loopback. Anyone who can
    /// reach it and has the link controls your sandboxes, over plain HTTP.
    #[arg(long)]
    i_know_this_is_exposed: bool,
}

/// The host names a server on `addr` answers to.
fn hosts_for(addr: SocketAddr, extra: &[String]) -> Vec<String> {
    let port = addr.port();
    let mut hosts = vec![addr.to_string()];
    if addr.ip().is_loopback() {
        hosts.extend([
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ]);
    }
    for h in extra {
        hosts.push(h.clone());
        if !h.contains(':') || h.ends_with(']') {
            hosts.push(format!("{h}:{port}"));
        }
    }
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Writes a page that redirects to `url`, readable only by this user.
fn launch_page(dir: &Path, url: &str) -> Result<PathBuf> {
    let path = dir.join(format!("web-open-{}.html", sbx_web::auth::random_hex(8)?));
    // The URL is ours (address and hex token), nothing to escape; checked
    // anyway so a page can never be built from anything else.
    if !url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b":/.#=[]".contains(&b))
    {
        bail!("refusing to write a launch page for {url:?}");
    }
    let page = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={url}\">\
         <title>SHE BASH Sandbox</title><a href=\"{url}\">Open SHE BASH Sandbox</a>\n"
    );
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("writing {}", path.display()))?;
    std::io::Write::write_all(&mut f, page.as_bytes())?;
    Ok(path)
}

/// Opens `file` in the user's browser; false if there is no way to.
fn open_in_browser(file: &Path) -> bool {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    {
        "xdg-open"
    } else {
        return false;
    };
    std::process::Command::new(opener)
        .arg(file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

pub async fn run(home: Option<&Path>, socket: PathBuf, args: WebArgs) -> Result<i32> {
    let addr = args
        .listen
        .unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    if !addr.ip().is_loopback() && !args.i_know_this_is_exposed {
        bail!(
            "{addr} is not a loopback address: anyone who reaches it and has the link \
             controls your sandboxes, over plain HTTP. Reach it over an SSH tunnel instead \
             (ssh -L 7878:127.0.0.1:7878 host, then sbx web --listen 127.0.0.1:7878 there), \
             or pass --i-know-this-is-exposed. To host it for others, see docs/hosting.md."
        );
    }
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("listening on {addr}"))?;
    let local = listener.local_addr()?;
    let auth = Arc::new(LocalToken::generate().context("reading the OS random source")?);
    let url = format!("http://{local}/#t={}", auth.token());
    let backend = Arc::new(LocalBackend::new(socket.clone()));
    let server = Server::new(
        auth,
        backend.clone(),
        Guard::new(hosts_for(local, &args.allow_hosts), false),
        env!("CARGO_PKG_VERSION"),
    );
    let audit = crate::audit::routes(crate::audit::dir_for(home)?, server.state().clone());
    let server = server.with_routes(audit);
    let routes = crate::blueprints::routes(home, server.state().clone())?;
    let server = server.with_routes(routes);

    let server = if local.ip().is_loopback() {
        crate::fleet::mount(
            crate::hooks::mount(server, &socket),
            crate::registry::Registry::new(home)?,
            &socket,
        )
    } else {
        server
    };

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("SBX_LOG")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("sbx_web=info,warn")),
        )
        .try_init()
        .ok();

    if !sbx_web::assets::BUILT {
        eprintln!("sbx web: this build has no web UI (build it with `make web`)");
    }
    if !sbx_web::Backend::ready(backend.as_ref()).await {
        eprintln!(
            "sbx web: sbxd is not answering on {}; start it with `sbx daemon install`",
            socket.display()
        );
    }
    eprintln!("sbx web: serving on http://{local} (Ctrl-C to stop)");
    let dir = home
        .map(Path::to_owned)
        .or_else(sbx_proto::local::default_home)
        .filter(|d| d.is_dir());
    let opened = match (&dir, args.no_open) {
        (Some(dir), false) => match launch_page(dir, &url) {
            Ok(page) => {
                let ok = open_in_browser(&page);
                // The browser has read it (or never will): remove it.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let _ = std::fs::remove_file(page);
                });
                ok
            }
            Err(_) => false,
        },
        _ => false,
    };
    if !opened {
        eprintln!("sbx web: open this link (it signs you in; keep it to yourself):\n  {url}");
    }
    server.serve(listener, stop_signal()).await?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn loopback_servers_answer_to_every_loopback_name() {
        let h = hosts_for("127.0.0.1:7878".parse().unwrap(), &[]);
        assert_eq!(h, ["127.0.0.1:7878", "[::1]:7878", "localhost:7878"]);
        let h = hosts_for("127.0.0.1:7878".parse().unwrap(), &["devbox".into()]);
        assert!(h.contains(&"devbox".to_owned()) && h.contains(&"devbox:7878".to_owned()));
        let h = hosts_for("10.0.0.5:80".parse().unwrap(), &[]);
        assert_eq!(h, ["10.0.0.5:80"]);
    }

    #[test]
    fn the_launch_page_is_private_and_only_ever_redirects() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let url = format!("http://127.0.0.1:1/#t={}", "a".repeat(64));
        let p = launch_page(dir.path(), &url).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(std::fs::read_to_string(&p).unwrap().contains(&url));
        assert!(launch_page(dir.path(), "http://x/\"><script>").is_err());
    }
}
