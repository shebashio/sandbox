//! `sbx port`: host ports published into a sandbox, as in Docker Sandboxes.

use anyhow::Result;
use clap::Subcommand;
use sbx_proto::v1::{GetRequest, PortsRequest, PublishedPort};

use crate::{Client, status_error};

const SPEC_HELP: &str = "[[HOST_IP:]HOST_PORT:]SANDBOX_PORT[/tcp]";

#[derive(Debug, Subcommand)]
pub enum PortCmd {
    /// Publish sandbox ports on the host: `8080:3000` forwards
    /// 127.0.0.1:8080 to port 3000 in the sandbox; `3000` lets the OS pick
    /// the host port. Only 127.0.0.1 unless HOST_IP says otherwise. The
    /// service in the sandbox must listen on 0.0.0.0, not 127.0.0.1.
    Publish {
        sandbox: String,
        #[arg(required = true, value_name = SPEC_HELP)]
        specs: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Stop publishing ports. Without HOST_PORT, every host port for that
    /// sandbox port (and host address) goes.
    Unpublish {
        sandbox: String,
        #[arg(required = true, value_name = SPEC_HELP)]
        specs: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// List a sandbox's published ports.
    Ls {
        sandbox: String,
        #[arg(long)]
        json: bool,
    },
}

/// `127.0.0.1:8080->3000/tcp4`; an OS-picked host port shows as the port it
/// got while active, `*` otherwise.
pub fn display(p: &PublishedPort) -> String {
    let host = match (p.host_port, p.bound_port) {
        (0, 0) => "*".to_owned(),
        (0, bound) => bound.to_string(),
        (port, _) => port.to_string(),
    };
    format!("{}:{host}->{}/{}", p.host_ip, p.sandbox_port, p.protocol)
}

fn state(p: &PublishedPort) -> String {
    if p.state == "failed" && !p.error.is_empty() {
        format!("failed: {}", p.error)
    } else {
        p.state.clone()
    }
}

/// The `sbx port ls` table.
pub fn table(ports: &[PublishedPort]) -> String {
    if ports.is_empty() {
        return "No published ports. Add one with `sbx port publish SANDBOX [HOST_PORT:]SANDBOX_PORT`.\n"
            .into();
    }
    let shown: Vec<String> = ports.iter().map(display).collect();
    let width = shown.iter().map(String::len).max().unwrap_or(0).max(4);
    let mut out = format!("{:<width$}  STATE\n", "PORT");
    for (p, s) in ports.iter().zip(&shown) {
        out.push_str(&format!("{s:<width$}  {}\n", state(p)));
    }
    out
}

/// One port as JSON.
pub fn port_json(p: &PublishedPort) -> serde_json::Value {
    let some = |n: u32| {
        if n == 0 {
            serde_json::Value::Null
        } else {
            n.into()
        }
    };
    serde_json::json!({
        "host_ip": p.host_ip,
        "host_port": some(p.host_port),
        "bound_port": some(p.bound_port),
        "sandbox_port": p.sandbox_port,
        "protocol": p.protocol,
        "state": p.state,
        "error": if p.error.is_empty() { serde_json::Value::Null } else { p.error.clone().into() },
    })
}

fn print(ports: &[PublishedPort], json: bool) -> Result<()> {
    if json {
        let all: Vec<_> = ports.iter().map(port_json).collect();
        println!("{}", serde_json::to_string_pretty(&all)?);
    } else {
        print!("{}", table(ports));
    }
    Ok(())
}

/// Runs one `sbx port` command; returns the exit code.
pub async fn run(c: &mut Client, cmd: PortCmd) -> Result<i32> {
    let s = &mut c.sandboxes;
    match cmd {
        PortCmd::Publish {
            sandbox,
            specs,
            json,
        } => {
            let r = s
                .publish_ports(PortsRequest { sandbox, specs })
                .await
                .map_err(status_error)?
                .into_inner();
            print(&r.ports, json)?;
        }
        PortCmd::Unpublish {
            sandbox,
            specs,
            json,
        } => {
            let r = s
                .unpublish_ports(PortsRequest { sandbox, specs })
                .await
                .map_err(status_error)?
                .into_inner();
            if json {
                print(&r.ports, true)?;
            } else {
                for p in &r.ports {
                    println!("unpublished {}", display(p));
                }
            }
        }
        PortCmd::Ls { sandbox, json } => {
            let r = s
                .list_ports(GetRequest { sandbox })
                .await
                .map_err(status_error)?
                .into_inner();
            print(&r.ports, json)?;
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn port(host_port: u32, bound: u32, state: &str) -> PublishedPort {
        PublishedPort {
            host_ip: "127.0.0.1".into(),
            host_port,
            sandbox_port: 3000,
            protocol: "tcp4".into(),
            state: state.into(),
            bound_port: bound,
            error: String::new(),
        }
    }

    #[test]
    fn display_like_docker() {
        assert_eq!(
            display(&port(8080, 8080, "active")),
            "127.0.0.1:8080->3000/tcp4"
        );
        assert_eq!(
            display(&port(0, 53123, "active")),
            "127.0.0.1:53123->3000/tcp4"
        );
        assert_eq!(display(&port(0, 0, "inactive")), "127.0.0.1:*->3000/tcp4");
    }

    #[test]
    fn table_and_json() {
        let mut failed = port(80, 0, "failed");
        failed.error = "cannot listen on 127.0.0.1:80: permission denied".into();
        let t = table(&[port(8080, 8080, "active"), failed.clone()]);
        assert!(t.starts_with("PORT                       STATE\n"), "{t}");
        assert!(t.contains("127.0.0.1:8080->3000/tcp4  active"), "{t}");
        assert!(t.contains("failed: cannot listen"), "{t}");
        assert!(table(&[]).contains("sbx port publish"));
        let j = port_json(&port(0, 53123, "active"));
        assert!(j["host_port"].is_null());
        assert_eq!(j["bound_port"], 53123);
        assert!(port_json(&failed)["error"].is_string());
    }
}
