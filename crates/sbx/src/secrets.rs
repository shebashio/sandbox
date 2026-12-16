//! `sbx secret`: credentials kept on the host, as in Docker Sandboxes. A
//! sandbox only ever sees a placeholder; the gateway sends the real value
//! to the service's own hosts.

use std::io::{IsTerminal as _, Read as _, Write as _};

use anyhow::{Context as _, Result, bail};
use clap::Subcommand;
use sbx_proto::v1::{
    ListSecretsRequest, ListSecretsResponse, RemoveSecretRequest, SetSecretRequest,
};

use crate::{Client, status_error};

#[derive(Debug, Subcommand)]
pub enum SecretCmd {
    /// Store a secret for a service (anthropic, openai, github, ...). The
    /// value is read from the terminal without echo, or from stdin when it
    /// is piped (`gh auth token | sbx secret set github --force`). It is
    /// never printed and never enters a sandbox.
    Set {
        service: String,
        /// Only for this sandbox (id or name); otherwise for all of them.
        #[arg(long)]
        sandbox: Option<String>,
        /// Replace a stored value without asking.
        #[arg(long, short)]
        force: bool,
    },
    /// List stored secrets (never their values).
    Ls {
        /// Only this sandbox's secrets.
        #[arg(long)]
        sandbox: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a stored secret.
    Rm {
        service: String,
        /// The one stored for this sandbox (otherwise the global one).
        #[arg(long)]
        sandbox: Option<String>,
    },
}

/// Runs one `sbx secret` command; returns the exit code.
pub async fn run(c: &mut Client, cmd: SecretCmd) -> Result<i32> {
    match cmd {
        SecretCmd::Set {
            service,
            sandbox,
            force,
        } => set(c, service, sandbox.unwrap_or_default(), force).await,
        SecretCmd::Ls { sandbox, json } => {
            let r = c
                .secrets
                .list(ListSecretsRequest {
                    sandbox: sandbox.unwrap_or_default(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            if json {
                println!("{}", serde_json::to_string_pretty(&list_json(&r))?);
            } else {
                print!("{}", table(&r));
            }
            Ok(0)
        }
        SecretCmd::Rm { service, sandbox } => {
            c.secrets
                .remove(RemoveSecretRequest {
                    service: service.clone(),
                    sandbox: sandbox.clone().unwrap_or_default(),
                })
                .await
                .map_err(status_error)?;
            match sandbox {
                Some(s) => eprintln!("Removed the {service} secret for {s}."),
                None => eprintln!("Removed the global {service} secret."),
            }
            Ok(0)
        }
    }
}

async fn set(c: &mut Client, service: String, sandbox: String, force: bool) -> Result<i32> {
    let interactive = std::io::stdin().is_terminal();
    let value = if interactive {
        read_hidden(&format!("Value for {service}: ")).await?
    } else {
        read_piped()?
    };
    if value.is_empty() {
        bail!("no value given");
    }
    let req = |force| SetSecretRequest {
        service: service.clone(),
        sandbox: sandbox.clone(),
        value: value.clone(),
        force,
    };
    let replaced = match c.secrets.set(req(force)).await {
        Ok(r) => r.into_inner().replaced,
        Err(s) if s.code() == tonic::Code::FailedPrecondition && interactive && !force => {
            eprint!("A {service} secret is already stored. Replace it? [y/N] ");
            std::io::stderr().flush()?;
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if !matches!(answer.trim(), "y" | "Y" | "yes") {
                eprintln!("Kept the stored secret.");
                return Ok(1);
            }
            c.secrets
                .set(req(true))
                .await
                .map_err(status_error)?
                .into_inner()
                .replaced
        }
        Err(s) => return Err(status_error(s)),
    };
    let scope = if sandbox.is_empty() {
        "for all sandboxes".to_owned()
    } else {
        format!("for {sandbox}")
    };
    let verb = if replaced { "Replaced" } else { "Stored" };
    eprintln!(
        "{verb} the {service} secret {scope}. Sandboxes see a placeholder; the gateway sends the value."
    );
    Ok(0)
}

/// Stdin as a value: everything, without its final newline.
fn read_piped() -> Result<String> {
    let mut s = String::new();
    std::io::stdin()
        .read_to_string(&mut s)
        .context("reading the secret from stdin")?;
    Ok(s.trim_end_matches(['\n', '\r']).to_owned())
}

/// Reads a line from the terminal with echo off, putting the terminal back
/// even on Ctrl-C.
async fn read_hidden(prompt: &str) -> Result<String> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let stdin = std::io::stdin();
    let saved = tcgetattr(&stdin).context("reading terminal settings")?;
    let mut quiet = saved.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    quiet.local_flags.insert(LocalFlags::ECHONL);
    tcsetattr(&stdin, SetArg::TCSANOW, &quiet).context("turning off echo")?;
    let line = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map(|_| line)
    });
    let result = tokio::select! {
        r = line => r.map_err(anyhow::Error::from).and_then(|r| r.map_err(anyhow::Error::from)),
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("interrupted")),
    };
    let _ = tcsetattr(&stdin, SetArg::TCSANOW, &saved);
    Ok(result?.trim_end_matches(['\n', '\r']).to_owned())
}

/// The `sbx secret ls` table.
pub fn table(r: &ListSecretsResponse) -> String {
    if r.secrets.is_empty() {
        let names: Vec<&str> = r.services.iter().map(|s| s.name.as_str()).collect();
        return format!(
            "No secrets stored. Store one with `sbx secret set SERVICE`; services: {}.\n",
            names.join(", ")
        );
    }
    let rows: Vec<(String, &str, String)> = r
        .secrets
        .iter()
        .map(|s| {
            let scope = if s.sandbox_id.is_empty() {
                "(global)".to_owned()
            } else {
                s.sandbox_name.clone()
            };
            (scope, s.service.as_str(), s.env.join(", "))
        })
        .collect();
    let w0 = rows.iter().map(|r| r.0.len()).max().unwrap_or(0).max(5);
    let w1 = rows.iter().map(|r| r.1.len()).max().unwrap_or(0).max(7);
    let mut out = format!(
        "{:<w0$}  {:<w1$}  {:<8}  ENV\n",
        "SCOPE", "SERVICE", "SECRET"
    );
    for (scope, service, env) in rows {
        out.push_str(&format!("{scope:<w0$}  {service:<w1$}  (stored)  {env}\n"));
    }
    out
}

fn list_json(r: &ListSecretsResponse) -> serde_json::Value {
    serde_json::json!(
        r.secrets
            .iter()
            .map(|s| serde_json::json!({
                "scope": if s.sandbox_id.is_empty() { "global" } else { "sandbox" },
                "sandbox": if s.sandbox_id.is_empty() { serde_json::Value::Null } else { s.sandbox_name.clone().into() },
                "service": s.service,
                "hosts": s.hosts,
                "env": s.env,
            }))
            .collect::<Vec<_>>()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sbx_proto::v1::{ServiceInfo, StoredSecret};

    #[test]
    fn table_shows_scope_and_never_a_value() {
        let r = ListSecretsResponse {
            secrets: vec![
                StoredSecret {
                    sandbox_id: String::new(),
                    sandbox_name: String::new(),
                    service: "anthropic".into(),
                    hosts: vec!["api.anthropic.com".into()],
                    env: vec!["ANTHROPIC_API_KEY".into()],
                },
                StoredSecret {
                    sandbox_id: "abc".into(),
                    sandbox_name: "proj-base".into(),
                    service: "github".into(),
                    hosts: vec![],
                    env: vec!["GH_TOKEN".into(), "GITHUB_TOKEN".into()],
                },
            ],
            services: vec![],
        };
        let t = table(&r);
        assert!(t.starts_with("SCOPE"), "{t}");
        assert!(
            t.contains("(global)   anthropic  (stored)  ANTHROPIC_API_KEY"),
            "{t}"
        );
        assert!(
            t.contains("proj-base  github     (stored)  GH_TOKEN, GITHUB_TOKEN"),
            "{t}"
        );
    }

    #[test]
    fn empty_table_lists_services() {
        let r = ListSecretsResponse {
            secrets: vec![],
            services: vec![ServiceInfo {
                name: "openai".into(),
                hosts: vec![],
                env: vec![],
            }],
        };
        assert!(table(&r).contains("services: openai."));
    }
}
