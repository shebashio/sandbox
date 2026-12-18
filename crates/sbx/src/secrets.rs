//! `sbx secret`: credentials kept on the host, as in Docker Sandboxes. A
//! sandbox only ever sees a placeholder; the gateway sends the real value
//! to the service's own hosts. Custom secrets (`set-custom`) do the same for
//! any API: the user names the hosts, the variable and the headers.

use std::io::{IsTerminal as _, Read as _, Write as _};

use anyhow::{Context as _, Result, bail};
use clap::Subcommand;
use sbx_proto::v1::{
    ListSecretsRequest, ListSecretsResponse, RemoveSecretRequest, SetCustomSecretRequest,
    SetSecretRequest,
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
    /// Store a secret for any API (experimental, as in Docker Sandboxes).
    ///
    /// The sandbox sees a generated placeholder in the --env variable; the
    /// gateway sends the value in its place, in the bound headers only, on
    /// HTTPS requests to the --host hosts only. The value is read without
    /// echo, or from stdin with --value-stdin; at least 8 characters.
    ///
    ///   printf '%s' "$API_KEY" | sbx secret set-custom \
    ///       --host api.example.com --env API_KEY --header X-Api-Key --value-stdin
    #[command(name = "set-custom", verbatim_doc_comment)]
    SetCustom {
        /// A host the value is sent to (repeatable): api.example.com,
        /// *.example.com (one label), **.example.com (any depth).
        #[arg(long = "host", value_name = "HOST", required = true)]
        hosts: Vec<String>,
        /// The variable that holds the placeholder in the sandbox.
        #[arg(long, value_name = "NAME")]
        env: String,
        /// A request header the value is sent in (repeatable). Default:
        /// Authorization, X-Api-Key, Api-Key, X-Auth-Token, Private-Token,
        /// X-Goog-Api-Key, DD-API-KEY.
        #[arg(long = "header", value_name = "NAME")]
        headers: Vec<String>,
        /// Only for this sandbox (id or name); otherwise for all of them.
        #[arg(long)]
        sandbox: Option<String>,
        /// Read the value from stdin instead of prompting.
        #[arg(long)]
        value_stdin: bool,
        /// Replace one stored for the same variable without asking.
        #[arg(long, short)]
        force: bool,
    },
    /// List stored secrets (never their values).
    Ls {
        /// Only this sandbox's secrets.
        #[arg(long)]
        sandbox: Option<String>,
        /// Only secrets sent to this host.
        #[arg(long)]
        host: Option<String>,
        /// Only secrets whose placeholder is in this variable.
        #[arg(long, value_name = "NAME")]
        env_name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove a stored secret: a service, or a custom secret by the name
    /// `sbx secret ls` shows (custom:ENV).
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
        SecretCmd::SetCustom {
            hosts,
            env,
            headers,
            sandbox,
            value_stdin,
            force,
        } => {
            let req = SetCustomSecretRequest {
                hosts,
                env,
                headers,
                sandbox: sandbox.unwrap_or_default(),
                value: String::new(),
                force,
            };
            set_custom(c, req, value_stdin).await
        }
        SecretCmd::Ls {
            sandbox,
            host,
            env_name,
            json,
        } => {
            let r = c
                .secrets
                .list(ListSecretsRequest {
                    sandbox: sandbox.unwrap_or_default(),
                    host: host.unwrap_or_default(),
                    env_name: env_name.unwrap_or_default(),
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
            if !confirm_replace(&format!("A {service} secret"))? {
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

/// Asks whether to replace a stored secret; false (and says so) unless yes.
fn confirm_replace(what: &str) -> Result<bool> {
    eprint!("{what} is already stored. Replace it? [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    let yes = matches!(answer.trim(), "y" | "Y" | "yes");
    if !yes {
        eprintln!("Kept the stored secret.");
    }
    Ok(yes)
}

async fn set_custom(
    c: &mut Client,
    mut req: SetCustomSecretRequest,
    value_stdin: bool,
) -> Result<i32> {
    let interactive = std::io::stdin().is_terminal();
    req.value = if value_stdin {
        read_piped()?
    } else if interactive {
        read_hidden(&format!("Value for {}: ", req.env)).await?
    } else {
        bail!("stdin is not a terminal; pass --value-stdin to read the value from it");
    };
    if req.value.is_empty() {
        bail!("no value given");
    }
    let r = match c.secrets.set_custom(req.clone()).await {
        Ok(r) => r.into_inner(),
        Err(s)
            if s.code() == tonic::Code::FailedPrecondition
                && interactive
                && !value_stdin
                && !req.force =>
        {
            if !confirm_replace(&format!("A custom secret for {}", req.env))? {
                return Ok(1);
            }
            req.force = true;
            c.secrets
                .set_custom(req.clone())
                .await
                .map_err(status_error)?
                .into_inner()
        }
        Err(s) => return Err(status_error(s)),
    };
    let scope = if req.sandbox.is_empty() {
        "for all sandboxes".to_owned()
    } else {
        format!("for {}", req.sandbox)
    };
    let verb = if r.replaced { "Replaced" } else { "Stored" };
    eprintln!(
        "{verb} {} {scope}. Sandboxes see {} in {}; the gateway sends the value to {} in {}.",
        r.name,
        r.placeholder,
        req.env,
        r.hosts.join(", "),
        r.headers.join(", "),
    );
    let sandbox = (!req.sandbox.is_empty()).then_some(req.sandbox.as_str());
    for line in blocked_warning(&r.blocked, sandbox) {
        eprintln!("{line}");
    }
    Ok(0)
}

/// The warning for hosts the network policy blocks: a secret never opens a
/// host, so sandboxes cannot reach them and the value is not used there.
fn blocked_warning(blocked: &[String], sandbox: Option<&str>) -> Vec<String> {
    if blocked.is_empty() {
        return Vec::new();
    }
    let scope = sandbox.map_or_else(String::new, |s| format!(" --sandbox {s}"));
    vec![
        format!(
            "warning: the network policy blocks {}, so sandboxes cannot reach it and the \
             secret is not used there. A secret never allows a host; to allow it:",
            blocked.join(", ")
        ),
        format!("  sbx policy allow network {}{scope}", blocked.join(",")),
    ]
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

/// The `sbx secret ls` table. HOSTS and HEADERS columns appear once a
/// custom secret is listed (a service's are fixed: `--json` shows them).
pub fn table(r: &ListSecretsResponse) -> String {
    if r.secrets.is_empty() {
        let names: Vec<&str> = r.services.iter().map(|s| s.name.as_str()).collect();
        return format!(
            "No secrets stored. Store one with `sbx secret set SERVICE` (services: {}), \
             or for any other API with `sbx secret set-custom`.\n",
            names.join(", ")
        );
    }
    let custom = r.secrets.iter().any(|s| s.custom);
    let mut rows: Vec<Vec<String>> = vec![
        ["SCOPE", "SERVICE", "SECRET", "ENV", "HOSTS", "HEADERS"]
            .map(str::to_owned)
            .to_vec(),
    ];
    for s in &r.secrets {
        let scope = if s.sandbox_id.is_empty() {
            "(global)".to_owned()
        } else {
            s.sandbox_name.clone()
        };
        let (hosts, headers) = if !s.custom {
            ("(service)".to_owned(), "(service)".to_owned())
        } else if s.default_headers {
            (s.hosts.join(", "), "(default)".to_owned())
        } else {
            (s.hosts.join(", "), s.headers.join(", "))
        };
        rows.push(vec![
            scope,
            s.service.clone(),
            "(stored)".to_owned(),
            s.env.join(", "),
            hosts,
            headers,
        ]);
    }
    let cols = if custom { 6 } else { 4 };
    let widths: Vec<usize> = (0..cols)
        .map(|i| rows.iter().map(|r| r[i].len()).max().unwrap_or(0))
        .collect();
    let mut out = String::new();
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.iter().take(cols).enumerate() {
            if i + 1 == cols {
                line.push_str(cell);
            } else {
                line.push_str(&format!("{cell:<w$}  ", w = widths[i]));
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

fn list_json(r: &ListSecretsResponse) -> serde_json::Value {
    serde_json::json!(
        r.secrets
            .iter()
            .map(|s| {
                let mut v = serde_json::json!({
                    "scope": if s.sandbox_id.is_empty() { "global" } else { "sandbox" },
                    "sandbox": if s.sandbox_id.is_empty() { serde_json::Value::Null } else { s.sandbox_name.clone().into() },
                    "service": s.service,
                    "custom": s.custom,
                    "hosts": s.hosts,
                    "env": s.env,
                    "headers": s.headers,
                });
                if s.custom {
                    v["placeholder"] = s.placeholder.clone().into();
                    v["default_headers"] = s.default_headers.into();
                }
                v
            })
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
                    ..Default::default()
                },
                StoredSecret {
                    sandbox_id: "abc".into(),
                    sandbox_name: "proj-base".into(),
                    service: "github".into(),
                    hosts: vec![],
                    env: vec!["GH_TOKEN".into(), "GITHUB_TOKEN".into()],
                    ..Default::default()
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
    fn custom_secrets_show_hosts_and_headers() {
        let r = ListSecretsResponse {
            secrets: vec![
                StoredSecret {
                    service: "github".into(),
                    env: vec!["GH_TOKEN".into(), "GITHUB_TOKEN".into()],
                    ..Default::default()
                },
                StoredSecret {
                    service: "custom:API_KEY".into(),
                    hosts: vec!["api.example.com".into(), "*.example.org".into()],
                    env: vec!["API_KEY".into()],
                    headers: vec!["x-api-key".into()],
                    custom: true,
                    placeholder: "sbx-cs-0123".into(),
                    ..Default::default()
                },
                StoredSecret {
                    sandbox_id: "abc".into(),
                    sandbox_name: "proj".into(),
                    service: "custom:TOKEN".into(),
                    hosts: vec!["**.example.net".into()],
                    env: vec!["TOKEN".into()],
                    headers: vec!["authorization".into()],
                    custom: true,
                    default_headers: true,
                    placeholder: "sbx-cs-4567".into(),
                },
            ],
            services: vec![],
        };
        let t = table(&r);
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(
            lines[0],
            "SCOPE     SERVICE         SECRET    ENV                     HOSTS                           HEADERS"
        );
        assert_eq!(
            lines[1],
            "(global)  github          (stored)  GH_TOKEN, GITHUB_TOKEN  (service)                       (service)"
        );
        assert_eq!(
            lines[2],
            "(global)  custom:API_KEY  (stored)  API_KEY                 api.example.com, *.example.org  x-api-key"
        );
        assert_eq!(
            lines[3],
            "proj      custom:TOKEN    (stored)  TOKEN                   **.example.net                  (default)"
        );
        // Placeholders are not secret, but only --json shows them.
        assert!(!t.contains("sbx-cs-"), "{t}");
        let j = list_json(&r);
        assert_eq!(j[1]["placeholder"], "sbx-cs-0123");
        assert_eq!(j[2]["default_headers"], true);
        assert!(j[0].get("placeholder").is_none());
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
        let t = table(&r);
        assert!(t.contains("(services: openai)"), "{t}");
        assert!(t.contains("sbx secret set-custom"), "{t}");
    }

    #[test]
    fn blocked_hosts_warn_with_the_command_that_allows_them() {
        assert!(blocked_warning(&[], None).is_empty());
        let lines = blocked_warning(&["api.example.com".into(), "*.example.org".into()], None);
        assert!(
            lines[0]
                .starts_with("warning: the network policy blocks api.example.com, *.example.org")
        );
        assert_eq!(
            lines[1],
            "  sbx policy allow network api.example.com,*.example.org"
        );
        let lines = blocked_warning(&["api.example.com".into()], Some("web"));
        assert_eq!(
            lines[1],
            "  sbx policy allow network api.example.com --sandbox web"
        );
    }
}
