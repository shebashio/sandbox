//! The agent templates (`sbx run claude .`), as in Docker Sandboxes: each is
//! the `agent` image plus the vendor's CLI, started with its approval prompts
//! off because the microVM, not the agent, is the boundary.
//!
//! The CLIs are not baked into the image. On the first run in a sandbox the
//! vendor's own npm package is installed into the agent's home (`~/.local`,
//! on the state disk, so it survives stop/start and the agent can update
//! itself); nothing proprietary is redistributed by us.

/// One agent template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agent {
    /// Template name.
    pub name: &'static str,
    pub title: &'static str,
    /// The vendor's npm package.
    pub package: &'static str,
    /// The command it installs.
    pub command: &'static str,
    /// Arguments that turn its own approval prompts off.
    pub args: &'static [&'static str],
    /// The `sbx secret` service it authenticates with.
    pub secret: &'static str,
}

pub const AGENTS: &[Agent] = &[
    Agent {
        name: "claude",
        title: "Claude Code",
        package: "@anthropic-ai/claude-code",
        command: "claude",
        args: &["--dangerously-skip-permissions"],
        secret: "anthropic",
    },
    Agent {
        name: "codex",
        title: "Codex CLI",
        package: "@openai/codex",
        command: "codex",
        args: &["--dangerously-bypass-approvals-and-sandbox"],
        secret: "openai",
    },
    Agent {
        name: "gemini",
        title: "Gemini CLI",
        package: "@google/gemini-cli",
        command: "gemini",
        args: &["--yolo"],
        secret: "google",
    },
];

/// The agent a template name stands for.
pub fn find(template: &str) -> Option<&'static Agent> {
    AGENTS.iter().find(|a| a.name == template)
}

/// npm defaults to a root-owned prefix in the shared agent image. Use the
/// launcher's persistent install directory for later shells, exec calls and
/// agent subprocesses too. npm treats its environment keys case-insensitively.
pub(crate) fn default_npm_prefix(template: &str, start: &mut sbx_proto::v1::ExecStart) {
    use sbx_proto::workspace::{AGENT_HOME, AGENT_USER};

    if start.user == AGENT_USER
        && find(template).is_some()
        && !start
            .env
            .keys()
            .any(|key| key.eq_ignore_ascii_case("npm_config_prefix"))
    {
        start
            .env
            .insert("NPM_CONFIG_PREFIX".into(), format!("{AGENT_HOME}/.local"));
    }
}

/// npm 12 otherwise replaces Claude with a stub during a plain global
/// update. Seed only a new user config. An environment allow-list would
/// break project-scoped installs and an existing npmrc belongs to the user.
const CLAUDE_NPMRC: &str = r#"if [ "$USER" = agent ] &&
   [ ! -e "$HOME/.npmrc" ] && [ ! -L "$HOME/.npmrc" ] &&
   [ -z "${NPM_CONFIG_USERCONFIG:-}${npm_config_userconfig:-}" ]; then
  (umask 077; set -C; printf 'allow-scripts=%s\n' "$1" > "$HOME/.npmrc") ||
    echo "sbx: cannot create ~/.npmrc; use --allow-scripts=$1 for global updates" >&2
fi
"#;

/// Installs the CLI if it is missing, then replaces itself with it. The
/// package, command and arguments arrive as positional parameters, never
/// spliced into the script text. npm 12 runs no install scripts unless told
/// to; only the vendor's own package is allowed to (Claude Code's fetches
/// its native binary that way).
const LAUNCH: &str = r#"pkg="$1"; cmd="$2"; title="$3"; shift 3
if ! command -v "$cmd" >/dev/null 2>&1; then
  echo "sbx: installing $title ($pkg from npm) into ~/.local ..." >&2
  if ! npm install --global --prefix "$HOME/.local" --no-fund --no-audit --loglevel=error --allow-scripts="$pkg" "$pkg" >&2; then
    echo "sbx: installing $pkg failed; is registry.npmjs.org allowed? (sbx policy log)" >&2
    exit 127
  fi
fi
exec "$cmd" "$@""#;

/// The guest argv that starts `agent` with `extra` arguments after its own.
pub fn argv(agent: &Agent, extra: &[String]) -> Vec<String> {
    let mut v: Vec<String> = [
        "/bin/sh",
        "-c",
        LAUNCH,
        "sbx-agent",
        agent.package,
        agent.command,
        agent.title,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    if agent.name == "claude" {
        v[2].insert_str(0, CLAUDE_NPMRC);
    }
    v.extend(agent.args.iter().map(|s| (*s).to_owned()));
    v.extend(extra.iter().cloned());
    v
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn npm_prefix_is_a_default_for_all_non_root_agent_sessions() {
        use sbx_proto::v1::ExecStart;
        for agent in AGENTS {
            for (launch, args) in [(true, vec![]), (false, vec![]), (false, vec!["npm".into()])] {
                let mut start = ExecStart {
                    user: "agent".into(),
                    agent: launch,
                    argv: args,
                    ..Default::default()
                };
                default_npm_prefix(agent.name, &mut start);
                assert_eq!(start.env["NPM_CONFIG_PREFIX"], "/home/agent/.local");
            }
        }
        for (user, template) in [
            ("root", "claude"),
            ("agent", "base"),
            ("agent", "example.org/custom"),
        ] {
            let mut start = ExecStart {
                user: user.into(),
                ..Default::default()
            };
            default_npm_prefix(template, &mut start);
            assert!(start.env.is_empty());
        }
        for key in ["NPM_CONFIG_PREFIX", "npm_config_prefix"] {
            let mut start = ExecStart {
                user: "agent".into(),
                ..Default::default()
            };
            start.env.insert(key.into(), "/opt/custom".into());
            default_npm_prefix("codex", &mut start);
            assert_eq!(start.env.len(), 1);
            assert_eq!(start.env[key], "/opt/custom");
        }
    }

    #[test]
    fn every_agent_has_a_known_secret_service_and_a_builtin_template() {
        for a in AGENTS {
            assert!(
                crate::secrets::SERVICES.iter().any(|s| s.name == a.secret),
                "{}: unknown secret service {}",
                a.name,
                a.secret
            );
            assert!(
                crate::templates::BUILTIN.iter().any(|(n, _)| *n == a.name),
                "{} is not a built-in template",
                a.name
            );
        }
        assert!(find("base").is_none());
    }

    #[test]
    fn arguments_follow_the_script_as_positional_parameters() {
        let a = find("claude").unwrap();
        let v = argv(a, &["--resume".to_owned(), "x; rm -rf /".to_owned()]);
        assert_eq!(&v[..2], ["/bin/sh", "-c"]);
        assert_eq!(v[3], "sbx-agent");
        assert_eq!(
            &v[4..],
            [
                "@anthropic-ai/claude-code",
                "claude",
                "Claude Code",
                "--dangerously-skip-permissions",
                "--resume",
                "x; rm -rf /"
            ]
        );
        assert!(!v[2].contains("claude"));
    }

    /// The launcher really installs once and passes arguments through, run
    /// with a stub `npm` that drops a stub CLI into `$HOME/.local/bin`.
    #[test]
    fn launcher_installs_once_then_execs() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let npm = bin.join("npm");
        std::fs::write(
            &npm,
            "#!/bin/sh\necho \"npm $*\" >> \"$HOME/npm.log\"\nmkdir -p \"$HOME/.local/bin\"\nprintf '#!/bin/sh\\necho ran \"$@\"\\n' > \"$HOME/.local/bin/claude\"\nchmod +x \"$HOME/.local/bin/claude\"\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&npm, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let a = find("claude").unwrap();
        let run = |user: &str| {
            let v = argv(a, &["--resume".to_owned()]);
            let out = std::process::Command::new(&v[0])
                .args(&v[1..])
                .env_clear()
                .env("HOME", &home)
                .env("USER", user)
                .env(
                    "PATH",
                    format!(
                        "{}/.local/bin:{}:/usr/bin:/bin",
                        home.display(),
                        bin.display()
                    ),
                )
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(
            run("agent"),
            "ran --dangerously-skip-permissions --resume\n"
        );
        assert_eq!(
            run("agent"),
            "ran --dangerously-skip-permissions --resume\n"
        );
        let npmrc = home.join(".npmrc");
        assert_eq!(
            std::fs::read_to_string(&npmrc).unwrap(),
            "allow-scripts=@anthropic-ai/claude-code\n"
        );
        assert_eq!(
            std::fs::metadata(&npmrc).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::write(&npmrc, "ignore-scripts=true\n").unwrap();
        run("agent");
        assert_eq!(
            std::fs::read_to_string(&npmrc).unwrap(),
            "ignore-scripts=true\n"
        );
        std::fs::remove_file(&npmrc).unwrap();
        run("root");
        assert!(!npmrc.exists());
        assert!(!argv(find("codex").unwrap(), &[])[2].contains(".npmrc"));
        let log = std::fs::read_to_string(home.join("npm.log")).unwrap();
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(log.contains("@anthropic-ai/claude-code"));
    }
}
