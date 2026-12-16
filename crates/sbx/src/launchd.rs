//! `sbx daemon`: runs sbxd as a per-user launchd agent, so it starts at
//! login and comes back if it crashes.
//!
//! The agent lives in `~/Library/LaunchAgents/io.shebash.sbxd.plist` and is
//! limited to the Aqua (logged-in GUI) session: sbxd needs that session's
//! keychain for secrets, and Virtualization.framework's key for saved VMs.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use clap::Subcommand;

pub const LABEL: &str = "io.shebash.sbxd";

#[derive(Debug, Subcommand)]
pub enum DaemonCmd {
    /// Install sbxd as a launchd agent for this user and start it.
    Install {
        /// The sbxd to run (default: the one next to this sbx).
        #[arg(long)]
        sbxd: Option<PathBuf>,
        /// Print the agent's plist instead of installing it.
        #[arg(long)]
        print: bool,
    },
    /// Stop the launchd agent and remove it.
    Uninstall,
    /// Whether the launchd agent is installed and running.
    Status,
}

/// What the agent runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    pub sbxd: PathBuf,
    /// `--home`, when not the default.
    pub home: Option<PathBuf>,
    /// Where sbxd's log (stderr) goes.
    pub log: PathBuf,
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn string(path: &Path) -> Result<String> {
    path.to_str()
        .map(xml_escape)
        .with_context(|| format!("{} is not UTF-8", path.display()))
}

impl Agent {
    /// The launchd property list for the agent.
    pub fn plist(&self) -> Result<String> {
        let mut args = vec![string(&self.sbxd)?];
        if let Some(home) = &self.home {
            args.push("--home".to_owned());
            args.push(string(home)?);
        }
        let args: String = args
            .iter()
            .map(|a| format!("\t\t<string>{a}</string>\n"))
            .collect();
        let log = string(&self.log)?;
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LABEL}</string>
	<key>ProgramArguments</key>
	<array>
{args}	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>StandardOutPath</key>
	<string>{log}</string>
	<key>StandardErrorPath</key>
	<string>{log}</string>
</dict>
</plist>
"#
        ))
    }
}

fn user_home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .context("HOME is not set")
}

fn plist_path() -> Result<PathBuf> {
    Ok(user_home()?
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist")))
}

fn domain() -> String {
    format!("gui/{}", nix::unistd::getuid())
}

fn launchctl(args: &[&str]) -> Result<std::process::Output> {
    Command::new("/bin/launchctl")
        .args(args)
        .output()
        .context("running launchctl")
}

fn default_sbxd() -> Result<PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    Ok(exe.with_file_name("sbxd"))
}

pub fn run(home: Option<&Path>, cmd: DaemonCmd) -> Result<i32> {
    match cmd {
        DaemonCmd::Install { sbxd, print } => {
            let sbxd = match sbxd {
                Some(p) => p,
                None => default_sbxd()?,
            };
            let sbxd = sbxd
                .canonicalize()
                .with_context(|| format!("no sbxd at {}", sbxd.display()))?;
            let home = home.map(std::path::absolute).transpose()?;
            let agent = Agent {
                sbxd,
                home,
                log: user_home()?.join("Library/Logs/sbx/sbxd.log"),
            };
            let plist = agent.plist()?;
            if print {
                print!("{plist}");
                return Ok(0);
            }
            install(&agent, &plist)
        }
        DaemonCmd::Uninstall => uninstall(),
        DaemonCmd::Status => status(),
    }
}

fn require_macos() -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("`sbx daemon` manages a launchd agent and is macOS only");
    }
    Ok(())
}

fn install(agent: &Agent, plist: &str) -> Result<i32> {
    require_macos()?;
    let path = plist_path()?;
    if let Some(dir) = agent.log.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Replace a loaded agent: unload it (ignoring "not loaded"), then load.
    let target = format!("{}/{LABEL}", domain());
    let _ = launchctl(&["bootout", &target]);
    std::fs::write(&path, plist).with_context(|| format!("writing {}", path.display()))?;
    let out = launchctl(&["bootstrap", &domain(), &path.to_string_lossy()])?;
    if !out.status.success() {
        bail!(
            "launchctl bootstrap failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    println!("installed {} ({})", path.display(), agent.sbxd.display());
    println!("logs: {}", agent.log.display());
    Ok(0)
}

fn uninstall() -> Result<i32> {
    require_macos()?;
    let path = plist_path()?;
    let out = launchctl(&["bootout", &format!("{}/{LABEL}", domain())])?;
    let was_loaded = out.status.success();
    let existed = path.exists();
    if existed {
        std::fs::remove_file(&path)?;
    }
    if was_loaded || existed {
        println!("removed the sbxd launchd agent");
    } else {
        println!("the sbxd launchd agent is not installed");
    }
    Ok(0)
}

/// `state` and `pid` from `launchctl print` output.
fn parse_print(text: &str) -> (Option<&str>, Option<u32>) {
    let mut state = None;
    let mut pid = None;
    for line in text.lines() {
        // Top-level properties are indented by one tab.
        let Some(prop) = line.strip_prefix('\t') else {
            continue;
        };
        if prop.starts_with('\t') {
            continue;
        }
        if let Some(v) = prop.strip_prefix("state = ") {
            state = Some(v.trim());
        } else if let Some(v) = prop.strip_prefix("pid = ") {
            pid = v.trim().parse().ok();
        }
    }
    (state, pid)
}

fn status() -> Result<i32> {
    require_macos()?;
    let path = plist_path()?;
    let out = launchctl(&["print", &format!("{}/{LABEL}", domain())])?;
    if !out.status.success() {
        if path.exists() {
            println!("installed ({}) but not loaded", path.display());
        } else {
            println!("not installed (sbx daemon install)");
        }
        return Ok(1);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    match parse_print(&text) {
        (Some("running"), Some(pid)) => {
            println!("running (pid {pid}) from {}", path.display());
            Ok(0)
        }
        (state, _) => {
            println!("loaded, {}", state.unwrap_or("state unknown"));
            Ok(1)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn agent(home: Option<&str>) -> Agent {
        Agent {
            sbxd: "/opt/sbx & co/bin/sbxd".into(),
            home: home.map(PathBuf::from),
            log: "/Users/a/Library/Logs/sbx/sbxd.log".into(),
        }
    }

    #[test]
    fn plist_runs_sbxd_at_login_in_the_gui_session() {
        let p = agent(None).plist().unwrap();
        assert!(p.contains("<string>io.shebash.sbxd</string>"));
        assert!(p.contains("<string>/opt/sbx &amp; co/bin/sbxd</string>\n\t</array>"));
        assert!(p.contains("<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>"));
        assert!(p.contains("<key>SuccessfulExit</key>\n\t\t<false/>"));
        assert!(!p.contains("--home"));
        let p = agent(Some("/tmp/h")).plist().unwrap();
        assert!(p.contains("<string>--home</string>\n\t\t<string>/tmp/h</string>"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn plist_is_valid_for_plutil() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.plist");
        std::fs::write(&file, agent(Some("/tmp/h")).plist().unwrap()).unwrap();
        let out = Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&file)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        // And reads back as the same arguments.
        let out = Command::new("/usr/bin/plutil")
            .args(["-extract", "ProgramArguments", "json", "-o", "-"])
            .arg(&file)
            .output()
            .unwrap();
        let args: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(args, ["/opt/sbx & co/bin/sbxd", "--home", "/tmp/h"]);
    }

    #[test]
    fn parses_launchctl_print() {
        let text = "gui/501/io.shebash.sbxd = {\n\tactive count = 1\n\tstate = running\n\tpid = 4242\n\tendpoints = {\n\t\tpid = 1\n\t}\n}\n";
        assert_eq!(parse_print(text), (Some("running"), Some(4242)));
        assert_eq!(
            parse_print("x = {\n\tstate = not running\n}\n"),
            (Some("not running"), None)
        );
    }
}
