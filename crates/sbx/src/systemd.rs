//! `sbx daemon` on Linux: runs sbxd as a systemd user unit, `sbxd.service`
//! in `~/.config/systemd/user`, so it starts with the user's session and
//! comes back if it crashes. Its log is the journal
//! (`journalctl --user -u sbxd`).
//!
//! A user's units run while they are logged in. On a server, or to keep
//! sandboxes running after logging out, `loginctl enable-linger` starts
//! them at boot instead; `install` says so when lingering is off.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use anyhow::{Context as _, Result, bail};

/// The unit's name.
pub const UNIT: &str = "sbxd.service";

/// How long systemd lets sbxd take to stop before killing it. On the way
/// out sbxd saves or shuts down every running VM, which takes far longer
/// than systemd's default of 90 seconds once a few are running.
const STOP_TIMEOUT_SECS: u64 = 300;

/// What the unit runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub sbxd: PathBuf,
    /// `--home`, when not the default.
    pub home: Option<PathBuf>,
}

/// One word of an `ExecStart=` line, quoted so that systemd reads it back
/// as it is: no splitting on spaces, no `$VAR` or `%` specifier expansion.
fn exec_word(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .with_context(|| format!("{} is not UTF-8", path.display()))?;
    if s.chars().any(char::is_control) {
        bail!("{} contains a control character", path.display());
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

impl Unit {
    /// The unit file.
    pub fn render(&self) -> Result<String> {
        let mut exec = exec_word(&self.sbxd)?;
        if let Some(home) = &self.home {
            exec.push_str(" --home ");
            exec.push_str(&exec_word(home)?);
        }
        Ok(format!(
            "[Unit]
Description=SHE BASH Sandbox daemon
Documentation=https://github.com/shebashio/sandbox/blob/main/docs/linux.md

[Service]
Type=simple
ExecStart={exec}
Restart=on-failure
RestartSec=2
# SIGTERM to sbxd alone: it stops its VMs itself, then exits.
KillMode=mixed
TimeoutStopSec={STOP_TIMEOUT_SECS}

[Install]
WantedBy=default.target
"
        ))
    }
}

/// `$XDG_CONFIG_HOME/systemd/user/sbxd.service`, else under `~/.config`.
fn unit_path() -> Result<PathBuf> {
    let config = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(".config"))
            .context("HOME is not set")?,
    };
    Ok(config.join("systemd/user").join(UNIT))
}

/// What the install sequence needs from the system. A trait so the
/// sequence can be tested without systemd.
trait Systemctl {
    /// `systemctl --user ARGS`.
    fn systemctl(&mut self, args: &[&str]) -> Result<Output>;
    /// Whether the user's units keep running after they log out.
    fn lingering(&mut self) -> Option<bool>;
}

struct System;

impl Systemctl for System {
    fn systemctl(&mut self, args: &[&str]) -> Result<Output> {
        Command::new("systemctl")
            .arg("--user")
            .args(args)
            .output()
            .context("running systemctl (is systemd installed?)")
    }

    fn lingering(&mut self) -> Option<bool> {
        let user = nix::unistd::getuid().to_string();
        let out = Command::new("loginctl")
            .args(["show-user", &user, "--property=Linger", "--value"])
            .output()
            .ok()?;
        match String::from_utf8_lossy(&out.stdout).trim() {
            "yes" => Some(true),
            "no" => Some(false),
            _ => None,
        }
    }
}

/// Runs `systemctl --user ARGS` and fails with what it said.
fn must(sc: &mut impl Systemctl, args: &[&str]) -> Result<()> {
    let out = sc.systemctl(args)?;
    if out.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if why.contains("Failed to connect to bus") || why.contains("DBUS_SESSION_BUS_ADDRESS") {
        bail!(
            "systemctl --user {} failed: there is no systemd user session here ({why}). \
             Log in on a console or over ssh as this user, or run \
             `sudo loginctl enable-linger $USER` and try again",
            args.join(" ")
        );
    }
    bail!("systemctl --user {} failed: {why}", args.join(" "))
}

/// Writes the unit and (re)starts it. A restart stops a running sbxd first,
/// waiting while it saves its VMs.
fn install_unit(sc: &mut impl Systemctl, path: &Path, unit: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    std::fs::write(path, unit).with_context(|| format!("writing {}", path.display()))?;
    must(sc, &["daemon-reload"])?;
    must(sc, &["enable", UNIT])?;
    must(sc, &["restart", UNIT])
}

/// `sbx daemon install` on Linux.
pub async fn install_cmd(sbxd: PathBuf, home: Option<PathBuf>, print: bool) -> Result<i32> {
    let unit = Unit { sbxd, home };
    let text = unit.render()?;
    if print {
        print!("{text}");
        return Ok(0);
    }
    let socket = crate::socket_for(unit.home.as_deref())?;
    let path = unit_path()?;
    let mut sc = System;
    install_unit(&mut sc, &path, &text)?;
    println!("installed {} ({})", path.display(), unit.sbxd.display());
    println!("logs: journalctl --user -u sbxd");
    let info = crate::service::wait_ready(&socket, crate::service::READY_TIMEOUT)
        .await
        .context("see journalctl --user -u sbxd")?;
    println!("sbxd {} ready on {}", info.version, socket.display());
    if sc.lingering() == Some(false) {
        println!(
            "note: sbxd stops when you log out. To keep it (and your sandboxes) running, \
             run `sudo loginctl enable-linger $USER`"
        );
    }
    Ok(0)
}

/// Stops the unit, waiting for sbxd to stop its VMs, and removes it.
pub fn uninstall() -> Result<i32> {
    let path = unit_path()?;
    let mut sc = System;
    let existed = path.exists();
    if existed {
        // Disabling a unit that is not loaded fails; that is fine here.
        let _ = sc.systemctl(&["disable", "--now", UNIT]);
        std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        must(&mut sc, &["daemon-reload"])?;
        println!("removed the sbxd user unit");
    } else {
        println!("the sbxd user unit is not installed");
    }
    Ok(0)
}

/// The properties `status` reads from `systemctl show`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Shown {
    load: String,
    active: String,
    sub: String,
    pid: u32,
    fragment: String,
}

fn parse_show(text: &str) -> Shown {
    let mut s = Shown::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "LoadState" => s.load = v.to_owned(),
            "ActiveState" => s.active = v.to_owned(),
            "SubState" => s.sub = v.to_owned(),
            "MainPID" => s.pid = v.parse().unwrap_or(0),
            "FragmentPath" => s.fragment = v.to_owned(),
            _ => {}
        }
    }
    s
}

pub fn status() -> Result<i32> {
    let out = System.systemctl(&[
        "show",
        UNIT,
        "--property=LoadState,ActiveState,SubState,MainPID,FragmentPath",
    ])?;
    if !out.status.success() {
        bail!(
            "systemctl --user show failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let s = parse_show(&String::from_utf8_lossy(&out.stdout));
    if s.load == "not-found" {
        println!("not installed (sbx daemon install)");
        return Ok(1);
    }
    if s.active == "active" && s.pid != 0 {
        println!("running (pid {}) from {}", s.pid, s.fragment);
        return Ok(0);
    }
    println!("installed ({}) but {} ({})", s.fragment, s.active, s.sub);
    Ok(1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::os::unix::process::ExitStatusExt as _;
    use std::process::ExitStatus;

    use super::*;

    #[test]
    fn unit_runs_sbxd_and_gives_it_time_to_stop_its_vms() {
        let u = Unit {
            sbxd: "/usr/bin/sbxd".into(),
            home: None,
        };
        let text = u.render().unwrap();
        assert!(text.contains("\nExecStart=\"/usr/bin/sbxd\"\n"), "{text}");
        assert!(text.contains("\nRestart=on-failure\n"));
        assert!(text.contains("\nKillMode=mixed\n"));
        assert!(text.contains("\nTimeoutStopSec=300\n"));
        assert!(text.contains("\nWantedBy=default.target\n"));
    }

    #[test]
    fn unit_quotes_paths_so_systemd_reads_them_back_unchanged() {
        let u = Unit {
            sbxd: "/opt/my sbx/bin/sbxd".into(),
            home: Some(r#"/home/a/100% "$HOME"\x"#.into()),
        };
        let text = u.render().unwrap();
        assert!(
            text.contains(
                r#"ExecStart="/opt/my sbx/bin/sbxd" --home "/home/a/100%% \"$$HOME\"\\x""#
            ),
            "{text}"
        );
    }

    #[test]
    fn unit_refuses_a_path_with_a_newline() {
        let u = Unit {
            sbxd: "/opt/sbx\n[Service]/sbxd".into(),
            home: None,
        };
        assert!(u.render().is_err());
    }

    #[test]
    fn show_output_is_parsed() {
        let s = parse_show(
            "LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4242\n\
             FragmentPath=/home/a/.config/systemd/user/sbxd.service\n",
        );
        assert_eq!(
            s,
            Shown {
                load: "loaded".into(),
                active: "active".into(),
                sub: "running".into(),
                pid: 4242,
                fragment: "/home/a/.config/systemd/user/sbxd.service".into(),
            }
        );
    }

    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
        fail: Option<(&'static str, &'static str)>,
    }

    impl Systemctl for Fake {
        fn systemctl(&mut self, args: &[&str]) -> Result<Output> {
            let call = args.join(" ");
            let failed = self.fail.filter(|(c, _)| *c == call);
            self.calls.push(call);
            Ok(Output {
                status: ExitStatus::from_raw(if failed.is_some() { 1 << 8 } else { 0 }),
                stdout: Vec::new(),
                stderr: failed
                    .map(|(_, e)| e.as_bytes().to_vec())
                    .unwrap_or_default(),
            })
        }

        fn lingering(&mut self) -> Option<bool> {
            None
        }
    }

    #[test]
    fn install_writes_the_unit_then_reloads_enables_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("systemd/user/sbxd.service");
        let mut sc = Fake::default();
        install_unit(&mut sc, &path, "unit text").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "unit text");
        assert_eq!(
            sc.calls,
            [
                "daemon-reload",
                "enable sbxd.service",
                "restart sbxd.service"
            ]
        );
    }

    #[test]
    fn install_without_a_user_session_says_how_to_get_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sbxd.service");
        let mut sc = Fake {
            fail: Some(("daemon-reload", "Failed to connect to bus: No medium found")),
            ..Fake::default()
        };
        let err = install_unit(&mut sc, &path, "x").unwrap_err().to_string();
        assert!(err.contains("enable-linger"), "{err}");
        assert_eq!(sc.calls, ["daemon-reload"]);
    }
}
