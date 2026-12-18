//! `sbx daemon`: runs sbxd as a per-user launchd agent, so it starts at
//! login and comes back if it crashes.
//!
//! The agent lives in `~/Library/LaunchAgents/io.shebash.sbxd.plist` and is
//! limited to the Aqua (logged-in GUI) session: sbxd needs that session's
//! keychain for secrets, and Virtualization.framework's key for saved VMs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use clap::Subcommand;
use sbx_proto::v1::{InfoRequest, InfoResponse};

pub const LABEL: &str = "io.shebash.sbxd";

/// How long launchd lets sbxd take to exit after SIGTERM before killing it.
/// On the way out sbxd saves every running VM (a disk sync and a memory
/// save each), which takes far longer than launchd's default of 20 seconds
/// once a few are running; a kill part-way loses the save and the sandbox
/// boots cold next time.
const EXIT_TIMEOUT_SECS: u64 = 300;
/// How long to wait for a replaced agent to go: as long as launchd lets it
/// take, and a little more.
const UNLOAD_TIMEOUT: Duration = Duration::from_secs(EXIT_TIMEOUT_SECS + 15);
/// How long a newly loaded sbxd may take to answer on its socket.
pub const READY_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(250);
/// One ping's budget: a socket that accepts but does not answer yet (sbxd
/// binds it before it has registered its sandboxes) is retried.
const PING_TIMEOUT: Duration = Duration::from_secs(2);
const BOOTSTRAP_ATTEMPTS: u32 = 5;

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
	<key>ExitTimeOut</key>
	<integer>{EXIT_TIMEOUT_SECS}</integer>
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

fn target() -> String {
    format!("{}/{LABEL}", domain())
}

/// What the install sequence needs from the system: launchctl, and a
/// clock to wait on. A trait so the sequence can be tested without launchd.
trait Launchd {
    fn launchctl(&mut self, args: &[&str]) -> Result<Output>;
    fn sleep(&mut self, d: Duration);
}

struct System;

impl Launchd for System {
    fn launchctl(&mut self, args: &[&str]) -> Result<Output> {
        Command::new("/bin/launchctl")
            .args(args)
            .output()
            .context("running launchctl")
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

fn loaded(ld: &mut impl Launchd, target: &str) -> Result<bool> {
    Ok(ld.launchctl(&["print", target])?.status.success())
}

/// Unloads the agent, if it is loaded, and waits until launchd has let it
/// go. `bootout` can return while the old sbxd is still shutting down (it
/// saves running VMs first), and a `bootstrap` of the same label then fails
/// with "5: Input/output error". Returns whether it was loaded.
fn unload(ld: &mut impl Launchd, target: &str) -> Result<bool> {
    if !loaded(ld, target)? {
        return Ok(false);
    }
    // Its result says nothing useful: it may already be on its way out.
    let _ = ld.launchctl(&["bootout", target]);
    let mut waited = Duration::ZERO;
    while loaded(ld, target)? {
        if waited >= UNLOAD_TIMEOUT {
            bail!(
                "the running sbxd agent has not stopped after {}s; see `launchctl print {target}`",
                UNLOAD_TIMEOUT.as_secs()
            );
        }
        ld.sleep(POLL);
        waited += POLL;
    }
    Ok(true)
}

/// Loads the agent from `plist`, retrying with backoff: launchd can refuse
/// for a moment after a job with the same label has gone.
fn load(ld: &mut impl Launchd, domain: &str, plist: &Path) -> Result<()> {
    let plist = plist.to_string_lossy();
    let mut why = String::new();
    for attempt in 0..BOOTSTRAP_ATTEMPTS {
        if attempt > 0 {
            ld.sleep(POLL * 2u32.pow(attempt));
        }
        let out = ld.launchctl(&["bootstrap", domain, &plist])?;
        if out.status.success() {
            return Ok(());
        }
        why = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    }
    bail!("launchctl bootstrap failed after {BOOTSTRAP_ATTEMPTS} attempts: {why}")
}

/// Waits until sbxd answers on `socket`, so the next command finds it up,
/// and returns what it says about itself. sbxd binds its socket before it
/// has registered its sandboxes, so a socket that exists is not yet a
/// daemon that answers; and one left by a daemon that was killed refuses.
pub async fn wait_ready(socket: &Path, timeout: Duration) -> Result<InfoResponse> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let why = match tokio::time::timeout(PING_TIMEOUT, ping(socket)).await {
            Ok(Ok(info)) => return Ok(info),
            Ok(Err(e)) => e,
            Err(_) => anyhow!("no answer within {}s", PING_TIMEOUT.as_secs()),
        };
        if tokio::time::Instant::now() >= deadline {
            return Err(why.context(format!(
                "sbxd did not answer on {} within {}s",
                socket.display(),
                timeout.as_secs()
            )));
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn ping(socket: &Path) -> Result<InfoResponse> {
    let mut c = crate::connect(socket).await?;
    Ok(c.system.info(InfoRequest {}).await?.into_inner())
}

fn default_sbxd() -> Result<PathBuf> {
    let exe = std::env::current_exe()?.canonicalize()?;
    Ok(exe.with_file_name("sbxd"))
}

pub async fn run(home: Option<&Path>, cmd: DaemonCmd) -> Result<i32> {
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
            install(&agent, &plist, &crate::socket_for(agent.home.as_deref())?).await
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

/// Installs the agent, replacing one that is loaded, and returns once the
/// new sbxd answers on `socket`.
async fn install(agent: &Agent, plist: &str, socket: &Path) -> Result<i32> {
    require_macos()?;
    let path = plist_path()?;
    if let Some(dir) = agent.log.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut ld = System;
    if unload(&mut ld, &target())? {
        println!("stopped the running sbxd");
    }
    std::fs::write(&path, plist).with_context(|| format!("writing {}", path.display()))?;
    load(&mut ld, &domain(), &path)?;
    println!("installed {} ({})", path.display(), agent.sbxd.display());
    println!("logs: {}", agent.log.display());
    let info = wait_ready(socket, READY_TIMEOUT)
        .await
        .with_context(|| format!("see {}", agent.log.display()))?;
    println!("sbxd {} ready on {}", info.version, socket.display());
    Ok(0)
}

/// Stops the agent, waiting for sbxd to save its VMs and exit, and removes it.
fn uninstall() -> Result<i32> {
    require_macos()?;
    let path = plist_path()?;
    let was_loaded = unload(&mut System, &target())?;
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
    let out = System.launchctl(&["print", &target()])?;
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
        assert!(p.contains("<key>ExitTimeOut</key>\n\t<integer>300</integer>"));
        assert!(!p.contains("--home"));
        let p = agent(Some("/tmp/h")).plist().unwrap();
        assert!(p.contains("<string>--home</string>\n\t\t<string>/tmp/h</string>"));
    }

    /// launchd as the install sequence sees it: `print` reports the agent
    /// loaded for the next `loaded_for` calls, and `bootstrap` fails the
    /// first `refuse` times as launchd does while a job is still going.
    #[derive(Default)]
    struct Fake {
        loaded_for: u32,
        refuse: u32,
        calls: Vec<String>,
        slept: Duration,
    }

    fn output(ok: bool, stderr: &str) -> Output {
        use std::os::unix::process::ExitStatusExt as _;
        Output {
            status: std::process::ExitStatus::from_raw(if ok { 0 } else { 5 << 8 }),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    impl Launchd for Fake {
        fn launchctl(&mut self, args: &[&str]) -> Result<Output> {
            self.calls.push(args[0].to_owned());
            Ok(match args[0] {
                "print" if self.loaded_for > 0 => {
                    self.loaded_for -= 1;
                    output(true, "")
                }
                "print" => output(false, "Could not find service"),
                "bootstrap" if self.refuse > 0 => {
                    self.refuse -= 1;
                    output(false, "Bootstrap failed: 5: Input/output error")
                }
                _ => output(true, ""),
            })
        }

        fn sleep(&mut self, d: Duration) {
            self.slept += d;
        }
    }

    #[test]
    fn unload_waits_until_launchd_has_let_the_agent_go() {
        // Loaded, and still there for three polls after bootout returns.
        let mut ld = Fake {
            loaded_for: 4,
            ..Fake::default()
        };
        assert!(unload(&mut ld, "gui/501/x").unwrap());
        assert_eq!(
            ld.calls,
            ["print", "bootout", "print", "print", "print", "print"]
        );
        assert_eq!(ld.slept, POLL * 3);
    }

    #[test]
    fn unload_of_an_agent_that_is_not_loaded_does_nothing() {
        let mut ld = Fake::default();
        assert!(!unload(&mut ld, "gui/501/x").unwrap());
        assert_eq!(ld.calls, ["print"]);
    }

    #[test]
    fn unload_gives_up_on_an_agent_that_never_goes() {
        let mut ld = Fake {
            loaded_for: u32::MAX,
            ..Fake::default()
        };
        let err = unload(&mut ld, "gui/501/x").unwrap_err().to_string();
        assert!(err.contains("has not stopped"), "{err}");
        assert!(ld.slept >= UNLOAD_TIMEOUT);
    }

    #[test]
    fn load_retries_while_launchd_refuses() {
        let mut ld = Fake {
            refuse: 2,
            ..Fake::default()
        };
        load(&mut ld, "gui/501", Path::new("/a.plist")).unwrap();
        assert_eq!(ld.calls, ["bootstrap"; 3]);
        assert_eq!(ld.slept, POLL * 2 + POLL * 4);
    }

    #[test]
    fn load_reports_launchds_reason_when_it_keeps_refusing() {
        let mut ld = Fake {
            refuse: u32::MAX,
            ..Fake::default()
        };
        let err = load(&mut ld, "gui/501", Path::new("/a.plist"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("5: Input/output error"), "{err}");
        assert_eq!(ld.calls.len(), BOOTSTRAP_ATTEMPTS as usize);
    }

    #[tokio::test]
    async fn wait_ready_gives_up_on_a_socket_nobody_serves() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("sbxd.sock");
        let err = wait_ready(&socket, Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("did not answer"), "{err:#}");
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
