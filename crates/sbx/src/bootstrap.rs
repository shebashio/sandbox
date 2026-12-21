//! Bootstrap a user service after the controller has verified the SSH
//! peer and obtained consent. Only the controller chooses a release source.
//! SBX_FLEET_BUNDLE_DIR is as trusted as the publisher (it supplies both files).
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use nix::libc::{O_NOFOLLOW, O_NONBLOCK};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const RELEASES: &str = "https://github.com/shebashio/sandbox/releases/download";
const MAX_SUMS: u64 = 64 * 1024;
const MAX_BUNDLE: u64 = 1024 * 1024 * 1024;
const REMOTE: &str = concat!(
    "exec /usr/bin/timeout -k 5s 300s /bin/bash -c '",
    include_str!("bootstrap/remote.sh"),
    "'"
);

const DARWIN: &str = concat!(
    "exec /bin/bash -c '",
    include_str!("bootstrap/darwin.sh"),
    "'"
);

#[derive(Clone, Copy)]
enum Platform<'a> {
    Linux(&'a str),
    Darwin,
}

/// SSH must accept binary stdin (no PTY, StdinNull or -n). The caller probes
/// the API afterwards, including when the user service was already active.
pub(crate) async fn install(ssh: Command, arch: &str, missing: bool) -> Result<()> {
    ensure!(
        matches!(arch, "x86_64" | "aarch64"),
        "unsupported Linux architecture for sbxd"
    );
    setup(ssh, Platform::Linux(arch), missing).await
}

pub(crate) async fn install_darwin(ssh: Command, missing: bool) -> Result<()> {
    setup(ssh, Platform::Darwin, missing).await
}

async fn setup(ssh: Command, platform: Platform<'_>, missing: bool) -> Result<()> {
    let bundle = if missing {
        let dir = std::env::var_os("SBX_FLEET_BUNDLE_DIR").map(PathBuf::from);
        Some(
            timeout(Duration::from_secs(240), prepare(platform, dir.as_deref()))
                .await
                .context("timed out preparing the sbxd bundle")??,
        )
    } else {
        None
    };
    let seconds = if missing { 330 } else { 45 };
    timeout(Duration::from_secs(seconds), run(ssh, platform, bundle))
        .await
        .context("SSH timed out setting up the sbxd user service")?
}

struct Bundle {
    package: String,
    digest: String,
    archive: File,
}

async fn prepare(platform: Platform<'_>, offline: Option<&Path>) -> Result<Bundle> {
    let (package, sums_name) = match platform {
        Platform::Linux(arch) => (
            format!("sbx-{VERSION}-linux-{arch}"),
            format!("SHA256SUMS-linux-{arch}"),
        ),
        Platform::Darwin => (format!("sbx-{VERSION}-darwin-arm64"), "SHA256SUMS".into()),
    };
    let archive_name = format!("{package}.tar.gz");
    let scratch;
    let dir = match offline {
        Some(dir) => {
            ensure!(!dir.as_os_str().is_empty(), "empty SBX_FLEET_BUNDLE_DIR");
            dir
        }
        None => {
            scratch = tempfile::tempdir().context("creating private release directory")?;
            download(&sums_name, scratch.path(), MAX_SUMS).await?;
            scratch.path()
        }
    };

    let mut sums = String::new();
    asset(&dir.join(&sums_name), MAX_SUMS)
        .await?
        .take(MAX_SUMS + 1)
        .read_to_string(&mut sums)
        .await
        .context("reading sbx release checksums")?;
    let digest = checksum(&sums, &archive_name)?;
    if offline.is_none() {
        download(&archive_name, dir, MAX_BUNDLE).await?;
    }
    let mut archive = asset(&dir.join(archive_name), MAX_BUNDLE).await?;
    // Hash the open file, never a path from the checksum manifest. The peer
    // rechecks the exact bytes received before extracting anything.
    let mut hash = if cfg!(target_os = "macos") {
        let mut cmd = Command::new("shasum");
        cmd.args(["-a", "256"]);
        cmd
    } else {
        Command::new("sha256sum")
    };
    let result = hash
        .stdin(archive.try_clone().await?.into_std().await)
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .context("running local SHA-256 verification")?;
    ensure!(
        result.status.success() && result.stdout == format!("{digest}  -\n").as_bytes(),
        "sbxd bundle SHA-256 mismatch"
    );
    archive.seek(SeekFrom::Start(0)).await?;
    Ok(Bundle {
        package,
        digest,
        archive,
    })
}

async fn asset(path: &Path, limit: u64) -> Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(O_NONBLOCK | O_NOFOLLOW)
        .open(path)
        .await
        .context("cannot open sbxd bundle asset, check SBX_FLEET_BUNDLE_DIR and version")?;
    let meta = file.metadata().await?;
    ensure!(
        meta.is_file() && (1..=limit).contains(&meta.len()),
        "invalid sbxd bundle asset type or size"
    );
    Ok(file)
}

fn checksum(sums: &str, archive: &str) -> Result<String> {
    ensure!(sums.len() <= MAX_SUMS as usize, "oversized checksum file");
    let mut found = None;
    for line in sums.lines() {
        let (hash, name) = line
            .split_once("  ")
            .or_else(|| line.split_once(" *"))
            .context("malformed sbx release checksum file")?;
        ensure!(
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid sbx release SHA-256"
        );
        if name == archive {
            ensure!(found.is_none(), "duplicate sbxd bundle checksum");
            found = Some(hash.to_ascii_lowercase());
        }
    }
    found.context("missing checksum for the exact sbxd bundle")
}

// GitHub serves release assets through a signed HTTPS redirect. Resolve it
// explicitly so even the redirect cannot select an arbitrary host or scheme.
fn release_redirect(url: &str) -> bool {
    (url.starts_with("https://release-assets.githubusercontent.com/")
        || url.starts_with("https://objects.githubusercontent.com/"))
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

async fn download(name: &str, dir: &Path, limit: u64) -> Result<()> {
    let mut url = format!("{RELEASES}/v{VERSION}/{name}");
    for attempt in 0..=1 {
        // Disable user curl config. Supply signed URLs on stdin, keeping the
        // query out of process listings and diagnostics.
        let mut curl = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--fail",
                "--globoff",
                "--proto",
                "=https",
                "--connect-timeout",
                "10",
                "--max-time",
                "180",
                "--max-filesize",
            ])
            .arg(limit.to_string())
            .args(["--write-out", "%{http_code} %{redirect_url}", "--output"])
            .arg(dir.join(name))
            .args(["--config", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("curl is required to download sbx releases")?;
        curl.stdin
            .take()
            .context("curl input unavailable")?
            .write_all(format!("url = \"{url}\"\n").as_bytes())
            .await?;
        let output = curl.wait_with_output().await?;
        if output.status.success() {
            let status = std::str::from_utf8(&output.stdout).unwrap_or_default();
            if status == "200 " {
                return Ok(());
            }
            if let Some(("302" | "307", redirect)) = status.split_once(' ')
                && attempt == 0
                && release_redirect(redirect)
            {
                url = redirect.to_owned();
                continue;
            }
        }
        break;
    }
    bail!(
        "cannot download {name} from the official v{VERSION} release, check SBX_FLEET_BUNDLE_DIR for offline installation"
    )
}

async fn run(mut ssh: Command, platform: Platform<'_>, bundle: Option<Bundle>) -> Result<()> {
    let (remote, arch) = match platform {
        Platform::Linux(arch) => (REMOTE, arch),
        Platform::Darwin => (DARWIN, "arm64"),
    };
    let mut child = ssh
        .arg(remote)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("starting SSH for sbxd setup")?;
    let mut input = child.stdin.take().context("SSH stdin unavailable")?;
    let transfer: Result<()> = async {
        if let Some(bundle) = bundle {
            let header = format!("install {arch} {} {}\n", bundle.package, bundle.digest);
            input.write_all(header.as_bytes()).await?;
            tokio::io::copy(&mut bundle.archive.take(MAX_BUNDLE + 1), &mut input).await?;
        } else {
            input
                .write_all(format!("start {arch}\n").as_bytes())
                .await?;
        }
        Ok(())
    }
    .await;
    drop(input);
    // Never echo SSH banners, installer output or user service logs.
    match child.wait().await?.code() {
        Some(0) => transfer.context("sending sbxd bundle over SSH"),
        Some(20) => bail!("sbxd requires macOS 14+ on Apple Silicon with virtualization support"),
        Some(21) => {
            bail!("log in to the Mac desktop as the non-root SSH user before starting sbxd")
        }
        Some(22) => bail!("cannot start the existing sbxd LaunchAgent, check its configuration"),
        Some(23) => {
            bail!("macOS bundle layout, code signature or virtualization entitlement check failed")
        }
        Some(24) => bail!(
            "could not install the macOS sbxd user service, check the private installation and LaunchAgent"
        ),
        Some(10) => {
            bail!("sbxd requires a non-root Linux login matching the selected architecture")
        }
        Some(11) => bail!("remote sbxd bundle SHA-256 verification failed"),
        Some(12) => bail!("sbxd installation changed or is busy, inspect the host again"),
        Some(13) => bail!("cannot access the remote systemd user session, check systemctl --user"),
        Some(14) => bail!("cannot start sbxd, check journalctl --user -u sbxd on the host"),
        Some(15) => bail!("remote sbxd bundle extraction or user installation failed"),
        _ => bail!("SSH or remote sbxd setup failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn only_exact_unique_checksums_are_accepted() -> Result<()> {
        let name = "sbx-1-linux-aarch64.tar.gz";
        let line = format!("{ABC}  {name}\n");
        assert_eq!(checksum(&format!("{line}{ABC}  other.deb\n"), name)?, ABC);
        assert_eq!(checksum(&format!("{ABC} *{name}"), name)?, ABC);
        for bad in [
            format!("{line}{line}"),
            format!("{ABC}  ../{name}"),
            format!("{ABC}  {name}.sig"),
            format!("{ABC}0  {name}"),
            format!("{}  {name}", "g".repeat(64)),
            format!("{line}{}", " ".repeat(MAX_SUMS as usize)),
        ] {
            assert!(checksum(&bad, name).is_err());
        }
        Ok(())
    }

    #[test]
    fn redirects_stay_on_github_asset_hosts() {
        assert!(release_redirect(
            "https://release-assets.githubusercontent.com/a?b=c&d=e"
        ));
        for url in [
            "http://objects.githubusercontent.com/path",
            "https://objects.githubusercontent.com.evil.example/path",
            "https://objects.githubusercontent.com@localhost/",
            "file:///tmp/local",
            "https://objects.githubusercontent.com/a\"\nurl=other",
            "https://objects.githubusercontent.com/\\",
        ] {
            assert!(!release_redirect(url));
        }
    }

    #[tokio::test]
    async fn rejects_arch_before_fetch_or_ssh() {
        let result = install(Command::new("true"), "x86_64;id", true).await;
        assert!(result.is_err_and(|e| e.to_string().contains("architecture")));
    }

    // Stand in for SSH by recording its sole command argument and raw stdin.
    // Never execute the command, contact a host, or run an installer.
    fn recorder(dir: &Path) -> Command {
        let mut cmd = Command::new("sh");
        cmd.current_dir(dir).args([
            "-c",
            r#"test "$#" = 1 && printf %s "$1" > command && cat > input"#,
            "recorder",
        ]);
        cmd
    }

    #[tokio::test]
    async fn offline_bundle_is_checked_then_streamed_as_data() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("private ' $(false)");
        fs::create_dir(&dir)?;
        for (platform, arch, suffix, manifest, remote) in [
            (
                Platform::Linux("x86_64"),
                "x86_64",
                "linux-x86_64",
                "SHA256SUMS-linux-x86_64",
                REMOTE,
            ),
            (
                Platform::Linux("aarch64"),
                "aarch64",
                "linux-aarch64",
                "SHA256SUMS-linux-aarch64",
                REMOTE,
            ),
            (
                Platform::Darwin,
                "arm64",
                "darwin-arm64",
                "SHA256SUMS",
                DARWIN,
            ),
        ] {
            let package = format!("sbx-{VERSION}-{suffix}");
            let archive = dir.join(format!("{package}.tar.gz"));
            let sums = dir.join(manifest);
            fs::write(&sums, format!("{ABC}  {package}.tar.gz\n"))?;
            assert!(prepare(platform, Some(&dir)).await.is_err());
            fs::write(&archive, "bad")?;
            assert!(prepare(platform, Some(&dir)).await.is_err());
            fs::write(&archive, "abc")?;
            let bundle = prepare(platform, Some(&dir)).await?;
            run(recorder(&dir), platform, Some(bundle)).await?;
            assert_eq!(fs::read_to_string(dir.join("command"))?, remote);
            assert_eq!(
                fs::read_to_string(dir.join("input"))?,
                format!("install {arch} {package} {ABC}\nabc")
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn refuses_symlinks_and_oversized_assets() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("file");
        let link = dir.path().join("link");
        fs::write(&file, "abc")?;
        symlink(&file, &link)?;
        assert!(asset(&link, 3).await.is_err());
        assert!(asset(&file, 2).await.is_err());
        assert!(asset(dir.path(), 65536).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn start_only_sends_no_archive_and_keeps_command_constant() -> Result<()> {
        let dir = tempfile::tempdir()?;
        install(recorder(dir.path()), "aarch64", false).await?;
        assert_eq!(
            fs::read_to_string(dir.path().join("input"))?,
            "start aarch64\n"
        );
        assert_eq!(fs::read_to_string(dir.path().join("command"))?, REMOTE);
        assert_eq!(REMOTE.matches('\'').count(), 2);
        install_darwin(recorder(dir.path()), false).await?;
        assert_eq!(
            fs::read_to_string(dir.path().join("input"))?,
            "start arm64\n"
        );
        assert_eq!(fs::read_to_string(dir.path().join("command"))?, DARWIN);
        assert_eq!(DARWIN.matches('\'').count(), 2);
        Ok(())
    }

    #[test]
    fn darwin_checks_host_bundle_and_existing_agents() -> Result<()> {
        let home = tempfile::tempdir()?;
        let data = home.path().join("Library/Application Support");
        fs::create_dir_all(&data)?;
        let script = include_str!("bootstrap/darwin.sh").replace("$EUID", "501");
        let stubs = r#"
uname() { if [[ $CASE == intel ]]; then echo 'Darwin x86_64'; else echo 'Darwin arm64'; fi; }
sysctl() { if [[ $CASE == no_hv ]]; then echo 0; else echo 1; fi; }
sw_vers() { if [[ $CASE == old ]]; then echo 13.6; else echo 14.1; fi; }
plutil() { echo io.shebash.sbxd; }
launchctl() {
    case "$*" in
        "print gui/501") [[ $CASE != no_gui ]] ;;
        "print gui/501/io.shebash.sbxd")
            case "$CASE" in
                running) echo "state = running" ;;
                stopped) echo "state = not running" ;;
                *) return 113 ;;
            esac ;;
        "print gui/501/homebrew.mxcl.sbx") [[ $CASE == brew ]] ;;
        "print gui/501/sh.brew.sbx") return 113 ;;
        "kickstart gui/501/io.shebash.sbxd"|"kickstart gui/501/homebrew.mxcl.sbx") echo "$*" ;;
        "bootstrap gui/501 $HOME/Library/LaunchAgents/io.shebash.sbxd.plist") echo bootstrap ;;
        *) echo unexpected; return 99 ;;
    esac
}
shasum() { cat >/dev/null; [[ $CASE != bad_hash ]]; }
tar() {
    echo unpack
    mkdir -p bin share/sbx/guest
    shift 2
    for f in "$@"; do echo fixture > "$f"; done
}
codesign() { echo "$*"; return 1; }
case "$CASE" in
    bad_hash|bad_signature) exec <<< "install arm64 sbx-1-darwin-arm64 $DIGEST" ;;
    *) exec <<< "start arm64" ;;
esac
"#;
        for (case, code, output) in [
            ("intel", 20, ""),
            ("old", 20, ""),
            ("no_hv", 20, ""),
            ("no_gui", 21, ""),
            ("bad_hash", 11, ""),
            (
                "bad_signature",
                23,
                "unpack\n--verify --strict --all-architectures bin/sbx bin/sbxd bin/git-remote-sbx\n",
            ),
            ("running", 0, ""),
            ("stopped", 0, "kickstart gui/501/io.shebash.sbxd\n"),
            ("brew", 0, "kickstart gui/501/homebrew.mxcl.sbx\n"),
            ("missing", 22, ""),
            (
                "unloaded",
                0,
                "bootstrap\nkickstart gui/501/io.shebash.sbxd\n",
            ),
        ] {
            if case == "unloaded" {
                let agents = home.path().join("Library/LaunchAgents");
                fs::create_dir_all(&agents)?;
                fs::write(agents.join("io.shebash.sbxd.plist"), "fixture")?;
            }
            let result = std::process::Command::new("/bin/bash")
                .env_clear()
                .env("HOME", home.path())
                .env("CASE", case)
                .env("DIGEST", ABC)
                .arg("-c")
                .arg(format!("{stubs}\n{script}"))
                .output()?;
            assert_eq!(result.status.code(), Some(code), "{case}");
            assert_eq!(result.stdout, output.as_bytes(), "{case}");
            assert_eq!(fs::read_dir(&data)?.count(), 0, "{case}");
        }
        Ok(())
    }

    #[test]
    fn start_only_respects_service_state() -> Result<()> {
        // Simulate a non-root Linux login even on root-owned CI runners.
        // Shell functions intercept every external command on the start path.
        let script = include_str!("bootstrap/remote.sh").replace("$EUID", "1000");
        let stubs = r#"
uname() { case "$1" in -m) echo aarch64;; -s) echo Linux;; *) exit 99;; esac; }
flock() { return 0; }
systemctl() {
    case "$*" in
        "--user show sbxd.service --property=ActiveState --value") echo "$STATE";;
        "--user start sbxd.service") echo start;;
        *) exit 99;;
    esac
}
exec <<< "start aarch64"
"#;
        let home = tempfile::tempdir()?;
        for (state, code, output) in [
            ("active", 0, ""),
            ("activating", 0, ""),
            ("inactive", 0, "start\n"),
            ("failed", 0, "start\n"),
            ("deactivating", 13, ""),
            ("unknown", 13, ""),
        ] {
            let result = std::process::Command::new("/bin/bash")
                .env_clear()
                .env("HOME", home.path())
                .env("STATE", state)
                .arg("-c")
                .arg(format!("{stubs}\n{script}"))
                .output()?;
            assert_eq!(result.status.code(), Some(code), "{state}");
            assert_eq!(result.stdout, output.as_bytes(), "{state}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn remote_errors_are_sanitized() {
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "cat >/dev/null; echo private >&2; echo private; exit 14",
        ]);
        let result = install(cmd, "x86_64", false).await;
        assert!(result.is_err_and(
            |e| e.to_string().contains("journalctl") && !format!("{e:#}").contains("private")
        ));
    }
}
