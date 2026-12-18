//! Starting a helper program under a Landlock ruleset.
//!
//! Landlock confines a process and everything it then runs, and needs no
//! privileges. The ruleset is applied by sbxd itself, re-run as
//! `sbxd __sbx-landlock --ro P… --rw P… -- PROGRAM ARGS…`: that process
//! restricts itself and then `exec`s the program. Doing it in a fresh
//! process, rather than between `fork` and `exec` in the daemon, keeps
//! allocation out of a forked multi-threaded process.
//!
//! The program can then read only the `--ro` paths and the system's
//! libraries, and write only the `--rw` paths.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible as _, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, path_beneath_rules,
};

/// sbxd's first argument that asks for this.
pub const ENTRY: &str = "__sbx-landlock";

/// The highest Landlock ABI asked for; older kernels get what they have.
const ABI_WANTED: ABI = ABI::V3;

/// The Landlock ABI Cloud Hypervisor's `--landlock` needs: it handles
/// every filesystem access up to ABI 3 (`Truncate`, Linux 6.2) as a hard
/// requirement and refuses to start on an older kernel.
pub const VMM_ABI: ABI = ABI::V3;

/// System paths every dynamically linked program needs to read.
const SYSTEM_READ: &[&str] = &[
    "/usr",
    "/lib",
    "/lib64",
    "/etc",
    "/proc",
    "/sys/devices/system/cpu",
    "/dev/null",
    "/dev/urandom",
];

/// The command that runs `program args` confined to `ro` and `rw`.
pub fn command(
    sbxd: &Path,
    ro: &[PathBuf],
    rw: &[PathBuf],
    program: &Path,
    args: &[OsString],
) -> std::process::Command {
    let mut c = std::process::Command::new(sbxd);
    c.arg(ENTRY);
    for p in ro {
        c.arg("--ro").arg(p);
    }
    for p in rw {
        c.arg("--rw").arg(p);
    }
    c.arg("--").arg(program).args(args);
    c
}

/// What [`ENTRY`]'s arguments ask for.
#[derive(Debug, Default, PartialEq, Eq)]
struct Request {
    ro: Vec<PathBuf>,
    rw: Vec<PathBuf>,
    program: OsString,
    args: Vec<OsString>,
}

fn parse(args: &[OsString]) -> Result<Request, String> {
    let mut r = Request::default();
    let mut it = args.iter();
    loop {
        let Some(a) = it.next() else {
            return Err("missing `--` and a program".into());
        };
        match a.to_str() {
            Some("--ro") => r.ro.push(it.next().ok_or("--ro needs a path")?.into()),
            Some("--rw") => r.rw.push(it.next().ok_or("--rw needs a path")?.into()),
            Some("--") => break,
            _ => return Err(format!("unexpected argument {a:?}")),
        }
    }
    r.program = it.next().ok_or("missing the program")?.clone();
    r.args = it.cloned().collect();
    Ok(r)
}

fn restrict(r: &Request) -> io::Result<RulesetStatus> {
    let to_io = |e: landlock::RulesetError| io::Error::other(e.to_string());
    let read = AccessFs::from_read(ABI_WANTED);
    let all = AccessFs::from_all(ABI_WANTED);
    let mut ro: Vec<&OsStr> = SYSTEM_READ.iter().map(OsStr::new).collect();
    ro.push(r.program.as_os_str());
    ro.extend(r.ro.iter().map(|p| p.as_os_str()));
    let status = Ruleset::default()
        .handle_access(all)
        .map_err(to_io)?
        .create()
        .map_err(to_io)?
        // Paths that do not exist on this system (`/lib64`) are skipped.
        .add_rules(path_beneath_rules(
            ro.iter().filter(|p| Path::new(p).exists()),
            read,
        ))
        .map_err(to_io)?
        .add_rules(path_beneath_rules(&r.rw, all))
        .map_err(to_io)?
        .restrict_self()
        .map_err(to_io)?;
    Ok(status.ruleset)
}

/// Runs [`ENTRY`] if sbxd was started for it (`args` without the program
/// name). Returns only on failure: on success the process becomes the
/// program.
pub fn run(args: &[OsString]) -> io::Error {
    let req = match parse(args) {
        Ok(r) => r,
        Err(e) => return io::Error::new(io::ErrorKind::InvalidInput, e),
    };
    match restrict(&req) {
        Ok(RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced) => {}
        Ok(RulesetStatus::NotEnforced) => {
            // The helper's log says so; `sbx doctor` reports it too.
            eprintln!(
                "sbxd: this kernel does not enforce Landlock; {} runs unconfined",
                Path::new(&req.program).display()
            );
        }
        Err(e) => return e,
    }
    std::process::Command::new(&req.program)
        .args(&req.args)
        .exec()
}

/// Whether the running kernel enforces Landlock with every filesystem
/// access of `abi`. Found by creating, not applying, a ruleset that
/// requires them.
pub fn kernel_has_landlock(abi: ABI) -> bool {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.create())
        .is_ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn command_and_parse_agree() {
        let c = command(
            Path::new("/usr/bin/sbxd"),
            &["/home/a/ro".into()],
            &["/run/sbx/x".into(), "/home/a/ws".into()],
            Path::new("/usr/libexec/virtiofsd"),
            &os(&["--shared-dir=/home/a/ws", "--"]),
        );
        let args: Vec<OsString> = c.get_args().map(OsString::from).collect();
        assert_eq!(args[0], ENTRY);
        let r = parse(&args[1..]).unwrap();
        assert_eq!(r.ro, [PathBuf::from("/home/a/ro")]);
        assert_eq!(
            r.rw,
            [PathBuf::from("/run/sbx/x"), PathBuf::from("/home/a/ws")]
        );
        assert_eq!(r.program, "/usr/libexec/virtiofsd");
        // A `--` among the program's own arguments is the program's.
        assert_eq!(r.args, os(&["--shared-dir=/home/a/ws", "--"]));
    }

    #[test]
    fn bad_arguments_are_refused() {
        assert!(parse(&os(&["--ro"])).is_err());
        assert!(parse(&os(&["--rw", "/x"])).is_err());
        assert!(parse(&os(&["--bogus", "--", "p"])).is_err());
        assert!(parse(&os(&["--"])).is_err());
    }

    /// Runs a confined `cat` in a child process: it can read the allowed
    /// file and not one outside its rules.
    #[test]
    fn a_confined_program_reads_only_what_it_may() {
        if !kernel_has_landlock(ABI::V1) {
            eprintln!("skipped: no Landlock on this kernel");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let ok = dir.path().join("ok");
        std::fs::create_dir(&ok).unwrap();
        std::fs::write(ok.join("f"), "yes").unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "no").unwrap();
        let run = |file: &Path| {
            // Restrict a child test process, never this one.
            let spec = serde_json::to_string(&(
                vec![ok.display().to_string()],
                file.display().to_string(),
            ))
            .unwrap();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "confine::tests::child_entry", "--nocapture"])
                .env("SBX_CONFINE_TEST", spec)
                .output()
                .unwrap();
            String::from_utf8_lossy(&child.stdout).contains("CAT-OK:")
        };
        assert!(run(&ok.join("f")));
        assert!(!run(&secret));
    }

    /// The child half of the test above: confines itself, then reads.
    #[test]
    fn child_entry() {
        let Ok(spec) = std::env::var("SBX_CONFINE_TEST") else {
            return;
        };
        let (ro, file): (Vec<String>, String) = serde_json::from_str(&spec).unwrap();
        let req = Request {
            ro: ro.into_iter().map(PathBuf::from).collect(),
            rw: vec![],
            program: "/bin/cat".into(),
            args: vec![],
        };
        restrict(&req).unwrap();
        if let Ok(text) = std::fs::read_to_string(&file) {
            println!("CAT-OK:{text}");
        }
    }
}
