//! CLI dispatch with Kubernetes explicitly disabled and no local daemon.
use std::process::{Command, Output};

fn sbx(args: &[&str]) -> anyhow::Result<Output> {
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("absent");
    let output = Command::new(env!("CARGO_BIN_EXE_sbx"))
        .env_remove("SBX_KUBE_PROFILES")
        .arg("--home")
        .arg(&home)
        .args(args)
        .output()?;
    assert!(!home.exists());
    Ok(output)
}

#[test]
fn disabled_clusters_use_no_daemon_and_never_fall_back() -> anyhow::Result<()> {
    let out = sbx(&["kube", "clusters", "--json"])?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&out.stdout)?,
        serde_json::json!({"clusters":[]})
    );
    let out = sbx(&["kube", "--cluster", "workbench", "list"])?;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("NOT_FOUND"));
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn requires_explicit_cluster_and_rejects_host_scope_before_setup() -> anyhow::Result<()> {
    for (args, flag) in [
        (vec!["kube", "list"], "--cluster"),
        (vec!["--host", "lab", "kube", "clusters"], "--host"),
        (
            vec!["--host", "lab", "kube", "--cluster", "workbench", "list"],
            "--host",
        ),
    ] {
        let out = sbx(&args)?;
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(flag));
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn standard_cluster_commands_never_fall_through_to_sbxd() -> anyhow::Result<()> {
    for args in [
        vec!["--cluster", "lab", "ls", "--json"],
        vec!["list", "--cluster", "lab", "-q"],
        vec!["--cluster", "lab", "kube", "list"],
        vec!["--cluster", "lab", "inspect", "box", "--json"],
        vec!["--cluster", "lab", "start", "box"],
        vec!["--cluster", "lab", "save", "box"],
        vec!["--cluster", "lab", "resume", "box"],
        vec!["--cluster", "lab", "rm", "box"],
        vec!["--cluster", "lab", "shell", "box"],
        vec!["--cluster", "lab", "run", "base", "--name", "box"],
        vec!["--cluster", "workbench", "run", "claude", "--name", "demo"],
        vec![
            "--cluster",
            "lab",
            "run",
            "codex",
            "--name",
            "box",
            "--json",
        ],
        vec![
            "--cluster",
            "lab",
            "kube",
            "create",
            "box",
            "--template",
            "gemini",
        ],
        vec![
            "kube",
            "--cluster",
            "lab",
            "shell",
            "0123456789abcdef0123456789abcdef",
        ],
        vec![
            "kube",
            "--cluster",
            "lab",
            "save",
            "0123456789abcdef0123456789abcdef",
        ],
        vec![
            "kube",
            "--cluster",
            "lab",
            "resume",
            "0123456789abcdef0123456789abcdef",
        ],
        vec!["stop", "--cluster", "lab", "box"],
        vec![
            "--cluster",
            "lab",
            "exec",
            "-T",
            "box",
            "--",
            "echo",
            "--cluster",
            "other",
        ],
        vec!["--cluster", "lab", "run", "--name", "box"],
        vec![
            "--cluster",
            "lab",
            "run",
            "ubuntu-24.04",
            "--name",
            "box",
            "--",
            "id",
        ],
    ] {
        let out = sbx(&args)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} {stderr}");
        assert!(stderr.contains("NOT_FOUND"), "{args:?} {stderr}");
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn rejects_conflicting_scopes_and_unsupported_capabilities_before_setup() -> anyhow::Result<()> {
    for (args, reason) in [
        (vec!["--host", "lab", "ls", "--all"], "--host"),
        (
            vec!["--host", "lab", "--cluster", "lab", "start", "box"],
            "--host",
        ),
        (vec!["--cluster", "lab", "ls", "--all"], "--all"),
        (
            vec!["--cluster", "lab", "stop", "--force", "box"],
            "--force",
        ),
        (
            vec!["--cluster", "lab", "exec", "-t", "box", "--", "id"],
            "--tty",
        ),
        (
            vec![
                "--cluster",
                "lab",
                "exec",
                "--user",
                "root",
                "box",
                "--",
                "id",
            ],
            "--user",
        ),
        (vec!["--cluster", "lab", "run"], "--name"),
        (
            vec!["--cluster", "lab", "run", "other", "--name", "box"],
            "ubuntu-24.04",
        ),
        (
            vec!["--cluster", "lab", "shell", "--user", "root", "box"],
            "--user",
        ),
        (
            vec!["--cluster", "lab", "shell", "-w", "/tmp", "box"],
            "--workdir",
        ),
        (
            vec!["--cluster", "lab", "kube", "terminal", "box"],
            "32-character",
        ),
        (
            vec!["--cluster", "lab", "kube", "shell", "box", "--json"],
            "--json",
        ),
        (
            vec!["shell", "kube:lab:0123456789abcdef0123456789abcdef"],
            "--cluster",
        ),
        (vec!["save", "box"], "--cluster"),
        (vec!["resume", "box"], "--cluster"),
        (vec!["run", "claude", "--json"], "--cluster"),
        (
            vec![
                "--cluster",
                "lab",
                "run",
                "ubuntu-24.04",
                ".",
                "--name",
                "box",
            ],
            "Host paths",
        ),
        (
            vec!["--cluster", "lab", "run", "--name", "box", "-p", "80"],
            "unsupported",
        ),
        (vec!["--cluster", "lab", "rm", "box", "--force"], "--force"),
        (
            vec!["start", "kube:lab:0123456789abcdef0123456789abcdef"],
            "--cluster",
        ),
    ] {
        let out = sbx(&args)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} {stderr}");
        assert!(stderr.contains(reason), "{args:?} {stderr}");
        assert!(!stderr.contains("NOT_FOUND"));
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn help_explains_disk_and_legacy_behavior_on_both_command_paths() -> anyhow::Result<()> {
    for prefix in [vec![], vec!["kube"]] {
        let create = if prefix.is_empty() { "run" } else { "create" };
        for (command, phrases) in [
            (create, ["agent-https", "vendor CLI", "offline"]),
            ("save", ["closes terminals", "releases compute", "RAM"]),
            ("resume", ["disk", "RAM", "processes"]),
            ("stop", ["system disk", "/workspace", "offline"]),
        ] {
            let mut args = prefix.clone();
            args.extend([command, "--help"]);
            let out = sbx(&args)?;
            let help = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success());
            for phrase in phrases {
                assert!(help.contains(phrase), "{args:?} missing {phrase}: {help}");
            }
        }
    }
    Ok(())
}

#[test]
fn discoverable_unified_list_and_offline_json() -> anyhow::Result<()> {
    for args in [vec!["--help"], vec!["ls", "--help"]] {
        let out = sbx(&args)?;
        let help = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success());
        assert!(help.contains("--all") && help.contains("--cluster"));
    }
    let dir = tempfile::tempdir()?;
    let out = Command::new(env!("CARGO_BIN_EXE_sbx"))
        .env_remove("SBX_KUBE_PROFILES")
        .arg("--home")
        .arg(dir.path())
        .args(["ls", "--all", "--json"])
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"[]\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("local"));
    Ok(())
}

#[test]
fn login_requires_trusted_targets_and_cannot_mix_with_local_modes() -> anyhow::Result<()> {
    // Each case must fail at argument validation, before network or keyring I/O.
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("absent");
    let login = [
        "login",
        "--origin",
        "http://invalid.example",
        "--issuer",
        "https://issuer.invalid",
        "--client-id",
        "client",
        "--audience",
        "sbx",
    ];
    for (args, reason) in [
        (login.to_vec(), "--cluster"),
        ([&login[..], &["--cluster", "lab"]].concat(), "HTTPS"),
        (
            [&login[..], &["--cluster", "../lab"]].concat(),
            "cluster name",
        ),
        (
            [&login[..], &["--cluster", "lab", "--local"]].concat(),
            "--local",
        ),
        (vec!["--host", "lab", "logout"], "target"),
        (vec!["logout", "--cluster", "lab"], "target"),
        (vec!["--local", "logout"], "target"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sbx"))
            .arg("--home")
            .arg(&home)
            .args(&args)
            .output()?;
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains(reason),
            "{args:?}: {err}"
        );
        assert!(out.stdout.is_empty() && !home.exists());
    }
    Ok(())
}

#[test]
fn cluster_policy_commands_use_only_the_selected_profile() -> anyhow::Result<()> {
    let id = "0123456789abcdef0123456789abcdef";
    for subcommand in [
        vec!["ls", "box", "--json"],
        vec!["allow", "network", "--sandbox", "box", "example.com"],
        vec![
            "deny",
            "network",
            "--sandbox",
            "box",
            "example.com:443",
            "--replace-id",
            id,
        ],
        vec!["rm", "network", "--sandbox", "box", "--id", id],
        vec![
            "rm",
            "network",
            "--sandbox",
            "box",
            "--resource",
            "example.com",
        ],
    ] {
        let mut args = vec!["--local", "--cluster", "lab", "policy"];
        args.extend(subcommand);
        let out = sbx(&args)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} {stderr}");
        assert!(stderr.contains("NOT_FOUND"), "{args:?} {stderr}");
        assert!(out.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn policy_rejects_unsafe_scope_and_syntax_before_setup() -> anyhow::Result<()> {
    let id = "0123456789abcdef0123456789abcdef";
    for action in ["allow", "deny"] {
        let out = sbx(&[
            "--local",
            "policy",
            action,
            "network",
            "--sandbox",
            "box",
            "--replace-id",
            id,
            "example.com",
        ])?;
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--replace-id"));
    }
    let out = sbx(&["--local", "policy", "ls", &format!("kube:lab:{id}")])?;
    assert!(String::from_utf8_lossy(&out.stderr).contains("--cluster"));

    for (subcommand, reason) in [
        (vec!["ls"], "SANDBOX"),
        (vec!["reset", "--force"], "supports"),
        (vec!["allow", "network", "example.com"], "--sandbox"),
        (
            vec!["deny", "network", "--policy", "custom", "example.com"],
            "--policy",
        ),
        (
            vec!["rm", "network", "--sandbox", "box", "--id", "bad"],
            "32-character",
        ),
        (
            vec![
                "allow",
                "network",
                "--sandbox",
                "box",
                "example.com",
                "--replace-id",
                "bad",
            ],
            "32-character",
        ),
        (
            vec![
                "deny",
                "network",
                "--sandbox",
                "box",
                "example.com",
                "other.com",
            ],
            "exact",
        ),
    ] {
        let mut args = vec!["--local", "--cluster", "lab", "policy"];
        args.extend(subcommand);
        let out = sbx(&args)?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?} {stderr}");
        assert!(stderr.contains(reason), "{args:?} {stderr}");
        assert!(out.stdout.is_empty());
    }
    for host in [
        "**",
        "*.example.com",
        "127.0.0.1",
        "example.com:22",
        "a.com,b.com",
        "https://example.com",
    ] {
        let out = sbx(&[
            "--local",
            "--cluster",
            "lab",
            "policy",
            "allow",
            "network",
            "--sandbox",
            "box",
            host,
        ])?;
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("exact"),
            "{host}"
        );
    }
    Ok(())
}
