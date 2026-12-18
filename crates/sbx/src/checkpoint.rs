//! `sbx checkpoint` and `sbx restore`: snapshots of a stopped sandbox's
//! disks, and rolling it back to one.

use anyhow::Result;
use clap::{Args, Subcommand};
use sbx_proto::v1::{Checkpoint, CheckpointRequest, CreateCheckpointRequest, GetRequest};

use crate::{Client, status_error, unix_now};

/// `sbx checkpoint SANDBOX [LABEL]`, or one of its subcommands.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct CheckpointArgs {
    #[command(subcommand)]
    pub cmd: Option<CheckpointCmd>,
    /// The sandbox to checkpoint; it must be stopped. (A sandbox named
    /// `ls` or `rm` is checkpointed by its id.)
    #[arg(required = true)]
    pub sandbox: Option<String>,
    /// What this checkpoint is, to find it again (`sbx restore SANDBOX LABEL`).
    pub label: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum CheckpointCmd {
    /// List a sandbox's checkpoints, oldest first.
    Ls {
        sandbox: String,
        #[arg(long)]
        json: bool,
    },
    /// Delete a checkpoint.
    Rm {
        sandbox: String,
        /// Its id, a unique id prefix, or its label.
        checkpoint: String,
    },
}

/// `sbx restore SANDBOX CHECKPOINT`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The sandbox to roll back; it must be stopped.
    pub sandbox: String,
    /// The checkpoint's id, a unique id prefix, or its label.
    pub checkpoint: String,
}

/// The id, with its label when it has one.
fn named(cp: &Checkpoint) -> String {
    if cp.label.is_empty() {
        cp.id.clone()
    } else {
        format!("{} ({})", cp.id, cp.label)
    }
}

/// The `sbx checkpoint ls` table, ages relative to `now` (Unix seconds).
pub fn table(sandbox: &str, all: &[Checkpoint], now: i64) -> String {
    if all.is_empty() {
        return format!(
            "No checkpoints. Make one of the stopped sandbox with `sbx checkpoint {sandbox} [LABEL]`.\n"
        );
    }
    let mut out = format!(
        "{:<8}  {:>8}  {:>6}  {:<8}  LABEL\n",
        "ID", "CREATED", "SIZE", "SAVED VM"
    );
    for cp in all {
        let line = format!(
            "{:<8}  {:>8}  {:>6}  {:<8}  {}",
            cp.id,
            format!("{} ago", crate::tui::ui::age(cp.created_at_unix, now)),
            crate::tui::ui::bytes(cp.size_bytes),
            if cp.vm_state { "yes" } else { "-" },
            cp.label
        );
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// One checkpoint as JSON.
pub fn checkpoint_json(cp: &Checkpoint) -> serde_json::Value {
    serde_json::json!({
        "id": cp.id,
        "label": cp.label,
        "created_at_unix": cp.created_at_unix,
        "size_bytes": cp.size_bytes,
        "vm_state": cp.vm_state,
        "sandbox_id": cp.sandbox_id,
        "sandbox_name": cp.sandbox_name,
    })
}

/// Runs one `sbx checkpoint` command; returns the exit code.
pub async fn run(c: &mut Client, args: CheckpointArgs) -> Result<i32> {
    let s = &mut c.sandboxes;
    match args.cmd {
        None => {
            let sandbox = args.sandbox.unwrap_or_default();
            let cp = s
                .create_checkpoint(CreateCheckpointRequest {
                    sandbox,
                    label: args.label.unwrap_or_default(),
                })
                .await
                .map_err(status_error)?
                .into_inner();
            println!("checkpoint {} of {}", named(&cp), cp.sandbox_name);
        }
        Some(CheckpointCmd::Ls { sandbox, json }) => {
            let all = s
                .list_checkpoints(GetRequest {
                    sandbox: sandbox.clone(),
                })
                .await
                .map_err(status_error)?
                .into_inner()
                .checkpoints;
            if json {
                let all: Vec<_> = all.iter().map(checkpoint_json).collect();
                println!("{}", serde_json::to_string_pretty(&all)?);
            } else {
                print!("{}", table(&sandbox, &all, unix_now()));
            }
        }
        Some(CheckpointCmd::Rm {
            sandbox,
            checkpoint,
        }) => {
            let cp = s
                .remove_checkpoint(CheckpointRequest {
                    sandbox,
                    checkpoint,
                })
                .await
                .map_err(status_error)?
                .into_inner();
            println!("removed checkpoint {} of {}", named(&cp), cp.sandbox_name);
        }
    }
    Ok(0)
}

/// Runs `sbx restore`; returns the exit code.
pub async fn restore(c: &mut Client, args: RestoreArgs) -> Result<i32> {
    let cp = c
        .sandboxes
        .restore_checkpoint(CheckpointRequest {
            sandbox: args.sandbox,
            checkpoint: args.checkpoint,
        })
        .await
        .map_err(status_error)?
        .into_inner();
    println!("restored {} to checkpoint {}", cp.sandbox_name, named(&cp));
    if cp.vm_state {
        println!("Its next start resumes where the checkpoint was taken.");
    } else {
        println!("Its next start boots from the restored disks.");
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Cli {
        #[command(subcommand)]
        cmd: Top,
    }

    #[derive(Debug, Subcommand)]
    enum Top {
        Checkpoint(CheckpointArgs),
        Restore(RestoreArgs),
    }

    fn parse(args: &[&str]) -> Result<Top, clap::Error> {
        Cli::try_parse_from(std::iter::once("sbx").chain(args.iter().copied())).map(|c| c.cmd)
    }

    #[test]
    fn checkpoint_takes_a_sandbox_or_a_subcommand() {
        let Top::Checkpoint(a) = parse(&["checkpoint", "web", "before refactor"]).unwrap() else {
            panic!("not checkpoint");
        };
        assert!(a.cmd.is_none());
        assert_eq!(a.sandbox.as_deref(), Some("web"));
        assert_eq!(a.label.as_deref(), Some("before refactor"));

        let Top::Checkpoint(a) = parse(&["checkpoint", "web"]).unwrap() else {
            panic!("not checkpoint");
        };
        assert_eq!((a.sandbox.as_deref(), a.label), (Some("web"), None));

        let Top::Checkpoint(a) = parse(&["checkpoint", "ls", "web", "--json"]).unwrap() else {
            panic!("not checkpoint");
        };
        assert!(
            matches!(a.cmd, Some(CheckpointCmd::Ls { ref sandbox, json: true }) if sandbox == "web")
        );

        let Top::Checkpoint(a) = parse(&["checkpoint", "rm", "web", "1a2b"]).unwrap() else {
            panic!("not checkpoint");
        };
        assert!(
            matches!(a.cmd, Some(CheckpointCmd::Rm { ref sandbox, ref checkpoint }) if sandbox == "web" && checkpoint == "1a2b")
        );

        assert!(parse(&["checkpoint"]).is_err());
        assert!(parse(&["checkpoint", "ls"]).is_err());

        let Top::Restore(r) = parse(&["restore", "web", "before refactor"]).unwrap() else {
            panic!("not restore");
        };
        assert_eq!(
            (r.sandbox.as_str(), r.checkpoint.as_str()),
            ("web", "before refactor")
        );
        assert!(parse(&["restore", "web"]).is_err());
    }

    fn cp(id: &str, label: &str, at: i64, vm: bool) -> Checkpoint {
        Checkpoint {
            id: id.into(),
            label: label.into(),
            created_at_unix: at,
            size_bytes: 3 << 30,
            vm_state: vm,
            sandbox_id: "abc".into(),
            sandbox_name: "web".into(),
        }
    }

    #[test]
    fn table_and_json() {
        let t = table(
            "web",
            &[
                cp("0123abcd", "", 1000, false),
                cp("89abcdef", "before refactor", 1950, true),
            ],
            2000,
        );
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(lines[0], "ID         CREATED    SIZE  SAVED VM  LABEL");
        assert_eq!(lines[1], "0123abcd   16m ago    3.0G  -");
        assert_eq!(
            lines[2],
            "89abcdef   50s ago    3.0G  yes       before refactor"
        );
        assert!(table("web", &[], 0).contains("sbx checkpoint web"));
        assert_eq!(named(&cp("0123abcd", "x", 0, false)), "0123abcd (x)");
        assert_eq!(named(&cp("0123abcd", "", 0, false)), "0123abcd");
        let j = checkpoint_json(&cp("0123abcd", "x", 5, true));
        assert_eq!(j["vm_state"], true);
        assert_eq!(j["label"], "x");
    }
}
