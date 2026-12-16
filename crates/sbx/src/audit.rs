//! `sbx audit`: the daemon's hash-chained audit log. Read straight from the
//! state directory; no daemon needed.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use clap::Subcommand;

#[derive(Debug, Subcommand)]
pub enum AuditCmd {
    /// Check that no line of the audit log was changed, removed, inserted or
    /// reordered. Exits 1 if the chain is broken.
    Verify {
        #[arg(long)]
        json: bool,
    },
}

/// The audit log directory of the daemon state directory `home` (or the
/// default one).
pub fn dir_for(home: Option<&Path>) -> Result<PathBuf> {
    let home = match home {
        Some(h) => h.to_owned(),
        None => sbx_proto::local::default_home()
            .context("cannot find the user data directory; set SBX_HOME")?,
    };
    Ok(home.join("audit"))
}

pub fn run(dir: &Path, cmd: AuditCmd) -> Result<i32> {
    match cmd {
        AuditCmd::Verify { json } => verify(dir, json),
    }
}

fn verify(dir: &Path, json: bool) -> Result<i32> {
    if !dir.join(sbx_audit::CURRENT).exists() {
        anyhow::bail!(
            "no audit log in {} (has sbxd run with this home?)",
            dir.display()
        );
    }
    let result = sbx_audit::verify(dir);
    if json {
        let v = match &result {
            Ok(r) => serde_json::json!({
                "ok": true,
                "files": r.files,
                "records": r.records,
                "first_seq": r.first_seq,
                "last_seq": r.last_seq,
                "last_hash": r.last_hash,
                "from_genesis": r.from_genesis,
            }),
            Err(e) => serde_json::json!({
                "ok": false,
                "file": e.file,
                "line": e.line,
                "reason": e.reason,
            }),
        };
        println!("{v}");
    } else {
        match &result {
            Ok(r) => {
                println!(
                    "audit log intact: {} events (seq {}-{}) in {} file{}",
                    r.records,
                    r.first_seq,
                    r.last_seq,
                    r.files,
                    if r.files == 1 { "" } else { "s" }
                );
                println!("last hash {}", r.last_hash);
                if !r.from_genesis {
                    println!(
                        "note: the log starts at seq {}; older files were removed",
                        r.first_seq
                    );
                }
            }
            Err(e) => eprintln!("sbx: audit log broken at {e}"),
        }
    }
    Ok(if result.is_ok() { 0 } else { 1 })
}
