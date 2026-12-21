//! Discovery is offline. Explicit queries use the local daemon socket.
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;

#[derive(Debug, Args)]
pub struct ApiArgs {
    /// Service/Method, e.g. Sandboxes/List. Omit to list all methods.
    method: Option<String>,
    /// Send this JSON request to a read-only method.
    #[arg(long, requires = "method", conflicts_with = "json")]
    data: Option<String>,
    /// Output the catalog or selected method schema as JSON.
    #[arg(long)]
    json: bool,
}

pub async fn run(socket: PathBuf, args: ApiArgs) -> Result<i32> {
    let methods = sbx_web::catalog();
    if let Some(path) = args.method {
        let selected = methods
            .iter()
            .find(|m| path == format!("{}/{}", m.service, m.method))
            .context("unknown method, run `sbx api` to list available methods")?;
        if let Some(data) = args.data {
            anyhow::ensure!(
                !selected.mutates,
                "Use the dedicated CLI command for writes"
            );
            let bytes =
                sbx_web::query_local(socket, selected.service, selected.method, data.as_bytes())
                    .await
                    .map_err(|e| anyhow::anyhow!("{}: {}", e.code, e.message))?;
            println!("{}", String::from_utf8(bytes)?);
        } else if args.json {
            println!("{}", serde_json::to_string_pretty(selected)?);
        } else {
            println!(
                "POST /api/v1/rpc/{path}  {} → {}",
                selected.schema.input, selected.schema.output
            );
            for (name, ty, repeated) in selected.schema.fields {
                println!("  {name:<20} {ty}{}", if *repeated { "[]" } else { "" });
            }
            if selected.mutates {
                println!("Write operation. Use the dedicated CLI command.");
            } else {
                println!("Run with --data '<JSON object>'");
            }
        }
    } else if args.json {
        println!("{}", serde_json::to_string_pretty(&methods)?);
    } else {
        for m in methods {
            println!(
                "{:<6} {}/{}",
                if m.mutates { "WRITE" } else { "READ" },
                m.service,
                m.method
            );
        }
    }
    Ok(0)
}
