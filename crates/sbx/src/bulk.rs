//! Explicit, sequential lifecycle operations over the local daemon.
use crate::Client;
use anyhow::Result;
use sbx_proto::v1::{CreateCheckpointRequest, GetRequest, StartRequest, StopRequest};
use serde_json::json;

#[derive(Debug, clap::Args)]
pub struct BulkArgs {
    #[arg(value_enum)]
    action: Action,
    /// One to 25 distinct full sandbox IDs.
    #[arg(required = true)]
    ids: Vec<String>,
    /// Print structured per-sandbox results.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Action {
    Start,
    Stop,
    Checkpoint,
}

async fn apply(c: &mut Client, action: Action, sandbox: String) -> Result<(), tonic::Status> {
    let s = &mut c.sandboxes;
    if s.get(GetRequest {
        sandbox: sandbox.clone(),
    })
    .await?
    .into_inner()
    .id != sandbox
    {
        return Err(tonic::Status::not_found("sandbox ID not found"));
    }
    match action {
        Action::Start => {
            s.start(StartRequest { sandbox }).await?;
        }
        Action::Stop => {
            s.stop(StopRequest {
                sandbox,
                force: false,
            })
            .await?;
        }
        Action::Checkpoint => {
            s.create_checkpoint(CreateCheckpointRequest {
                sandbox,
                label: String::new(),
            })
            .await?;
        }
    }
    Ok(())
}

pub async fn run(c: &mut Client, args: BulkArgs) -> Result<i32> {
    sbx_web::bulk::validate_ids(&args.ids).map_err(anyhow::Error::msg)?;
    let mut results = Vec::new();
    let mut failed = false;
    for id in args.ids {
        match apply(c, args.action, id.clone()).await {
            Ok(()) => {
                if !args.json {
                    println!("{id}  ok");
                }
                results.push(json!({"id":id,"ok":true}));
            }
            Err(status) => {
                failed = true;
                let error = sbx_web::error::ApiError::from(status);
                if !args.json {
                    println!("{id}  {}: {}", error.code, error.message);
                }
                results.push(json!({"id":id,"ok":false,"code":error.code,"message":error.message}));
            }
        }
    }
    if args.json {
        println!("{}", json!({"results":results}));
    }
    Ok(i32::from(failed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: BulkArgs,
    }

    #[test]
    fn requires_explicit_targets_for_each_action() {
        for action in ["start", "stop", "checkpoint"] {
            assert!(Cli::try_parse_from(["bulk", action]).is_err());
            let parsed = Cli::try_parse_from(["bulk", action, "123456abcdef", "--json"]);
            assert!(parsed.is_ok_and(|cli| cli.args.json && cli.args.ids == ["123456abcdef"]));
        }
        assert!(Cli::try_parse_from(["bulk", "remove", "123456abcdef"]).is_err());
    }
}
