//! Sample a sandbox directly through the existing daemon client.
use crate::{Client, status_error};
use anyhow::Result;
use sbx_web::history::History;

#[derive(Debug, clap::Args)]
pub struct HistoryArgs {
    /// Sandbox name or id.
    sandbox: String,
    /// Number of readings, including the initial baseline.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u32).range(1..=120))]
    samples: u32,
    /// Seconds between readings.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=3600))]
    interval: u64,
    /// Emit the complete window as JSON when finished.
    #[arg(long)]
    json: bool,
}

pub async fn run(c: &mut Client, args: HistoryArgs) -> Result<i32> {
    let mut history = History::open(c, args.sandbox).await.map_err(status_error)?;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(args.interval));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if !args.json {
        println!("UNIX_MS        CPU%    USED_MiB    EVENTS    UP_BYTES    DOWN_BYTES");
    }
    for _ in 0..args.samples {
        tick.tick().await;
        history.poll(c).await.map_err(status_error)?;
        if !args.json
            && let Some(s) = history.samples.back()
        {
            let traffic = s.network.as_ref().map_or_else(
                || "       -           -             -".into(),
                |n| format!("{:8} {:11} {:13}", n.events, n.bytes_up, n.bytes_down),
            );
            println!(
                "{} {:>5} {:>11}  {}",
                s.timestamp_ms,
                s.cpu_percent
                    .map_or_else(|| "-".into(), |v| format!("{v:.1}")),
                s.memory_used_bytes
                    .map_or_else(|| "-".into(), |v| format!("{:.1}", v as f64 / 1048576.0)),
                traffic
            );
        }
    }
    if args.json {
        println!("{}", serde_json::to_string(&history)?);
    }
    Ok(0)
}
