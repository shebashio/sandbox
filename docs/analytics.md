# Resource history

Open Resources and select a sandbox, or run `sbx history NAME --samples 30 --interval 2`.
The CLI accepts a name or ID, 1–120 readings (default 5) and 1–3600 seconds
between readings (default 1). Add `--json` for one final window instead of live rows.

Authenticated `GET /api/v1/stream/history?sandbox=NAME_OR_ID` emits an SSE
`snapshot` immediately and once per second. Each event has the same JSON shape
as the CLI, with `sandboxId` and up to 120 `samples` ordered oldest first.
Replace the previous window on each event. An RPC failure emits `error` and
ends the stream. Each connection or CLI invocation starts fresh. Switching
sandboxes, leaving the page or reconnecting discards the browser window.

- `timestampMs` is Unix time in milliseconds. `cpuPercent` uses changes in
  busy and total guest ticks. Missing, reset or insufficient readings give null.
- `memoryUsedBytes` is total minus available. It and `memoryTotalBytes` are
  null when guest memory statistics are unavailable.
- `network` starts null. Subsequent `events`, `bytesUp` and `bytesDown` are
  interval deltas from the policy log, including allowed and blocked events
  and DNS. Bytes appear when logged. The sampler reads up to 500 rows per
  verdict for this sandbox. Eviction, delayed entries or clock skew can
  undercount activity. Use these trends only for monitoring.
