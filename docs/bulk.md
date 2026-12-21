# Bulk sandbox actions

Select 1–25 distinct full sandbox IDs (12 lowercase hex characters). In the
fleet grid or list, check individual rows, choose an action and review the
names and IDs before confirming. Filtering out a row deselects it. Failed
targets remain selected if still visible.

```sh
sbx bulk start 123456abcdef abcdef123456
sbx bulk stop 123456abcdef abcdef123456 --json
sbx bulk checkpoint 123456abcdef
```

The CLI uses the local daemon and exits 1 if any item fails. Stop requests
clean shutdown. Checkpoint creates an unlabeled checkpoint on a stopped
sandbox. Neither action automatically forces a stop.

Send an authenticated POST to `/api/v1/rpc/Sandboxes/Bulk` with the usual
RPC CSRF header and JSON body. Actions are `start`, `stop` and `checkpoint`.

```json
{"action":"start","ids":["123456abcdef","abcdef123456"]}
```

Malformed selections return HTTP 400 before any changes. Valid batches
return HTTP 200 with ordered results in the same format as CLI JSON.

```json
{"results":[{"id":"123456abcdef","ok":true},{"id":"abcdef123456","ok":false,"code":"NOT_FOUND","message":"sandbox ID not found"}]}
```

Each web mutation uses the ordinary RPC checks, hosted quotas where applicable,
and individual audit reporting. Items run sequentially and failures do not
roll back successes. After a disconnect, check actual state and checkpoint
lists before retrying.
