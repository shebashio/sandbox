# Operations

When something goes wrong, start here.

| Symptom | Look at |
|---|---|
| `guest did not become ready` | `$SBX_HOME/sandboxes/<id>/console.log` (kernel + sbx-init output) |
| `cannot mount state disk` (sandbox powers off at boot) | sandbox `console.log`; the state disk is `sandboxes/<id>/state.img` |
| `builder VM failed to make the disk` | `$SBX_HOME/templates/builds/<key>.console.log` (kept on failure) |
| `no trust rule covers …` | add a rule to `$SBX_HOME/trust.json` and restart sbxd |
| `refusing …: signature verification failed` | the message lists who did sign; check the image and your rule's `identity`/`issuer` |
| `cannot pull …` | network or registry; private registries are not supported yet (anonymous pulls only) |
| Agent gets 401 from its API in a sandbox | `sbx secret ls` (scope), `sbx policy log` (`secrets` column), sbxd log `gateway.secret` events |
| TLS errors to an AI API in the sandbox | the tool must trust `/etc/sbx/ca.pem` (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` are set); sbxd log `gateway.intercept` |
| `docker: Cannot connect to the Docker daemon` | engine still starting (a few seconds after boot) or crashing: `/var/log/dockerd.log` in the sandbox (as root) |
| `sbx run claude` stops at `installing … failed` | `sbx policy log` (registry.npmjs.org must be allowed); the npm output is printed above the error |
| Claude Code: "Unable to connect to Anthropic services … ENOTFOUND" | `sbx policy log`: a sign-in host is blocked (policy made before these were in `balanced`); allow it, see [Agents](guide.md#agents) |
| `invalid VM configuration … entitlement` | `sbxd` not signed: `make sbxd` |
| `sbx daemon status` says loaded but not running | `~/Library/Logs/sbx/sbxd.log`; launchd restarts a crashed sbxd every 10 s at most |
| `sbxd is already running` | another daemon owns the socket; stop it or use `--home` |
| Sandbox stuck after a crash | `sbx stop --force <name>`, then `sbx start` |
| `sbxd: audit log … run sbx audit verify` at start | the last audit line fails its hash: `sbx audit verify` shows where; keep the file as evidence and move it aside (`audit/audit.jsonl`) to start a new chain |
| `sbx audit verify` reports a break | the log was changed at that line (or a file in the middle removed); compare with your OTLP collector's copy |
| `start` booted instead of resuming | sbxd log `sandbox.resume_skipped`: "permission denied" means the screen was locked (the saved state's key is in the Secure Enclave); "VM changed" means sbxd, the kernel or the sandbox's resources changed |

State lives in `$SBX_HOME` (default `~/Library/Application Support/sbx`):
`sandboxes.json` (records, `0600`), `sandboxes/<id>/` (root disk clone,
console log, state disk `state.img`, `machine-id`, while stopped the saved
VM `vm.state` + `vm.state.spec`, and `checkpoints/<id>/`), `images/blobs/sha256/` (pulled layers),
`templates/<key>.img` and `templates/state-<format>.img` (template disks and
the empty state disk; safe to delete, rebuilt on next use), `guest/` (kernel,
builder disk, sbx-init), `audit/` (the audit log; never deleted by sbxd).
