# Web API

The HTTP API behind the web UI. `sbx web` serves it locally, and `sbx-api`
serves it when hosted. It is a thin layer over sbxd's gRPC API
(`crates/sbx-proto/proto/sbx/v1/*.proto`). Each gRPC method uses
the **proto3 JSON form** of a message in those files.

The JSON rules:

- Field names are lowerCamelCase: `sandbox_id` becomes `sandboxId`.
- Enums are their names as strings, such as `"STATE_RUNNING"`.
- `int64` and `uint64` are strings, such as `"memoryBytes": "2147483648"`.
- `bytes` are base64.
- Fields at their default value (`0`, `""`, `false`, empty list, first enum
  value) are **left out**. Read every field as optional.
- A `oneof` appears as whichever of its fields is set.

## Auth

**Local (`sbx web`).** The command opens `http://127.0.0.1:<port>/#t=<token>`.
The app reads the token from the URL fragment, then:

1. `POST /api/v1/session` with body `{"token":"<token>"}`. Success is `204`
   with an `HttpOnly; SameSite=Strict` session cookie.
2. It removes the fragment from the URL with `history.replaceState`.
3. A `401` from any later call means the session is gone: the app tells the
   user to run `sbx web` again.

**Hosted (`sbx-api`).** Cloudflare Access signs the user in before any request
reaches the server. The server reads the identity from the
`Cf-Access-Jwt-Assertion` header, which Access sets. The app does nothing.

**Every** `POST`, `PUT` or `DELETE` must carry the header `X-SBX-Request: 1`;
without it the server answers `403`. This is the CSRF guard. The server also
checks `Origin` on those requests and on the WebSocket upgrade.

`GET /api/v1/me` returns:

```json
{"mode": "local" | "hosted", "email": "…", "tenant": "…", "admin": false, "version": "0.5.1"}
```

`email` and `tenant` are present only in hosted mode.

Hosted, an email maps to at most one **tenant**: its own sandboxes, policies
and secrets, served by its own sbxd. Every request goes to the signed-in
person's tenant, and there is no way to name another.

- No tenant for the email: `403` `{"code":"NOT_PROVISIONED",…}` from every
  call, `/me` included. The app shows a "not provisioned, ask your admin"
  page. Exception: an **admin** without a tenant gets `/me` (with no
  `tenant`) and the admin API, and `403 NOT_PROVISIONED` from the rest.
- A suspended tenant: `403` `{"code":"SUSPENDED",…}` from every call except
  `/me`, which returns `"suspended": true`.
- Over quota (`Create`, `Start`): `429` `{"code":"QUOTA",…}`, the message
  naming the limit, such as "2 running sandboxes is this tenant's limit".
- Mutating calls are rate-limited per person: `429`
  `{"code":"RATE_LIMITED",…}`.
- Each tenant may have 8 terminals and 16 streams open at once; one more is
  `429` `{"code":"RESOURCE_EXHAUSTED",…}`.
- A tenant whose sandbox service is down (or whose socket is not served by
  the tenant's own user): `503` `{"code":"UNAVAILABLE",…}`.

## Kubernetes lab

The [standalone service](../scripts/native-p2/README.md) exposes the portal,
`/api/v1/me` and the two Kubernetes routes over HTTPS with a pinned mutual TLS
operator identity. The optional [OAuth configuration](../deploy/helm/sbx/README.md#optional-oauth-cli-access)
allows a signed-in CLI to use Kubernetes discovery, actions and terminals
with an access token over TLS. These CLI requests require a single
`Authorization: Bearer` credential, `X-SBX-Request: 1`, and no browser
Origin or client certificate. Browser requests retain the same-origin rules.
The service has no daemon socket, raw RPC, fleet administration or
sign-in token exchange. It requires the configured authority and HTTPS origin.
The dedicated probe listener only serves health and readiness. Readiness requires
an authenticated operator inventory within two seconds.

A successful start includes guest identity, workspace, authenticated gateway and
unprivileged command checks. A lost guest may generate a new `start` operation
and a recovery event. The sandbox ID and workspace survive a successful recovery.
An uncertain disk writer blocks restart. A retained workspace must be restored
before starting. UI and CLI inventories keep cluster IDs scoped by target.

The [opt-in cluster pilot](../scripts/native-p1/README.md) uses a separate JSON contract on the controller. Both routes require the session or verified hosted principal described above. Hosted users need an active mapped tenant. Local fleet host prefixes, query parameters, unknown properties and client-supplied routing or identity fields are rejected. No profile means empty discovery.

- `GET /api/v1/kubernetes` returns `{"clusters":[{"name":"workbench","role":"operator"}]}` for an example authorized local operator. Only names and roles are exposed.
- `POST /api/v1/kubernetes/{cluster}` takes a JSON object with `action` and exactly the fields below. Supply `X-SBX-Request: 1` and the same origin. Successful calls return HTTP 200. Accepting a lifecycle request returns an operation, which can still fail.

| Action | Additional fields | Response |
|---|---|---|
| `list` | None | Visible sandboxes, newest 32 operations, capacity, template, retention and policy |
| `operation` | `id` of operation | Operation with id, sandboxId, action, createdAt, state and message |
| `events` | `id` of sandbox | Up to 80 network decisions and 80 other events with at, kind and message, newest first |
| `create` | `name`, `requestId`, optional `template` | Create and start operation |
| `stop`, `start`, `save`, `resume`, `remove`, `restore` | `id` of sandbox, `requestId` | Operation |
| `exec` | `id` of running sandbox, `argv` string array | exitCode and combined output |

Only the first three actions are available to viewers. Timestamps are Unix seconds. IDs use 32 lowercase hexadecimal characters. Names match `^[a-z][a-z0-9-]{0,31}$`. For each new lifecycle action generate a fresh random 128-bit request ID. Replay the identical request after an uncertain result to recover its operation. Reusing that ID for a different action or target returns 409. Poll by operation ID while queued or running. Check for succeeded or failed. Capacity exhaustion returns 429. Commands have no replay protection and must never be retried automatically.

The standard web dashboard and the standalone portal use the same sandbox
detail components. A Kubernetes detail URL keeps the authorized cluster and
sandbox ID together, for example `/sandboxes/<id>/network?cluster=workbench`.
Logs and Activity use the sanitized journal. Only the caller receives command
output. Viewers cannot attach a terminal or change sandbox state.

### Network decisions

The sidebar opens `/network`. The same page and sandbox tab read the same
`LogResponse` on both backends. Add `cluster=workbench` to select the
authorized Kubernetes target. Standalone requires an explicit cluster on
both API endpoints and never falls back to the local daemon.

- `POST /api/v1/rpc/Policies/Log?cluster=workbench` accepts
  `{"sandbox":"<id>","limit":200}` and returns the current snapshot.
- `GET /api/v1/stream/network?cluster=workbench&sandbox=<id>&limit=200`
  returns a replacement `snapshot` every five seconds. Replace the previous
  rows to avoid double-counting. The stream reconnects after at most 30 seconds
  and rechecks access on each refresh.

Omit `sandbox` to see the authorized cluster's sandboxes. The cluster stream
accepts limits from 1 to 5000, defaulting to 200. The operator caps the encoded
page at 200 KiB. A blank host with a reason indicates a redacted destination
or history from an older gateway.

### Review sandbox network rules

Send `POST /api/v1/rpc/Policies/Get?cluster=workbench` with
`{"sandbox":"0123456789abcdef0123456789abcdef"}`. Viewers and operators
can read the policy, including hosts with no log entries. The response
contains `name`, `builtin` and `rules`. An inherited rule has
`origin: "default"` and a resource such as `api.anthropic.com:443`.
An override has `origin: "added"`, `sandboxId`, `sandboxName` and a bare
hostname. The override wins for that host. Unlisted hosts are blocked.

### Edit a host from Network

Operators use the same `POST /api/v1/rpc/Policies/AddRules` as daemon clients.
For Kubernetes append `?cluster=workbench` and send an `AddRulesRequest`
with a sandbox ID, one exact hostname and `DECISION_ALLOW` or `DECISION_DENY`.

```json
{"sandbox":"0123456789abcdef0123456789abcdef","decision":"DECISION_DENY","resources":["registry.npmjs.org"]}
```

The response is an `AddRulesResponse` containing the sandbox's override.
Repeating the same choice retains its ID. The opposite choice replaces
the override for this sandbox and host. Shared policy names, address
literals, wildcards, ports, multiple resources and nonpublic destinations
cannot be granted. Use lowercase ASCII DNS names up to 128 characters.
An allow grants HTTPS on port 443 only. The gateway checks pinned public
addresses and the TLS server name. These restrictions remain in force for
every override.

For an atomic edit, append `&replaceId=<override-id>` to the AddRules URL
and send the desired hostname and decision. A missing ID or a collision
with another override rejects the edit. Use the ID in the response for
subsequent edits. To remove one override, send
`POST /api/v1/rpc/Policies/RemoveRules?cluster=workbench` with the sandbox
ID and exactly one of `id` or `resource` (the bare hostname). The response
contains the removed rule in `removed`. Template IDs are read-only. A deny
override blocks an inherited host and removing it restores the template allow.

The normal authentication, origin and request-marker checks apply. Viewers
cannot edit. A running guest needs the editable gateway. A successful response
confirms its applied revision. Disk-backed stopped and saved guests pick up
changes at start or resume. A pending confirmation error means the broker
saved the desired rule and will retry. Verify the next connection before
relying on enforcement. Historical rows retain their original verdicts.

### Kubernetes capabilities and terminal

The current inventory includes `templates` and the selected `template` on each
sandbox. The first available template is `base`. An omitted template or legacy
`ubuntu-24.04` selects the base guest. Other choices are `claude`, `codex` and
`gemini` when installed. The template is bound at creation. An identical
request ID with a different template is a conflict. Older operators may omit
these fields. Upgrade the clients and API before the operator.

The row reports `saveMode` and the template's starting `policy`. The upgraded
inventory has three storage allocations and two compute slots. `available`
counts possible new creations. A saved sandbox can resume with free compute
even if all storage allocations are reserved. Legacy inventories omit these
capability fields and have two allocations, RAM pause and deny-all networking.
Agents start with their provider's approved HTTPS endpoints (`agent-https`).
Base starts with `deny-all`. Per-sandbox host overrides apply on top.

Close terminals and finish commands before saving. A running VM transitions
through `saving` to `saved` and resumes through `resuming` to `running`. Start
on a saved guest also resumes it. In `disk` mode a successful save means
the VM and gateway are gone and both encrypted volumes are detached. The
operator can restore onto the paired KVM node after fencing the source and
verifying both ciphertext digests. Node choice is operator-controlled. Legacy `ram` saves keep the
VM resident until resumed. A cold start upgrades the storage and network mode.

Operator-only `GET /api/v1/kubernetes/{cluster}/terminal/{id}` upgrades to a
WebSocket. Use the exact matching browser Origin with the existing authenticated
session and no query parameters. Authorization is rechecked during the session.
The standalone service requires a pinned mTLS certificate for browser sessions. An enabled OAuth CLI instead sends the bearer headers described above without a browser Origin.
Frames are JSON text with a limit of 8192 bytes. Wait for `{"ready":true}`.
Send `{"cols":100,"rows":30}` for size changes (2–500 each) and
`{"data":"aWQNCg=="}` for padded base64 PTY bytes (maximum 4096 decoded
bytes). The server returns data in the same format and ends with
`{"exit":0}` or an error. Never replay keystrokes. A disconnect tears down
the guest process group. Terminal traffic is excluded from lifecycle logs.

## Method discovery

Authenticated `GET /api/v1/methods` returns the RPC allowlist as an array.
Each entry has `service`, `method`, `mutates` and a `schema` containing input
and output message names plus request fields as JSON name, type and repeated
flag tuples. The web API explorer lists both reads and writes. Its request
editor runs only reads using the current session.

```sh
sbx api
sbx api --json
sbx api Sandboxes/List
sbx api Sandboxes/List --data '{"state":"STATE_RUNNING"}'
```

The first three commands work offline. The last dispatches a read through
the local daemon socket. Use dedicated commands for writes. The catalog
includes [bulk actions](bulk.md), an HTTP composite over individual RPCs.
Other HTTP routes are documented separately for [resource streams](analytics.md),
[blueprints](blueprints.md), [audit search](audit.md) and [webhooks](hooks.md).

## Unary calls

```
POST /api/v1/rpc/{Service}/{Method}
Content-Type: application/json
X-SBX-Request: 1

<request message as proto3 JSON>
```

The answer is `200` with the response message as proto3 JSON.

The calls the web API allows:

| Service | Methods |
|---|---|
| `Sandboxes` | `Create` `Get` `List` `Start` `Stop` `Remove` `PublishPorts` `UnpublishPorts` `ListPorts` `Stats` `Upgrade` `SetIdleStop` `CreateCheckpoint` `ListCheckpoints` `RestoreCheckpoint` `RemoveCheckpoint` |
| `System` | `Info` |
| `Policies` | `Get` `Init` `Reset` `ListPolicies` `CreatePolicy` `DeletePolicy` `UsePolicy` `AddRules` `RemoveRules` `Check` `Log` |
| `Secrets` | `Set` `SetCustom` `List` `Remove` |

Any other method gets `404`. `Exec` is reached only through the terminal
WebSocket, and the streaming methods only through the server-sent event
endpoints below.

`Sandboxes.Create` returns a stopped sandbox on first creation. If the same
workspace and template already exist, the response includes `reused: true`
and preserves the current state. The web dialog submits a server-managed
creation job for automatic startup.

Hosted mode changes some requests before they reach sbxd. In
`Sandboxes.Create`:

- A nonempty `workspace` is refused. The server picks a directory in the tenant's own
  space, and the response's `workspace` shows which.
- `mounts` and `gitClone` are refused (`400`).
- An optional `repository` query parameter, an `https://` git URL, is cloned
  inside the sandbox after it starts.

`PublishPorts` is refused when hosted.

### Create and start in the background

`POST /api/v1/creations` takes the same JSON, session, CSRF header and
optional hosted `repository` query as `Sandboxes.Create`. A `202` response
contains a job snapshot. The controller keeps working if the browser closes.
Only a new sandbox is started. For a hosted repository, `cloneQueued: true`
indicates that the hosted backend took over startup and cloning.

- `GET /api/v1/creations/{id}` returns the current snapshot.
- `GET /api/v1/creations` returns the latest snapshot under `job`, or
  `{"job":null}`. Use this after reopening the portal or losing the POST
  response. A second concurrent submission in the same scope returns
  `409`. Check the existing job before submitting again.
- For a remote host use `/api/v1/hosts/{host}/{generation}/creations` for
  both submission and polling. Each snapshot is private to its user,
  tenant and selected host generation.

Snapshots include `id`, `template`, `startedAtMs`, `stage` (`List`, `Create`,
`Start`, `Done` or `Failed`), `downloadedBytes` and `totalBytes`. When
`totalBytes` is positive, divide downloaded by total for the fraction of
uncached compressed layers transferred. Verification and disk preparation
can continue at 100%. Older daemons set `progressUnavailable` and omit live
measurements. After creation, `sandbox` includes `id`, `name`, `state` and
`reused`. A failure includes `error` and may include a created sandbox
whose startup failed.

Jobs live in the controller process. Keep it and the host daemon running.
The controller admits up to 32 active jobs and retains up to 256 snapshots
in total, expiring finished jobs after 30 minutes. If a job expires or the
controller restarts, check the sandbox list before retrying.

### Filter sandboxes

`POST /api/v1/rpc/Sandboxes/List` accepts an empty object for all sandboxes
or any combination of these optional fields.

```json
{"search":"demo","state":"STATE_RUNNING","template":"base","policy":"balanced"}
```

All filters must match. Template and policy are exact names. State uses
the protobuf enum, with `STATE_UNSPECIFIED` selecting every state.
Search ignores case and matches a substring of the name, ID, workspace,
template, policy, state or published port mapping. As with other proto3 JSON
responses, an empty result omits the repeated field. Read `sandboxes ?? []`.
The CLI and portal exports produce the array directly.

## Errors

A gRPC error comes back as the HTTP status for its code, with this body:

```json
{"code": "NOT_FOUND", "message": "no sandbox named foo"}
```

| gRPC code | HTTP status |
|---|---|
| `INVALID_ARGUMENT`, `OUT_OF_RANGE` | 400 |
| `UNAUTHENTICATED` | 401 |
| `PERMISSION_DENIED` | 403 |
| `NOT_FOUND` | 404 |
| `ALREADY_EXISTS`, `ABORTED` | 409 |
| `FAILED_PRECONDITION` | 412 |
| `RESOURCE_EXHAUSTED` (also: over quota) | 429 |
| `UNAVAILABLE` (also: sbxd unreachable) | 503 |
| `DEADLINE_EXCEEDED` | 504 |
| anything else | 500 |

## Streams (server-sent events)

Every stream is a `GET` the browser opens with `EventSource`. The session
cookie authenticates it. Every `data:` line is one JSON message. The server
sends a comment line every 15 s to keep the connection open, and closes the
stream when sbxd stops; `EventSource` reconnects by itself.

| Endpoint | Events |
|---|---|
| `GET /api/v1/stream/stats` | `snapshot`, once a second: `{"sandboxes": [Sandbox…], "stats": SandboxStatsResponse}` |
| `GET /api/v1/stream/activity?sandbox=&limit=2000` | `event`: one `ProcessEvent` each. Held events are replayed oldest first, then live ones follow |
| `GET /api/v1/stream/network?sandbox=&limit=200` | `snapshot` with a `LogResponse`, then individual `entry` events on a daemon or replacement snapshots with `cluster` |
| `GET /api/v1/stream/logs/{sandbox}?tail=2000` | `entry`: one `SandboxLogEntry` each, oldest first, then live |

When a stream fails, the server sends an `error` event whose data is
`{"code","message"}`, then closes the stream.

## Terminal (WebSocket)

```
GET /api/v1/terminal/{sandbox}?mode=attach|shell&cols=120&rows=32   (Upgrade: websocket)
```

- `attach` runs the sandbox's agent, the same as `sbx attach`.
- `shell` opens a login shell, the same as `sbx shell`.
- Either one starts a stopped sandbox first.
- `cols` and `rows` set the size the terminal starts at.

From the browser:

- A **binary** frame is bytes for the process's stdin.
- A **text** frame is a JSON control message:
  - `{"type":"resize","cols":N,"rows":N}`
  - `{"type":"signal","signal":N}`
  - `{"type":"eof"}`

From the server:

- A **binary** frame is output: the terminal's bytes, stdout and stderr
  together.
- A **text** frame is one of:
  - `{"type":"started","pid":N}`
  - `{"type":"exit","code":N,"signal":N}`, after which the server closes the
    socket;
  - `{"type":"error","message":"…"}`.

Closing the socket hangs up the process, which receives `SIGHUP`, the same as
closing a terminal window.

## Admin (hosted)

For people listed as admins in sbx-api's configuration (`/me` has
`"admin": true`); `403` for anybody else. The same headers and CSRF rules
apply. Tenants are created and removed with the `sbx-api tenant` command on
the host (it makes the tenant's Linux user and service), not here.

`GET /api/v1/admin/tenants`:

```json
{"tenants": [{
  "id": "t3", "email": "pat@example.com", "state": "active" | "suspended",
  "createdUnix": "1765900000",
  "quota": {"maxSandboxes": 5, "maxRunning": 2, "maxCpus": 8, "maxMemoryMib": "16384"},
  "now": {"sandboxes": 3, "running": 1, "cpus": 2, "memoryMib": "2048", "seenUnix": "1765990000"},
  "usage30d": {"runningSeconds": "86400", "cpuSeconds": "172800", "mibSeconds": "176947200"}
}]}
```

- `quota`: a limit of `0` means none.
- `now`: what the meter saw last (every 15 s); absent until it has run.
- `usage30d`: the last 30 days' metered use, summed over the tenant's
  sandboxes. A running sandbox accrues its allocated vCPUs and memory every
  second it runs.
- 64-bit numbers are strings, as in proto3 JSON.

`PUT /api/v1/admin/tenants/{id}/quota` with the whole `quota` object
(unknown fields refused) → `200` and the tenant as above.

`POST /api/v1/admin/tenants/{id}/suspend` → `200` and the tenant. Its calls
are refused from then on, and its running sandboxes are stopped (saved).
`POST /api/v1/admin/tenants/{id}/resume` → `200` and the tenant.

`GET /api/v1/admin/usage?days=N` (1-366, default 30):

```json
{"from": "1763400000", "to": "1765990000", "usage": [
  {"tenant": "t3", "email": "pat@example.com", "runningSeconds": "…", "cpuSeconds": "…", "mibSeconds": "…"}
]}
```

## Health

| Endpoint | Answers |
|---|---|
| `GET /healthz` | `200` while the HTTP server is up |
| `GET /readyz` | `200` when sbxd (when hosted, the tenant router) answers; otherwise `503` |

Neither needs authentication. Neither returns anything about sandboxes.

## Remote daemons from a local controller

Only a loopback `sbx web` controller exposes the fleet API. Use the same
`--home` for the CLI and portal. Keep the authenticated session private.
It can initiate SSH logins with your credentials and manage remote sandboxes
with the remote user's authority. All writes require `X-SBX-Request: 1`.

### Add a host over SSH

Choose **Hosts → Add host** or run `sbx host connect`. Give the host a local
name, then enter its DNS name or IP address, SSH port and login. Use a
noninteractive SSH login with your agent or a key on the controller.
`--identity` takes a basename in `~/.ssh` with a matching `.pub` file.
Private keys stay on the controller. Direct connections use a dedicated SSH
configuration with strict key checking and no agent forwarding.

For a saved SSH alias, enter it in **SSH address** and select **Fill from
SSH config**, or use `sbx host connect build-west --ssh-alias build`. This
copies a literal `HostName`, `Port` and `User` from one exact `Host` block
in the controller's `~/.ssh/config`. Review the values and choose your key
separately. The importer does not evaluate commands, includes, wildcard
defaults or key paths. For jump hosts or proxies use an approved profile.

Verify the fingerprint independently. For example, on a trusted console of
the destination, run the following for an Ed25519 host key. Use the key type
shown by the wizard.

```sh
ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_ed25519_key.pub
```

The controller checks the key before logging in and probes the daemon before
saving the registration. A running daemon is reused. Starting or installing
one requires confirmation. For scripts, supply the verified fingerprint
in `HOST_FINGERPRINT` and omit `--install` to require a running daemon.

```sh
sbx host connect build-west --address build.example.org --port 22 --user dev \
  --fingerprint "$HOST_FINGERPRINT" --install --json
sbx host sandboxes --json
sbx --host build-west ls
```

* **Linux** requires x86_64 or ARM64, kernel 6.8+, read/write access to
  `/dev/kvm` and a non-root systemd user session for automatic setup. The
  installer uses `~/.local` and enables `sbxd.service`. If it stops on logout,
  check user lingering with the administrator. See [Linux setup](linux.md)
  for AppArmor and host prerequisites.
* **macOS** requires Apple Silicon with macOS 14+ and the SSH user signed
  in to the desktop. The installer checks code signatures and virtualization
  entitlement, installs under `~/Library/Application Support/io.shebash.sbxd`
  and registers a user LaunchAgent.

Setup runs without sudo. The controller uses OpenSSH tools and downloads the
matching version from the project's GitHub release over HTTPS. It checks the
release SHA-256 manifest locally and verifies the transfer on the remote host.
The manifest and archive share the same source of trust. For offline setup,
set `SBX_FLEET_BUNDLE_DIR` on the controller to a trusted directory containing
`sbx-<version>-linux-<arch>.tar.gz` and `SHA256SUMS-linux-<arch>` (use
`x86_64` or `aarch64`), or `sbx-<version>-darwin-arm64.tar.gz` and `SHA256SUMS`.

**Fleet** and `sbx host sandboxes` show the local daemon first. An offline
host gets its own error while reachable hosts remain visible. Links include
the host registration generation so an old link cannot select a replacement
host. To retire a connection, use **Forget host** or `sbx host remove build-west`.
This removes the direct host's pin and leaves its daemon and VMs in place.

| Method | Path under `/api/v1` | Request and result |
| --- | --- | --- |
| GET | `/hosts/identities` | Returns `identities`, the eligible controller key basenames |
| POST | `/hosts/lookup` | Send `alias` to read a simple saved `address`, `port` and optional `user` without contacting the destination |
| POST | `/hosts/scan` | Send `address` and numeric `port` for `algorithm` and `fingerprint`. No login occurs. |
| POST | `/hosts/inspect` | Send `name`, `address`, `port`, `user`, verified `fingerprint` and optional `identity`. Returns `os`, `arch`, `kernel`, `virtualization`, `daemon`, `canInstall` and any `issue`. |
| POST | `/hosts/connect` | Same fields plus `install` (defaults to false). Returns `host`, `version` and `driver` after verification. |
| GET | `/fleet/sandboxes` | Returns `hosts` with each host's `name`, `generation`, `error` and `sandboxes` summaries. Local generation is null. |

### Existing SSH profiles

For a custom SSH configuration or socket, approve a trusted alias on the
controller. Verify its fingerprint independently and pin it in known_hosts.
Use a noninteractive login with strict host key checking.

On the controller, substitute your SSH alias and the remote user's absolute
Unix socket path. Use the same `--home` for the CLI and the web process.

```sh
sbx host approve dev my-ssh-alias --socket /home/user/.local/share/sbx/sbxd.sock
sbx host add lab dev
sbx host probe lab --json
sbx host list --json
sbx --host lab ls
sbx --host lab run base /home/user/project --name demo -- uname -a
sbx --host lab stop demo
sbx --host lab start demo
sbx --host lab exec demo -- pwd
```

For a macOS host, quote the absolute socket path to preserve the space
in the default data directory. Use the remote account’s home directory.

```sh
sbx host approve studio mac-alias --socket "/Users/dev/Library/Application Support/sbx/sbxd.sock"
```

Use `--config /absolute/path` on approval for a dedicated SSH configuration.
SSH configuration can execute local commands. Approval records the effective SSH host name, user, port and host-key alias.
A reconnect fails if any of these settings changed. Host keys are verified
through OpenSSH known_hosts. Keep that trust store and SSH configuration
under your control. Remove aliases and revoke the profile before retargeting,
then verify the new host and approve it again. Profiles created before endpoint
verification also require reapproval.
Remote workspaces and published ports are on the selected machine. The CLI
requires an absolute remote workspace and disallows local Git clone integration.
Use `sbx --host lab api Sandboxes/List --data '{}'` for a read-only query.
For scripts, take the registration generation from `sbx host list --json`
and pass `--host lab --host-generation "$generation"` before the command.
The CLI refuses a stale registration before opening SSH. Portal command
snippets include this check. Omit `--host` for the local daemon. No host selection persists between commands.

In **Hosts**, register an approved profile, probe it, then open it. Each tab
keeps its own target. Blueprints live on the controller. Remote secret changes
are disabled. All endpoints below require the controller session and the usual
request protection for writes.

| Method | Path under `/api/v1` | Result |
| --- | --- | --- |
| GET | `/hosts` | Registered hosts and approved profile names |
| POST | `/hosts` | Send `{"name":"lab","profile":"dev"}` to receive name, profile and generation |
| POST | `/hosts/{name}/{generation}/probe` | Send `{}` to query the daemon version and driver |
| DELETE | `/hosts/{name}/{generation}` | Unregister the alias without deleting any VM |
| POST | `/hosts/{name}/{generation}/rpc/Sandboxes/List` | Send `{}` for remote inventory |

Use the same host prefix for other RPC, stream and terminal routes. Always
use the generation returned by registration. A reused name has a new generation.
Old URLs fail closed. The controller shares up to 16 SSH tunnels, evicting
unused connections at capacity. If all are active, close a remote tab and retry.
For connection failures run `sbx host probe lab` and check the host key, login,
Unix socket permissions and daemon status on the remote host.

Run `sbx host remove lab` followed by `sbx host revoke dev` to withdraw access.
Remove every alias referencing the profile first. Web processes recheck
registrations on every request and close withdrawn tunnels on a three-second
poll. Already issued CLI commands run independently. Unregistering a host
does not stop its running sandboxes.

The SSH client checks for a stalled connection using a ten-second keepalive
interval and three unanswered probes. A subsequent request can open a new
connection. After an interrupted write, inspect the sandbox before retrying.
The controller does not automatically replay writes.

See the [real-host fleet smoke test](fleet-smoke.md) for lifecycle validation.
To exercise SSH loss and revocation separately, set `SBX_TEST_HOME` to the
controller home and `SBX_TEST_HOST` to an existing registered name, then run
`cargo test -p sbx --lib live_ssh_reconnect_and_revoke -- --ignored`.
The test copies the approval to a temporary registry and disconnects only
its own SSH process.
