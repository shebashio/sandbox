# Web API

The HTTP API behind the web UI. `sbx web` serves it locally, and `sbx-api`
serves it when hosted. It is a thin layer over sbxd's gRPC API
(`crates/sbx-proto/proto/sbx/v1/*.proto`). Every request and response body is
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
{"mode": "local" | "hosted", "email": "…", "tenant": "…", "admin": false, "version": "0.3.0"}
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

Hosted mode changes some requests before they reach sbxd. In
`Sandboxes.Create`:

- `workspace` is ignored. The server picks a directory in the tenant's own
  space, and the response's `workspace` shows which.
- `mounts` and `gitClone` are refused (`400`).
- An optional `repository` query parameter, an `https://` git URL, is cloned
  inside the sandbox after it starts.

`PublishPorts` is refused when hosted.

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
| `GET /api/v1/stream/network?sandbox=&limit=200` | `snapshot`: one `LogResponse` first, then `entry`: one live `LogEntry` each |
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

Only a loopback `sbx web` controller exposes the fleet API. The hosted service
and non-loopback listeners do not mount it. Each profile grants the controller
the remote user's sbxd authority. Only approve trusted machines, SSH aliases,
configuration files and sockets. Verify the host fingerprint independently
and pin it in known_hosts first. The SSH client requires a noninteractive login
and strict host key checking. It never forwards the authentication agent.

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
