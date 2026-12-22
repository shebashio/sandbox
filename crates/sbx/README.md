# One SBX CLI for local and Kubernetes sandboxes

Until your first successful `sbx login`, the CLI keeps its existing defaults.
`sbx ls` uses the local daemon, `sbx --host lab ls` uses the registered SSH
host, and `sbx --cluster workbench ls` uses the operator's local Kubernetes
profile. The dashboard, scripts and automation need no flag changes on
unconfigured accounts. This path does not query the credential store.

Use the same installed `sbx` for both targets. With a local cluster profile,
these commands work without signing in to a hosted service.

```sh
sbx ls
sbx ls --all
sbx --cluster workbench ls
sbx --cluster workbench run base --name demo --json
sbx --cluster workbench exec demo -- id -u
sbx --cluster workbench stop demo
sbx --cluster workbench rm demo
```

On Kubernetes, `rm` requires a stopped sandbox and retains its encrypted
workspace. Use `sbx kube --cluster workbench restore ID --wait` to restore it.
The local daemon's `rm` removes the local sandbox and its disks.

## Configure a local profile

Install a [trusted profile manifest](../../scripts/native-p1/README.md#connect)
as `~/.config/sbx-kubernetes/profiles.json` with mode 0600. The CLI and
`sbx web` reread this file for local cluster requests. Only the named
manifest is read. Other files and subdirectories are never scanned.
The home comes from the OS account. A custom `--home` or `SBX_HOME` disables
this automatic lookup. An explicit absolute `SBX_KUBE_PROFILES` takes priority
and fails closed if invalid. Hosted services still require their own explicit
configuration. Use `sbx kube clusters` to check which clusters are available.

## Select a cluster

Use the HTTPS origin, cluster name, exact issuer identifier, public client ID and
API audience supplied by your administrator. The origin is a trust decision.
Only enter an SBX service you trust to receive your access token.

```sh
sbx login --origin https://sbx.example.org --cluster workbench \
  --issuer https://identity.example.org/tenant \
  --client-id sbx-cli --audience https://sbx.example.org/api
sbx kube clusters
sbx ls --json
sbx run base --name demo --json
sbx inspect demo
sbx policy ls demo
sbx policy allow network --sandbox demo registry.npmjs.org
sbx policy ls demo --json
sbx policy rm network --sandbox demo --resource registry.npmjs.org
sbx exec demo -- id
sbx shell demo
sbx save demo
sbx resume demo
sbx stop demo
sbx logout
```

Open the displayed HTTPS verification URL and enter the user code. Approve only
a request you started. The CLI uses the [OAuth device grant](https://www.rfc-editor.org/rfc/rfc8628)
with scope `sbx:manage`. It checks [issuer metadata](https://www.rfc-editor.org/rfc/rfc8414)
and tries OpenID discovery on HTTP 404. Metadata must match the exact issuer
and advertise HTTPS device authorization and token endpoints. The provider must
accept the audience parameter and return a Bearer access token with `expires_in`
of 1–300 seconds. SBX verifies the RS256 access JWT (`at+jwt`), issuer, audience,
client ID, operator subject, scope and lifetime.

Login checks the cluster against `GET /api/v1/kubernetes` before replacing the
active login. Lifecycle commands send JSON to `POST /api/v1/kubernetes/{cluster}`.
Sandbox policy commands use the shared [Policies endpoints](../../docs/web-api.md#review-sandbox-network-rules)
with an explicit cluster query. Use `--replace-id` on `policy allow network`
or `policy deny network` to edit a specific override in one operation.
Inherited hosts can be blocked for one sandbox. Remove the override to
restore the template. Only public HTTPS on port 443 can be allowed.
Shell and interactive run use an authenticated WebSocket upgrade at
`GET /api/v1/kubernetes/{cluster}/terminal/{id}`. Authenticated requests send
`Authorization: Bearer …` and `X-SBX-Request: 1` without an Origin header.
The client verifies TLS with system trust, ignores proxy settings and refuses
redirects. A failed upgrade closes the terminal. Use `--json` with run to
create without attaching. Use `sbx kube --help` for operation lookup, events,
removal and retained workspace restoration.

## What changes after login

After the service confirms access and the credential store accepts the login,
SBX atomically writes a private, credential-free `~/.sbx-cluster-mode` file
(mode `0600`). The home directory comes from the OS account record. Changing
`HOME`, `SBX_HOME`, `--home` or the working directory cannot redirect the file.
SBX refuses symlinks along the path, hard-linked markers, invalid contents
and unsafe permissions. A failed first authorization or credential save
leaves local mode in effect.

One login per OS user holds the origin, cluster, expiry and access token in
macOS Keychain or Linux Secret Service via an existing `/usr/bin/secret-tool`.
There is no file fallback. Unlock the keyring if storage fails. No refresh
token is saved. Sign in again on expiry or rejection. A terminal ends on
expiry. Missing or invalid profile data, a lost token or a locked store cause
an error. SBX never retries a cluster command against a daemon or SSH host.

The saved cluster is the default. An explicit `--cluster` must match it.
Sign in again to switch targets. Even `sbx ls --all` stays on that cluster
and displays qualified IDs.

`sbx logout` marks the account as signed out before deleting the saved
credential. The marker remains in cluster mode. Run `sbx login` to sign in
again or use `--local` for one command. If deletion fails, unlock the store
and retry logout. Signing out does not revoke an issued token or change any
sandbox. Logout before the first login leaves the local default unchanged.

## Explicit local access

After login, use `--local` for daemon commands, the local dashboard, registered
SSH hosts and operator-managed Kubernetes profiles. This override bypasses
both marker and keyring checks without changing the saved default.

```sh
sbx --local ls
sbx --local --host lab ls
sbx --local kube clusters
sbx --local --cluster workbench ls
sbx --local ls --all
```

## Verification

Run `cargo test --locked -p sbx` from the workspace. OAuth tests use ephemeral
loopback TLS listeners and an in-memory test certificate. They do not access
the system keyring or a live identity provider or cluster.
