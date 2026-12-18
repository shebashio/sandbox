# Hosting SHE BASH Sandbox

Run the sandbox service for other people: one Linux host with KVM serves the
browser UI to everyone your Cloudflare Access policy lets in, and each person
gets sandboxes, secrets and policies of their own. The design is in
[design §11](design.md#11-hosted-v2); what keeps tenants apart is in
[security.md](security.md).

```
browser ──HTTPS──▶ Cloudflare Access ──▶ cloudflared (on the host)
                                              │ http://127.0.0.1:8080
                                              ▼
                                   sbx-api.service (user sbx-api)
                                   │ verifies the Access JWT → email → tenant
                                   │ quotas, rate limits, metering, audit
                                   ▼
            /run/sbx/tenants/<n>/sbxd.sock ── sbxd@<n>.service (user sbxt-<n>)
                                              └─ microVMs (KVM)
```

- **sbx-api** listens on loopback only. cloudflared is the only way in, and
  Cloudflare Access is where people sign in; sbx-api checks the token Access
  signs on every request.
- **One sbxd per tenant**, each running as its own Linux user with its own
  home (`/var/lib/sbx/tenants/<n>`). A tenant's sandboxes, secrets, policies
  and files belong to that user, so the kernel keeps tenants apart, not
  sbx-api alone.
- Tenants are made by an admin with `sbx-api tenant add`. Someone Access lets
  in who has no tenant sees "not provisioned".

## Host

- **Linux with KVM** and kernel 6.8 or later, on x86_64 or aarch64: the same
  hosts as the CLI ([linux.md](linux.md#supported-hosts)). Bare metal, or a
  cloud VM with nested virtualization.
- **systemd 249 or later** (Ubuntu 22.04, Debian 12, RHEL 9 and later).
- **Memory and disk** for every tenant's running sandboxes: each takes the
  memory and vCPUs its quota allows, and a few GB of disk per sandbox.
- **cloudflared**, installed from Cloudflare's packages.

## Install

Download both packages for your architecture from the
[releases page](https://github.com/shebashio/sandbox/releases), at the same
version, and check them against `SHA256SUMS-linux-<arch>` and
`gh attestation verify <file> --repo shebashio/sandbox`.

```bash
sudo apt install ./shebash-sbx_*.deb ./shebash-sbx-server_*.deb   # Ubuntu, Debian
sudo dnf install ./shebash-sbx-*.rpm ./shebash-sbx-server-*.rpm     # Fedora, RHEL
```

`shebash-sbx` brings `sbxd`, the guest and the VMM; `shebash-sbx-server`
adds:

| Path | What |
|---|---|
| `/usr/bin/sbx-api` | the control plane, and the admin commands |
| `/usr/lib/systemd/system/sbx-api.service` | the control plane, as user `sbx-api` |
| `/usr/lib/systemd/system/sbxd@.service` | tenant `<n>`'s sbxd, as user `sbxt-<n>` |
| `/etc/sbx/sbx-api.env` | sbx-api's settings (kept across upgrades) |
| `/etc/sbx/sbxd-tenant.env` | settings for every tenant's sbxd |
| `/var/lib/sbx-api/` | the tenant store (`sbx-api.db`) and audit logs, `0700 sbx-api` |
| `/var/lib/sbx/tenants/<n>/` | tenant `<n>`'s home: sandboxes, secrets, workspaces |

Installing makes the `sbx-api` user and these directories. It starts nothing.

## Cloudflare: a proposal for a person to make

Nothing in this repository, and no agent, creates Access applications, DNS
records or tunnels (standard `ops-ingress` §7). A person makes the following
in the Cloudflare dashboard and records it in the fleet repository's
`docs/cloudflare.md`.

1. **The tunnel.** Install cloudflared on the host and create a tunnel for
   it, with one public hostname, for example `sbx.shebash.dev`, routed to
   `http://127.0.0.1:8080`. Route nothing else: not the metrics port
   (`9464`), not SSH.

   This is a tunnel of its own, from a host outside the cluster. The
   cluster's single path in `ops-ingress` §1 does not describe it, so treat it
   as a boundary change: record it, and ask security@shebash.io whether it
   needs a waiver before you make it. Never route this host through anything
   that skips Access.

2. **The Access application.** A host on `*.shebash.dev` is already behind
   the wildcard Access application, so people must sign in with an org
   identity without any work. Even so, make an Access application **for this
   hostname alone** (self-hosted, the same org-identity policy). sbx-api
   checks the token's audience (AUD), and the wildcard's AUD is shared by
   every other `*.shebash.dev` app. With an application of its own, a token
   issued for another app cannot be replayed here. Narrowing the policy
   further (a group, not the whole org) is fine; widening it is not.

   Its record in `docs/cloudflare.md`, Case A (still org identity):

   ```markdown
   ### sbx.shebash.dev — Access application (more specific than wildcard)
   - Change: added Access application allowing <the org identity rule, or a narrower group>.
   - Reason: SHE BASH Sandbox hosted service; sbx-api verifies the JWT audience, which must be this app's own.
   - Case: A
   ```

3. Copy the application's **Application Audience (AUD) tag** and your team
   name (`<team>.cloudflareaccess.com`): they go into `/etc/sbx/sbx-api.env`.
   Neither is a secret.

## Start the control plane

Fill in `/etc/sbx/sbx-api.env`:

```bash
SBX_API_PUBLIC_HOST=sbx.shebash.dev
SBX_API_ACCESS_TEAM=shebash
SBX_API_ACCESS_AUD=<the AUD tag>
SBX_API_ADMINS=you@shebash.io
```

Then:

```bash
sudo systemctl enable --now sbx-api
curl -s http://127.0.0.1:8080/healthz      # ok
curl -s http://127.0.0.1:8080/readyz       # 200 when the tenant store answers
journalctl -u sbx-api -n 20                # access.keys: the Access keys were fetched
```

sbx-api fetches the team's signing keys as it starts. If it cannot (a wrong
team name, no network), it says so at once in the journal
(`access.keys_failed`) and keeps trying; nobody can sign in until it
succeeds. Admins see an Admin page in the UI.

## Tenants

As root (the command drops to the `sbx-api` user for everything except
making users and services):

```bash
sudo sbx-api tenant add pat@shebash.io                  # t1: user sbxt-1, sbxd@1 started
sudo sbx-api tenant add sam@shebash.io --max-running 4  # quota flags, see below
sudo sbx-api tenant ls
sudo sbx-api tenant quota t1 --max-sandboxes 10 --max-memory-mib 32768
sudo sbx-api tenant suspend t1     # calls refused, sbxd stopped (sandboxes saved)
sudo sbx-api tenant resume t1
sudo sbx-api tenant rm t1          # asks first; user deleted, home kept as <n>.removed-<time>
```

| Quota | Default | Counts |
|---|---|---|
| `--max-sandboxes` | 5 | sandboxes, running or not |
| `--max-running` | 2 | sandboxes running at once |
| `--max-cpus` | 8 | vCPUs of the running sandboxes together |
| `--max-memory-mib` | 16384 | memory of the running sandboxes together |

`0` is no limit. Admins can change quotas and suspend tenants in the Admin
page too. A removed tenant's home stays, owned by root, until you delete it:
`sudo rm -rf /var/lib/sbx/tenants/<n>.removed-<time>`.

### What quotas do not cover

sbx-api limits what a tenant may run, not what the host has. Two limits are
the host's to set:

- **Disk.** Put `/var/lib/sbx/tenants` on its own filesystem, so tenants
  cannot fill the root filesystem, and limit each tenant with filesystem
  quotas: on XFS, a project quota per tenant directory
  (`xfs_quota -x -c 'project -s -p /var/lib/sbx/tenants/<n> <n>'`, then
  `limit -p bhard=200g <n>`); on ext4, user quotas on `sbxt-<n>`.
- **CPU and memory across the host.** Every tenant's sbxd and VMs run in its
  own `sbxd@<n>.service` cgroup, so systemd can cap a tenant beyond its
  quota:

  ```bash
  sudo systemctl edit sbxd@3     # [Service] MemoryMax=40G  CPUQuota=800%
  ```

## Operations

| Look at | How |
|---|---|
| The control plane | `systemctl status sbx-api`, `journalctl -u sbx-api` (JSON lines) |
| One tenant | `systemctl status sbxd@3`, `journalctl -u sbxd@3` |
| Every tenant | `systemctl list-units 'sbxd@*'` |
| Metrics | `curl -s http://127.0.0.1:9464/metrics` (loopback only) |
| Usage | `sudo sbx-api usage export --days 30 > usage.csv` |
| The audit logs | `sudo sbx-api audit verify` |

Metrics, for Prometheus on the host:

| Metric | What |
|---|---|
| `sbx_api_http_responses_total{code}` | responses by class (`2xx`, `4xx`, `5xx`) |
| `sbx_api_terminals_open` | terminal sessions open now |
| `sbx_api_tenant_sandboxes{tenant}`, `sbx_api_tenant_running_sandboxes{tenant}`, `sbx_api_tenant_running_cpus{tenant}` | per tenant, as last metered |
| `sbx_api_meter_errors_total` | tenants the meter could not reach |

Worth alerting on: `5xx` responses rising, `sbx_api_meter_errors_total`
rising (a tenant's sbxd is down), `/readyz` failing, and `access.keys_failed`
in the journal (Cloudflare's keys could not be fetched; after 24 hours
without them every sign-in is refused).

### When something is wrong

| Symptom | Likely cause | Do |
|---|---|---|
| Everyone gets "your sign-in is not valid" | wrong `SBX_API_ACCESS_AUD` or team, or the keys could not be fetched for 24 hours | `journalctl -u sbx-api \| grep access.` shows the reason (`wrong audience`, `wrong issuer`, `access.keys_failed`) |
| One person gets "not provisioned" | no tenant for their email | `sudo sbx-api tenant ls`; `tenant add` |
| A tenant gets "your sandbox service is not running" | their sbxd is down, or its socket is not served by their user | `systemctl status sbxd@<n>`, `journalctl -u sbxd@<n>`, then `systemctl restart sbxd@<n>` |
| `sbxd@<n>` fails at start | `/dev/kvm`, kernel or AppArmor, as for the CLI | `sudo -u sbxt-<n> env SBX_HOME=/var/lib/sbx/tenants/<n> SBX_SOCKET=/run/sbx/tenants/<n>/sbxd.sock sbx doctor`; [linux.md](linux.md#troubleshooting) |
| `429 QUOTA` | the tenant is at its quota | raise it, or ask them to stop or remove sandboxes |
| Requests refused with 403 before sign-in | `SBX_API_PUBLIC_HOST` differs from the hostname people open | fix it and restart sbx-api |

## Backups

What to keep:

- **The tenant store**, `/var/lib/sbx-api/sbx-api.db`: who has which tenant,
  their quotas, and metered usage. Small. Copy it with SQLite's online
  backup, which is safe while sbx-api runs:

  ```bash
  sudo install -d -m 700 -o sbx-api -g sbx-api /var/backups/sbx-api
  sudo -u sbx-api sqlite3 /var/lib/sbx-api/sbx-api.db \
    ".backup /var/backups/sbx-api/sbx-api-$(date +%F).db"
  ```

  (`sqlite3` is in the `sqlite3` package on Debian and Ubuntu, `sqlite` on
  Fedora and RHEL.)
- **The audit logs**, `/var/lib/sbx-api/audit/`: append-only files; copy
  them as they are.
- **Tenants' homes**, `/var/lib/sbx/tenants/`: sandboxes' disks, workspaces,
  policies and stored secrets. Large. Back them up with the host's usual
  file or snapshot backups while tenants are stopped or suspended, or accept
  a crash-consistent copy. These backups hold tenants' secrets: keep them as
  private as the host.

To restore the store, as the `sbx-api` user (root never writes in its
directory):

```bash
sudo systemctl stop sbx-api
sudo -u sbx-api cp /var/backups/sbx-api/sbx-api-<date>.db /var/lib/sbx-api/sbx-api.db
sudo systemctl start sbx-api
```

## Upgrade and roll back

Upgrade both packages together, to one version:

```bash
sudo -u sbx-api sqlite3 /var/lib/sbx-api/sbx-api.db \
  ".backup /var/backups/sbx-api/before-<v>.db"
sudo apt install ./shebash-sbx_<v>*.deb ./shebash-sbx-server_<v>*.deb
```

The install restarts sbx-api and every running tenant's sbxd; tenants'
running sandboxes are saved and resume. People see a short interruption,
and open terminals reconnect.

To roll back, install the previous version of both packages the same way.
If the newer version changed the tenant store's schema, the older sbx-api
refuses to open it ("newer than this sbx-api knows"): restore the backup
made before the upgrade, as above. Usage metered since then is lost.

## Remove

```bash
sudo apt remove shebash-sbx-server     # or: sudo dnf remove shebash-sbx-server
```

This stops sbx-api and every tenant's sbxd (their sandboxes are saved).
Tenants' users and homes, the tenant store and the audit logs stay; delete
them yourself when you are sure: `userdel sbxt-<n>` for each tenant, then
`/var/lib/sbx/tenants` and `/var/lib/sbx-api`. Reinstalling the package
instead brings every tenant back as it was. Remove the tunnel and the
Access application in Cloudflare, and record that in `docs/cloudflare.md`.
