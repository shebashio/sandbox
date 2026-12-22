# User guide

Everything `sbx` does, by task. New here? The [README](../README.md) has the two-minute version.

## Install (macOS 14+, Apple Silicon)

From a release: the signed, notarized `sbx-<version>-darwin-arm64.pkg`
installs `sbx`, `sbxd` and `git-remote-sbx` into `/usr/local/bin` and the guest into
`/usr/local/share/sbx/guest`; or install from the Homebrew tap. Homebrew loads
a formula from a third-party tap only once you trust it:

```bash
brew tap shebashio/tap
brew trust --formula shebashio/tap/sbx
brew install shebashio/tap/sbx
```

Then start the daemon at login and check the machine:

```bash
sbx daemon install    # launchd agent ~/Library/LaunchAgents/io.shebash.sbxd.plist; logs in ~/Library/Logs/sbx/
sbx daemon status
sbx doctor
```

`sbx daemon install --print` shows the agent's plist without installing it;
`sbx daemon uninstall` stops and removes it (`brew services start sbx` is the
Homebrew equivalent). With a Homebrew install the agent runs sbxd through
Homebrew's `opt/sbx` link rather than the versioned Cellar directory, so it
keeps working after `brew upgrade sbx`. Running `sbx daemon install` again replaces a running
sbxd, for example with a new build: it waits for the old one to save its
running sandboxes and exit (launchd allows it 5 minutes), loads the new one,
and returns once it answers, so the next `sbx` command finds it up. Sandboxes
that were running come back stopped; `sbx start` resumes them from where they
were. The agent runs only in your logged-in GUI session,
where sbxd can use your keychain and resume saved VMs. To remove the `.pkg`:
`sbx daemon uninstall`, then `sudo rm /usr/local/bin/sbx /usr/local/bin/sbxd /usr/local/bin/git-remote-sbx`,
`sudo rm -r /usr/local/share/sbx` and `sudo pkgutil --forget io.shebash.sbx`.
Your sandboxes stay in `~/Library/Application Support/sbx` until you delete it.

On Linux, `sbx daemon install` writes a systemd user unit,
`~/.config/systemd/user/sbxd.service`, enables it and (re)starts it; its log
is the journal (`journalctl --user -u sbxd`), and systemd allows sbxd 5
minutes to stop its sandboxes. A user's units run while they are logged in:
on a server, or to keep sandboxes running after you log out, run `sudo
loginctl enable-linger $USER` (`install` reminds you when lingering is off).
State lives in `~/.local/share/sbx`.

Linux sandboxes run on Cloud Hypervisor with KVM: you need access to
`/dev/kvm` (`sudo usermod -aG kvm $USER`, then log in again) and the
`cloud-hypervisor` and `virtiofsd` helpers, which the Linux packages put in
`<prefix>/libexec/sbx` (`SBX_CH` and `SBX_VIRTIOFSD` point at others).
`sbx doctor` checks all of it and names the fix. Everything runs as you, never
root: the VMM is confined with Landlock to its own sandbox's files (on Linux
6.2 or later; before that it has its seccomp filter only), and virtiofsd to
the shared folder.

## Portal operations

Run `sbx web` and use the signed-in tab it opens. A plain loopback address
will not sign in a different browser. These controls operate on real VMs.

**Sandboxes** combines local, registered SSH and authorized Kubernetes targets.
Use **All targets** to filter by location. Check the target label before choosing
**Start** or **Stop**, especially if two machines share a name. For a new VM
choose **New sandbox** and then the destination. A retained Kubernetes workspace
needs **Restore** before **Start**. Use `/workspace` for project files. Disk-mode guests also retain the system volume.

```sh
sbx ls --all
sbx --cluster workbench run ubuntu-24.04 --name demo
sbx --cluster workbench inspect demo
sbx --cluster workbench exec demo -- id -u
sbx --cluster workbench stop demo
sbx --cluster workbench start demo
```

[Sign in with OAuth](../crates/sbx/README.md) to make the cluster the default
for `sbx ls`, VM management and terminals. Use `sbx --local ls` for the
daemon after login. Before first login, the daemon remains the default
and a [local cluster profile](../scripts/native-p1/README.md) can target the lab.
The [standalone portal](../scripts/native-p2/README.md) only shows its authorized
cluster. For an agent, choose **Claude**, **Codex** or **Gemini** when creating the
sandbox. Select its name to open **Overview**. In **Terminal**, choose **Attach agent**
or **Shell**. Switching between **Logs**, **Activity** and **Network** keeps an
open terminal connected to that sandbox. **Network** shows destinations,
verdicts and matching rules. Open a row for the reason, TLS name and traffic
totals. Older gateways did not record destinations. Those rows remain marked
unavailable. The next start or resume loads the updated gateway.
The unprivileged terminal
opens in the encrypted workspace. The agent gateway allows HTTPS to the selected
provider's reviewed names by default. Base starts offline. Operators can
allow or block individual HTTPS hosts in **Network**. Legacy running guests
stay offline until a cold restart. Use
the vendor's supported sign-in flow. SBX does not copy credentials from the
host. Treat the encrypted workspace and checkpoints as sensitive after login.

```sh
sbx --cluster workbench run claude --name review
sbx --cluster workbench shell review
# Exit the terminal before saving.
sbx --cluster workbench save review
sbx --cluster workbench resume review
```

Interactive `run` opens the selected agent with vendor approval prompts intact.
For unattended creation use `sbx kube --cluster workbench create review --template claude --wait`.
Close all terminals first. Disconnecting ends the shell and its children.
**Save** in disk mode hibernates the guest to encrypted storage and releases
its compute slot. **Resume** or **Start** requires a free slot. The workbench
pair can restore onto the other KVM node after verifying and transferring both
closed encrypted disks. Both nodes must be healthy for that handoff. Processes recover with the original guest boot identity. Network
connections must reconnect through a newly authenticated gateway. **Stop**
followed by **Start** performs a cold boot. A legacy RAM guest continues to
use pause until its next cold start. Copy files outside `/workspace` into it
before stopping a legacy VM.

Press **⌘K** on macOS or **Ctrl+K** elsewhere, or click **Commands**. Search
by page, action and sandbox name. Use the arrows and Enter to select a
result or Escape to close. The palette asks for confirmation before starting
or stopping a VM and leaves the terminal's own shortcuts alone.

| Task | Portal | CLI |
| --- | --- | --- |
| [Bulk operations](bulk.md) | Select sandbox cards or rows | `sbx bulk start ID ID` |
| [Resource history](analytics.md) | Resources | `sbx history NAME --samples 30` |
| [Blueprints](blueprints.md) | Blueprints or New sandbox | `sbx blueprint list` |
| [Verified audit search](audit.md) | Audit log | `sbx audit search --q exec` |
| [Method discovery](web-api.md#method-discovery) | API explorer | `sbx api Sandboxes/List` |
| [Lifecycle delivery](hooks.md) | Webhooks | `sbx hooks status` |

Audit and stored blueprints are local. Hosted users can transfer blueprint
JSON through New sandbox. Webhook configuration requires a loopback listener.
Delivery needs a separate `sbx hooks run` worker.

## Everyday commands

```bash
sbx run base ~/code/myproject                 # create or resume, boot, open a shell
sbx ls
sbx ls --state running --template base        # exact filters combine
sbx ls --policy balanced --search demo --json # JSON array of matching records
sbx ls --state stopped -q                     # one ID per line
sbx inspect myproject-base                    # how it was made, what can change; --json
sbx exec myproject-base -- uname -a
sbx exec -u root myproject-base -- id
sbx shell myproject-base
sbx activity myproject-base -f                # every program it runs, live
sbx stop myproject-base                       # saves the VM; sbx start resumes it
sbx rm myproject-base                         # deletes its disks; --force if running
# extra workspaces: PATH[:TARGET][:ro]
sbx run base ~/code/myproject ~/code/lib:ro ~/data:/opt/data
```

In the web dashboard, use **CLI & API** to copy your current filters as a
shell command or JSON request, or export the latest matching records. The
command targets your local daemon even if you copied it from a hosted portal.
The export includes filesystem paths, so review it before sharing.

`sbx run` in the same folder resumes the same sandbox (its id is a hash of the
workspace path and template). Its name is `<folder>-<template>` unless you
pass `--name`. `sbx attach NAME` reattaches to a sandbox's agent from anywhere,
starting it first if it is stopped.

`sbx inspect NAME` shows how a sandbox was made and what still applies to it.
Each section says whether it can change:

| Section | Shows | Can change? |
|---|---|---|
| Sandbox | name, id, state, template, image digest, driver, age | — |
| Resources | CPUs, memory | no: fixed when the sandbox is made |
| Workspace | path, mounted or cloned, extra mounts and their modes | no: fixed when the sandbox is made |
| Ports | published ports and their state | yes: `sbx port` |
| Network | the policy it uses (built-in or custom, and what a custom one was copied from), that policy's rule count, this sandbox's own rules | yes: `sbx policy use NAME --sandbox NAME`, and `sbx policy allow\|deny --sandbox` for its own rules |
| Secrets | services stored for it or for all sandboxes; a global one it overrides is marked | yes: `sbx secret` |
| Monitor | whether the [command monitor](#command-monitor) records what it runs | yes: `sbx upgrade` for a sandbox whose guest predates it |

Secret values are never shown. `--json` prints the same as JSON.

## Dashboard

`sbx` with no command, in a terminal, opens a live dashboard. So does `sbx tui`.
It works like k9s. A banner at the top shows how many sandboxes run, their CPU
and memory, the default policy and how many custom ones there are, and the
version (it gives its room to the lists
on a terminal under 26 rows). Below it, `tab` moves between five tabs, and
each tab starts as a list:

- **Sandboxes**: name, state, agent, vCPUs, CPU and memory now, published
  ports, network policy (`none` in red: no network), workspace and age. `/`
  matches the policy too, so `/strict` lists the sandboxes on `strict`.
- **Network**: the network log as it happens.
- **Activity**: every program the sandboxes ran, the latest first, from the
  [command monitor](#command-monitor): time, sandbox, session, user, exit,
  how long it took and the command line. `enter` opens one: its full argv,
  working directory, executable, pids and how it ended.
- **Policy**: the [egress policies](#egress-policy): the built-ins, then
  yours, with what each was copied from, its rule count, the sandboxes that
  use it and which is the default (`*`). `enter` lists a policy's rules (id,
  allow or deny, resource, copied or added, and scope), then the own rules of
  the sandboxes that use it; `enter` again opens one rule.
- **Secrets** ([below](#secrets)): what is stored, for which sandbox, and the
  env vars and hosts each one covers (for a custom secret, also its headers
  when they are not the defaults). Values are never shown.

`enter` opens the selected row and `esc` comes back to the list (on the Policy
tab, one level at a time: rule, rules, policies). While a row is open, ↑↓ do
nothing, so a key never moves on to another row unseen; the tab line shows
what is open. `/` filters the list: rows narrow as you type
(any field, any case), `enter` keeps the filter and `esc` clears it. Each tab
keeps its own filter, and keys only ever act on a row the filter shows.

| Key | Sandboxes | Network | Activity | Policy | Secrets |
|---|---|---|---|---|---|
| `↑↓` / `jk`, `home` / `end` | select a sandbox | select a connection | select a program | select a policy, or a rule | select a secret |
| `enter` | open its details | open the connection | open the program | open the policy's rules, then a rule | open the secret |
| `esc` | back to the list, then clear the filter | same | same | same, then back to the policies | same |
| `/` | filter | filter | filter | filter | filter |
| `a` | attach to its agent (starts it if needed) | allow that host (see below) | | in a custom policy: allow hosts you type | |
| `b` | | block that host (see below) | | in a custom policy: block hosts you type | |
| `x` | open a shell (starts it if needed) | | | | |
| `s` | start or stop it | | | | |
| `c` | create a sandbox (agent, workspace, name, policy, clone), then attach | | | | |
| `n` | | | | new policy, a copy of the selected one | store a secret |
| `d` | | | | make the selected policy the default, after a yes | |
| `e` | | | | | replace its value |
| `r` | remove it, after a yes (stops it first) | | | delete the policy, or remove the rule, after a yes | remove it, after a yes |
| `tab` | next tab | next tab | next tab | next tab | next tab |
| `?` | every key | every key | every key | every key | every key |
| `q`, `ctrl-c` | quit after a yes; sandboxes keep running | | | | |

On the Activity tab, `/` matches the sandbox, session, user, command and
working directory, and also `running` or `failed`, so `/failed` lists only
what exited non-zero or was killed. The tab holds the last 2000 programs.

On the Policy tab, `n` asks for a name (lowercase letters, digits and dashes)
and, with ←→, the policy to copy; it starts at the one selected. In a custom
policy's rules, `a` and `b` ask for hosts, in the syntax
`sbx policy allow network` takes (several at once, separated by commas or
spaces), and add them to that policy. A built-in's rules are read-only: `a`,
`b` and `r` say so, and `n` on the list copies it. A sandbox's own rule,
listed under its policy, can be removed with `r` even under a built-in.
`r` on the list deletes a custom policy only when it is not the default and
no sandbox uses it; otherwise it says which.

On the Network tab, `a` and `b` turn the selected connection's host into a
rule. When the sandbox it came from uses a custom policy, the rule goes into
that policy; under a built-in, it becomes a rule of that sandbox's own. The
confirm says which.

`n` asks for the service, the scope and the value. The scope starts at the
sandbox selected on the Sandboxes panel; ←→ changes it, with "all sandboxes"
as the last choice, shown as "global (all sandboxes)" like `sbx secret ls` shows "(global)". The value shows only as dots. `ctrl-u` clears the field
the cursor is on, and `esc` drops the whole form.

The last service choice, "other API (custom)", stores a
[custom secret](#custom-secrets), like `sbx secret set-custom`. It adds three
fields: the variable the sandbox sees (Env), the hosts the value is sent to,
separated by commas or spaces, and the headers to send it in (leave Headers
blank for the defaults). `e` on a custom secret opens it with its hosts and
headers filled in. Storing it again needs the value again, and keeps the
placeholder the sandbox already has.

`enter` on a sandbox opens its details in place of the list: everything
`sbx inspect` shows, plus its CPU and memory right now. Each section says
whether it is fixed at creation or changeable, and where to change it. There,
`a`, `x`, `s` and `r` act on that sandbox as on the list, ↑↓ selects a
published port, `A` lists what it ran (the Activity tab, filtered to it),
`p` publishes a new one (`8080:3000`, or `3000` to let the OS
pick the host port) and `u` unpublishes the selected one after a yes. `P`
picks another egress policy for it; after a yes, its new connections follow
that policy at once (open ones are not re-checked). `L` opens its
[logs](#logs), live, in a view that ↑↓, PgUp/PgDn, Home and End scroll
(End follows the newest again); `esc` comes back to the details. Every
key there goes to the sandbox you opened, even if the list behind it moves.
PgUp/PgDn scroll it on a short terminal, and `esc` goes back.

When you attach, open a shell or create a sandbox, the dashboard hands the
terminal over. You get exactly what `sbx attach`, `sbx shell` or `sbx run`
would give you. When that session ends, the dashboard comes back.

CPU and memory come from the guest. Sandboxes made before this guest version
show `—` until their template is rebuilt.

## Web UI

`sbx web` serves the same views in a browser and opens it:

```bash
sbx web                       # 127.0.0.1 on a free port, opens your browser
sbx web --no-open             # print the URL instead
sbx web --listen 127.0.0.1:7070
```

It has the dashboard's tabs (Sandboxes, Network, Activity, Policies,
Secrets) plus a System page, and a sandbox page with its details, a
**terminal** (attach to the agent, or a shell), its live logs and activity,
ports, checkpoints and idle stop. Everything updates live; nothing needs a
reload. Stop it with `ctrl-c`. sbxd must be running, as for any other `sbx`
command.

**New sandbox** starts a newly created VM and opens its details. If the
workspace and template already identify a sandbox, the portal opens it in
its current state. If startup fails after creation, check the error and
use **Start** on the details page to retry.

Once the dialog says you can close the tab, the server owns creation and
startup. Select **Hide** to keep working, or close the tab and return to
the same host in the same portal to see progress or the result. Keep
`sbx web` and the host daemon running. If the controller restarts, check
**Sandboxes** before retrying.

On first use, the progress bar shows downloaded MB and a percentage of
the compressed image layers missing on that host. At 100% the host still
has to verify the image, prepare the disk and boot the VM. Cached images
can skip the download. Older versions of `sbxd` show only the setup stage.
If the host has no default network policy, choose a policy in the form to
enable network access for this sandbox alone.

Open a sandbox and select **Network** to see its recent and live DNS
lookups and connections. Filter by destination, rule or verdict. Select a
row for details. The sidebar's **Network** page shows all sandboxes on the
selected host or cluster. On daemon hosts, **Allow host** and **Block host**
in the sandbox tab apply only to this sandbox, even when it shares a policy
with others. On Kubernetes, operators can use the same buttons in either
view. The confirmation shows the cluster, sandbox and exact HTTPS host.
Each choice replaces that sandbox's previous override for the host.
Try the request again to see the new verdict. Existing connections may
remain open. Viewers, redacted rows and destinations outside the public
HTTPS boundary have no edit action.

To review a Kubernetes sandbox without waiting for traffic, open its
**Network** tab and expand **Network rules**. **Add rule** accepts an exact
public hostname. **Edit** changes the host, decision or both in one request.
**Remove** returns a host to the default policy. **Block host** on an inherited
allow creates a sandbox override. Choose **Restore default** to remove it.
Other sandboxes using the same template keep their own rules.

```sh
sbx --cluster workbench policy ls review
sbx --cluster workbench policy allow network --sandbox review registry.npmjs.org
sbx --cluster workbench policy ls review --json
# Use the override ID from the list to change the host and decision together.
sbx --cluster workbench policy deny network --sandbox review example.com --replace-id "$RULE_ID"
sbx --cluster workbench policy rm network --sandbox review --resource example.com
```

You can also remove an override with `--id` and its current full ID.
List rules again after an edit because changing the host or decision changes
the ID. The cluster CLI works with both a signed-in session and a local
cluster profile.

To bring another machine into the same portal, choose **Hosts → Add host**
and enter its SSH address, port and user. Verify the host key using a trusted
console. The wizard checks virtualization and offers to start or install
`sbxd` if needed. **Fleet** lists sandboxes across all hosts. Filter by host
or search by name, then open a sandbox to work on that machine.
See [SSH setup and CLI usage](web-api.md#add-a-host-over-ssh) for requirements.

How it keeps your sandboxes to you:

- It listens on loopback only. `--listen` on any other address is refused
  unless you add `--i-know-this-is-exposed`; even then, put it behind
  something that authenticates people (the hosted service does that).
- Each run makes a new 256-bit token and opens the browser through a page
  readable only by you (the token is never on a command line). The page
  trades the token once for a session cookie (`HttpOnly`,
  `SameSite=Strict`) that lasts until `sbx web` stops. Another browser, or a
  restart, needs a new link: run `sbx web` again (with `--no-open` it prints
  the link instead).
- Requests from other sites, other host names (DNS rebinding) or without the
  UI's own header are refused, and pages carry a strict Content Security
  Policy. [security.md](security.md) has the detail.
- Secret values can be stored from the UI but are never sent back to it.

`SBX_LOG` sets its log level (default `sbx_web=info,warn`); every request
gets an `x-request-id`. The HTTP API is in [web-api.md](web-api.md).

The same UI is served by the hosted service (`sbx-api`), where you sign in
through Cloudflare Access and get your own sandboxes, secrets and policies,
within a quota your admin sets. There a workspace is a fresh folder for
the sandbox, optionally cloned from an `https://` repository; host folders,
extra mounts and published ports are not offered. Admins also get an Admin
page for tenants, quotas, suspension and usage. Running the service is in
[hosting.md](hosting.md).

A binary built without the UI (plain `cargo build`, without `make web`
first) serves a page saying so; release packages always carry it.

## Workspaces

The primary workspace (first path, default `.`) is shared into the VM with
virtio-fs at the **same absolute path**, read-write and live both ways, and is
the default working directory. Extra paths are `PATH[:TARGET][:ro]`. Commands
run as `agent` (passwordless sudo, home `/home/agent` on the state disk) with
your uid/gid, so files it writes are yours; `-u root` runs as root, `-w DIR`
picks the working directory. Extra mounts are fixed when the sandbox is created:
`sbx rm` it to change them. See [design §6](design.md#6-workspace).

`--clone` gives the agent its own copy instead of your live folder (git
repositories only, as in Docker Sandboxes). Your repository is shared
read-only at `/run/sandbox/source`, cloned once onto the sandbox's state disk
and mounted at the same path; uncommitted files stay on the host. `sbx run`
adds a remote `sandbox-<name>` to your repository, and `git fetch
sandbox-<name>` brings the agent's commits back through `git-remote-sbx`, which
is installed next to `sbx` (from source: put `target/debug` on your `PATH`). Fetch only: pushing into a
sandbox is refused. `sbx rm` removes the remote.

```bash
sbx run --clone base ~/code/myproject
git -C ~/code/myproject fetch sandbox-myproject-base
```

## Agents

`claude`, `codex` and `gemini` are the `agent` image (built from
`templates/agent`: Wolfi with Docker 29, Node.js 26, Python 3.13, git, gh,
ripgrep) plus the vendor's CLI, as in Docker Sandboxes:

```bash
sbx secret set anthropic       # once; the key stays on the host
sbx run claude .               # Claude Code, approval prompts off
sbx run claude . -- --continue # arguments after -- go to the agent
sbx run codex ~/src/api        # Codex CLI (secret: openai)
sbx run gemini .               # Gemini CLI (secret: google)
```

**API key or account.** With a secret stored, the agent uses the key (the
VM only sees a placeholder). Without one, it offers its own sign-in (Claude
subscription or Console, ChatGPT, Google): open the link it prints in your
Mac's browser and paste the code back. The sign-in token is then kept on the
sandbox's state disk, inside the VM. The built-in `balanced` policy allows
each agent's sign-in hosts (`platform.claude.com`, `claude.ai`,
`auth.openai.com`, `chatgpt.com`, `oauth2.googleapis.com`,
`cloudcode-pa.googleapis.com`, …). A custom policy copied from an older
`balanced` lacks them, and Claude Code then stops at "Unable to connect to
Anthropic services". Allow them in it once:

```bash
sbx policy allow network --policy NAME platform.claude.com,claude.ai,claude.com,mcp-proxy.anthropic.com,code.claude.com
```

The CLIs are not in the image. The first `sbx run` in a sandbox installs the
vendor's npm package (`@anthropic-ai/claude-code`, `@openai/codex`,
`@google/gemini-cli`) into `~/.local` on the state disk, so it is there after
`sbx stop`/`start` and can update itself; we redistribute nothing proprietary.
They run with their own approval prompts off
(`--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox`,
`--yolo`): the microVM, the egress policy and host-side credentials are the
boundary. `sbx exec` and `sbx shell` on the same sandbox run commands as
usual. The agent templates follow the image's `latest` tag (signature-checked,
digest recorded on the sandbox); `base` is pinned by digest.

**Updating an agent.** Run `npm install -g @anthropic-ai/claude-code@latest`
or `npm install -g @openai/codex@latest` in the corresponding guest shell.
Restart the CLI to use the new version. Check with `claude --version` or
`codex --version`. No sudo is needed.

For non-root sessions in agent templates, sbxd defaults `NPM_CONFIG_PREFIX`
to `/home/agent/.local`. A prefix supplied in the exec environment takes
precedence. On an older daemon, if `npm prefix -g` prints `/usr/local` and npm
reports `EACCES`, run `npm config set prefix "$HOME/.local" --location=user`
inside the guest. This setting persists on the state disk.

npm 12 can report a successful install while skipping Claude Code’s native
installer. The Claude launcher seeds a new user npmrc with permission for
that package only. It leaves existing user configuration intact. If your
configuration blocks that script, use a one-time explicit install with
`npm install -g --allow-scripts=@anthropic-ai/claude-code @anthropic-ai/claude-code@latest`
and verify the CLI starts.

**Docker in the sandbox.** sbx-init starts `dockerd` at boot in templates
that have it, restarts it if it dies, and stops it cleanly (containers get
5 s) before the VM powers off. Its socket is `/var/run/docker.sock`, owned by
the agent's group, so `docker`, `docker compose` and `docker buildx` work
without sudo; images and volumes live in `/var/lib/docker` on the state disk.
Containers' traffic leaves through the sandbox's gateway like everything
else, so the egress policy applies to them and to image pulls (the balanced
policy allows Docker Hub, ghcr.io, cgr.dev, quay.io and public.ecr.aws). The
host's Docker is never reachable. Engine log: `sbx exec -u root <sbx> -- cat
/var/log/dockerd.log`.

To try an unpublished build of a template, serve it from a local registry
and point a name at it (`scripts/agent-smoke.sh` does exactly this):

```bash
sbxd --allow-unverified-templates --insecure-registry localhost:5000 \
     --template claude=localhost:5000/sandbox/agent:dev
```

`--template NAME=REF` also redirects a built-in name to a mirror (its trust
rule still applies); `--insecure-registry` uses plain HTTP for that
registry only.

## Templates

A template is an OCI image: `base` (our own, built from `templates/base`, pinned by digest)
or any reference, e.g. `sbx run ghcr.io/acme/agent@sha256:… .`. The first use
of an image:

```mermaid
flowchart TD
  P[trust rule covers the repository?] -->|no| X[refused]
  P -->|yes| R[resolve tag to one digest]
  R --> V[cosign: valid Fulcio cert + Rekor bundle, signed over that digest, by the rule's identity]
  V -->|no| X
  V -->|yes| A[sbx-image: pull that digest's linux/arm64 manifest + layers]
  A --> B[verify each blob's sha256 and size]
  B --> C[flatten layers on the host in Rust: whiteouts, no '..', nothing written through a symlink]
  C --> D[inject /.sbx/sbx-init; write one tar]
  D --> E[builder VM: root read-only, tar read-only, empty 8 GiB sparse disk]
  E --> F[mkfs.ext4, extract tar, e2fsck]
  F --> G[templates/&lt;key&gt;.img, key = image digest + sbx-init digest + disk format]
```

## Trust policy

Templates must be signed (Sigstore keyless / cosign) by an identity the trust
policy names for their repository. Built in: `cgr.dev/chainguard/` signed by
Chainguard's release workflow, and `ghcr.io/shebashio/sandbox/` (our official
templates) signed by this repo's `templates.yml` workflow on `main`. Add your
own in `$SBX_HOME/trust.json`:

```json
{
  "version": 1,
  "rules": [
    {
      "repository": "ghcr.io/acme/",
      "issuer": "https://token.actions.githubusercontent.com",
      "identity": "https://github.com/acme/agent-images/.github/workflows/release.yml@refs/heads/main"
    }
  ]
}
```

`repository` is exact (`ghcr.io/acme/agent`) or a prefix ending in `/`;
`identity` is the certificate subject (a workflow URI, or an email for
interactive signers). Any rule covering a repository is sufficient. sbxd reads
the file at start and refuses to start if it is malformed. Images no rule
covers are refused before any network request; `sbxd
--allow-unverified-templates` admits them unverified for local testing (logged
as `template.unverified`). Images a rule covers are always verified, flag or
not. Verification happens when a disk is built: a disk already built from a
digest is reused without re-checking, so delete `templates/` after removing
trust in a signer.

## State disk

Each sandbox also gets a **state disk** (64 GiB sparse ext4, cloned from one
empty disk the builder makes once). `sbx-init` mounts it at `/.sbx/state` and
bind-mounts `/root`, `/home` and `/var/lib/docker` from it, seeding `/root`
and `/home` from the image the first time. All survive `sbx stop` / `sbx start`; `sbx rm` deletes
them with the sandbox.

Image contents are never unpacked onto the host, and `mkfs.ext4` (GPL) runs
only inside the guest. A reference pinned by digest whose disk is already built
needs no network. Tags are resolved on every create; the resolved manifest
digest is recorded on the sandbox (`image`).

## Stop and fast resume

`sbx stop` saves the running VM (memory and devices) next to its disks and
`sbx start` resumes it where it was, in well under a second: processes,
`/tmp` and running containers carry on. The saved state is about the size of
the guest memory in use, owner-only, and used once. On macOS
Virtualization.framework encrypts it with a key held in this Mac's Secure
Enclave. On Linux it needs a virtiofsd that can hand its state over (the one
the packages ship; `sbx doctor` says under `resume`): programs with files
open in the workspace carry on too, and a file you deleted on the host
meanwhile just fails for the guest. Without it, `sbx stop` shuts the guest
down cleanly and `sbx start` boots. sbxd boots from
the disks instead when the VM changed since the save (new sbxd, kernel or
resources), when the restore fails, or when the screen is locked (the
Secure Enclave key is usable only while you are logged in and unlocked).
Before saving, the guest flushes its disks, so nothing on disk depends on the
saved state. `sbx stop --force` pulls the plug and saves nothing. After a
resume, connections that went through the gateway are reset.

## Idle auto-stop

sbxd can stop a sandbox nobody is using, saving it exactly as `sbx stop`
does, so the next `sbx start`, `attach` or `run` resumes it where it was.
It is off unless you turn it on:

```bash
sbx run claude . --idle-stop 30m     # when the sandbox is made
sbx idle myapp-claude 2h             # later: a period (90s, 30m, 2h, 1h30m, 1d)
sbx idle myapp-claude off            # never, whatever the daemon default
sbx idle myapp-claude default        # follow the daemon default
sbx idle myapp-claude                # show it
sbxd --idle-stop 1h                  # daemon default (or SBX_IDLE_STOP=1h)
```

Periods run from 1 minute to 30 days. The setting is kept with the sandbox
across stops and daemon restarts; changing it starts the idle clock over.

A sandbox counts as **in use**, and is not stopped, while any of these keeps
happening:

- an exec stream is open through sbxd: `sbx run`, `attach`, `exec`, `shell`,
  or the dashboard's shell. Its end counts too.
- its guest uses more than 5% of one CPU between two checks (every 30 s).
  A guest that does not report its CPU, or does not answer in time, counts as
  busy.
- the gateway finishes an outbound connection it allowed, or a connection
  arrives on one of its published ports.
- it starts, or its idle setting changes.

It is stopped once the last of these is older than its period. Refused
lookups and connections do not count: something retrying a blocked host is
not someone using the sandbox. A single connection held open with no CPU
use, no session and nothing finishing is not seen until it ends; agents run
inside an exec session, so this matters only for background processes.

`sbx inspect` and the dashboard's details show the period and where it comes
from, and while the sandbox runs, how long until it would stop (or that a
session is open). Each stop is an audited `sandbox.idle_stop` event with how
long it was idle; setting changes are audited as `sandbox.idle_setting`.

## Checkpoints

A checkpoint is a snapshot of a stopped sandbox you can roll it back to:
before you let an agent loose on a big refactor, say.

```bash
sbx stop myproject-claude
sbx checkpoint myproject-claude "before refactor"   # label optional
sbx checkpoint ls myproject-claude                  # id, age, size, saved VM, label
sbx restore myproject-claude "before refactor"      # id, unique id prefix, or label
sbx checkpoint rm myproject-claude 3f9a             # same
```

A checkpoint holds the sandbox's root disk and [state disk](#state-disk)
(so `/root`, `/home` and Docker's images and containers too) and, if the
sandbox was stopped with a [saved VM](#stop-and-fast-resume), that as well.
`sbx restore` puts all of it back, and the next start resumes where the
checkpoint was taken; a checkpoint without a saved VM throws away the one the
sandbox has (it belongs to the disks being replaced) and the next start boots.
A restored saved VM is checked like any other: if sbxd, the kernel or the
sandbox's resources changed since, it boots instead. The checkpoint itself
stays, so you can restore it again.

Both commands refuse a running sandbox: stop it first. The disks are cloned
(APFS copy-on-write), so a checkpoint is instant whatever the disk's size and
takes space only as the sandbox and the checkpoint drift apart; `SIZE` in
`sbx checkpoint ls` counts the blocks the clone shares with the sandbox, so
the space it really costs is at most that. Checkpoints live in the sandbox's
directory (`sandboxes/<id>/checkpoints/`) and `sbx rm` deletes them with it.

Not in a checkpoint: the workspace (a mounted folder is your files on the
host; a `--clone` workspace lives on the state disk, so it is), the
sandbox's settings (ports, policy, secrets), and anything outside the VM.
Ids are made by sbxd; a label is free text (up to 200 characters, no control
characters) and is only ever data. Creating, restoring and removing one are
audited (`sandbox.checkpoint`, `sandbox.restore`,
`sandbox.checkpoint_remove`).

## Egress policy

Sandboxes are deny-by-default on the network, as in Docker Sandboxes. Rules
live in named policies, and each sandbox uses one. Three are built in and
read-only: `allow-all`, `balanced` and `deny-all`. They change only when sbx
does. To change one, copy it: the copy is yours, starts with every rule the
original has now, and does not follow later sbx updates.

Choose the default once (`sbx run` asks on a terminal). Sandboxes get it when
made without `--policy`:

```bash
sbx policy init balanced                     # the default: allow-all, balanced or deny-all
sbx policy create work --from balanced       # a copy you can edit
sbx policy use work --default                # new sandboxes, and those never given one, use it
sbx policy allow network api.example.com,**.example.org:443   # into the default (work)
sbx policy allow network --policy work example.net            # into a named policy
sbx run claude . --policy deny-all           # this sandbox starts with deny-all
sbx policy use work --sandbox myproject-claude                # swap one sandbox's policy
sbx policy deny network --sandbox myproject-base github.com:22   # one sandbox's own rule
sbx policy check network example.com         # exit 1 when denied
sbx policy show                              # every policy, the default (*), who uses each
sbx policy show work                         # one policy's rules
sbx policy ls myproject-claude               # what is in force for one sandbox
sbx policy delete work                       # only when it is not the default and unused
```

`allow`, `deny` and `rm` change the default policy unless given `--policy` or
`--sandbox`; when the default is a built-in they refuse and say how to copy
it. A sandbox's own rules (`--sandbox`) sit on top of whichever policy it
uses. Deny beats allow, even for an exact match in the same policy. For
example, `sbx policy deny network --policy work github.com` masks the allow
copied from `balanced`. Use `sbx policy show work` to find the deny rule ID
and `sbx policy rm network --id ID` to restore that allow. Removing by
resource removes both rules. Remove a deny before adding a new allow for
that same resource in the same scope.

Private networks, the host, link-local and cloud
metadata are blocked under every policy. The `balanced` list is in
`crates/sbx-policy/src/presets.rs`. Rule changes and swaps apply to the next
DNS lookup and connection in every running sandbox; connections already open
are not re-checked.

`sbx policy reset` forgets the default, which sandbox uses which policy, and
every sandbox's own rules; sandboxes then have no network until a default is
chosen again. Custom policies are kept: delete them with `sbx policy delete`.

A `policy.json` from before named policies is converted when sbxd starts,
with the same verdicts as before. A preset left as it was becomes that
built-in as the default. A preset with rules added to it, or with any of its
rules removed, becomes a custom policy called `custom`, copied from that
preset, and the default.

Inside a sandbox, only TCP gets out, and only where the policy says:

- A name no rule allows does not resolve (NXDOMAIN); an allowed name on a port
  no rule allows is refused (connection reset). Literal IP addresses need an
  IP or CIDR rule.
- TLS connections that ask the server for a different name (SNI) than the one
  connected to are cut unless that name is allowed too.
- UDP (other than DNS to the gateway), ICMP and IPv6 do not leave the VM, so
  `ping` and QUIC fail.
- The host is `host.docker.internal`, reachable only on ports you allow as
  `localhost:PORT`: `sbx policy allow network localhost:3000`.

What sandboxes tried to reach, blocked first, one row per host, rule and
reason:

```bash
sbx policy log                 # every sandbox; --limit N per section (default 50)
sbx policy log myproject-base --json
sbx policy log -f              # each decision as it happens (--json: one object per line)
```

The log is kept in sbxd's memory (up to 4096 rows, least recently seen
dropped first) and starts empty when sbxd restarts; sbxd's own log has every
event as `gateway.conn` and `gateway.lookup`. A sandbox's rows go when it is
removed.

## Published ports

A server in a sandbox is reachable from the host only on ports you publish,
as in Docker Sandboxes. The service must listen on `0.0.0.0` in the guest.

The minimal `base` template has no HTTP server. This example uses the
shipped agent image directly for its Python runtime. It serves only a
temporary directory and needs no agent API key. Start it in one terminal
with an unused sandbox name and host port.

```bash
demo=$(mktemp -d)
printf 'Hello from sbx\n' > "$demo/index.html"
sbx run -p 18080:3000 --name port-demo ghcr.io/shebashio/sandbox/agent:latest "$demo" -- python3 -m http.server 3000 --bind 0.0.0.0
```

Once the server is listening, use a second host terminal.

```bash
sbx port ls port-demo
curl --fail http://127.0.0.1:18080/  # Hello from sbx
sbx port unpublish port-demo 3000    # release every host port for guest port 3000
sbx stop port-demo
```

`-p` applies only at creation. For an existing sandbox running your own
server, use `sbx port publish myproject-base 3000` and check the assigned
host port with `sbx port ls myproject-base`.

Published ports listen on 127.0.0.1 unless you name another address
(`0.0.0.0:8080:3000` exposes it to your network). They are kept across
`sbx stop`/`start` (an OS-picked port changes) and released by `sbx rm`.
TCP over IPv4 only.

See [design §7](design.md#7-network-and-egress-policy).

## Secrets

API keys stay on the host, as in Docker Sandboxes. Store one per service,
for every sandbox or for one:

```bash
sbx secret set anthropic                 # prompts, input hidden
gh auth token | sbx secret set -f github # from a pipe; -f replaces
sbx secret set openai --sandbox myproject-base
sbx secret ls                            # SCOPE / SERVICE / ENV; --json
sbx secret rm github
```

Services: `anthropic`, `cursor`, `droid`, `github`, `google`, `groq`,
`mistral`, `nebius`, `openai`, `openrouter`, `xai` (hosts and env vars in
`crates/sbxd/src/secrets.rs`; `sbx secret ls --json` lists them). Values go to
the login keychain (service `dev.shebash.sbx`); `SBX_SECRET_STORE=file` keeps
them in `$SBX_HOME/secrets.json` (0600) instead, which is the only store on
Linux. A sandbox-scoped secret wins over a global one and goes with `sbx rm`.

Inside the sandbox the agent sees only a placeholder in the variable it
expects (`ANTHROPIC_API_KEY`, `GH_TOKEN`, …) and a per-sandbox CA in its
trust store. HTTPS to that service's hosts, and only those, is terminated by
sbxd's gateway with a certificate from that CA; the placeholder is replaced
by the stored value in the service's auth header (Bearer, Basic or its own
header) and the request is re-encrypted to the real host, verified against
the macOS trust settings. Everything else is relayed untouched. A
placeholder in the URL or in another header is refused with a 403, so it
cannot be bounced into a query string or a header the service echoes.
`sbx policy log` shows which secrets each connection used (names only), and
`set`/`rm` apply to the next request in running sandboxes.

### Custom secrets

For any other API, `sbx secret set-custom` stores a secret bound to the hosts,
variable and headers you name (experimental, as in Docker Sandboxes):

```bash
printf '%s' "$API_KEY" | sbx secret set-custom \
    --host api.example.com --host uploads.example.com \
    --env API_KEY --header X-Api-Key --value-stdin
sbx secret set-custom --sandbox myproject-base \
    --host npm.pkg.github.com --env NODE_AUTH_TOKEN   # prompts, input hidden
sbx secret ls --host api.example.com     # also --env-name API_KEY, --sandbox
sbx secret rm custom:API_KEY             # the name `ls` shows
```

- `--host` (repeatable) takes the network-rule host syntax: `api.example.com`,
  `*.example.com` (one label), `**.example.com` (any depth). A bare `**`, a
  whole top-level domain (`*.com`), IP addresses and ports other than 443 are
  refused: the value is sent by host name over HTTPS only.
- `--env` is the variable that holds the placeholder (`sbx-cs-` and 32 random
  hex digits) in the sandbox. It cannot be a built-in service's variable
  (`GH_TOKEN`, `OPENAI_API_KEY`, …; use `sbx secret set` for those) or one of
  the CA variables.
- `--header` (repeatable) names the request headers the value may be sent in.
  Without it: `Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`,
  `Private-Token`, `X-Goog-Api-Key`, `DD-API-KEY` (Docker's default list).
  Headers HTTP or the gateway control (`Host`, `Content-Length`, …) are
  refused.
- The value comes from `--value-stdin` or a hidden prompt, and must be at
  least 8 characters. There is no `--value`: it would land in shell history.
- A secret never opens a host. Sandboxes still reach only what the
  [egress policy](#egress-policy) allows, so a secret for a blocked host is
  never used. `set-custom` warns when the policy blocks any of its hosts for
  the secret's scope, and prints the `sbx policy allow network` command that
  would allow them. A wildcard is checked with one host under it.
- One custom secret per variable and scope. Setting it again needs `--force`
  and keeps the placeholder, so running processes go on working; change its
  hosts or headers that way too. A sandbox's own wins over a global one for the
  same variable.

The placeholder is replaced in the bound headers (raw, after `Bearer`, or
inside `Basic`) of requests to the bound hosts only; anywhere else it is
refused with a 403, as for services. The value is kept like a service's
(keychain account `global/custom:API_KEY`); the record (hosts, variable,
headers, placeholder, never the value) is `$SBX_HOME/custom-secrets.json`
(0600). Not supported yet: Docker's `--ref`/`--command` sources, changing
headers without re-entering the value (`--placeholder`), and plaintext HTTP
(`secret.allowPlaintextHTTP`).

The CA's key is `$SBX_HOME/sandboxes/<id>/ca.key` (0600) and never leaves the
host. Not covered yet: responses that echo the real value back, and HTTP/2 to intercepted hosts (ALPN offers
HTTP/1.1 only, which every listed API accepts).

## Command monitor

Every program started inside a sandbox is recorded: what ran, from where, by
whom and how it ended. That covers the agent and every tool it calls, `sbx
exec` and `sbx shell`, and Docker containers too, down to a one-millisecond
`true`.

```bash
sbx activity myapp-claude            # the last 200 programs
sbx activity myapp-claude -f         # and follow
sbx activity --failed                # every sandbox: only what failed
sbx activity myapp-claude --session agent -n 1000
```

```text
TIME       SANDBOX       SESSION    USER   EXIT  TOOK  COMMAND
14:02:11Z  myapp-claude  agent:412  agent  0     0.3s  git status --short
14:02:12Z  myapp-claude  agent:412  agent  1     2.1s  npm test
14:02:20Z  myapp-claude  exec:907   root   -     -     sh -c 'tail -f /var/log/app.log'
```

The **session** says what started it: `agent` is the agent and everything it
runs, `exec` an `sbx exec`, `shell` an `sbx shell`, each with the pid of the
program that began it. `system` is everything else in the guest, such as
`dockerd` and the programs in your containers. **USER** is `agent` for the
agent's own user, `root`, or a uid. An exit of `-` means still running; a
program killed by a signal shows the signal (`SIGKILL`).

**Failed only** and `--failed` exclude root system `iptables` and `ip6tables`
rule checks (`-C` or `--check`) that exit 1. Docker routinely checks whether
a rule exists before adding it. Other error codes, signals and checks in
agent, exec and shell sessions still count as failures.

`--json` emits one object per raw event (exec, exit or lost), including
routine checks, regardless of the display filters. Exec events include
the redacted argv, working directory, executable, pid and parent pid.
`-f` follows new activity.

**How it works.** The guest's init (PID 1) asks the Linux kernel's audit
subsystem for every `execve`, so the arguments are captured by the kernel at
the moment of the exec, not read back later. It then locks the audit
configuration until the next boot: root inside the sandbox (the agent has
`sudo`) can neither remove the rule nor switch auditing off. Fork and exit
events from the kernel give each program its session and its exit status.

**Secrets stay in the guest.** Environment variables are never recorded.
Before an argument leaves the guest, the values of options and `key=value`
pairs named like a password, token, secret or API key are replaced with
`[redacted]`, and so are `Bearer` credentials and values in known token
formats (`sk-…`, `ghp_…`, `github_pat_…`, `glpat-…`, `xox?-…`, `AKIA…`). Very
long command lines are cut at 4 KiB, with a count of what was cut.

**Where it goes.** sbxd keeps the last 4096 programs across sandboxes in
memory, for `sbx activity` and the dashboard, and writes each start and end
to the [audit log](#audit-log) as `guest.exec` and `guest.exit`, so the trail
is hash-chained and goes out over OpenTelemetry with the rest. If programs
start faster than they can be read, the guest says how many were lost
(`guest.activity_lost`, shown as a row of its own): nothing is dropped
silently.

**Sandboxes made before the monitor** have an older guest on their root disk.
`sbx inspect` says so in its Monitor row (`off: its guest predates the
monitor`). Upgrade them:

```bash
sbx stop myapp-claude
sbx upgrade myapp-claude
sbx start myapp-claude
```

`sbx upgrade` rebuilds the sandbox's root disk from the same template image
(the same digest) with the current guest, and keeps everything else: the
state disk (`/root`, `/home` and `/var/lib/docker`), the workspace, ports,
policy and secrets. Changes made outside the state disk, such as packages
installed into `/usr`, are lost, and the next start is a fresh boot rather
than a resume. It refuses a running sandbox.

## Logs

`sbx logs` shows what a sandbox logged, oldest first, merged by time: its
guest console (the kernel and sbx-init) and sbxd's own events about it
(created, started or resumed, a resume skipped, stopped, a save that failed,
ports, its gateway stopping or failing, refused connections, secrets it
could not get).

```bash
sbx logs myproject-base               # everything since it was created
sbx logs myproject-base -f            # then each new line as it comes
sbx logs myproject-base --since 10m   # the last 10 minutes (30s, 2h, 1d, 1h30m)
sbx logs myproject-base -n 50         # the last 50 lines
sbx logs myproject-base --json        # one JSON object per line
```

```text
2026-12-17T10:31:32.101Z console [    0.000000] Booting Linux on physical CPU 0x0000000000 [0x610f0000]
2026-12-17T10:31:32.588Z console 2026-12-17T10:31:32.571Z  INFO sbx-init ready version="0.1.0" pid1=true
2026-12-17T10:31:33.012Z sbxd    sandbox.start mode=boot ms=812
2026-12-17T10:42:07.430Z sbxd    gateway.stop WARN gateway failed error="…"
```

Times are the host's, in UTC. Console lines are stamped by sbxd when it
reads them (within a fifth of a second), never by the guest's clock, which
the guest can set and which stands still while a sandbox is saved. Escape
sequences and other control characters the guest prints are removed or
replaced, so a sandbox cannot drive your terminal. `-f` ends when the
sandbox is removed or sbxd stops; `-n` and `--since` apply to what is
already logged.

Where they come from, all through sbxd (`sbx` never reads its files):

- **Console.** The VM writes its console to
  `$SBX_HOME/sandboxes/<id>/console.log`, emptied at each start. While the
  sandbox runs, sbxd moves each line, stamped, into `console.timed.log`
  next to it. Both are bounded whatever the guest prints: `console.log` is
  emptied each time 1 MiB of it has been read, more than 8 MiB written
  between two reads is skipped (with a line saying how much), lines are cut
  at 4 KiB, and `console.timed.log` is renamed to `console.timed.log.1`
  (replacing the one before) before it passes 4 MiB. Older lines go first.
- **sbxd's events** are the [audit log](#audit-log)'s records for that
  sandbox, from its latest `sandbox.create` on (a sandbox made again in the
  same folder has the same id). Allowed connections and lookups are left
  out (`sbx policy log` has them; refused ones are shown), and so is each
  program it runs (`sbx activity` has those). sbxd's own diagnostic output
  (its stderr, `~/Library/Logs/sbx/` under launchd, the journal under
  systemd) is not included.

`sbx rm` deletes a sandbox's console files with it; its audit records stay.

## Audit log

sbxd appends every security-relevant event to `$SBX_HOME/audit/audit.jsonl`:
sandbox lifecycle and `exec` (program, user), every program a sandbox ran
(`guest.exec`, `guest.exit`, from the [command monitor](#command-monitor)),
`sbx upgrade`, secret and policy changes,
template verification, published ports, and every connection, lookup and
credential injection the gateway allowed or refused. Each line carries the
SHA-256 of the line before it, so editing, removing or reordering lines is
detected:

```bash
sbx audit verify          # audit log intact: 1234 events (seq 1-1234) in 1 file
sbx audit verify --json
```

To keep a copy off the machine (which also catches lines cut off the end),
export the events as OpenTelemetry logs:

```bash
sbxd --otlp-endpoint http://collector.example:4318/v1/logs
# or the standard variables: OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_EXPORTER_OTLP_HEADERS
```
