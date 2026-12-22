<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/shebash-inline-white.png">
    <img src="docs/assets/shebash-inline-black.png" alt="SHE BASH" width="300">
  </picture>
</p>

<h1 align="center">SHE BASH Sandbox</h1>

<p align="center">
  <b>Let your coding agent run wild. Just not on your Mac.</b><br>
  Every agent gets its own microVM: its own kernel, disk, network and Docker engine.<br>
  Your keys stay on the host. The network is deny-by-default. Resume in under a second.
</p>

<p align="center">
  <a href="https://github.com/shebashio/sandbox/actions/workflows/ci.yml"><img src="https://github.com/shebashio/sandbox/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/macOS_14+-Apple_Silicon-000000?logo=apple&logoColor=white" alt="macOS 14+ on Apple Silicon">
  <img src="https://img.shields.io/badge/Rust-2024-000000?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/SLSA-Build_L2-000000" alt="SLSA Build Level 2">
</p>

<p align="center">
  <img src="docs/assets/demo.gif" alt="sbx boots a microVM for Claude Code, shows the API key is only a placeholder inside it, blocks an unknown host and the cloud metadata address, runs Docker in the VM, and resumes a stopped sandbox in 0.43 seconds" width="100%">
</p>

## Get going

```bash
brew tap shebashio/tap                  # Apple Silicon, macOS 14+
brew trust --formula shebashio/tap/sbx  # Homebrew loads only trusted tap formulae
brew install shebashio/tap/sbx
sbx daemon install                      # start sbxd now and at every login
sbx secret set anthropic                # stored in your keychain, never in the VM
cd ~/code/myapp && sbx run claude .     # Claude Code, approval prompts off, safely boxed
```

If you haven’t set a default network policy, the first interactive `sbx run`
without `--policy` asks you to choose one. Press Enter at `Preset [1]` to
choose `balanced`. For a noninteractive first run, set the default once
with `sbx policy init balanced`.

The first run pulls and verifies the template, builds its disk and installs
Claude Code. After that, `sbx run` is back in seconds.

**Linux** (KVM, Linux 6.8 or later; Ubuntu, Debian, Fedora, RHEL; x86_64 and arm64): `.deb`,
`.rpm` or tarball, then `systemctl --user enable --now sbxd`. See
[docs/linux.md](docs/linux.md).

> **v0.5.1 is a prerelease:** on macOS it is signed ad hoc and shipped through Homebrew only.
> A Developer ID signed, notarized `.pkg` follows. Or build from source:
> [docs/development.md](docs/development.md#build-and-run-from-source-macos-apple-silicon).

## Why

Agents are most useful with their approval prompts off. On your own machine, that is a bad idea.

| | Agent on your Mac | Agent in `sbx` |
|---|---|---|
| **Files** | Your whole home: `~/.ssh`, `~/.aws`, browser profiles | Only the folder you hand it, at the same path |
| **API keys** | In its environment, one `env` away from a leak | A placeholder. The real key is swapped in on the host, for that API only |
| **Network** | Anywhere, including your LAN and cloud metadata | Deny-by-default. Allow-listed hosts only, every connection logged |
| **Docker** | Your Docker socket, which is root on your Mac | Its own engine inside the VM |
| **Blast radius** | Your laptop | A VM you can `sbx rm` |

## What you get

<table>
<tr>
<td width="50%" valign="top">

**🧱 A real VM, not a container**<br>
Apple Virtualization.framework, a Linux 6.18 kernel per sandbox, root and
state disks of its own. No host network: its only NIC goes to a userspace
gateway.

</td>
<td width="50%" valign="top">

**🔑 Credentials that never leave the host**<br>
Keys live in the macOS keychain. The gateway puts the real key into the auth
header only on HTTPS to that API's own hosts, after verifying them. Inside
the VM there is nothing but a placeholder to steal.

</td>
</tr>
<tr>
<td valign="top">

**🌐 Egress you decide**<br>
Presets (`balanced`, `allow-all`, `deny-all`) plus your own rules. Private
networks, the host and cloud metadata are blocked under every preset.
`sbx policy log -f` shows every decision live.

</td>
<td valign="top">

**🐳 Docker inside**<br>
Every agent template runs `dockerd` in the VM, so `docker build`, `compose`
and `buildx` just work. Its traffic obeys the same policy.

</td>
</tr>
<tr>
<td valign="top">

**⚡ Sub-second resume**<br>
`sbx stop` saves the whole VM. `sbx start` picks up where it left off, with
processes, `/tmp` and running containers intact.

</td>
<td valign="top">

**🧾 Tamper-evident audit log**<br>
Every command the agent runs, every secret, policy change and connection
goes into a hash chain; `sbx activity -f` shows the commands live.
`sbx audit verify` checks it, and you can ship a copy out over OpenTelemetry.

</td>
</tr>
<tr>
<td valign="top">

**✍️ Signed templates only**<br>
Templates are OCI images. They are pulled only after their cosign signature
is verified against your trust policy, by digest.

</td>
<td valign="top">

**📂 Live folder or a clone**<br>
Share your workspace live, or `--clone` the repo and `git fetch` the agent's
commits back when you are ready.

</td>
</tr>
</table>

## Pick your agent

```bash
sbx run claude .                 # Claude Code      (secret: anthropic)
sbx run codex ~/src/api          # Codex CLI        (secret: openai)
sbx run gemini .                 # Gemini CLI       (secret: google)
sbx run base .                   # just a shell: bash, git, curl, jq, sudo
sbx run claude . -- --continue   # anything after -- goes to the agent
```

Bring your own image too: `sbx run ghcr.io/acme/agent@sha256:… .` with a
[trust rule](docs/guide.md#trust-policy) for its signer.

## Cheat sheet

| Do this | With |
|---|---|
| Start or reattach | `sbx run claude .` |
| Dashboard: every sandbox, live CPU/memory, network log | `sbx` |
| The same in a browser, with a terminal | `sbx web` |
| [Connect a host over SSH](docs/web-api.md#add-a-host-over-ssh) | `sbx host connect` or **Hosts → Add host** |
| List sandboxes across all hosts | `sbx host sandboxes` or **Fleet** |
| Combine local, SSH and configured Kubernetes sandboxes | `sbx --local ls --all` |
| [Select a Kubernetes cluster](crates/sbx/README.md) | `sbx --cluster workbench ls` · `sbx --cluster workbench shell demo` |
| Reattach to an agent by name | `sbx attach myapp-claude` |
| See what's running | `sbx ls` |
| See how a sandbox was made | `sbx inspect myapp-claude` |
| Run a command inside | `sbx exec myapp-claude -- npm test` |
| Open a shell | `sbx shell myapp-claude` |
| Pause and resume | `sbx stop myapp-claude` · `sbx start myapp-claude` |
| Stop it when idle (saved; resumes on next start) | `sbx idle myapp-claude 30m` |
| Snapshot it, roll it back | `sbx checkpoint myapp-claude before-refactor` · `sbx restore myapp-claude before-refactor` |
| Throw it away | `sbx rm --force myapp-claude` |
| Open a dev server port | `sbx port publish myapp-claude 3000` |
| Copy a policy to edit, make it the default | `sbx policy create mine --from balanced` · `sbx policy use mine --default` |
| Allow a host | `sbx policy allow network --policy mine api.example.com` |
| Start a sandbox on another policy | `sbx run claude . --policy deny-all` |
| Watch the network | `sbx policy log -f` |
| See every command the agent runs | `sbx activity myapp-claude -f` |
| Read what a sandbox logged (boot, sbxd's events) | `sbx logs myapp-claude -f` |
| Give an older sandbox the command monitor | `sbx stop myapp-claude` · `sbx upgrade myapp-claude` |
| Store a key | `sbx secret set github` (or `gh auth token \| sbx secret set github`) |
| Store a key for any API | `sbx secret set-custom --host api.example.com --env API_KEY` |
| Check the audit trail | `sbx audit verify` |
| Check the machine | `sbx doctor` |

## How it works

```mermaid
flowchart TD
  subgraph Mac["Your Mac"]
    CLI["sbx"] -->|unix socket, your uid only| D["sbxd"]
    D --- K[("Keychain")]
    D --- A[("Audit log")]
    D --- GW["Gateway: DNS, egress policy, key swap"]
  end
  subgraph VM["microVM, one per sandbox"]
    I["sbx-init (PID 1)"] --> AG["claude / codex / gemini"]
    I --> DK["dockerd"]
  end
  D -->|vsock| I
  VM -->|only NIC| GW
  GW -->|allowed hosts only| NET(("Internet"))
```

`sbxd` owns every sandbox. It boots each VM from a copy-on-write clone of a
verified template disk, talks to `sbx-init` over vsock, and runs the VM's
entire network in userspace, so nothing reaches the internet that the policy
did not allow. The full design is in [docs/design.md](docs/design.md).

## Docs

| | |
|---|---|
| 📘 [User guide](docs/guide.md) | Install, workspaces, agents, templates, policy, ports, secrets, audit |
| 🛡️ [Security model](docs/security.md) | The boundary, and the trade-offs we made |
| 🔧 [Operations](docs/operations.md) | Symptoms, where to look, where state lives |
| 🛠️ [Development](docs/development.md) | Build from source, tests, fuzzing, releasing, re-recording this demo |
| 📐 [Design](docs/design.md) | Architecture and the reasoning behind it |
| 🌐 [Web API](docs/web-api.md) | The HTTP, SSE and WebSocket API behind `sbx web` |
| [Kubernetes lab](scripts/native-p1/README.md) | KubeVirt workspaces, secure agent gateways and cross-node disk resume |
| [Cluster sign-in](crates/sbx/README.md) | Make the Kubernetes API the primary CLI target using OAuth |
| [Standalone Kubernetes portal](scripts/native-p2/README.md) | Unified inventory, [Helm chart](deploy/helm/sbx), API failover and fenced guest recovery on workbench |
| 🏢 [Hosting](docs/hosting.md) | Run the service for others: per-user tenants behind Cloudflare Access |

---

<p align="center">
  Built in Rust by SHE BASH.
</p>
