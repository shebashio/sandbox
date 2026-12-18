# Security model

What stands between an agent and your machine, and the trade-offs we made. The full design is in [design.md](design.md).

- **Boundary**: each sandbox is a hardware-virtualized VM. Its channels to
  the host are vsock (the guest API accepts connections only from the host
  CID) and one virtio-net device whose other end is sbxd's userspace gateway,
  not the host's network: no bridge, NAT or vmnet. Every DNS answer and TCP
  connection is decided there against the egress policy; the gateway resolves
  names on the host and checks the resolved addresses again, so DNS rebinding
  cannot reach private, loopback or metadata addresses.
- **Local API**: `sbxd` listens on `$SBX_HOME/sbxd.sock` inside a `0700`
  directory; the socket is `0600` and every call is checked against the
  caller's uid (`SO_PEERCRED`/`getpeereid`). sbxd refuses to start if
  `$SBX_HOME` is readable by others.
- **Workspaces**: only the directories you name are shared, mounted
  `nosuid,nodev`. Refused: files, `/`, your home directory and its ancestors,
  credential directories in home (`.ssh`, `.aws`, `.config`, `.docker`,
  `.gnupg`, `.kube`, `Library`, …) and socket directories. Mount targets cannot
  land on or above guest system paths. `:ro` is set on the VZ share itself as
  well as on the guest mount.
- **Web UI** (`sbx web`, [web-api.md](web-api.md)): binds loopback only
  unless told otherwise with `--i-know-this-is-exposed`. Each run makes a
  256-bit token, hands it to the browser through a `0600` file (never argv),
  and trades it once for an `HttpOnly; SameSite=Strict` session cookie
  (compared in constant time, never logged). Every request must name an
  allowed `Host` (DNS rebinding); every non-GET request must carry
  `X-SBX-Request: 1` and, with an `Origin`, our own; the terminal WebSocket
  must carry our `Origin`. Pages are served with `default-src 'self'`,
  `script-src 'self'`, `frame-ancestors 'none'`, `nosniff`, `no-referrer`;
  `style-src` allows inline styles because the terminal (xterm.js) sets them.
  API responses are `no-store`; bodies are capped at 1 MiB; the JSON decoder
  rejects unknown fields; only an allowlisted set of unary calls is reachable
  (`Exec` only through the terminal). Secret values are write-only. Mutating
  calls are logged with a request id and the target, never the values.
- **Hosted service** (`sbx-api`, [design §11](design.md#11-hosted-v2)):
  plain HTTP on loopback, reachable only through cloudflared behind
  Cloudflare Access. Every request's `Cf-Access-Jwt-Assertion` is verified
  (RS256, the team's JWKS, `aud`, `iss`, `exp`/`nbf` with 60 s leeway). The
  keys are fetched at most every 30 s, whether or not the last try worked;
  while the certs URL is down the last keys are used for up to 24 hours,
  then every sign-in is refused. The person is the email in the token,
  never a plain header. Pages add HSTS and accept only
  `https://` origins. Each tenant is its own Linux user running its own sbxd;
  its socket admits that user and the sbx-api user only, so tenants are
  separated by the kernel, not by sbx-api alone. sbx-api checks the other
  way too: it talks to a tenant's socket only if the process serving it
  runs as that tenant's uid, and sbxd binds a shared socket only in a real
  directory of its own that nobody else can change. Hosted sbxd makes
  workspaces itself and refuses host paths, mounts and published ports; a
  repository is cloned inside the sandbox, under its egress policy.
  Quotas (checked and applied under a per-tenant lock, so calls made at
  once cannot share one slot), a per-person rate limit, and per-tenant caps
  on terminals (8) and live views (16) bound what one person can use; a
  suspension waits for calls in flight, then stops what runs. Tenant
  creation is CLI only and needs root, and the server refuses to run as
  root. Even the CLI keeps root to the host operations (useradd, systemctl,
  userdel, moving a removed tenant's home aside), each given only a tenant
  number; it opens the store and the audit log, which live in the service
  user's directories, as that user, so links planted there cannot steer a
  write by root. A removed tenant's home is kept, owned by root, so a later
  user given the same uid cannot read it. The tenant database is `0600`. `--insecure-test-issuer` (local keys,
  `http` origins) exists for tests and is never packaged.
- **No host environment crosses into the guest**: exec forwards only `TERM`,
  plus sbxd's own CA-bundle variables and secret placeholders.
- **Secrets**: stored values never reach the guest (env, disk, logs or the
  API); only placeholders do. The gateway swaps them in only for HTTPS to the
  service's own hosts (a custom secret's: the hosts and headers it was stored
  for, never every host), after verifying the real server, and logs the service
  name, never the value. Each sandbox has its own CA, valid only for it; the
  private key stays on the host.
- **Logs**: structured JSON to stderr with `event`, `sandbox` fields; exec logs
  the program name only, never the arguments (they can carry secrets).
- **Guest user**: commands run as `agent`, which has your host uid/gid
  (virtio-fs on VZ has no id mapping) and passwordless sudo, as in Docker
  Sandboxes: the VM is the boundary, not the guest user. Only `agent` and
  `root` are accepted for `-u`.
- **Agents and Docker**: agent CLIs run with their own approval prompts off,
  and the agent can use the in-VM Docker engine (root in the guest, as sudo
  already is). Neither widens the boundary: containers share the VM's
  kernel, network gateway and policy, and the host Docker socket is never
  shared. The launcher lets npm run only the vendor package's install script.
- **Templates**: signature-verified with the Sigstore public-good trust root
  (fetched over TUF) against the trust policy, over the exact digest that is
  then pulled. Blobs are stored only under their verified sha256 (a registry
  cannot choose file names); downloads stop at the size the manifest declared;
  layer count and total size are capped.
- **Advisory exception**: `RUSTSEC-2023-0071` (rsa, Marvin) is ignored in
  `deny.toml` / `.cargo/audit.toml`: it reaches us only through sigstore's
  unused interactive-signing dependency (`openidconnect`); sbxd does no RSA
  private-key operations.
- **Supply chain**: every crate vetted with Sonatype before it was added;
  `cargo deny` blocks copyleft licences and unknown sources; the kernel
  tarball is pinned to a sha256 from kernel.org's signed checksum list; the
  build base image is pinned by digest.
