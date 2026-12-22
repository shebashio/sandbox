# Workbench sign-in

This is a deployment example. In a private deployment copy, replace
`example.org` throughout the configuration, edge source and tests with a
domain you control. Replace `sbxowner` consistently with your dedicated
non-root operator account, including the SMTP service user. Keep the exact
host, issuer, callback and account checks in place. Rebuild the edge after
any hostname change. Keep the private copy and generated state out of Git.

Authelia authenticates the operator at `auth.example.org`. Cloudflare Tunnel
delivers HTTPS traffic for that host and `sbx.example.org` to the existing
Traefik instance. Cloudflare identity headers have no authority.

Traefik accepts only the connector IP and HTTPS visitor header. Both containers
use the private internal Docker network with no published ports. The gateway
passes browser authorization codes to Authelia on this network. It forwards
access tokens over a pinned TLS connection through an owner-only SSH socket
to the cluster Service. The host and its Docker and reverse proxy administrators
are trusted. The gateway holds no cluster client certificate or SSH key.
The single workbench connector, SSH relay, Authelia SQLite database and
gateway are availability dependencies even with the two API replicas.

## First installation on workbench

Use an owner-only directory at `~/sbx-auth`. Copy this directory's tracked
files, excluding all generated files. The scripts assume the existing pinned
lab SSH setup in `~/sbx-native-p0`, user systemd with lingering, Docker
Compose, Python 3, libargon2, OpenSSL, synchronized host time and Traefik's
watched file directory. Build from the checksum-pinned source and Go toolchain
to include runtime security updates. Scan both images before routing traffic.

```sh
umask 077
cd ~/sbx-auth
./build.sh
docker build --platform linux/amd64 -f Edge.Dockerfile -t sbx-workbench-edge:1 edge
./initialize
docker compose run --rm --no-deps authelia config validate --config /config/configuration.yml --config.experimental.filters template
docker compose up -d --wait authelia
docker compose exec -T authelia /app/authelia storage user identifiers add sbxowner --config /config/configuration.yml --config.experimental.filters template
./install-relay
docker compose -f compose.yaml -f edge.yaml up -d --wait
```

Export the independently verified lab kube-system UID as `P0_UID` before
running the relay installer. The initializer refuses to replace existing
state. It creates a disabled account without any operator group, mounts
fresh local secrets read-only and uses a dedicated SQLite directory.
Run `python3 trust.py` on workbench to export the public key, operator UUID
and issuer pins. Transfer its JSON over the pinned connection as the
`oauth.json` key of the existing SBX Secret. Follow the
[Helm guide](../../helm/sbx/README.md#optional-oauth-cli-access) to enable
OAuth and verify mTLS on both replicas before adding routes.

Run `./route auth` and `./route sbx` once. Each refuses to overwrite an
existing file and only joins Traefik to the private network if needed.
Run `./smoke` to test from the connector network and verify direct requests
fail. The script enters only the connector network namespace. It uses no
login credentials. Recheck the source address and network membership after
either connector or proxy recreation. Repeat the checks before accepting
public traffic. The existing wildcard tunnel forwards to Traefik. Keep the
wildcard Access policy intact for all other applications. Only these two
exact hosts should reach the authenticated origins without Access sign-in.
Do not enable caching or request-body, cookie, authorization or query logging.

## Enroll and sign in

Run `ssh -t workbench 'cd ~/sbx-auth && ./enroll'` in an interactive terminal.
This atomically sets the owner's Argon2id hash and operator group once.
No password reset service is exposed. Keep the password in your own manager.
Verify the public issuer returns JSON and SBX redirects to that issuer.
Log in as `sbxowner` at the issuer, then register a second factor. With the SMTP overlay, the enrollment code arrives from
`welcome@auth.example.org` at the enrolled owner's address. Older notifications
stay in the private filesystem notifier. Only installations without the SMTP
overlay still write new notifications to `~/sbx-auth/state/notifications.txt`.
Use the newest verification code only in Authelia. Both clients require two
factors and explicit consent.

Open `https://sbx.example.org/` or use an OAuth-capable build of the CLI.

```sh
sbx login --cluster workbench --origin https://sbx.example.org \
  --issuer https://auth.example.org --client-id sbx-cli --audience urn:sbx:workbench
sbx ls
```

Browser access uses S256 PKCE and host-only HTTP-only cookies. CLI access
uses a device grant. Only approve a code you initiated. Tokens expire after
five minutes. Sign in again to reconnect, including terminals. `sbx logout`
clears the CLI credential. Use `sbx --local` for explicitly local work.

## Email verification on workbench

[Cloudflare SMTP submission](https://developers.cloudflare.com/email-service/api/send-emails/smtp/)
requires a sending domain, an email sending token and, where applicable, a
verified recipient. Use only the email sending permission. The account owner
must already be enrolled. Keep the active login page closed during a notifier
change, which restarts Authelia and invalidates in-memory login sessions.

Feed the token without a trailing newline from a private credential source
over pinned SSH directly to the following encryption command on workbench.
Do not pass a token on the command line or print it.

```sh
umask 077
cd ~/sbx-auth
sudo -n systemd-creds encrypt --name=sbx-smtp --with-key=host - - > private/smtp.cred
```

Run the installer once on a fresh SMTP setup. It installs a host-encrypted
systemd credential and binds a socket to the gateway of the existing
private Docker bridge. The bridge has no default route. The only permitted
SMTP destination through the socket is `smtp.mx.cloudflare.net:465`.
Authelia verifies the upstream certificate with implicit TLS. The gateway
and Traefik cannot read the password. The socket forwards encrypted bytes.
The owner address is used only for the [Authelia startup envelope check](https://www.authelia.com/configuration/notifications/smtp/#startup_check_address)
and normal account notifications.

```sh
./install-smtp
docker compose run --rm --no-deps authelia config validate --config /config/configuration.yml --config.experimental.filters template
docker compose up -d --no-deps --wait --force-recreate authelia
./smoke
```

The installer sets `COMPOSE_FILE` in the private project environment so
subsequent normal Compose updates include the SMTP overlay. Explicit
`-f` lists override this selection. Keep the bridge intact. If its ID or
subnet changes, refresh the binding and `SBX_MAIL_GATEWAY` before
restarting the socket and Authelia. Refresh `./smtp-recipient` if the
enrolled address changes. Credential rotation requires replacing the
encrypted credential under `/etc/credstore.encrypted`, restarting
`sbx-auth-credential.service` and recreating Authelia. Keep recovery
material in a protected credential manager. The ciphertext is host-bound.
To restore local notifications remove the `COMPOSE_FILE` override and
recreate only Authelia with `-f compose.yaml -f edge.yaml`. Never disable
MFA or TLS verification to recover from an email outage.

## Verification and recovery

Run `python3 -IB - < test-grants.py` from workbench for the disposable
grant tests. It requires the system Python cryptography package and tmpfs.
Run `go test -race ./...` and `go vet ./...` in the edge module.

Before migration, stop only these two Compose services, back up the owner-only
identities, state and private directories together to encrypted storage, and
restore permissions before restarting. Losing the storage key or opaque IDs
breaks access. Do not rerun initialization against existing state. Keep the
same UID and validate the exported identity against the cluster pin.

For rollback, withdraw just the two dedicated Traefik route files and
restore their previous Cloudflare policy. Stop the edge service and the
user relay. Roll the API back to its previously verified Helm revision with
OAuth disabled, then recheck pinned mTLS and both original volumes. Leave
the Auth database, secrets, sandbox storage and other applications intact.
