# SBX control release for the workbench lab

This standalone chart runs the web UI and API in the dedicated P2 lab. The
default render is empty. The active release creates a Deployment, a ClusterIP
Service, a tokenless ServiceAccount, a disruption budget and two NetworkPolicies.
Use the release name for the Service and Deployment. Use a dedicated, existing
control namespace, separate from KubeVirt and every guest namespace.

The [platform plan](../../../docs/kubernetes-plan.md) assigns guest lifecycle,
storage and fencing to the external operator. This release has no Kubernetes
API grants, CRDs, tenant resources, persistent volumes, hooks or dependencies.
The operator, node firewall, trust provisioning, image verification, monitoring
and admission controls remain separate responsibilities. The current pilot
uses one pinned mTLS client and one SSH broker profile. An optional OAuth
resource server accepts CLI access tokens. It has no browser OIDC login,
database failover, automated certificate rotation or production support claim.

## Offline review

From the chart directory, run these commands with a local Helm CLI. The
example digest is synthetic. No registry, plugin, Kubernetes client or cluster
access is needed.

```sh
export KUBECONFIG=/dev/null HELM_NO_PLUGINS=1
helm lint --strict .
helm template lab .
helm template lab . -n sbx-control -f examples/workbench.yaml
bash tests/offline.sh
helm template lab . -n sbx-control -f examples/workbench.yaml --set oauthEnabled=true
```

The chart targets Linux on Kubernetes 1.30 or newer for stable topology spread
with two minimum domains. The lab target is K3s 1.37 on two virtual nodes
sharing a physical host. Offline rendering cannot attest the installed CNI,
Secret, image contents, scheduler, node placement or actual mTLS handshake.

## Activation contract

Start with [examples/workbench.yaml](examples/workbench.yaml). Pass all seven
values explicitly for an active release. Keep operator values outside the chart.

| Key | Meaning |
| --- | --- |
| `enabled` | Boolean. Only `true` renders resources. |
| `image` | Qualified `registry/repository[:tag]@sha256:<64 lowercase hex>`. Import the exact verified digest on **both** nodes before activation. Both containers use `IfNotPresent`, which can attempt a registry pull on a cache miss. |
| `existingSecret` | Name of the dedicated trust Secret in the release namespace. Use a new, immutable Secret name per rotation. |
| `publicHost` | HTTPS authority the client actually presents, such as `localhost:8443`. No scheme or path. Match the server certificate SAN and the browser origin. |
| `brokerIP` | Bare RFC 1918 node IPv4 address. The sole egress rule targets this address on TCP 22. |
| `clusterName` | Approved profile name, e.g. `workbench`. |
| `operatorCIDR` | Single operator IPv4 address or canonical IPv4 CIDR. A bare address becomes a /32. Prefer a /32 and verify the source after any address translation. |
| `oauthEnabled` | Optional boolean, default `false`. Project the additional required key `oauth.json` from `existingSecret` for CLI and optional browser access. |

Create the Secret out of band. Never pass key bytes in Helm values. The
application receives only the following required files under read-only
`/run/sbx-input` with mode 0440 and group 65532.

| Secret key | Required contents |
| --- | --- |
| `server.der` | Server leaf certificate, DER |
| `server-key.der` | Matching PKCS#8 private key, DER |
| `client-ca.der` | Dedicated client signing CA certificate, DER |
| `client.der` | Exact authorized client leaf certificate signed by that CA, DER. Keep its private key on the client. |
| `broker-key` | Restricted operator SSH identity for the lab broker |
| `known_hosts` | Approved Ed25519 host key under the SSH alias `sbx-operator` |

The init container runs `/bin/sbx-cluster init-runtime` with only the memory
volume at `/scratch`. It must create `private` owned by UID 65532 with mode
0700 or 2700 when the volume inherits setgid. The main container mounts only this
subdirectory at `/run/sbx` and generates `profiles.json` and its SSH config.
Both run as 65532 with a read-only root and no Linux capabilities. The main
container alone has the Secret. No Kubernetes token is mounted.

## Optional OAuth CLI access

By default, TLS requires the dedicated client CA and exact leaf pin. With
`oauthEnabled: true`, all six files above remain mandatory. The same listener
also allows a client to omit its certificate and present a bearer token.
Any certificate presented must still verify and match the pin. A client with
a certificate must omit `Authorization`. Invalid or mixed credentials fail
closed. Terminate TLS directly at `sbx-cluster` and verify its server
certificate from the CLI. Forwarded identities and proxy headers grant no access.

Provision `oauth.json` out of band. The following illustrates the schema.
Replace the identifiers and modulus with the approved issuer's values.
Keep private signing material at the issuer. Never put a token or JWK in
Helm values.

```json
{
  "issuer": "https://issuer.example.org/lab",
  "audience": "urn:sbx:workbench",
  "operatorSubject": "operator-1",
  "clientId": "sbx-cli",
  "jwks": {
    "keys": [
      {
        "kid": "signing-1", "kty": "RSA", "alg": "RS256", "use": "sig",
        "n": "<unpadded base64url public modulus>", "e": "AQAB"
      }
    ]
  }
}
```

The server reads `/run/sbx-input/oauth.json` at startup. Absence selects
mTLS only. An enabled projection with a missing key prevents the volume
from mounting. Invalid configuration stops startup. Use a nonempty set of
public 2048, 3072 or 4096-bit RSA keys with exponent 65537 and unique key
IDs. The only optional additional field is a distinct `webClientId`. The file limit is 64 KiB. No key
discovery, external authorization calls or additional egress are needed.

Configure the issuer to issue signed JWT access tokens up to 8192 bytes.

- The JOSE header contains only `alg: RS256`, a pinned `kid` and
  `typ: at+jwt` or `typ: application/at+jwt`. Generic JWTs and ID tokens fail.
- `iss` must match the HTTPS issuer exactly. `aud` must name only the
  configured API audience, as a string or one-element array. Use a distinct
  audience and CLI client ID. Require the exact operator `sub` and CLI
  `client_id`. If supplied, `azp` must match that client and `token_use` must
  be `access`. Require `sbx:manage` in exactly one scope representation, a
  space-delimited `scope` string or the Authelia `scp` string array.
- Require integer Unix seconds for `iat` and `exp`. The maximum lifetime is
  300 seconds. Future `iat` or `nbf` and expired tokens fail without clock
  skew allowance. Keep the issuer and nodes synchronized.

All identities map to non-admin tenant `t1`. CLI bearer access requires exactly
one `Authorization: Bearer <access-token>` and one `X-SBX-Request: 1` header,
the configured Host, no Origin and no query string. The only allowed routes are

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/kubernetes` | Discover visible profiles |
| POST | `/api/v1/kubernetes/{cluster}` | Submit a Kubernetes JSON operation |
| GET | `/api/v1/kubernetes/{cluster}/terminal/{id}` | WebSocket upgrade for a 32-character lowercase hex sandbox ID |

Browser sessions use pinned mTLS by default. To enable the
[workbench gateway](../../workbench/auth/README.md), configure a separate
`webClientId` and require authorization code with S256 PKCE at the issuer.
For browser access the gateway removes untrusted headers, supplies
`X-SBX-Web: 1` and sends the access token to the cluster over verified TLS.
The cluster verifies the web client ID and the same issuer, subject, audience
and scope pins even for the SPA. The marker alone conveys no authority.
Browser mode additionally permits the standalone UI and `GET /api/v1/me`.
The same-origin and CSRF requirements for browser writes and terminals apply.
Bearer terminals recheck the same token before starting and every five seconds.
Reconnect with a fresh token after expiry. A changed or unreadable projection
revokes bearer access on the next check. Rotate by deploying a new immutable
`existingSecret` with both trusted public keys, switching the issuer, then
retiring the old key after outstanding tokens expire. For urgent revocation,
drain old pods first. Offline verification cannot see issuer-side revocations.
Set `oauthEnabled: false` and replace both replicas to return to mTLS only.

## Operator checks and recovery

1. Verify the dedicated cluster and namespace, admission restrictions, runtime
   identities, broker host key and image provenance before enabling. Check
   for other policies granting access to these pods. NetworkPolicy allows
   are additive. Disable injection of sidecars or service credentials.
2. Render and review the exact values. Install or upgrade the control release
   in that namespace with Helm wait enabled. Require both replicas Ready on
   different hostnames. During rollout one replica may be unavailable, with
   zero surge. A single eligible hostname leaves a replica Pending.
3. Verify authenticated HTTPS on TCP 8443 and denial with an untrusted client.
   Confirm the operator can reach only the intended profile. Probe HTTP 8081
   directly from the local kubelet via `/healthz` and `/readyz`. The Service
   exposes only 8443. No ingress rule grants 8081 to pods. The local node
   exception permits kubelet probes and may also bypass policy for other
   node traffic. Independently enforce and test the node firewall, including
   broker access. Readiness requires an authenticated broker list
   within two seconds. Test the full guest command path separately.
4. Rotate by changing `existingSecret` and checking both new replicas. For an
   upgrade, retain the previous verified image and compatible, still-trusted
   Secret until validation finishes. Roll back to the last compatible revision
   on failure. Never restore a revoked identity. Drain access first if a trust
   decision changes. Disabling an active release or uninstalling removes
   control resources. Retained workspaces, guest state and the external Secret
   remain outside the release. Replica recovery does not authorize a second
   workspace writer or relocate a guest.
