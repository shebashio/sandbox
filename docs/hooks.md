# Local lifecycle webhooks

Delivery is off by default. In the local Hooks page, save one receiver, or pipe
its URL from a secret manager to `sbx hooks enable` on stdin. Use
`sbx hooks status` to check the saved host and `sbx hooks disable` to forget it.
The full URL is stored in plaintext in the selected sbx home's `hooks.url`
(owner only, mode 0600). Keep that directory private.

Run **one** `sbx hooks run` in the foreground against the same home. The web
server only manages settings. The worker reloads settings between polls.
Ctrl-C stops it. Disabling does not cancel a request already in flight.

The worker polls sbxd List every two seconds after the previous batch finishes.
The first successful poll after startup or endpoint change sets a silent baseline.
A new ID emits `sandbox.created`, followed by its observed state if different.
State events use `sandbox.starting`, `sandbox.running`, `sandbox.stopping`,
`sandbox.stopped` and `sandbox.error`. JSON POST example

```json
{"event":"sandbox.running","id":"abc123","state":"running"}
```

`sandbox.removed` omits state. No names, workspaces or error details are sent.
Delivery is sequential and best effort. Short transitions can be missed.
Failed polls preserve the baseline. Failed deliveries are logged to stderr
and dropped without retries. Invalid local configuration stops the worker.

Use HTTPS on implicit port 443, a lowercase public DNS name with a public
IPv4 address and a nonempty path using letters, digits and `/._~-` only.
No userinfo, query, fragment, proxies or redirects. The worker pins a checked
address and uses system `/usr/bin/curl` with certificate verification, a
2-second connect limit, 5-second transfer limit and 7-second overall deadline
including DNS. Only 2xx succeeds. Payloads are unsigned.

On loopback `sbx web` only, authenticated `GET /api/v1/hooks` returns
`{"enabled":false,"host":null}` or the enabled flag and hostname.
`PUT /api/v1/hooks` requires the session cookie, JSON and `X-SBX-Request: 1`.
Send `{"enabled":true,"url":"https://hooks.example.org/path"}` to enable
or replace, or `{"enabled":false}` to remove. Responses never return the path.
