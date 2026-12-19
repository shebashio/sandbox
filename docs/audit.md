# Local audit search

Open **Audit** in the local web UI or read the daemon’s audit directory directly.

```sh
sbx audit search --q exec --sandbox 6898 --limit 25 --json
sbx audit search --kind sandbox.stop --level info --since 2026-12-01T00:00:00Z
sbx audit verify --json
```

The authenticated local endpoint `POST /api/v1/audit/search` takes JSON and the
usual `X-SBX-Request: 1` header. Send `{}` for the latest 50 events. Optional
keys match CLI flags without the dashes. Combine `q` (case-insensitive substring
of any displayed field), `sandbox` (ID prefix), exact `kind`, case-insensitive
`level`, inclusive UTC `since` and `until` (Z, millisecond precision), `limit`
(1–200) and `before` (exclusive sequence). Text filters allow 128 bytes each.

CLI JSON and HTTP return newest-first `entries`, `verified_records`,
`from_genesis` and `next_before`. Pass a non-null cursor as `before` with the
same filters for older matches. Search exposes only sequence, UTC timestamp,
known event kind, severity and 12-digit hexadecimal sandbox ID. Unknown kinds
appear as `unknown`. Commands, targets and other event fields cannot be searched
or returned. Avoid putting sensitive values in CLI arguments.

Every page scans and verifies all retained files. The web server allows one scan
at a time (429 when busy). Missing logs return 404. Read or integrity failures
return 500 without partial results. Retry after rotation or a concurrent write,
then run `sbx audit verify` for diagnostics. A false `from_genesis` means earlier
history is absent. Local verification cannot detect tail deletion or a fully
rewritten chain without an independent witness.
