# Sandbox blueprints

A blueprint saves creation settings. Each local launch requires a workspace.
Choose a new sandbox name to apply settings to a fresh sandbox. As with
`sbx run`, resuming an existing sandbox keeps its original settings.

```sh
sbx blueprint save dev --template claude --cpus 4 --memory 4096 --policy balanced --idle-stop 1h
sbx blueprint list
sbx blueprint run dev ./project --name project-dev
sbx blueprint export dev > dev.json
sbx blueprint delete dev
sbx blueprint import dev.json
```

In **New sandbox**, expand **Blueprints** to apply, save, import or export
settings. Saving does not create a sandbox. Applying clears the workspace,
repository and sandbox name. The local **Blueprints** page also lists and
deletes entries. Hosted sessions support JSON import and export only, ignore
local clone mode and require any repository to be entered separately.
Review imported settings and check the named egress policy on the destination.

## Portable JSON

```json
{"name":"dev","template":"claude","cpus":4,"memoryMib":4096,"policy":"balanced","idleStop":"1h","gitClone":false}
```

Only name and template are required. Names and nonempty policy identifiers use
1–32 lowercase letters, digits or dashes, beginning with a letter or digit.
Templates are base, claude, codex and gemini. Choose 1–64 CPUs and 2048, 4096,
8192 or 16384 MiB. Zero uses daemon defaults. Idle stop accepts an empty
default, `off` or 1m–30d with descending units such as `1h30m`. Clone defaults
to false. Imports are limited to 4 KiB. Unknown fields, including credentials,
paths and repository URLs, are rejected. Never put secrets in identifiers.

## Local storage and API

The CLI and local web server share `blueprints/<name>.json` under the selected
SBX home (`--home`, `SBX_HOME`, then the platform default). The directory is
0700 and files are 0600. Saves are atomic and refuse existing names. Save a
copy under a new name before deleting an older entry. If listing fails, check
ownership, permissions and JSON in that directory. Move invalid files aside.

Authenticated local sessions can GET the array or POST one object at
`/api/v1/blueprints` and GET or DELETE `/api/v1/blueprints/{name}`. Mutations
use JSON and `X-SBX-Request: 1`. Duplicate saves return 409. Launch uses the
existing sandbox creation API. Deleting settings leaves sandboxes intact.
