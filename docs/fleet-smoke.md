# Real-host fleet smoke test

Run from the repository root with a fleet-enabled CLI, Bash, Python 3.8+, jq and OpenSSH. This test boots a real `base` VM and removes its disks. The remote daemon must support saving and resuming guest memory and have the guest assets and access to the base image.

```bash
SBX_BIN="$PWD/target/debug/sbx" scripts/fleet-smoke.sh --real-host \
  my-approved-alias "$HOME/.ssh/config" /run/user/1000/sbx.sock /srv/sbx/fleet-smoke
```

Replace all four arguments. Use an already trusted SSH alias, absolute local SSH config, absolute remote sbxd socket and an **existing, dedicated, empty remote directory**. Use its physical absolute path with only letters, digits, slash, dot, underscore and hyphen. The SSH account needs noninteractive login with a verified host key, shell access to check the directory and permission to forward to the socket. The directory is mounted writable. The script never creates or deletes it.

Reserve the workspace and avoid concurrent sandbox changes on this daemon during the test. The daemon identifies a sandbox by canonical workspace and template. Create can return an existing record, and removal has no atomic ownership precondition. The script checks inventory before Create and requires the expected ID, random name, workspace and template in the reply before starting or cleaning up a VM. It never uses `sbx run`.

The script registers and probes the host in a fresh temporary controller home. It starts a loopback-only `sbx web --no-open`, exchanges the launch token for a session in memory, replaces the temporary registration, probes the new generation and requires HTTP 404 from the old generation. It creates through the new host route and shuts down the controller. The CLI then starts the VM, writes a random marker under `/dev/shm`, stops and starts the VM, verifies the marker, stops and removes the VM, and checks its absence. A cold boot fails the marker check.

Expect `PASS: fleet create, exec, resume and removal`. On failure or interruption the script attempts forced removal only after confirmed creation and a fresh matching inventory check. If Create was interrupted or cleanup failed, inspect the printed name and ID on the trusted daemon before taking any action. The temporary local home is removed on exit. A hard kill can bypass cleanup.

## Linux CI loopback

Set `SBX_SMOKE_REQUIRE_RESUME=1 SBX_SMOKE_FLEET=1` when running
`scripts/vm-smoke.sh` on Linux with KVM. The additional check uses the
throwaway daemon from the VM smoke run. It requires a non-root user with
a private or non-group-writable home, OpenSSH client tools, an installed
`/usr/sbin/sshd`, Python 3 and jq.

The helper starts an unprivileged, key-only OpenSSH server on a temporary
IPv4 loopback port. It uses a private host key, one client key and a
dedicated known_hosts file. The test guest receives a separate workspace
outside the key directory. The helper stops its SSH server and removes the
temporary keys and workspace on exit. It leaves the system SSH service
and the user's SSH settings unchanged.
