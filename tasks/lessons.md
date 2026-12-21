# Lessons

## 2026-12-15 — Language and tracking

- **Language: Rust (or lower), not Go.** First design draft defaulted to Go
  because the reference ecosystem (vz bindings, gvisor-tap-vsock) is Go. Austin
  wants Rust or lower for this product.
  Rule: write all SHE BASH Sandbox code in Rust. Pick Rust crates
  (objc2-virtualization, smoltcp, rustls, tonic) over Go equivalents; do not
  propose a Go component without asking.
- **Tracking: digin, not Linear.** The `ops-worktracking` standard says Linear;
  Austin overrides it for this project.
  Rule: one digin issue per milestone/task, status kept in step with real
  phase, `Refs: <digin key>` in commit footers.

## 2026-12-16 — Pushing to a merged branch

- **Commits pushed after a squash-merge are lost silently.** #16 merged
  while two more commits were on their way; `delete_branch_on_merge`
  removed the branch, the push re-created it, and editing the merged PR's
  body hid the gap until the release tag was about to be cut.
  Rule: before every push to a PR branch, check `gh pr view --json state`;
  if it is not OPEN, branch from the new `main` and open a new PR. Before
  tagging, confirm the change the tag depends on is on `origin/main`.

## Interactive local previews
- A loopback link alone does not transfer the sbx session to another browser. Verify a reload and a real navigation, and use the native sign-in flow for a separate browser.

## Continuing product work
- Treat a completed milestone as a checkpoint. Reassess remaining evidence and keep taking authorized steps without routine confirmation.
