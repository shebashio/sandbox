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
