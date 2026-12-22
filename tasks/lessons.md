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

## Terminal dashboard
- Keep the animated cube and SBX lettering together at the left of the banner and the aligned status rows at the right. Check their actual positions at wide and compact widths.
- A preview that repaints Braille characters as evenly spaced circles hides the gaps that font fallback introduces. Label it as a reconstruction and verify the actual glyphs with the terminal font before describing their appearance.

## Sandbox usability checks
- Run the quick start with an empty policy store and verify guide examples in the actual named image. Check published ports from the host.
- Verify both creation and reuse through the portal. Preserve raw activity while testing display filters against real Docker startup events, and check masked shell syntax in replayed history.

## Remote sandbox creation
- Test the portal's Create and start path with an uncached agent image as well as the CLI base smoke. Verify visible progress and failure recovery in the open dialog.
- A background action must outlive the tab. Verify by closing it before creation completes, reopening it during transfer and checking daemon state independently. Use actual bytes for download percentages.

## Product storytelling
- The agent drop and portal visuals worked. The first script followed features and left the developer’s original task unresolved. Start with an actual developer decision, show what changes with SBX and return to the same task at the end. Let the visuals carry the technical detail.
- For the SBX film, keep the original creative brief in view. The checkout bug and approval fatigue were invented motivations. The ending moved into a separate code review tool. Before scripting another version, distinguish the founder’s reason for building SBX from assumptions about the audience, and make the decisive action something viewers can see SBX do.
- Ground the opening in the shift from suggesting code to running it. Preserve the approved narration, give the central question space and resolve it visually at fleet scale.
- For narration, give the performance space first. Time the edit around the question, pause, impact and brand signature. Keep the last line clear of the fade.
- For a voice-only revision, use the existing shot timing and music stems, and verify that the encoded picture and subtitles are unchanged.
- For a trailer read, prioritize expressive phrasing and contrast between the quiet question and the reveal. Keep delivery natural within the approved cue windows.

## Kubernetes as an SBX target
- A second runtime must join the normal inventory, creation and start flow. A separate navigation entry with a second list and different startup behavior is not parity.
- Verify the shipped chart works with the Mac and local sbxd absent. Distinguish a replica replacement from storage or node failover and preserve old allocations through upgrades.
- Kubernetes parity includes the agent executable, a real PTY and process continuity. Verify each with a running guest and distinguish a RAM-resident pause from a durable checkpoint.
- Validate agent networking beyond executable startup. A durable save must release VM and gateway compute and restore original process state from verified storage. Keep legacy paused guests explicit.
- Exercise resume after the guest has accumulated uptime. Check wall time against the new RTC, clear stale neighbours before enrollment, and require the original process start tick and a memory-only marker after resource release.
- Treat the Kubernetes service as the user-facing authority. Verify CLI requests reach that service and distinguish a pod restart from a checkpoint restored on another physical KVM node.
- For a hosted SBX deployment, keep the roles separate. Authelia is the identity provider on the authentication host. Cloudflare provides tunnel transport. Do not infer that an existing Access wildcard should authenticate SBX.
- Preserve the SBX sidebar and mobile navigation across deployments. Filter entries to the active backend's capabilities and verify each route with its actual data, including on direct loads.
- Compare hosted sandbox interactions against the standard browser dashboard launched by `sbx web`. A shared inventory alone leaves two experiences if selecting a guest opens a separate workspace. Share the detail components and adapt backend capabilities at the data boundary.
- A shared component must use the same public route, transport and typed records. Trace a real allowed and denied destination through storage to the rendered table. Never replace hostnames with a verdict string or infer a destination from a port.
- Ship and test the ordinary `sbx` executable for every backend. Verify interactive PATH resolution and a clean invocation without temporary profile exports. A second backend-specific binary leaves users on the old command even if the code itself is unified.
