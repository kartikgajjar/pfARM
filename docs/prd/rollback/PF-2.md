# Rollback: PF-2

What can go wrong on the router: the capture uses too much CPU, a crash loop of pfarm-helper, or wrong names on the
Traffic page.

## Fast rollback: capture off (seconds)

1. Remove `--capture-if <LAN_IF>` from the ExecStart line of the pfarm-helper unit.
2. `sudo systemctl daemon-reload && sudo systemctl restart pfarm-helper pfarm`.

The helper then reports capture "off"; the Traffic page keeps working with protocols guessed from ports and names
from DNS and PTR (the PF-1 R5 behaviour). No firewall, DHCP or DNS setting is touched by PF-2 (U29), so there is
nothing else to undo.

## Full rollback: the previous version (minutes)

1. Build the previous version from git: the PF-1 R7 merge (pfArm 0.2.0 before PF-2) with
   `cargo zigbuild --release --target aarch64-unknown-linux-musl`.
2. Copy pfarm and pfarm-helper to the router and run the same install script (one sudo), with the helper unit
   without `--capture-if`.

History files stay readable: PF-2 added fields only, and older builds ignore unknown fields.

## Rehearsal

- 2026-12-12: the previous version (PF-1 R7 merge) was rebuilt from git in a clean worktree for
  aarch64-unknown-linux-musl: success in 2 min 28 s.
- Capture off is the helper's default (no `--capture-if`); the helper's tests cover the off state and pfarm's tests
  cover a helper answer with capture off.
- Not rehearsed on the router itself: the real router is never a test target (AGENTS.md); a rollback there is a
  deploy and waits for the user.
