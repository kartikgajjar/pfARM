# Rollback: PF-1

What can go wrong on the router after v0.3.0: the console does not start, the helper refuses to start, logins are
refused, or a page is wrong. PF-1 is read-only (U20): it changes no firewall, DHCP or DNS setting, so a rollback
touches only the two pfArm services.

What v0.3.0 changes against v0.2.0 (the version running before): the version number, the helper socket's creation
(mode from the bind with umask 0117, group by `lchown`; PF-1 R9) and two server limits (30 s for a request, 8 open
connections for one address; PF-1 R10).

## Fast rollback: stop the console (seconds)

1. `sudo systemctl stop pfarm pfarm-helper`.

The router keeps routing, filtering, and serving DHCP and DNS: none of them depends on pfArm. The console is
away until it is started again.

## Full rollback: the previous version (minutes)

1. Build the previous version from git: tag `v0.2.0` in a clean worktree, `python packaging/cross-build.py`
   (aarch64-unknown-linux-musl). v0.2.0 has no release assets, so it is built, not downloaded.
2. Copy pfarm and pfarm-helper to the router and run the same install script (one sudo); restart the two units.
3. Check `pfarm --version` and the page footer: both print 0.2.0.

State stays usable in both directions: v0.3.0 changes no file format (history files, certificate, password hash,
config), so v0.2.0 reads everything v0.3.0 wrote.

## Rehearsal

- 2026-12-12: tag `v0.2.0` was checked out in a clean worktree and built with its own `packaging/cross-build.py`
  for aarch64-unknown-linux-musl on the laptop: success in 2 min 50 s (pfarm 2,193,352 bytes, pfarm-helper
  433,256 bytes).
- The built binaries were not started (they are arm64 Linux; the laptop is not).
- Not rehearsed on the router itself: the real router is never a test target (AGENTS.md); a rollback there is a
  deploy and waits for the user.
- Not in the repo: the systemd units and the install script (security review PF-1, finding PF1-S8). The steps above
  name them as they are on the router today.
