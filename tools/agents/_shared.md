## Rules every pfARM agent follows

- The repo is public. Never write home-network details into a tracked file: MACs, internal IPs, IPv6 prefixes,
  leases, hostnames, serials, account or key names. Use placeholders (`<LAN_CIDR>`, `<ROUTER_HOST>`,
  `00:00:5e:00:53:01`). Never read `background/` or `.factory/private-values.txt` unless the lead's brief says so,
  and never copy from them verbatim.
- No secrets in files, logs or chat. The user types passwords themselves.
- Never touch a live router, gateway or access point. The real router is never a test target.
- Never start a shell command with `cd`; use absolute paths and `git -C <dir>`. Write scripts with the file
  tools, never with a heredoc. Files are UTF-8 with LF line endings.
- Never run a command that asks for permission: `wsl`, `docker`, `ssh`, `scp`, `sudo`, `apt`, `rustup`,
  `cargo install`, `pip install`, `winget`, `git reset --hard`. Nobody is there to answer, and one such word
  anywhere in a command line (after a `;`, `&&` or `|` too) makes the whole line wait for hours. Linux runs go
  through `python tools/linux_proof.py <worktree>`. If the row cannot be done without one of them, stop and
  report it.
- No sleep loops or polling. No `--no-verify`. No force-push. No AI co-author trailer in commits.
- Facts come from files you have read, cited as `path:line`. Say "Unknown" rather than guess.
- For crate and library docs use Context7 before writing code against an API.
- Factory state is changed only through these commands:

```
{{STATUS_USAGE}}
```
