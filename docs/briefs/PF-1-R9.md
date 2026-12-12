# Brief PF-1 R9: Helper socket: no window between bind and mode or group

Fact: crates/pfarm-helper/src/main.rs: std::os::unix::fs::chown(path, None, Some(gid))
Fact: docs/INVARIANTS.md: Commands to the system (nft, conntrack, systemctl) are built as argument vectors, never shell strings.

Interface: crates/pfarm-helper/src/main.rs: pub fn bind(path: &Path) -> Result<UnixListener, String>

## Notes for the author

- Source: the PF-1 security review (finding PF1-S1, Medium). The root helper binds the socket and then calls
  path-based `set_permissions(0o660)` and `chown`. Both follow symbolic links. If the unprivileged console process
  were compromised and could write the socket directory, it could swap the socket for a link between the bind and
  those calls and have root change the mode and group of another file.
- Fix: create the socket with the right mode in the bind (umask `0o117` around the bind, restored after it) and set
  the group without following a link (`std::os::unix::fs::lchown`, or `fchown` on the listener's descriptor if that
  works for a bound Unix socket on Linux: check, do not assume). The crate already depends on `libc`.
- umask is process-wide: set and restore it in the smallest span, before any other thread is started if the code
  allows, and say in a comment why.
- Do not tighten the socket directory rule in this row: the units and install script are not in the repo, and a
  helper that starts today must still start.
- Keep the change inside `crates/pfarm-helper/src/main.rs`. Use Context7 for the std and libc calls.

## Bar

Bar: The helper socket gets mode 0660 from the bind itself: the process umask is set to 0o117 for the bind and restored right after it, and no path-based chmod (set_permissions on the socket path) runs after the bind.
Bar: The socket group is set without following a symbolic link (lchown or a call on the socket file descriptor). A Linux unit test shows that the group-setting step, applied to a path that is a symbolic link to another file, leaves the mode, owner and group of that other file unchanged.
Bar: No other behaviour changes: the request protocol, the commands the helper runs, the capture code and the socket directory rule accept and refuse exactly what they do today (a helper that starts today still starts); no new dependency.
Bar: python tools/dev.py check passes (cargo fmt --all --check, cargo clippy --all-targets -- -D warnings, cargo test --all).
