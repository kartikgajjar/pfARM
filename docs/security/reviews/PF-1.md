# Security review: PF-1 (read-only router console)

Date: 2026-12-12. Reviewer: an independent review agent (read-only, no network), separate from the authors and the
row verifiers. Scope: crates/pfarm/src (login, password hashing, sessions and cookies, login rate limit, TLS and
certificate, routing, security headers and CSP, templates, helper client, config, history files) and
crates/pfarm-helper/src/main.rs (socket, request protocol, commands run as root, output bounds); intent from
docs/design/PF-1.md, docs/DECISIONS.md U20 to U27, docs/INVARIANTS.md and docs/security/THREAT-MODEL.md. Out of
scope (reviewed in docs/security/reviews/PF-2.md): capture.rs, crates/pfarm-classify, handshakes.rs.

Method: code reading against a hostile LAN host and a logged-out browser: login bypass, session fixation, CSRF,
lockout and memory use of the rate limiter, path traversal, command injection in the helper, the privilege split,
HTML injection through DHCP hostnames and DNS names, secrets in logs, unsafe code, panics reachable from the
network, file permissions. Nothing was built or run. Not read in full: the middle of traffic.rs and version.rs
(searched for unwrap, expect, panic and indexing only; the hits were in tests).

Verdict: ship, after PF1-S1 and PF1-S2 are fixed. Both were fixed in rows PF-1 R9 and R10. The same reviewer read
the merged fixes on `main` (merges 65dfa30 and b62f778), found no new defect, and changed the verdict to: ship.

## Findings

| Id | Severity | Where | Finding | Status |
|---|---|---|---|---|
| PF1-S1 | Medium | crates/pfarm-helper/src/main.rs (bind) | The root helper bound the socket and then set its mode and group by path, following symbolic links. A compromised pfarm process that can write the socket directory could swap the socket for a link and have root change the mode and group of another file. | Fixed in PF-1 R9 (mode from the bind under umask 0117, group by lchown). Re-checked: closed. Residual, Low: the directory rule still accepts a group-writable directory and does not check its owner, so in such a directory a compromised pfarm could stop the helper from starting or replace the socket (it reaches no file outside the directory). Closes with PF1-S8. |
| PF1-S2 | Medium | crates/pfarm/src/server.rs | Only the request head had a time limit and there was no limit per client address: one logged-out LAN host could hold all 64 connections (head of POST /login, then a stalled body) and lock the administrator out. | Fixed in PF-1 R10 (30 s from request head to end of response; 8 open connections for one address, checked before the TLS handshake). Re-checked: closed for one address. Residual, Low: a host that uses 8 or more source addresses (any number inside an IPv6 /64) can still fill the 64 slots (see PF1-S3); the unread-response case has no test and its bound (10 s or 30 s) rests on hyper's behaviour, which was not confirmed from its source. |
| PF1-S3 | Low | crates/pfarm/src/web.rs (login limiter) | The limiter is keyed by exact address: a host with many addresses gets 5 tries for each, and once 1024 addresses are tracked every new client is refused, which locks the administrator out. Attempts queued behind the single Argon2 gate delay a real login. Not confirmed: that 1024 entries can be reached inside the 60 s window. | Open. Suggested: key IPv6 by /64 (also for the connection limit of PF1-S2), a global failure budget, a bound on waiters. |
| PF1-S4 | Low | crates/pfarm/src/web.rs (login) | Login success, failure and refusal (429) are not logged. The threat model asks for it, and the PF-2 review says PF-1 does it: it does not. | Open. |
| PF1-S5 | Low | crates/pfarm/src/history.rs, crates/pfarm/src/tls.rs | History files (device addresses, names, traffic totals) and the state directory are created without a mode, so their permissions follow the umask (usually readable by all local users). The private key is written 0600. | Open. Suggested: files 0600 or 0640, directories 0700 or 0750, or umask 077 at the start of serve. |
| PF1-S6 | Low | crates/pfarm/src/health.rs | df and systemctl are run by bare name (PATH lookup) without a time limit; a hung child blocks the Health page. The arguments are fixed vectors: no injection. | Open. |
| PF1-S7 | Low | crates/pfarm-helper/src/main.rs | The helper serves one connection at a time and waits for a child without a deadline after the read loop; commands inherit the helper's environment. | Open. Suggested: clear the environment, bound the wait. |
| PF1-S8 | Info | packaging/ | The design promises systemd sandboxing, a helper with only CAP_NET_ADMIN, a socket directory owned by root and a password hash file 0600 owned by pfarm. No unit, install script or default config is in the repo, so none of it could be reviewed. The reviewer asks for this before a release meant for others to install. | Open. v0.3.0 has no supported install procedure (README). The units and install script (design row 6) must create the socket directory owned by root and not group-writable, which also closes the PF1-S1 residual. |
| PF1-S9 | Info | crates/pfarm/src/config.rs, crates/pfarm/src/server.rs | LAN-only (invariant 3) is not enforced in code: the default listen address is loopback, but any address is accepted and the peer address is not checked. The firewall's input policy carries the invariant. | Open. |
| PF1-S10 | Info | crates/pfarm/src/web.rs | The code differs from the design record: the CSP is stricter (default-src 'none', frame-ancestors 'none'), and there is no X-Frame-Options, no HSTS and no __Host- cookie prefix. POST /login has no CSRF token, which allows login CSRF only (it needs the password). | Open (bring the design record in line). |
| PF1-S11 | Info | crates/pfarm/src/helper_client.rs, crates/pfarm/src/cred.rs, Cargo.toml | Hardening gaps: a timed-out helper connect leaves a blocked thread; the hash file write follows symbolic links and the password is not zeroized; panic = "abort" makes any reachable panic stop the console (none was found); no #![forbid(unsafe_code)] in the crate roots. | Open. |

## Checked and found sound

- Every page handler checks the session before any work; only login, logout and static assets are open.
- Sessions: a new 256-bit id from the system random source at each login (no fixation); cookie HttpOnly, Secure,
  SameSite=Strict, 12 h; the table is capped at 64.
- CSRF: logout is a POST, the cookie is SameSite=Strict, no GET changes state.
- Rate limit: the attempt is reserved under the lock before the password is checked, so parallel requests cannot
  pass it; Argon2id runs behind a gate of one, which bounds memory.
- Request body limit 4096 bytes; the security headers are on every response, 404 included.
- HTML: every template value is escaped by askama (no safe filter, no script); DHCP hostnames, DNS and PTR names,
  sysfs strings and nft JSON strings included. Device links are built from a parsed address.
- Helper protocol: exactly three request words, each mapped to a fixed absolute program path and argument vector,
  no shell; no client byte reaches a command; request capped at 32 bytes, answer at 8 MiB, 5 s time limits.
- TLS: rustls default protocol versions; the private key file is 0600.
- Config refuses unknown fields; history file names are computed from the date (no traversal) and pruning deletes
  only names of that pattern.
- Bounded input: lease file, log tails, DNS answer table, reverse-DNS cache, conntrack flows and history tables.
- No unsafe code in the reviewed scope at the time of the review; the fix for PF1-S1 added two unsafe calls
  (umask), which the re-check read and found correct. No secret or password in any log line.

## Not covered

- The running product: nothing was started; the review is of the source.
- The router's installation (units, install script, file owners and modes on the device): PF1-S8.
- The dependencies: covered by cargo audit and cargo deny in `ci` and in the release gate.
