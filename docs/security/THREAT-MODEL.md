# Threat model

Status: initial, written at factory install. Each item adds its own section before it ships (ship.py checks).

## Assets
Router configuration (firewall, DHCP, DNS), device inventory and traffic history (personal data), the console login,
the router's availability.

## Actors
A LAN client (trusted user, or a compromised IoT device on the same LAN); an internet attacker (must not reach the
console); a malicious dependency (supply chain); a contributor (public repo).

## PF-1: read-only console (to be completed in its design record)
- Spoofing: login brute force from a LAN device -> rate limiting, strong hash, session expiry.
- Tampering: none intended (read-only); prove no write path to nft/DHCP/DNS.
- Repudiation: log logins.
- Information disclosure: device names and traffic -> LAN only, auth on every route, no data in logs.
- Denial of service: the console must not starve routing (resource limits, low priority).
- Elevation: least privilege for reading nft, conntrack and Pi-hole data; no shell strings.

## PF-2: protocol classifier (handshake capture)
- Spoofing: LAN hosts control the packets that name flows; names are display labels only, and a fresh name is not
  replaced (PF2-S3).
- Tampering: no write path; fixed socket words between pfarm and the helper.
- Repudiation: no actions.
- Information disclosure: cleartext payloads are trimmed in the helper before they reach pfarm (PF2-S1); website
  names per device stay on the router (U31); the helper socket is 0660 with the service's group only.
- Denial of service: bounded ring, name table and per-flow payload count; a per-flow cap stops one flow filling
  the ring (PF2-S2; many flows from one host can still fill it, PF2-S6, counted and shown); fuzzed dissectors.
- Elevation: the root helper only copies bytes (CAP_NET_RAW for the packet socket); parsing runs unprivileged in
  pfarm; no unsafe code in pfarm-classify.
- Review: docs/security/reviews/PF-2.md. Rollback: docs/prd/rollback/PF-2.md.

## R030-1: packaging (units and install scripts)
- Spoofing: a fake helper socket -> the socket directory is root-owned and not group-writable (unit).
- Tampering: the install script runs as root -> it writes only pfARM's own files, user and units; no firewall,
  DHCP or DNS change; an existing config or hash file is never overwritten.
- Repudiation: none (the journal records unit starts and stops).
- Information disclosure: history and key files -> state directory 0750, UMask 0027, hash file 0600.
- Denial of service: the console must not starve routing -> MemoryMax, CPU weight and Nice in both units.
- Elevation: the helper keeps only CAP_NET_ADMIN (CAP_NET_RAW only with the capture drop-in); the console has no
  capability; both units are sandboxed.

## R040-1: trend charts, password change, data reset
- Spoofing: a forged cross-site request to the new POST routes -> per-session CSRF token, Origin check,
  SameSite=Strict (R3); the current password is asked again for both actions.
- Tampering: the console now writes its own hash file and deletes its own history files -> only those paths;
  no write to firewall, DHCP or DNS; the helper keeps no write path.
- Repudiation: password change and reset are logged to the journal, without secrets.
- Information disclosure: charts show the same per-device data as the Traffic page, behind the same login;
  device names in SVG are escaped; no inline style or script, CSP unchanged.
- Denial of service: charts are computed on request from bounded data; the 30-day read is capped and cached for
  the hour; the password check stays behind the limiter and the one-at-a-time gate.
- Elevation: none intended; a compromised console could already read the hash, and with R4 can replace it
  (accepted with the hash location decision, U44).

## R040-2: Debian package (arm64)
- Spoofing: a package that is not ours -> the package is in `SHA256SUMS` and in the build attestation of the
  release; there is no apt repository and no signing key yet, so the user checks the file before installing it.
- Tampering: maintainer scripts run as root -> thin scripts, fixed PATH, nothing read from the environment, the
  hash file staged and renamed as in `install.sh` (R040-S1); no firewall, DHCP or DNS command; no capture
  drop-in; a hand-made install is refused, not migrated.
- Repudiation: dpkg and apt keep their own logs of install, update and removal.
- Information disclosure: the package holds no secret; config and hash file are made on the router with the
  owners and modes of `install.sh`.
- Denial of service: an update restarts the two units; a failed script leaves the previous data in place, and
  the rollback is installing the earlier package.
- Elevation: purge deletes the account `pfarm` only when it is a system account; the units' sandbox directives
  are the reviewed ones, with only the binary paths changed.

## R050-1: login from a browser (Referrer-Policy)
- Spoofing: a forged cross-site POST -> unchanged: the Origin check (`null` refused), the per-session CSRF token
  and SameSite=Strict of R040-1. Under `same-origin` a browser sends the real origin only to the console itself
  and `null` to any other site.
- Tampering, Repudiation, Denial of service, Elevation: no change; one header value.
- Information disclosure: `same-origin` sends the full referrer on requests inside the console and none to another
  site. The console's URLs carry no secret (the session is a cookie, the CSRF token a form field), and the pages
  link to no other site.

## R051-1: the product name is written pfARM
- All six categories: no change. Text only; no handler, header, check, path, permission or dependency changes.
- The common name of a newly made self-signed certificate becomes "pfARM"; a certificate that exists is kept and
  its name is not compared with anything.

## R052-1: legend, axis labels and a top 3 in the Trends charts
- Tampering / injection: device names (from DHCP leases and the history files) and website names (from DNS and TLS
  handshakes) are new text in the top 3 lists, beside the device names already in headings. Every text is written by
  the Askama template, so it is escaped; the charts stay inline SVG with no script, no `style=` attribute, no
  `url(` and no link inside an svg, and the CSP is unchanged.
- Denial of service: the top 3 lists are computed on request from data already bounded in memory (rings, domain
  totals, the cached daily totals); no new timer, file read, file write or store.
- Information disclosure: the top 3 shows only what the Traffic and Trends pages already show behind the login.
- Spoofing, Repudiation, Elevation: no change; no handler, header, check or permission changes.

## R060-1: Trends phase 1 (summary, ranges, one chart, device section, display offset)
- Tampering / injection: new input is the query string of `/trends` (`range`, `dir`, `device`, `sort`, `page`). It is
  parsed into closed enums, an IP address and a page number 1 to 4; at most 512 bytes are read; any other value gives
  the default, and no raw query text is written to the page. Device names stay escaped by Askama; no `<script>`, no
  `style=` attribute, and the CSP is unchanged.
- Tampering of the history files: `daily.rs` now also parses each line's `hour` field, strictly
  (`YYYY-MM-DDTHH:00Z`, inside the file's UTC day); the file, line, device and name limits stay.
- Denial of service: the hourly cache holds at most 31 days x 24 hours x 65 devices (worst-case memory in
  `daily.rs`); it is read from disk at most once an hour, and a page request never opens a history file. Range,
  sort and page work on that bounded cache. Measured on the lab before ship (design R060-1).
- Configuration: `display_utc_offset` is read once at start; a bad value stops the start with an error naming the key.
- Information disclosure: the page shows only what Trends and Traffic already show behind the login.
- Spoofing, Repudiation, Elevation: no change; the route stays GET behind the login, LAN only.

## R060-2: Trends phase 2 (hourly snapshot, heatmap, sparklines, drill-down)
- Denial of service: the history files are read once at start on the sampler's blocking task; each hour one line is
  appended to the cache and one snapshot is rebuilt off the core lock and swapped in whole. A request clones the
  snapshot and never reads a file, builds or waits for a build; under load or after a failed build it serves the
  previous one. The snapshot has a compile-time worst case under 1 MiB beyond the hourly cache; the build is one pass
  over at most 31 x 24 hours. Rebuild time, memory and request time are measured on the lab before ship.
- Tampering of the history files: the same parser and limits as R060-1; the hour appended each hour comes from the
  values the console just wrote, never from re-reading the file.
- Injection: the heatmap and sparklines are server-built from numbers; device names on the drill-down stay escaped;
  no `<script>`, no `style=`, CSP unchanged. No new parameter beyond R060-1's.
- Information disclosure, Spoofing, Repudiation, Elevation: no change; GET behind the login, LAN only.

## R060-3: Trends phase 3 (findings)
- Findings are computed from the snapshot's aggregates in the hourly build with fixed words and thresholds (U67);
  no new input, collection or external service; device names in findings are escaped. Division by zero and missing
  data give no finding, never a wrong one.
- Information disclosure: a finding shows totals the page already shows; no guess about applications or intent.

## R070-1: Device identity phase 1 (MAC bits, registry, collectors, correlation)
- Tampering / injection: new inputs are the dnsmasq lease file (now also its client-id field), `/proc/net/arp` and the
  output of `ip -j neigh show` (run as an argument vector, no shell, bounded output, timeout). Parsers are strict and
  bounded; names are cut to 63 bytes with control and bidi characters removed and stay escaped by Askama.
- Spoofing: a host name or client-id can be forged by any LAN client. Names alone cannot reach High confidence, a
  client-id conflict scores negative, nothing privileged follows from a score, and Verified is set only by the
  admin. Every automatic link writes a Decision and can be reverted.
- Denial of service: a MAC flood meets a bounded queue of 1024 that coalesces per MAC, caps of 256 devices and 1024
  interfaces, and eviction of unreviewed, offline, unlabelled entries only (approved or labelled devices stay);
  drops and evictions are counted on Health. Correlation looks only at candidates from an index. Budget: 5 ms per
  tick at 60 devices, at most 1 MiB added memory (U73).
- Tampering of the state files: the registry has a version and a compile-time bound under 1 MiB, is written
  atomically with a `.prev` copy; a corrupt or unknown file is renamed aside and reported, and the console still
  serves. A write error keeps the registry in memory and is retried.
- Information disclosure: client-ids are kept only as keyed hashes under a per-install random key, never shown or
  logged; no attempt is made to recover hardware MACs; nothing leaves the router; retention keys (90 / 30 days) and
  reset clear the data.
- Elevation: no change in phase 1 (no root helper change, no new route with side effects); the admin actions of a
  later phase are POST with session and CSRF token and are reviewed then.

## R080-1: Device identity phase 3 (inventory, detail page, admin actions)
- Spoofing / CSRF: the new routes (`GET /devices`, `GET /devices/<id>`, `POST /devices/<id>/<action>`,
  `POST /devices/decisions/<decision>/revert`) sit behind the session; every POST passes `check_post` (CSRF token,
  Origin and Sec-Fetch rules) like the password and reset forms. Merge, split and archive show a confirmation page
  first, so one click never merges. No JavaScript.
- Spoofing of identity (F11, risk accepted for home use, U77): a forged client-id and host name can still auto-link
  a new interface into a reviewed device. While pfARM is read-only the effect is a misleading view; such links are
  flagged "joined automatically" and can be confirmed or reverted. Phase 4 gate: before any allow or policy follows
  a device, auto-links into reviewed devices become suggestions and INVARIANTS gains "No allow, policy or approval
  follows an automatic link".
- Tampering / injection: query strings are parsed leniently (unknown keys ignored, bad values fall back, `q` cut
  to 64 chars); a label is 1 to 48 printable characters, escaped by Askama and never written to a log (logs carry
  the decision id and action name only); an unknown device id answers a plain 404. The possible-name hint comes
  from a built-in table and is shown, never applied without the admin's click.
- Repudiation / integrity: each action appends one Admin decision before the atomic registry save; a failed save
  marks the decision failed and leaves no half-applied state. Revert of a merge moves exactly the stored keys
  (F19); old decisions without keys are shown as an approximate revert. Split interfaces get the link kind
  AdminSplit and are never re-linked by the engine.
- Denial of service: at most 16 new interfaces a minute enter the registry (F12), the rest are counted on Health;
  pages are bounded by the caps (256 devices, 1024 interfaces) and paged at 50 rows; render budgets 20 ms (page)
  and 50 ms (detail) on the arm64 lab (U73).
- Collector inputs: WAN, PERMANENT and NOARP neighbours are skipped (F13); `ip` is run from a fixed path, never
  through PATH (F14); duplicate leases take the newest lease's fields (F16); expired leases are ignored (F17).
- Information disclosure: the identity key file is created 0600 and refused when group or other can read it (F5).
- Elevation: actions change pfARM's own state only; no firewall, DHCP or DNS state changes (invariant 5), no root
  helper change.

## R090-1: plain HTTP on the console port redirects to HTTPS
- Spoofing: the redirect is sent over plain TCP before any TLS, so an on-path attacker can rewrite it; that was
  already true of any plain `http://` request, and the redirect carries no cookie, token or page content. The
  browser still checks the certificate on the `https://` connection it opens next.
- Tampering / injection: the `Host` value of the plain request goes into `Location`. Only a host made of letters,
  digits, `.`, `-`, `:`, `[` and `]`, at most 255 bytes, is used; anything else (CR, LF, spaces, `/`, `@`,
  a missing header) falls back to the listen address. So no header can be split and no redirect points at another path or
  user part.
- Denial of service: the plain path holds the same connection permit and per-address slot as a TLS connection,
  reads at most a few KiB of the request head within the handshake timeout, never reads a body, and closes after the
  answer.
- Information disclosure: the 301 has no body and no server version.

## R091-1: one handshake deadline, close after the redirect
- Denial of service: the TLS handshake after the first-byte peek now ends at the same deadline as the peek, so one
  connection holds its permit and per-address slot for at most one handshake limit (it was up to about two). After
  the plain-HTTP reply the server shuts its write side and reads and discards at most 64 KiB, still within that
  deadline and still holding the same permit and slot; the discarded bytes are never parsed.
- Tampering, spoofing, information disclosure: unchanged from R090-1; the reply bytes are the same.

## Factory
- Private values leaking into the public repo -> guard, pre-commit hook and gate privacy scans (U4).
- Unverified code reaching main -> gate with verdict coverage, rulesets on `main` (U37: no rewrite or deletion; pull request and green checks for everyone but the maintainer).
