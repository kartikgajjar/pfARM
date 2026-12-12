# Brief PF-1 R4: Devices page

Fact: docs/design/PF-1.md: | Devices | Pi-hole leases file, `/proc/net/arp`, Pi-hole query log (queries and blocked per client)
Fact: docs/features/devices.md: List the devices on the network
Fact: docs/DECISIONS.md: in group pihole to read leases and the query log

Interface: crates/pfarm/src/web.rs: pub fn router(state: AppState) -> axum::Router (from R1)

## Notes for the author

- Builds on R1 (server, login, base template, Config). Pages need a valid session like the R1 placeholders.
- Proof runs on the Windows laptop; the product runs on aarch64 Linux. Read OS files through small functions that
  take the file text as input, so parsing is tested on the laptop with fixture text; the file reads themselves are
  behind cfg(unix) or return "unavailable" elsewhere.
- Efficiency first (U20): read only when the page is requested, no background tasks in this row, no new heavy
  crates. No JavaScript (U21).
- Fixtures use placeholders only: addresses from 192.0.2.0/24, MACs from 00:00:5e:00:53:00/24, names like
  host-a. Nothing from background/.
- Use Context7 before coding against any crate API.

## Bar

Bar: A pure parser reads the dnsmasq-format leases file (expiry epoch, MAC, IP, hostname, client id; "*" hostname means unknown) and a pure parser reads /proc/net/arp (IP, flags, MAC, device); tests use fixture text.
Bar: The leases path and query log path come from Config (defaults /etc/pihole/dhcp.leases and /var/log/pihole/pihole.log).
Bar: A device is online when its IP is in /proc/net/arp with flags 0x2 (complete); the page lists name, IP, MAC, online status and lease expiry, sorted by IP, and devices seen in ARP without a lease are listed too as "no lease".
Bar: DNS counts per client: the query log is read incrementally (remember the byte offset; start over when the file shrinks or is rotated), counting "query[" lines per client IP and lines with "gravity blocked" or "blacklisted"/"denied" as blocked; counts since the console started are shown per device; a test covers rotation and a fixture with queries and blocks.
Bar: Reading the query log never loads the whole file into memory: it reads in chunks of at most 64 KiB per request and at most 4 MiB per page view.
Bar: /devices has no <script; cargo fmt --all --check, cargo clippy --all-targets -- -D warnings and cargo test --all pass on the laptop.
