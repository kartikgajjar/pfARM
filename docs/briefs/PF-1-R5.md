# Brief PF-1 R5: Traffic page

Fact: docs/design/PF-1.md: `/traffic` refreshes itself every 5 s with a meta tag.
Fact: docs/design/PF-1.md: The domain-to-app list is a small TOML file embedded in the binary (YouTube, Netflix, games and so on), with an
Fact: docs/design/PF-1.md: In memory: ring buffers of 1-minute samples for 24 h (per device, per app, WAN, LAN). Fixed capacity, so memory
Fact: docs/design/PF-1.md: `/var/lib/pfarm/history/YYYY-MM-DD.jsonl` once an hour; files older than 30 days are deleted.
Fact: docs/design/PF-1.md: Efficiency first (U20): under 20 MB RSS for both processes together, under 1% CPU at idle, no eMMC write more

Interface: crates/pfarm/src/web.rs: pub fn router(state: AppState) -> axum::Router (from R1)
Interface: crates/pfarm/src/helper_client.rs: pub fn request(socket: &Path, word: &str) -> Result<String, String> (from R3)
Interface: crates/pfarm/src/devices.rs: leases and query-log readers (from R4)

## Notes for the author

- Traffic is the user's main interest. The user also asked that traffic shows what type of traffic it is: the
  category and app view is a first-class part of the page, not an afterthought.
- Builds on R1 to R4 (all on main). /traffic is a placeholder today; replace it.
- The live router has /proc/net/nf_conntrack (root-only, so the helper reads it) and no conntrack package; byte
  accounting is off there today. Enabling it is a deploy step for the lead, not part of this row.
- The user asked: "what if someone is using different dns ? and type of traffic - i mean website details". Per-device
  website (domain) detail and the outside-DNS marking answer that. Reading TLS SNI from packets is out of scope.
- Proof runs on the Windows laptop; the product runs on aarch64 Linux. Parsers are pure functions over text; file
  reads and the helper call are behind cfg(unix) or report "unavailable" elsewhere.
- Efficiency first (U20): one 60 s sampler, bounded memory, at most one eMMC write per hour. No JavaScript (U21).
  No new heavy crates.
- Fixtures use placeholders only: addresses from 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, MACs
  from 00:00:5e:00:53:00/24, names like host-a, domains like example.com/example.net. Nothing from background/.
  The embedded apps list may name public services (youtube.com, netflix.com and so on).
- Use Context7 before coding against any crate API.

## Bar

Bar: pfarm-helper answers `conntrack` by reading /proc/net/nf_conntrack (fixed path, capped at MAX_ANSWER) and runs `/usr/sbin/conntrack -L -o extended` only when that file does not exist; no new request words and nothing from the client reaches a path or command line; a test drives `answer` with fixture text.
Bar: A pure parser reads conntrack lines (the procfs layout: family, protocol, timeout, state, then original and reply src=, dst=, sport=, dport=, packets=, bytes=); lines without bytes= parse with no byte counts, and then /traffic says byte counting is off on the router (net.netfilter.nf_conntrack_acct=0) instead of showing zeros; tests use fixture lines with placeholder addresses.
Bar: A pure parser reads /proc/net/dev; WAN and LAN speed (bits per second in and out) is the difference of two samples over the time between them; optional Config keys `wan_if` and `lan_if` name the interfaces (when absent every interface except lo is listed); existing config files still load.
Bar: One background sampler (a tokio interval on the existing runtime, every 60 s, no other background task) asks the helper for conntrack, and attributes each flow to the LAN device whose address is the original source (download = reply bytes, upload = original bytes), counting only the growth of each flow since the last sample (new flows count fully); device names come from the R4 leases parser.
Bar: Type of traffic: every flow gets an app and a category. Apps come from destination addresses joined to DNS answers in the Pi-hole query log ("reply <domain> is <ip>" and "cached <domain> is <ip>" lines, read incrementally in chunks like R4, IP-to-domain map capped at 20000 entries); domains map to an app and category (streaming, video calls, gaming, social, web, cloud, updates and so on) through an embedded TOML list matched by domain suffix, optionally overridden by /etc/pfarm/apps.toml; flows with no known domain are typed by protocol and port (web 80/443 tcp, QUIC 443 udp, DNS 53, NTP 123, SSH 22, VPN 51820/1194/500/4500, mail 25/465/587/993, other).
Bar: History: in-memory ring buffers of 1-minute samples for 24 h for each device, app, category, WAN and LAN, with fixed caps (64 devices, 64 apps; the rest fold into "other"); hourly totals are appended to <state_dir>/history/YYYY-MM-DD.jsonl once an hour and files older than 30 days are deleted; tests use a temporary directory and an injected clock.
Bar: /traffic (behind login, meta refresh 5 s) shows WAN and LAN speed now, then for the last hour and the last 24 h: top devices (name, IP, down, up), traffic by category, top apps, and top domains, with <meter> bars (no inline style, CSP stays default-src 'self'), human-readable units, and "collecting" until the first sample; no <script.
Bar: Website details: for each device, the top websites (domains) with bytes down and up for the last hour and 24 h, shown on /traffic (a device link such as /traffic?device=<ip> lists all its domains, apps and categories); the domain is the DNS name the device asked for, so a site reached through a CDN still shows its own name.
Bar: Other DNS: a device whose flows go to port 53 or 853 on any address other than the router, or to a known public DNS-over-HTTPS resolver (an embedded list of resolver addresses), is marked "uses outside DNS" on /traffic; destinations with no DNS answer get a reverse-DNS (PTR) name, looked up at most 50 per sample with a 1 s timeout and cached, else they show as the bare address with the protocol-and-port type.
Bar: Memory stays bounded (a test checks ring capacity and caps after feeding more devices and apps than the caps); the page handler with fixtures renders in under 300 ms; cargo fmt --all --check, cargo clippy --all-targets -- -D warnings and cargo test --all pass on the laptop.
