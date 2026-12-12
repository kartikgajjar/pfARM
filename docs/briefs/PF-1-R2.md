# Brief PF-1 R2: Health page

Fact: docs/design/PF-1.md: | Health | `/proc/stat`, `/proc/meminfo`, `/proc/uptime`, `/sys/class/thermal`
Fact: docs/features/health.md: Router health: uptime, CPU, memory, temperature
Fact: docs/DECISIONS.md: Efficiency is paramount on the router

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

Bar: /health shows uptime, load average, CPU use (from two /proc/stat samples taken 200 ms apart within the request), memory total/used/available from /proc/meminfo, every thermal zone temperature in °C, and the root filesystem size and free space.
Bar: /health shows each network interface from /sys/class/net (operstate, rx/tx bytes, rx/tx errors and drops), skipping lo.
Bar: /health shows eMMC wear from /sys/block/mmcblk*/device/life_time and pre_eol_info when present, or "not reported".
Bar: /health shows the state of the nftables and pihole-FTL systemd units via `systemctl is-active` (active, inactive, failed or unknown), with no privilege.
Bar: Each parser is a pure function with unit tests on fixture text, including a missing or malformed file giving "unavailable" instead of a panic or a 500.
Bar: The page renders in under 300 ms on the laptop test harness (a test measures the handler with fixtures) and the page has no <script.
Bar: cargo fmt --all --check, cargo clippy --all-targets -- -D warnings and cargo test --all pass on the laptop.
