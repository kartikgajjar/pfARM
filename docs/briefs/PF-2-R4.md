# Brief PF-2 R4: Traffic page, protocols

Fact: crates/pfarm/src/traffic.rs: fn protocol_of(f: &Flow, entry: Option<&handshakes::Entry>, known: &Known) -> &'static str {
Fact: crates/pfarm/src/traffic.rs: self.stats.record_protocol(now, protocol, *down, *up);
Fact: crates/pfarm/src/traffic.rs: pub const UNKNOWN_PROTOCOL: &str = "Unknown";
Fact: crates/pfarm/templates/traffic.html: <th>Interface</th><th>In</th><th>Out</th><th>In</th><th>Out</th>
Fact: crates/pfarm/src/traffic.rs: pub struct TrafficPage {

Interface: crates/pfarm-classify/src/engine.rs: Verdict, How (How::is_guess) (from PF-2 R2, R3)
Interface: crates/pfarm/src/handshakes.rs: Names table with server name, ECH mark and protocol per flow (from PF-2 R1, R2)

## Notes for the author

- This is the page the user looks at (human_look). Traffic is the user's main interest. Keep the page plain: no
  JavaScript, CSP default-src 'self', so bars are <meter> elements and no inline styles (U21).
- Carry the How mark into the totals: today protocol_of returns only a name, so guessed and detected flows add up
  under one name. Keep detected and guessed bytes apart per protocol (bounded map, same caps as R5) so the page can
  say "guess" honestly. Protocols that are never captured (mDNS, SSDP, DHCP, DNS, NTP on the live path) show as
  guesses; never label a port guess as a payload detection.
- Tables: "Traffic by protocol" (protocol, category, down, up, share, detected or guess); a Protocol column where a
  flow-level row exists (websites, per-device websites). Websites named from a handshake carry a small mark, and an
  ECH outer name is marked as such.
- Fix the cosmetic items from PF-1 R5: Share shows a percentage and a meter, not a raw byte count; the speed table
  header shows "In Out In Out" (label the two pairs, for example "Now" and "Peak", or drop the duplicate); the note
  "WAN and LAN history needs wan_if and lan_if" shows only when they are not set.
- Show the handshake drop count and the name-table eviction count (handshakes::Names::evicted) in the page notes
  when non-zero.
- Render time: a test renders the page with 64 devices and 64 apps of fixture data and checks it takes under 50 ms
  in release-like settings (or under a generous bound in debug, documented).
- Fixtures: documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), example names.

## Bar

Bar: The Traffic page shows a Protocol column in the per-flow tables (websites, devices) and a "Traffic by protocol" table with down, up and share
Bar: Guessed protocols are visibly marked (for example "(guess)") and the page notes explain detected versus guessed
Bar: Websites named from handshakes are marked as such, and devices that use outside DNS show their websites
Bar: The Share column shows a percentage or a meter, not a raw byte count, and the speed table header is not duplicated
Bar: The page shows the handshake drop count and the name-table eviction count when either is non-zero
Bar: No JavaScript; CSP unchanged; the page renders in under 50 ms with 64 devices and 64 apps of fixture data
