# Changelog

## v0.9.2 (2026-12-14)

R091-1: Console: R090-1 follow-ups: one handshake deadline, close after the redirect, test fixes (#13)

- One handshake deadline, close after the redirect, server test fixes, version 0.9.2
- Test MACs in the documentation range

## v0.9.1 (2026-12-14)

R090-1: Console: plain HTTP on the console port redirects to HTTPS (#13)

- Plain HTTP on the console port answers 301 to HTTPS on the same port (Safari showed "cannot parse response")
- Browser check also probes plain HTTP on the TLS port
- Version 0.9.1

## v0.9.0 (2026-12-14)

R080-1: Device identity Phase 3: inventory and detail pages, admin actions (#12)

- Engine: admin actions with apply and revert, F11 flag, F19 exact merge keys, AdminSplit
- Collector hardening: F12 rate cap, F13, F14, F16, F17, F20, F5
- Inventory page replacing /devices, filters and pages; labels on Traffic and Trends
- Detail page, action forms with CSRF and confirmations, possible-name hint, browser steps
- Version 0.9.0, changelog, row timing
- Revert hardening (security review H1-H7)

## v0.8.0 (2026-12-14)

R070-1: Device identity and private MAC detection (#12)

- MAC bit classification and lease client-id parsing
- Identity registry: model, caps, atomic file, .prev, migration and seed, retention
- Collectors: leases, ARP, IPv6 neighbours, change detection, coalescing queue, Health counters
- Correlation engine with the Phase 1 signals; scenarios A to G as tests
- Version 0.8.0

## v0.7.0 (2026-12-13)

R060-1: Trends phase 1, presentation: summary, stacked SVG charts, range and direction, one device section, last updated (#11)

- Display offset config, hourly cache, page parameters and the summary, version 0.7.0
- One chart per range and direction: stacked bars, one legend, readable dates, peak marked, missing and partial periods drawn apart, labels in the viewBox
- Device section (ranked list with CSS bars, sorted paged table), device page, last updated and refresh

R060-2: Trends phase 2, cached history: incremental aggregates, previous-period comparison, weekday x hour heatmap, sparklines, device drill-down (#11)

- Incremental snapshot: append the hour at tick, rebuild the aggregates, publish by Arc swap
- Weekday x hour heatmap on the overview and the device page
- Sparklines and change column in the device table; device drill-down page

R060-3: Trends phase 3, simple insights: deterministic findings precomputed with the aggregates (#11)

- Findings F1 to F5 computed in the hourly rebuild, shown on the overview and the drill-down

## v0.6.0 (2026-12-13)

R052-1: Trends: legend and axis labels in every chart, and a top 3 with each chart (#10)

- Legend and axis labels in every Trends chart, a top 3 with each chart; version 0.6.0

## v0.5.2 (2026-12-13)

R051-1: Product name: write it pfARM (#9)

- The name in crates and packaging; version 0.5.2

## v0.5.1 (2026-12-13)

R050-1: Console: login from a browser is refused in v0.5.0 (#8)

- Login from a browser; version 0.5.1

## v0.5.0 (2026-12-13)

R040-1: Console: trend charts, password change and data reset (#6)

- Trends page: last 24 hours
- Trends: last 30 days from the hourly files
- CSRF token on sessions and forms
- Settings page: password change, hash file in the state directory
- Settings page: reset all data

R040-2: Packaging: Debian package (arm64) for install and update with apt (#7)

- Debian package: tree, control data, maintainer scripts, build script
- Version 0.5.0

## v0.4.0 (2026-12-12)

R030-1: Packaging: systemd units, install and uninstall scripts, default config (#5)

- Units, default config, install and uninstall scripts
- Version 0.4.0

## v0.3.0 (2026-12-12)

PF-1: Read-only router console (first milestone) (#3)

- Workspace, HTTPS server, login, empty pages
- Health page
- Read-only helper and the Rules page
- Devices page
- Traffic page
- Certificate that iPhones accept
- Version on every page
- Version 0.3.0
- Helper socket: no window between bind and mode or group
- Server: request time limit and per-address connection limit

## v0.2.0 (2026-12-12)

PF-2: Rust traffic classifier (clean-room, inspired by nDPI-class libraries)

- Site names from TLS and QUIC handshakes
- Classifier engine and first 10 protocols
- Classifier: other 10 protocols
- Traffic page: protocols
- Capture privacy: trim cleartext, per-flow cap, socket group, first name wins
