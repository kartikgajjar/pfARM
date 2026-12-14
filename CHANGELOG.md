# Changelog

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
