# pfArm

pfArm is an open-source, pfSense-type firewall and router system for ARM boards, written in Rust.

**Vision (U18):** a full router system that owns the firewall (nftables), DHCP and DNS configuration of an ARM
router, with a web console to see and later change it.

**First milestone:** a read-only router console for a Debian + nftables + Pi-hole router on arm64. It shows the
rules in force in plain words, the devices on the network, traffic per device and per app, and the router's
health, behind a login and reachable from the LAN only. Editing rules, limits and schedules comes later.

Status: pre-alpha. Nothing here is ready to run on a network you depend on.

## No warranty

pfArm comes with ABSOLUTELY NO WARRANTY, to the extent permitted by applicable law. It is provided "AS IS",
without warranties or conditions of any kind, under the Apache License 2.0 (sections 7 and 8 of the
[LICENSE](LICENSE)). A firewall and router sits between your network and the internet: you are responsible for
the security and availability of any network you run pfArm on. Keep a tested way to bypass or restore your router
before you install or change it.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## How this repo is built

Work is planned in `docs/prd/backlog.json` and delivered through the agentic factory described in
[AGENTS.md](AGENTS.md) and [docs/ENGINEERING.md](docs/ENGINEERING.md).
