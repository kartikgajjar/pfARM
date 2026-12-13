# pfArm

[![ci](https://github.com/kartikgajjar/pfArm/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kartikgajjar/pfArm/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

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

## Get it

Releases are on the [releases page](https://github.com/kartikgajjar/pfArm/releases). From the release after
v0.2.0 on, each one carries a static `aarch64-unknown-linux-musl` build of `pfarm` and `pfarm-helper`, SHA-256
sums, an SBOM and a build provenance attestation:

```sh
sha256sum -c SHA256SUMS
gh attestation verify pfarm-<version>-aarch64-unknown-linux-musl.tar.gz -R kartikgajjar/pfArm
```

To install on a Debian arm64 router (pre-alpha, not yet tested on a router), follow
[packaging/README.md](packaging/README.md): systemd units, an install and an uninstall script and a default config.
`pfarm --version` prints the version, commit and build date; `pfarm passwd` sets the admin password;
`pfarm serve --config <file>` runs the console.

## Build and test from source

With the Rust version in [`.github/rust-version`](.github/rust-version):

```sh
python tools/dev.py check          # format, clippy and tests: the same commands CI runs
python packaging/cross-build.py    # static arm64 binaries; needs cargo-zigbuild and the ziglang pip package
```

## Documentation

| Read | For |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | what pfArm is and is not, the processes, crates and data flow |
| [docs/features/](docs/features) | what each console page shows |
| [docs/security/THREAT-MODEL.md](docs/security/THREAT-MODEL.md) | what pfArm defends against |
| [docs/DECISIONS.md](docs/DECISIONS.md) | decisions and their reasons |
| [CHANGELOG.md](CHANGELOG.md) | what each release changed |
| [docs/SDLC.md](docs/SDLC.md), [docs/MAINTAINING.md](docs/MAINTAINING.md) | how the project is run, released and repaired |

## Contributing

Use cases, test reports from your board, bug reports, ideas and pull requests are all welcome, with or without
code: start with [CONTRIBUTING](.github/CONTRIBUTING.md) and the [Code of Conduct](.github/CODE_OF_CONDUCT.md).
The [issues](https://github.com/kartikgajjar/pfArm/issues) are the backlog; the ones labelled `accepted` are the
plan. Report vulnerabilities privately: [SECURITY](.github/SECURITY.md).

## How this repo is built

Accepted issues are broken into rows in `docs/prd/backlog.json` and delivered through the agentic factory described in
[AGENTS.md](AGENTS.md) and [docs/ENGINEERING.md](docs/ENGINEERING.md): every product change is checked by an
independent verifier before it reaches `main`.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
