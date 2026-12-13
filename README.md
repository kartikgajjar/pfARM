# pfARM

[![ci](https://github.com/kartikgajjar/pfARM/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kartikgajjar/pfARM/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

pfARM is an open-source, pfSense-type firewall and router system for ARM boards, written in Rust.

**Vision (U18):** a full router system that owns the firewall (nftables), DHCP and DNS configuration of an ARM
router, with a web console to see and later change it.

**First milestone:** a read-only router console for a Debian + nftables + Pi-hole router on arm64. It shows the
rules in force in plain words, the devices on the network, traffic per device and per app, and the router's
health, behind a login and reachable from the LAN only. Editing rules, limits and schedules comes later.

Status: pre-alpha. Nothing here is ready to run on a network you depend on.

## No warranty

pfARM comes with ABSOLUTELY NO WARRANTY, to the extent permitted by applicable law. It is provided "AS IS",
without warranties or conditions of any kind, under the Apache License 2.0 (sections 7 and 8 of the
[LICENSE](LICENSE)). A firewall and router sits between your network and the internet: you are responsible for
the security and availability of any network you run pfARM on. Keep a tested way to bypass or restore your router
before you install or change it.

## Get it

Releases are on the [releases page](https://github.com/kartikgajjar/pfARM/releases). From the release after
v0.2.0 on, each one carries a static `aarch64-unknown-linux-musl` build of `pfarm` and `pfarm-helper`, SHA-256
sums, an SBOM and a build provenance attestation:

```sh
sha256sum -c SHA256SUMS
gh attestation verify pfarm-<version>-aarch64-unknown-linux-musl.tar.gz -R kartikgajjar/pfARM
```

### Install or update on a Debian arm64 router

```sh
curl -LO https://github.com/kartikgajjar/pfARM/releases/download/v<version>/pfarm_<version>_arm64.deb
curl -LO https://github.com/kartikgajjar/pfARM/releases/download/v<version>/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
sudo apt install ./pfarm_<version>_arm64.deb
```

On a first install, set the admin password and start the console:

```sh
sudo -u pfarm /usr/bin/pfarm passwd
sudo systemctl start pfarm.service
```

An update keeps the config (`/etc/pfarm`), the password and the history (`/var/lib/pfarm`) and restarts the
console. Check with `pfarm --version` and `systemctl status pfarm.service pfarm-helper.service`, then load the
login page again.

### Reset the admin password

A forgotten password is reset on the router, with the same command that set it. It asks for the new password
twice, without echo (at least 12 characters):

```sh
sudo -u pfarm /usr/bin/pfarm passwd
```

No restart is needed: the console reads the hash file again at the next login, takes the new password and ends
every session. Until that login, a session opened before keeps working (up to its 12 hours); to end every open
session at once, run `sudo systemctl restart pfarm.service`. An install made with the scripts has the program at
`/usr/local/bin/pfarm`. When the password is known, it can also be changed on the console's Settings page.

### Roll back

Install the package of the earlier version over it; config, password and history stay:

```sh
sudo apt install --allow-downgrades ./pfarm_<earlier version>_arm64.deb
```

`sudo apt remove pfarm` removes the programs and keeps config and data; `sudo apt purge pfarm` removes those too.

pfARM is pre-alpha. The package does not touch nftables, DHCP or DNS and opens no port. Moving from an install made
with the scripts, capture for the Traffic page and every other detail: [packaging/README.md](packaging/README.md).

`pfarm --version` prints the version, commit and build date; `pfarm passwd` sets the admin password;
`pfarm serve --config <file>` runs the console.

## Verified devices

Boards pfARM has been installed and used on, with the last version checked there. A check mark means the package
installed, both services ran and the console pages showed live data on that board; it is not a warranty (see above).

| Device | System | Verified | Version |
|---|---|:---:|---|
| SolidRun ClearFog CN9130 (4 GB RAM, eMMC) | Debian 13, nftables, Pi-hole v6 | ✅ | v0.5.1 |

Ran it on another arm64 board? Open an issue with the board, the system and the version, and it is added here.

## Build and test from source

With the Rust version in [`.github/rust-version`](.github/rust-version):

```sh
python tools/dev.py check          # format, clippy and tests: the same commands CI runs
python packaging/cross-build.py    # static arm64 binaries; needs cargo-zigbuild and the ziglang pip package
```

## Documentation

| Read | For |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | what pfARM is and is not, the processes, crates and data flow |
| [docs/features/](docs/features) | what each console page shows |
| [docs/security/THREAT-MODEL.md](docs/security/THREAT-MODEL.md) | what pfARM defends against |
| [docs/DECISIONS.md](docs/DECISIONS.md) | decisions and their reasons |
| [CHANGELOG.md](CHANGELOG.md) | what each release changed |
| [docs/SDLC.md](docs/SDLC.md), [docs/MAINTAINING.md](docs/MAINTAINING.md) | how the project is run, released and repaired |

## Contributing

Use cases, test reports from your board, bug reports, ideas and pull requests are all welcome, with or without
code: start with [CONTRIBUTING](.github/CONTRIBUTING.md) and the [Code of Conduct](.github/CODE_OF_CONDUCT.md).
The [issues](https://github.com/kartikgajjar/pfARM/issues) are the backlog; the ones labelled `accepted` are the
plan. Report vulnerabilities privately: [SECURITY](.github/SECURITY.md).

## How this repo is built

Accepted issues are broken into rows in `docs/prd/backlog.json` and delivered through the agentic factory described in
[AGENTS.md](AGENTS.md) and [docs/ENGINEERING.md](docs/ENGINEERING.md): every product change is checked by an
independent verifier before it reaches `main`.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
