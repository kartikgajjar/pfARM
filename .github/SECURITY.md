# Security policy

pfArm is a firewall and router system; security reports are welcome and handled first.
pfArm is pre-alpha and comes with ABSOLUTELY NO WARRANTY.

## Reporting a vulnerability

Report privately through GitHub: **Security** tab, then **Report a vulnerability**
(<https://github.com/kartikgajjar/pfARM/security/advisories/new>). Do not open a public issue, and do not include
details of your own network (use placeholder addresses).

Please include the version (`pfarm --version`), what an attacker can do, and the steps or a proof of concept.

What to expect from the single maintainer, as a best effort and not a guarantee: an answer within 7 days, a fix or
a plan for confirmed problems, a published advisory with credit to you (unless you ask otherwise) when the fix is
released.

## Supported versions

Only the latest release and `main` receive fixes.

## Scope

In scope: the `pfarm` console (login, sessions, TLS, pages), `pfarm-helper` (the privileged process and its
socket), the packet parsers in `pfarm-classify`, the build and release workflows of this repository.
Out of scope: the operating system, nftables, Pi-hole and other software pfArm reads from; a network where the
attacker already has root on the router.

## How releases can be verified

Release assets carry SHA-256 sums, an SBOM and a build provenance attestation:

```sh
sha256sum -c SHA256SUMS
gh attestation verify pfarm-<version>-aarch64-unknown-linux-musl.tar.gz -R kartikgajjar/pfARM
```

The threat model is in [docs/security/THREAT-MODEL.md](../docs/security/THREAT-MODEL.md).
