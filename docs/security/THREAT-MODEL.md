# Threat model

Status: initial, written at factory install. Each item adds its own section before it ships (ship.py checks).

## Assets
Router configuration (firewall, DHCP, DNS), device inventory and traffic history (personal data), the console login,
the router's availability.

## Actors
A LAN client (trusted user, or a compromised IoT device on the same LAN); an internet attacker (must not reach the
console); a malicious dependency (supply chain); a contributor (public repo).

## PF-1: read-only console (to be completed in its design record)
- Spoofing: login brute force from a LAN device -> rate limiting, strong hash, session expiry.
- Tampering: none intended (read-only); prove no write path to nft/DHCP/DNS.
- Repudiation: log logins.
- Information disclosure: device names and traffic -> LAN only, auth on every route, no data in logs.
- Denial of service: the console must not starve routing (resource limits, low priority).
- Elevation: least privilege for reading nft, conntrack and Pi-hole data; no shell strings.

## Factory
- Private values leaking into the public repo -> guard, pre-commit hook and gate privacy scans (U4).
- Unverified code reaching main -> gate with verdict coverage, branch protection on `main` (pending the user).
