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

## PF-2: protocol classifier (handshake capture)
- Spoofing: LAN hosts control the packets that name flows; names are display labels only, and a fresh name is not
  replaced (PF2-S3).
- Tampering: no write path; fixed socket words between pfarm and the helper.
- Repudiation: no actions.
- Information disclosure: cleartext payloads are trimmed in the helper before they reach pfarm (PF2-S1); website
  names per device stay on the router (U31); the helper socket is 0660 with the service's group only.
- Denial of service: bounded ring, name table and per-flow payload count; a per-flow cap stops one flow filling
  the ring (PF2-S2; many flows from one host can still fill it, PF2-S6, counted and shown); fuzzed dissectors.
- Elevation: the root helper only copies bytes (CAP_NET_RAW for the packet socket); parsing runs unprivileged in
  pfarm; no unsafe code in pfarm-classify.
- Review: docs/security/reviews/PF-2.md. Rollback: docs/prd/rollback/PF-2.md.

## R030-1: packaging (units and install scripts)
- Spoofing: a fake helper socket -> the socket directory is root-owned and not group-writable (unit).
- Tampering: the install script runs as root -> it writes only pfArm's own files, user and units; no firewall,
  DHCP or DNS change; an existing config or hash file is never overwritten.
- Repudiation: none (the journal records unit starts and stops).
- Information disclosure: history and key files -> state directory 0750, UMask 0027, hash file 0600.
- Denial of service: the console must not starve routing -> MemoryMax, CPU weight and Nice in both units.
- Elevation: the helper keeps only CAP_NET_ADMIN (CAP_NET_RAW only with the capture drop-in); the console has no
  capability; both units are sandboxed.

## Factory
- Private values leaking into the public repo -> guard, pre-commit hook and gate privacy scans (U4).
- Unverified code reaching main -> gate with verdict coverage, rulesets on `main` (U37: no rewrite or deletion; pull request and green checks for everyone but the maintainer).
