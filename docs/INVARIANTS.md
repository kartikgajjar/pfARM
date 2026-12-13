# Invariants

Things that must stay true. A change that breaks one is a FAIL, whatever its Bar says.

1. No home-network value appears in any tracked file (U4).
2. pfARM never changes a router it was not explicitly installed on, and the factory never targets the real router.
3. The console is reachable from the LAN side only unless the user decides otherwise.
4. Every HTTP route except the login page needs an authenticated session.
5. Read-only features never change firewall, DHCP or DNS state.
6. Commands to the system (nft, conntrack, systemctl) are built as argument vectors, never shell strings.
7. Secrets (password hashes, session keys) are never logged and never stored in the repo.
8. The no-warranty notice ships with every build (README, NOTICE, banner).
## How they are held

- Invariant 1 is checked by machine three times: the guard hook, the pre-commit hook and the privacy scan in
  `factory-gate` on every pull request and push.
- Invariants 2 to 8 are part of every product verification: the verifier fails a packet that breaks one, and
  rows that touch them carry tests named in their Bar lines. Code under an `auth` or `firewall` directory and the
  dependency policy are restricted paths ([ARCHITECTURE.md](ARCHITECTURE.md#who-can-change-what)).
- An invariant changes only by a decision recorded in [DECISIONS.md](DECISIONS.md).
