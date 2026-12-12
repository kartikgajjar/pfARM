# Invariants

Things that must stay true. A change that breaks one is a FAIL, whatever its Bar says.

1. No home-network value appears in any tracked file (U4).
2. pfArm never changes a router it was not explicitly installed on, and the factory never targets the real router.
3. The console is reachable from the LAN side only unless the user decides otherwise.
4. Every HTTP route except the login page needs an authenticated session.
5. Read-only features never change firewall, DHCP or DNS state.
6. Commands to the system (nft, conntrack, systemctl) are built as argument vectors, never shell strings.
7. Secrets (password hashes, session keys) are never logged and never stored in the repo.
8. The no-warranty notice ships with every build (README, NOTICE, banner).
