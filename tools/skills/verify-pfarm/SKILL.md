---
name: verify-pfarm
description: Verify a pfARM change on the Docker lab (wan, pfarm, lan containers) and collect evidence. Use when a row's Bar needs the running product checked, not only unit tests.
---
# verify-pfarm: the Docker lab

The verification surface is the Docker lab (U14): three containers on two bridge networks.

- `wan`: upstream stand-in. `pfarm`: the router under test (NET_ADMIN, nftables, conntrack, a DNS/DHCP
  stand-in with fake leases and query logs, all in documentation ranges). `lan`: a client.
- Start: `docker compose -p pfarm-<item>-<row>-<run> -f lab/compose.yaml up -d --build` (asks the user). The
  project name keeps runs apart. Stop with `down -v` when evidence is saved.
- Drive only through pfARM's CLI and HTTP API. Collect into `.factory/evidence/<item>-<row>-<run>/lab/`: API
  responses, `nft list ruleset`, traffic test output (from `lan` through `pfarm` to `wan`), container logs.
- Web console pages are a human look: take a screenshot for the user and record their answer with
  `dispatch.py look`.
- arm64: proven later under QEMU (`docker buildx --platform linux/arm64`).

Status: the lab (`lab/compose.yaml`) is built by the first product row that needs it. Pulling base images
from Docker Hub needs the user's OK (the registry is not on the approved host list).
Never point the lab at the real router or the home network.
