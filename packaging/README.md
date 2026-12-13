# Installing pfArm on a Debian arm64 router

pfArm comes with ABSOLUTELY NO WARRANTY. Installing it is a change to your router: keep a tested way to bypass or
restore the router before you start. Nothing here touches nftables, DHCP or DNS, and nothing opens a port.

Specification: [docs/design/R030-1.md](../docs/design/R030-1.md).

| File | Installed as | Owner, mode |
|---|---|---|
| `systemd/pfarm.service` | `/etc/systemd/system/pfarm.service` (the console, user and group `pfarm`) | root:root 0644 |
| `systemd/pfarm-helper.service` | `/etc/systemd/system/pfarm-helper.service` (the helper, root, `CAP_NET_ADMIN` only) | root:root 0644 |
| `pfarm.toml` | `/etc/pfarm/pfarm.toml`, only when absent | root:pfarm 0640 |
| (created empty) | `/etc/pfarm/admin.hash`, only when absent | pfarm:pfarm 0600 |
| (directory) | `/etc/pfarm` | root:pfarm 0750 |
| (directory) | `/var/lib/pfarm` (certificate, key, history) | pfarm:pfarm 0750 |
| (made by the helper unit) | `/run/pfarm` and `/run/pfarm/helper.sock` | root:pfarm 0750, socket 0660 |
| `pfarm`, `pfarm-helper` from a release | `/usr/local/bin/` | root:root 0755 |
| `install.sh`, `uninstall.sh` | run from this folder, as root | - |

## Install

1. Download a release archive, check it (`sha256sum -c SHA256SUMS`, `gh attestation verify ...`, see the top
   README) and unpack it on the router. It holds `pfarm` and `pfarm-helper`; it does not hold this folder yet, so
   copy `packaging/` from the same tag to the router too.
2. Run, as root, from the `packaging` folder:

   ```sh
   sudo sh install.sh --bin-dir <UNPACKED_RELEASE_DIR>
   ```

   This creates the system user and group `pfarm` (no login shell, no home), adds `pfarm` to the group
   `pihole` when that group exists (lease file and query log), installs the binaries, the units and the default
   config, runs `systemctl daemon-reload`, enables both units and starts the helper.
3. Set the admin password (at least 12 characters, typed twice without echo), then start the console:

   ```sh
   sudo -u pfarm /usr/local/bin/pfarm passwd
   sudo systemctl start pfarm.service
   ```

   The console unit does not start while `/etc/pfarm/admin.hash` is empty (`ConditionFileNotEmpty`).
4. The console listens on `127.0.0.1:8443`. To reach it from the LAN, set `listen = "<LAN_ADDR>:8443"` in
   `/etc/pfarm/pfarm.toml` (and `wan_if`, `lan_if` for the Traffic page), then
   `sudo systemctl restart pfarm.service`. Whether port 8443 is reachable from the LAN is your firewall's input
   policy: allow it from the LAN only (`<LAN_CIDR>`), never from the WAN.

## Upgrade

Unpack the new release and run `install.sh` again, the same way. It replaces the binaries and the units, keeps
`/etc/pfarm/pfarm.toml`, `/etc/pfarm/admin.hash`, `/var/lib/pfarm` and any capture drop-in, and restarts the helper
and (when the hash file is set) the console. It sets the mode and owner of `/etc/pfarm` again.

## Capture on and off

Handshake capture (Traffic page, app names) is off by default. Without it the helper has neither `CAP_NET_RAW` nor
packet sockets.

- On: `sudo sh install.sh --bin-dir <UNPACKED_RELEASE_DIR> --capture-if <LAN_IF>`. This writes
  `/etc/systemd/system/pfarm-helper.service.d/capture.conf`, which adds `CAP_NET_RAW`, `AF_PACKET` and
  `--capture-if <LAN_IF>` to the helper, and restarts it. The interface name is checked against the characters
  the helper accepts (letters, digits, `.`, `_`, `-`, at most 15).
- Off:

  ```sh
  sudo rm /etc/systemd/system/pfarm-helper.service.d/capture.conf
  sudo systemctl daemon-reload
  sudo systemctl restart pfarm-helper.service
  ```

## Removal

```sh
sudo sh uninstall.sh            # stops, disables and removes the units, their drop-ins and the binaries
sudo sh uninstall.sh --purge    # also removes /etc/pfarm, /var/lib/pfarm and the user and group pfarm
```

Without `--purge` the config, the password hash, the certificate and the history stay.

## Staging (`--root DIR`)

Both scripts take `--root DIR`: every file is written (or removed) under `DIR`, and no user, group or `systemctl`
command runs; each is printed as `skip: ...` instead. A script cannot set an owner it may not use, so with `--root`
it sets the modes and prints each owner it would set as a line `owner USER:GROUP MODE PATH`. This is how the tests
(`crates/pfarm/tests/packaging.rs`) run the scripts without root.

## Units

Both units: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
`ProtectKernelModules`, `ProtectControlGroups`, `RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute`,
`RestrictRealtime`, `SystemCallArchitectures=native`, `MemoryMax`, `CPUWeight=20` (default 100), `Nice=10`,
`Restart=on-failure`, `RestartSec=5s`.

- `pfarm.service`: `User=pfarm`, `Group=pfarm`, empty `CapabilityBoundingSet`, `RestrictAddressFamilies=AF_INET
  AF_INET6 AF_UNIX`, `StateDirectory=pfarm`, `StateDirectoryMode=0750`, `UMask=0027`, `MemoryMax=256M`,
  `Wants=` and `After=pfarm-helper.service`, `ConditionFileNotEmpty=/etc/pfarm/admin.hash`.
- `pfarm-helper.service`: `User=root`, `Group=pfarm`, `CapabilityBoundingSet=CAP_NET_ADMIN`,
  `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `RuntimeDirectory=pfarm`, `RuntimeDirectoryMode=0750`,
  `MemoryMax=128M`.

## Sandbox directives left out

- `ProtectKernelTunables`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectProc`,
  `SystemCallFilter`, `PrivateUsers`, `RestrictSUIDSGID`: not in the design record's list; left for the security
  review to propose, so that every directive used has been read against the code it confines.
- `PrivateNetwork`, `IPAddressDeny`: the console serves the LAN and the helper reads the kernel's network
  tables; both need the host network.
- `DynamicUser`: the hash file and the state directory belong to a fixed user `pfarm`.
- `AmbientCapabilities`: the helper runs as root and needs no ambient set; the console needs no capability.

## Deviations from the design record

- `pfarm.service` has `StateDirectoryMode=0750`: systemd's default for `StateDirectory` is 0755, and the design
  names 0750 for `/var/lib/pfarm`.
- `pfarm.service` has `ConditionFileNotEmpty=/etc/pfarm/admin.hash`: with an empty hash file the console exits,
  and an enabled unit would restart it every 5 s until the password is set. The design says the console does not
  start while the file is empty; the condition makes that hold at boot too.
- `install.sh` also creates `/var/lib/pfarm` (pfarm:pfarm 0750) when it is absent. The design says the console
  unit makes it (`StateDirectory`), which it still does; creating it at install lets the staged install and the
  uninstall tests check it.
- `install.sh` has `--bin-dir DIR` (default: the script's folder): the release archive does not carry
  `packaging/` yet (design, Not in this item), so the binaries and the scripts are in different folders.
- `install.sh` with `--root` prints the owners it would set (`owner USER:GROUP MODE PATH`) instead of setting
  them, and refuses `--root /`.
- The capture drop-in restates the helper's whole `CapabilityBoundingSet` and resets and restates
  `RestrictAddressFamilies`, because systemd's manual documents how repeated `CapabilityBoundingSet` lines merge
  but not repeated `RestrictAddressFamilies` lines.
- Re-running `install.sh` without `--capture-if` keeps an existing capture drop-in (an upgrade keeps the setting);
  capture is turned off by removing the file (above).
- `/run/pfarm` cannot be made by the install script (the unit makes it at start), so its mode is checked in the
  unit file (`RuntimeDirectoryMode=0750`), not in a staged install.
- The `MemoryMax` values (console 256M, helper 128M) and `CPUWeight=20`, `Nice=10` are not named by the design;
  they are first guesses, not measured on a router.

## Not tested

- The units under a real systemd with `nft`, `conntrack` and Pi-hole present: that the console and the helper start
  and work under every sandbox directive above (in particular `MemoryDenyWriteExecute`, `PrivateDevices` and
  `RestrictAddressFamilies` with `nft`, `conntrack` and `systemctl is-active`), that `/run/pfarm` is created
  root:pfarm 0750 and the helper accepts it, and that capture works with the drop-in.
- On arm64: nothing in this folder has been run on an arm64 router.
- The scripts as root: user and group creation, `usermod -a -G pihole`, `systemctl`, `chown`, `userdel` and
  `groupdel` run only without `--root`, which the tests never do.
- The `MemoryMax`, `CPUWeight` and `Nice` values under load.
- `systemd-analyze verify` runs in the tests only where the tool is on `PATH` (not on Windows).
