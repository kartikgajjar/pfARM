# Installing pfArm on a Debian arm64 router

pfArm comes with ABSOLUTELY NO WARRANTY. Installing it is a change to your router: keep a tested way to bypass or
restore the router before you start. Nothing here touches nftables, DHCP or DNS, and nothing opens a port.

Specification: [docs/design/R030-1.md](../docs/design/R030-1.md).

| File | Installed as | Owner, mode |
|---|---|---|
| `systemd/pfarm.service` | `/etc/systemd/system/pfarm.service` (the console, user and group `pfarm`) | root:root 0644 |
| `systemd/pfarm-helper.service` | `/etc/systemd/system/pfarm-helper.service` (the helper, uid 0, `CAP_NET_ADMIN` only; see below) | root:root 0644 |
| `pfarm.toml` | `/etc/pfarm/pfarm.toml`, only when absent | root:pfarm 0640 |
| (created empty) | `/var/lib/pfarm/admin.hash` (the password hash), only when absent | pfarm:pfarm 0600 |
| (directory) | `/etc/pfarm` | root:pfarm 0750 |
| (directory) | `/var/lib/pfarm` (password hash, certificate, key, history) | pfarm:pfarm 0750 |
| (made by the helper unit) | `/run/pfarm` and `/run/pfarm/helper.sock` | root:pfarm 0750, socket 0660 |
| `pfarm`, `pfarm-helper` from a release | `/usr/local/bin/` | root:root 0755 |
| `install.sh`, `uninstall.sh` | run from this folder, as root | - |

## Install

1. Download a release archive, check it (`sha256sum -c SHA256SUMS`, `gh attestation verify ...`, see the top
   README) and unpack it on the router. It holds `pfarm` and `pfarm-helper`; it does not hold this folder, so
   take `packaging/` from a checkout of the same tag (`git checkout v<VERSION>`) and copy it to the router too.
   The checksums and the attestation cover the archive only, not `packaging/`: read the scripts and the units
   before you run them as root.
2. Run, as root, from the `packaging` folder:

   ```sh
   sudo sh install.sh --bin-dir <UNPACKED_RELEASE_DIR>
   ```

   This creates the system user and group `pfarm` (no login shell, no home), adds `pfarm` to the group
   `pihole` when that group exists (for the lease file and the query log), installs the binaries, the units and
   the default config, runs `systemctl daemon-reload`, enables both units and starts the helper. A user or group
   `pfarm` that already exists is kept ("kept existing user pfarm") only when it is a system account (id 1 to
   999, and for the user a `nologin` or `false` shell); otherwise the script stops before it changes anything.

   Group `pihole` gives the console every file that group may read, not only the lease file and the query log.
3. Set the admin password (at least 12 characters, typed twice without echo), then start the console:

   ```sh
   sudo -u pfarm /usr/local/bin/pfarm passwd
   sudo systemctl start pfarm.service
   ```

   The console unit does not start while `/var/lib/pfarm/admin.hash` is empty (`ConditionFileNotEmpty`). The file
   must exist and belong to `pfarm` (pfarm:pfarm 0600): `install.sh` makes it. `pfarm passwd` writes the
   `hash_file` of `/etc/pfarm/pfarm.toml` (another config: `--config PATH`; another file: `--hash-file PATH`,
   with a warning when that is not the file the config names). It writes into the existing file, so its owner
   stays, and refuses a symbolic link, a FIFO, a device and a file with a second name (hard link).
   A `pfarm passwd` while the console runs is in force at the next login or Settings-page change, without a
   restart: the console reads the file again before it checks a password, and when the file holds a new hash
   it takes it and ends every session (a file it cannot read, or one without a valid hash, changes nothing).
   Until then a session opened before keeps working (up to its 12 hours). To end every open session at once
   after `pfarm passwd`, restart the console: `sudo systemctl restart pfarm.service` (sessions live only in its
   memory). `pfarm passwd` writes the line ending last, and the console takes a file only when it ends with it,
   so it never takes a half-written hash.
   Later changes can be made on the console's Settings page, which replaces the file (a new file, synced,
   renamed over the old one), ends every other session and gives the changing session a new cookie.
4. The console listens on `127.0.0.1:8443`. To reach it from the LAN, set `listen = "<LAN_ADDR>:8443"` in
   `/etc/pfarm/pfarm.toml` (and `wan_if`, `lan_if` for the Traffic page), then
   `sudo systemctl restart pfarm.service`. Whether port 8443 is reachable from the LAN is your firewall's input
   policy: allow it from the LAN only (`<LAN_CIDR>`), never from the WAN.

## Upgrade

Unpack the new release and run `install.sh` again, the same way. It replaces the binaries and the units, keeps
`/etc/pfarm/pfarm.toml`, `/var/lib/pfarm` (with the hash file) and any capture drop-in, and restarts the helper
and (when the hash file is set) the console. It sets the mode and owner of `/etc/pfarm` again.

Up to v0.4.0 the hash file was `/etc/pfarm/admin.hash`, where the console cannot write. When that file is not empty
and `/var/lib/pfarm/admin.hash` is absent or empty, `install.sh` moves it there once (pfarm:pfarm 0600) and prints
`moved: /etc/pfarm/admin.hash to /var/lib/pfarm/admin.hash`; a second run changes nothing. `install.sh` never edits
the config: when `/etc/pfarm/pfarm.toml` still sets `hash_file = "/etc/pfarm/admin.hash"` (that exact value, on a
line that is not a comment), it moves and copies nothing, leaves `pfarm.service` stopped, and prints a `note:` line
and "The console is not started", which it repeats with what to do as the last line of its output. Remove that line
from the config and run `install.sh` again: it then moves the file and starts the console. A file left in
`/etc/pfarm` after the move is named by a `note:` line too; remove it.

`install.sh` stops `pfarm.service` (the only program that runs as `pfarm`) while it handles the hash file, and
starts it again at the end when the file is set. It never writes through a name in `/var/lib/pfarm`, where `pfarm`
may write: the file is made in `/var/lib/pfarm-install` (root only, mode 0700, removed at the end; a leftover of an
interrupted run is removed first, and `uninstall.sh` removes it too), given its owner and mode there, and renamed
into place with `mv -T`, which replaces the name and never moves into a directory found there; then the name is
checked to be a regular file. This needs `mv -T` and `stat -c` (GNU coreutils, as on Debian and Raspberry Pi OS,
or a busybox with both), and `/var/lib/pfarm` on the same filesystem as `/var/lib`; otherwise `install.sh` stops
with a message before it changes the hash file.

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

Without `--purge` the config, the password hash, the certificate and the history stay, and so do the user and the
group `pfarm` and its membership of the group `pihole`. Both scripts also remove a temporary `.pfarm-new` name an
interrupted install left next to a binary or a unit. `--purge` deletes the user and the group `pfarm` only when
they are system accounts as `install.sh` makes them (id 1 to 999, a `nologin` or `false` shell); any other account
named `pfarm` is left alone, with a line saying so.

## Staging (`--root DIR`)

Both scripts take `--root DIR`: every file is written (or removed) under `DIR`, and no user, group or `systemctl`
command runs; each is printed as `skip: ...` instead. A script cannot set an owner it may not use, so with `--root`
it sets the modes and prints each owner it would set as a line `owner USER:GROUP MODE PATH`. This is how the tests
(`crates/pfarm/tests/packaging.rs`) run the scripts without root.

`--root` must be an existing directory and is resolved with symbolic links followed (`pwd -P`); a `--root` that is
`/`, made only of slashes (`//`), or a link to `/` is refused. Both scripts set a fixed `PATH`
(`/usr/sbin:/usr/bin:/sbin:/bin`) and unset `CDPATH`.

## Units

Both units: `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`,
`ProtectKernelModules`, `ProtectKernelTunables`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`,
`ProtectControlGroups`, `RestrictNamespaces`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`,
`RestrictRealtime`, `SystemCallArchitectures=native`, `MemoryMax`, `CPUWeight=20` (default 100), `Nice=10`,
`Restart=on-failure`, `RestartSec=5s`, and in `[Unit]` `StartLimitIntervalSec=300`, `StartLimitBurst=10` (a unit
that keeps failing stops being restarted after 10 starts in 5 minutes). After such a stop, run
`sudo systemctl reset-failed pfarm.service` then `sudo systemctl start pfarm.service`; `install.sh` runs
`reset-failed` on both units before it restarts them.

- `pfarm.service`: `User=pfarm`, `Group=pfarm`, empty `CapabilityBoundingSet`, `RestrictAddressFamilies=AF_INET
  AF_INET6 AF_UNIX`, `StateDirectory=pfarm`, `StateDirectoryMode=0750`, `UMask=0027`, `MemoryMax=256M`,
  `Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin` (the Health page runs `df` and `systemctl` by name),
  `Wants=` and `After=pfarm-helper.service` and `network-online.target` (a LAN listen address must be up before
  the console binds it), `ConditionFileNotEmpty=/var/lib/pfarm/admin.hash`.
- `pfarm-helper.service`: `User=root`, `Group=pfarm`, `CapabilityBoundingSet=CAP_NET_ADMIN`,
  `RestrictAddressFamilies=AF_UNIX AF_NETLINK`, `RuntimeDirectory=pfarm`, `RuntimeDirectoryMode=0750`,
  `MemoryMax=128M`.

The helper has `CAP_NET_ADMIN` only, but it runs as uid 0, and uid 0 without other capabilities still owns every
root-owned file: it can read root-owned files such as `/etc/shadow`. `ProtectSystem=strict` and
`ProtectKernelTunables` keep it from writing to the system's files. `CAP_NET_ADMIN` itself lets a compromised helper
change the firewall, routes and interfaces over netlink. The helper cannot read the password hash: the file is
pfarm:pfarm 0600 and the helper's bounding set has no `CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH`. This is a residual
risk (R030-S2); narrowing it (`InaccessiblePaths`, a non-root helper with an ambient `CAP_NET_ADMIN`) is left for a
test on a device.

## Sandbox directives left out

- `SystemCallFilter`, `ProtectProc`, `ProcSubset`, `PrivateUsers`, `InaccessiblePaths`: untested on a device.
  Each can stop `nft`, `conntrack`, `systemctl is-active` or the `/proc` and `/sys` reads the Health page makes,
  so each waits for a test on a router.
- `PrivateNetwork`, `IPAddressDeny`: the console serves the LAN and the helper reads the kernel's network
  tables; both need the host network.
- `DynamicUser`: the hash file and the state directory belong to a fixed user `pfarm`.
- `AmbientCapabilities`: the helper runs as root and needs no ambient set; the console needs no capability.

## Deviations from the design record

- `pfarm.service` has `StateDirectoryMode=0750`: systemd's default for `StateDirectory` is 0755, and the design
  names 0750 for `/var/lib/pfarm`.
- `pfarm.service` has `ConditionFileNotEmpty=/var/lib/pfarm/admin.hash`: with an empty hash file the console exits,
  and an enabled unit would restart it every 5 s until the password is set. The design says the console does not
  start while the file is empty; the condition makes that hold at boot too.
- `install.sh` also creates `/var/lib/pfarm` (pfarm:pfarm 0750) when it is absent. The design says the console
  unit makes it (`StateDirectory`), which it still does; creating it at install lets the staged install and the
  uninstall tests check it.
- `install.sh` has `--bin-dir DIR` (default: the script's folder): the release archive does not carry
  `packaging/` yet (design, Not in this item), so the binaries and the scripts are in different folders.
- `install.sh` with `--root` prints the owners it would set (`owner USER:GROUP MODE PATH`) instead of setting
  them, and refuses a `--root` that is or resolves to `/`.
- Both units carry `ProtectKernelTunables`, `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`,
  `RestrictSUIDSGID` and the start limits, and `pfarm.service` a fixed `PATH`; the design record does not list
  them (security review R030-S1, R030-S7, R030-S10).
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
  `groupdel` run only without `--root`, which the tests never do. The check of an existing user or group `pfarm`
  is tested on its own (the function, fed `getent` lines), not against a real account database.
- The `MemoryMax`, `CPUWeight` and `Nice` values under load.
- `systemd-analyze verify` runs in the tests only where the tool is on `PATH` (not on Windows).
