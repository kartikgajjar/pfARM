#!/bin/sh
# pfArm install (and upgrade). pfArm comes with ABSOLUTELY NO WARRANTY.
#
# Usage: install.sh [--bin-dir DIR] [--capture-if IF] [--root DIR]
#
# Installs /usr/local/bin/pfarm and /usr/local/bin/pfarm-helper, the two units in
# /etc/systemd/system, /etc/pfarm/pfarm.toml and an empty /var/lib/pfarm/admin.hash (both only
# when absent), creates the system user and group pfarm, enables both units, starts the
# helper, and starts the console when the hash file is not empty. Run again, it is the
# upgrade: new binaries and units, restart. A hash file in /etc/pfarm (v0.4.0 and before) is
# moved to /var/lib/pfarm once. It never touches the firewall, DHCP or DNS. It needs an mv
# with -T (GNU coreutils, or a busybox that has it) and stat -c. The account, /etc/pfarm,
# /var/lib/pfarm and hash-file steps are in pfarm-setup.sh in this folder, which the Debian
# package's postinst uses too.
#
#   --bin-dir DIR     where pfarm and pfarm-helper are (default: this script's folder)
#   --capture-if IF   write the capture drop-in for interface IF (CAP_NET_RAW, AF_PACKET)
#   --root DIR        write everything under DIR; no user, group or systemctl command runs,
#                     and every owner the script would set is printed as
#                     "owner USER:GROUP MODE PATH" instead. Needs no root.
set -eu
# A fixed search path and no CDPATH: the commands and folders are the system's, not the caller's.
unset CDPATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 022

usage() {
    printf 'usage: install.sh [--bin-dir DIR] [--capture-if IF] [--root DIR]\n' >&2
    exit 2
}

# The characters pfarm-helper accepts in an interface name (capture.rs, valid_if_name).
valid_if_name() {
    case $1 in
        '' | *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    [ "${#1}" -le 15 ]
}

# package_installed PREFIX: true when the Debian package pfarm is installed under PREFIX (empty:
# the real system): its unit in /usr/lib/systemd/system is there, or dpkg-query (when present)
# reports the package in any state but not-installed and config-files.
package_installed() {
    [ ! -e "$1/usr/lib/systemd/system/pfarm.service" ] || return 0
    command -v dpkg-query >/dev/null 2>&1 || return 1
    PKG_STATUS=$(dpkg-query -W -f='${Status}' pfarm 2>/dev/null) || return 1
    case $PKG_STATUS in
        '' | *' not-installed' | *' config-files') return 1 ;;
    esac
    return 0
}

# all_slashes PATH: true for /, //, ///...
all_slashes() {
    case $1 in
        *[!/]*) return 1 ;;
    esac
    return 0
}

HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
# The setup shared with the package's postinst (account, /etc/pfarm, /var/lib/pfarm, hash
# file), from this script's own folder. It defines die, run, own and put too.
SETUP=$HERE/pfarm-setup.sh
if [ ! -f "$SETUP" ]; then
    printf 'install.sh: missing %s\n' "$SETUP" >&2
    exit 1
fi
PROG=install.sh
AGAIN='run install.sh again'
RERUN=$AGAIN
SYSTEMD=yes
. "$SETUP"
BIN_DIR=$HERE
CAPTURE_IF=
ROOT=
ROOT_GIVEN=no
while [ $# -gt 0 ]; do
    case $1 in
        --bin-dir)
            [ $# -ge 2 ] || usage
            BIN_DIR=$2
            shift 2
            ;;
        --capture-if)
            [ $# -ge 2 ] || usage
            CAPTURE_IF=$2
            valid_if_name "$CAPTURE_IF" || die "bad interface name (letters, digits, . _ - and at most 15)"
            shift 2
            ;;
        --root)
            [ $# -ge 2 ] || usage
            ROOT_GIVEN=yes
            ROOT=$2
            shift 2
            ;;
        *) usage ;;
    esac
done

if [ "$ROOT_GIVEN" = yes ]; then
    [ -n "$ROOT" ] || die "--root needs an existing directory"
    ! all_slashes "$ROOT" || die "--root / is the real system: run without --root, as root"
    [ -d "$ROOT" ] || die "--root needs an existing directory"
    # A relative ROOT gets ./ so that cd never reads it as an option or "-" ($OLDPWD).
    case $ROOT in
        /*) ;;
        *) ROOT=./$ROOT ;;
    esac
    # Symbolic links resolved: a link to / is the real system too.
    ROOT=$(cd -- "$ROOT" && pwd -P)
    ! all_slashes "$ROOT" || die "--root resolves to /, the real system: run without --root, as root"
elif [ "$(id -u)" -ne 0 ]; then
    die "run as root (or with --root DIR to stage the files)"
elif package_installed ''; then
    # Two installs of the same units would fight: the package's is updated with apt.
    die "the Debian package pfarm is installed: update it with apt (packaging/README.md), or remove it (sudo apt remove pfarm) before you use install.sh"
fi

for f in "$BIN_DIR/pfarm" "$BIN_DIR/pfarm-helper" "$HERE/systemd/pfarm.service" \
    "$HERE/systemd/pfarm-helper.service" "$HERE/pfarm.toml"; do
    [ -f "$f" ] || die "missing $f"
done

# The system user and group pfarm (shared setup): an existing one is checked before anything
# is created or written.
pfarm_account

mkdir -p "$ROOT/usr/local/bin" "$ROOT/etc/systemd/system" "$ROOT/var/lib"
put "$BIN_DIR/pfarm" "$ROOT/usr/local/bin/pfarm" root:root 0755
put "$BIN_DIR/pfarm-helper" "$ROOT/usr/local/bin/pfarm-helper" root:root 0755
put "$HERE/systemd/pfarm.service" "$ROOT/etc/systemd/system/pfarm.service" root:root 0644
put "$HERE/systemd/pfarm-helper.service" "$ROOT/etc/systemd/system/pfarm-helper.service" root:root 0644

if [ -n "$CAPTURE_IF" ]; then
    DROPIN_DIR=$ROOT/etc/systemd/system/pfarm-helper.service.d
    mkdir -p "$DROPIN_DIR"
    own root:root 0755 "$DROPIN_DIR"
    rm -f -- "$DROPIN_DIR/capture.conf.pfarm-new"
    printf '%s\n' \
        '# pfArm capture (PF-2): written by install.sh --capture-if. Remove this file to stop capture.' \
        '[Service]' \
        'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW' \
        'RestrictAddressFamilies=' \
        'RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_PACKET' \
        'ExecStart=' \
        "ExecStart=/usr/local/bin/pfarm-helper --capture-if $CAPTURE_IF /run/pfarm/helper.sock" \
        >"$DROPIN_DIR/capture.conf.pfarm-new"
    chmod 0644 "$DROPIN_DIR/capture.conf.pfarm-new"
    mv -f -- "$DROPIN_DIR/capture.conf.pfarm-new" "$DROPIN_DIR/capture.conf"
    own root:root 0644 "$DROPIN_DIR/capture.conf"
fi

# /etc/pfarm with the config (copied only when absent) and /var/lib/pfarm: shared setup.
pfarm_config_dir "$HERE/pfarm.toml"
pfarm_state_dir

run systemctl daemon-reload

# The hash file (shared setup): the console is stopped, the file is staged in the root-only
# /var/lib/pfarm-install and renamed into place with mv -T; an old /etc/pfarm/admin.hash is
# moved once. It sets HASH and OLD_IN_CONFIG; the console is started again below.
pfarm_hash

run systemctl enable pfarm-helper.service pfarm.service
# A unit stopped by its start limit (StartLimitBurst) starts again only after reset-failed.
run systemctl reset-failed pfarm-helper.service pfarm.service || true
run systemctl restart pfarm-helper.service
if [ "$OLD_IN_CONFIG" = yes ]; then
    printf 'The console is not started; see the note above.\n'
elif [ -s "$HASH" ]; then
    run systemctl restart pfarm.service
else
    printf 'Set the admin password, then start the console:\n'
    printf '  sudo -u pfarm /usr/local/bin/pfarm passwd\n'
    printf '  sudo systemctl start pfarm.service\n'
fi
printf 'pfArm installed. pfArm comes with ABSOLUTELY NO WARRANTY.\n'
# The note again as the last line, where it is not lost among the lines above (R040-N5).
if [ "$OLD_IN_CONFIG" = yes ]; then
    printf 'The console is not started: /etc/pfarm/pfarm.toml sets hash_file to /etc/pfarm/admin.hash; remove that line, then run install.sh again.\n'
fi
