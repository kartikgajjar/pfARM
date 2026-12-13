#!/bin/sh
# pfArm uninstall. pfArm comes with ABSOLUTELY NO WARRANTY.
#
# Usage: uninstall.sh [--purge] [--root DIR]
#
# Stops and disables both units, removes the units, their drop-ins and the two binaries.
# Keeps /etc/pfarm (config, password hash) and /var/lib/pfarm (certificate, key, history)
# unless --purge is given; --purge also removes those and the user and group pfarm.
#
#   --root DIR   remove under DIR; no user, group or systemctl command runs. Needs no root.
set -eu
LC_ALL=C
export LC_ALL

die() {
    printf 'uninstall.sh: %s\n' "$1" >&2
    exit 1
}

usage() {
    printf 'usage: uninstall.sh [--purge] [--root DIR]\n' >&2
    exit 2
}

PURGE=no
ROOT=
ROOT_GIVEN=no
while [ $# -gt 0 ]; do
    case $1 in
        --purge)
            PURGE=yes
            shift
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
    [ -n "$ROOT" ] && [ -d "$ROOT" ] || die "--root needs an existing directory"
    ROOT=$(cd "$ROOT" && pwd)
    [ "$ROOT" != / ] || die "--root / is the real system: run without --root, as root"
elif [ "$(id -u)" -ne 0 ]; then
    die "run as root (or with --root DIR)"
fi

run() {
    if [ -n "$ROOT" ]; then
        printf 'skip: %s\n' "$*"
    else
        "$@"
    fi
}

# A unit that is not loaded must not stop the removal.
run systemctl stop pfarm.service pfarm-helper.service || true
run systemctl disable pfarm.service pfarm-helper.service || true

rm -f "$ROOT/etc/systemd/system/pfarm.service" "$ROOT/etc/systemd/system/pfarm-helper.service"
rm -rf "$ROOT/etc/systemd/system/pfarm.service.d" "$ROOT/etc/systemd/system/pfarm-helper.service.d"
rm -f "$ROOT/usr/local/bin/pfarm" "$ROOT/usr/local/bin/pfarm-helper"
run systemctl daemon-reload

if [ "$PURGE" = yes ]; then
    rm -rf "$ROOT/etc/pfarm" "$ROOT/var/lib/pfarm"
    if [ -z "$ROOT" ]; then
        if getent passwd pfarm >/dev/null; then userdel pfarm; fi
        if getent group pfarm >/dev/null; then groupdel pfarm; fi
    else
        printf 'skip: remove user pfarm and group pfarm\n'
    fi
    printf 'pfArm removed, with its configuration and data.\n'
else
    printf 'pfArm removed. Kept /etc/pfarm and /var/lib/pfarm (--purge removes them).\n'
fi
