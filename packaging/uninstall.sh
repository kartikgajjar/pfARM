#!/bin/sh
# pfArm uninstall. pfArm comes with ABSOLUTELY NO WARRANTY.
#
# Usage: uninstall.sh [--purge] [--root DIR]
#
# Stops and disables both units, removes the units, their drop-ins and the two binaries.
# Keeps /etc/pfarm (config) and /var/lib/pfarm (password hash, certificate, key, history)
# unless --purge is given; --purge also removes those and the user and group pfarm.
#
#   --root DIR   remove under DIR; no user, group or systemctl command runs. Needs no root.
#
# On the real system it refuses while the Debian package pfarm is installed (apt removes it).
set -eu
# A fixed search path and no CDPATH: the commands and folders are the system's, not the caller's.
unset CDPATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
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

# all_slashes PATH: true for /, //, ///...
all_slashes() {
    case $1 in
        *[!/]*) return 1 ;;
    esac
    return 0
}

# package_installed PREFIX: true when the Debian package pfarm is installed under PREFIX (empty:
# the real system): its unit in /usr/lib/systemd/system is there, or dpkg-query (when present)
# reports the package in any state but not-installed and config-files. The same text as in
# install.sh.
package_installed() {
    [ ! -e "$1/usr/lib/systemd/system/pfarm.service" ] || return 0
    command -v dpkg-query >/dev/null 2>&1 || return 1
    PKG_STATUS=$(dpkg-query -W -f='${Status}' pfarm 2>/dev/null) || return 1
    case $PKG_STATUS in
        '' | *' not-installed' | *' config-files') return 1 ;;
    esac
    return 0
}

# is_system_account KIND ENTRY: true when the getent line ENTRY of user or group pfarm is a
# system account (id 1 to 999 and, for the user, a nologin or false shell), as install.sh
# creates it. Anything else may be a person's account and is never deleted.
is_system_account() {
    ACC_ID=$(printf '%s\n' "$2" | cut -d: -f3)
    case $ACC_ID in
        '' | *[!0-9]*) return 1 ;;
    esac
    if [ "$ACC_ID" -lt 1 ] || [ "$ACC_ID" -ge 1000 ]; then
        return 1
    fi
    if [ "$1" = user ]; then
        ACC_SHELL=$(printf '%s\n' "$2" | cut -d: -f7)
        case $ACC_SHELL in
            */nologin | */false) ;;
            *) return 1 ;;
        esac
    fi
    return 0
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
    die "run as root (or with --root DIR)"
elif package_installed ''; then
    # The package's units, binaries and accounts are dpkg's to remove.
    die "the Debian package pfarm is installed: remove it with sudo apt remove pfarm (keeps /etc/pfarm and /var/lib/pfarm) or sudo apt purge pfarm (removes them)"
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

# The units, their drop-ins, the binaries, and the temporary names an interrupted install
# may have left (.pfarm-new).
rm -f -- "$ROOT/etc/systemd/system/pfarm.service" "$ROOT/etc/systemd/system/pfarm-helper.service" \
    "$ROOT/etc/systemd/system/pfarm.service.pfarm-new" \
    "$ROOT/etc/systemd/system/pfarm-helper.service.pfarm-new"
rm -rf -- "$ROOT/etc/systemd/system/pfarm.service.d" "$ROOT/etc/systemd/system/pfarm-helper.service.d"
rm -f -- "$ROOT/usr/local/bin/pfarm" "$ROOT/usr/local/bin/pfarm-helper" \
    "$ROOT/usr/local/bin/pfarm.pfarm-new" "$ROOT/usr/local/bin/pfarm-helper.pfarm-new"
# The root-owned staging directory an interrupted install may have left.
rm -rf -- "$ROOT/var/lib/pfarm-install"
run systemctl daemon-reload

if [ "$PURGE" = yes ]; then
    rm -rf -- "$ROOT/etc/pfarm" "$ROOT/var/lib/pfarm"
    if [ -z "$ROOT" ]; then
        if ENTRY=$(getent passwd pfarm); then
            if is_system_account user "$ENTRY"; then
                userdel pfarm
            else
                printf 'left alone: user pfarm is not a system account with a nologin or false shell\n'
            fi
        fi
        if ENTRY=$(getent group pfarm); then
            if is_system_account group "$ENTRY"; then
                groupdel pfarm
            else
                printf 'left alone: group pfarm is not a system group\n'
            fi
        fi
    else
        printf 'skip: remove user pfarm and group pfarm\n'
    fi
    printf 'pfArm removed, with its configuration and data.\n'
else
    printf 'pfArm removed. Kept /etc/pfarm and /var/lib/pfarm (--purge removes them).\n'
fi
