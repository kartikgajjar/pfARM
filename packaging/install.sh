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
# with -T (GNU coreutils, or a busybox that has it) and stat -c.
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

die() {
    printf 'install.sh: %s\n' "$1" >&2
    exit 1
}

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

# system_account KIND ENTRY: an existing user or group pfarm (ENTRY is its getent line) is
# kept only when it is a system account: id 1 to 999 and, for the user, a nologin or false
# shell. Anything else may be a person's account, and the script stops.
system_account() {
    ACC_ID=$(printf '%s\n' "$2" | cut -d: -f3)
    case $ACC_ID in
        '' | *[!0-9]*) die "$1 pfarm exists with an id that is not a number: remove it first" ;;
    esac
    if [ "$ACC_ID" -lt 1 ] || [ "$ACC_ID" -ge 1000 ]; then
        die "$1 pfarm exists and is not a system account (id $ACC_ID): remove or rename it first"
    fi
    if [ "$1" = user ]; then
        ACC_SHELL=$(printf '%s\n' "$2" | cut -d: -f7)
        case $ACC_SHELL in
            */nologin | */false) ;;
            *) die "user pfarm exists with the login shell '$ACC_SHELL': remove or rename it first" ;;
        esac
    fi
    printf 'kept existing %s pfarm\n' "$1"
}

# all_slashes PATH: true for /, //, ///...
all_slashes() {
    case $1 in
        *[!/]*) return 1 ;;
    esac
    return 0
}

HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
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
fi

for f in "$BIN_DIR/pfarm" "$BIN_DIR/pfarm-helper" "$HERE/systemd/pfarm.service" \
    "$HERE/systemd/pfarm-helper.service" "$HERE/pfarm.toml"; do
    [ -f "$f" ] || die "missing $f"
done

# run CMD...: runs a system command, or with --root prints it.
run() {
    if [ -n "$ROOT" ]; then
        printf 'skip: %s\n' "$*"
    else
        "$@"
    fi
}

# own USER:GROUP MODE PATH [FINAL]: sets the mode, and the owner (printed with --root). FINAL
# is the path a staged file is then renamed to; the printed line names it.
own() {
    chmod "$2" "$3"
    if [ -n "$ROOT" ]; then
        OWN_SHOWN=${4:-$3}
        printf 'owner %s %s %s\n' "$1" "$2" "${OWN_SHOWN#"$ROOT"}"
    else
        chown "$1" "$3"
    fi
}

# put SRC DEST USER:GROUP MODE: copies through a temporary name and renames, so a running
# binary is replaced, never written in place. A temporary name left by an earlier run (a
# file or a link) is removed first, so cp never writes through it.
put() {
    rm -f -- "$2.pfarm-new"
    cp -- "$1" "$2.pfarm-new"
    chmod "$4" "$2.pfarm-new"
    mv -f -- "$2.pfarm-new" "$2"
    own "$3" "$4" "$2"
}

# The system user and group pfarm: no login shell, no home. An existing one must be a
# system account (system_account); both are checked before anything is created or written.
if [ -z "$ROOT" ]; then
    GROUP_ENTRY=
    USER_ENTRY=
    if GROUP_ENTRY=$(getent group pfarm); then
        system_account group "$GROUP_ENTRY"
    fi
    if USER_ENTRY=$(getent passwd pfarm); then
        system_account user "$USER_ENTRY"
    fi
    [ -n "$GROUP_ENTRY" ] || groupadd --system pfarm
    [ -n "$USER_ENTRY" ] ||
        useradd --system --gid pfarm --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin pfarm
    # Pi-hole's lease file and query log, when Pi-hole is there.
    if getent group pihole >/dev/null; then
        usermod -a -G pihole pfarm
    fi
else
    printf 'skip: create system group pfarm and user pfarm (no login shell, no home)\n'
    printf 'skip: add pfarm to group pihole when that group exists\n'
fi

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

# /etc/pfarm: the console reads it and cannot change it. Mode and owner are set on every run.
[ -d "$ROOT/etc/pfarm" ] || mkdir "$ROOT/etc/pfarm"
own root:pfarm 0750 "$ROOT/etc/pfarm"
if [ -e "$ROOT/etc/pfarm/pfarm.toml" ]; then
    printf 'kept: /etc/pfarm/pfarm.toml\n'
else
    put "$HERE/pfarm.toml" "$ROOT/etc/pfarm/pfarm.toml" root:pfarm 0640
fi

# /var/lib/pfarm: made here when absent; the console unit (StateDirectory) keeps it.
if [ ! -d "$ROOT/var/lib/pfarm" ]; then
    mkdir "$ROOT/var/lib/pfarm"
    own pfarm:pfarm 0750 "$ROOT/var/lib/pfarm"
fi

run systemctl daemon-reload

# The hash file /var/lib/pfarm/admin.hash, pfarm:pfarm 0600, which the console replaces when
# the admin secret changes. The user pfarm may write in /var/lib/pfarm, so:
# - the console (the only thing that runs as pfarm) is stopped first, so nothing can swap a
#   link or a directory in at that name while this section runs; it is started again at the end;
# - this script never writes, chmods or chowns through a name in /var/lib/pfarm. The file is
#   made in STAGE, a root-owned 0700 directory in /var/lib (outside /var/lib/pfarm, so on the
#   same filesystem as long as /var/lib/pfarm is not a mount point of its own, which is
#   checked), given its owner and mode there, then renamed into place;
# - the rename is mv -T, which replaces the name itself and never moves into a directory found
#   there, and the name is checked to be a regular file after it.
# A hash file in /etc/pfarm (v0.4.0 and before) is moved once. While the config still sets
# hash_file to it, it is left where it is and nothing is copied: a note says what to do.
HASH=$ROOT/var/lib/pfarm/admin.hash
OLD_HASH=$ROOT/etc/pfarm/admin.hash
STAGE=$ROOT/var/lib/pfarm-install
run systemctl stop pfarm.service
not_regular() {
    [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }
}
! not_regular "$HASH" || die "/var/lib/pfarm/admin.hash is not a regular file; remove it, then run install.sh again"
# STAGE: only root can make a name in /var/lib, so a directory there is a leftover of an
# interrupted run of this script.
[ ! -L "$STAGE" ] || die "$STAGE is a symbolic link; remove it, then run install.sh again"
rm -rf -- "$STAGE"
mkdir -m 0700 -- "$STAGE"
[ "$(stat -c %d -- "$STAGE")" = "$(stat -c %d -- "$ROOT/var/lib/pfarm")" ] ||
    die "/var/lib/pfarm is on another filesystem than /var/lib; the hash file cannot be renamed into it"
: >"$STAGE/probe"
mv -fT -- "$STAGE/probe" "$STAGE/probe.moved" 2>/dev/null ||
    die "this mv has no -T (needed: GNU coreutils mv, or a busybox mv with -T)"
rm -f -- "$STAGE/probe" "$STAGE/probe.moved"
# place SRC: SRC (in STAGE) becomes the hash file, pfarm:pfarm 0600.
place() {
    own pfarm:pfarm 0600 "$1" "$HASH"
    mv -fT -- "$1" "$HASH"
    ! not_regular "$HASH" || die "/var/lib/pfarm/admin.hash is not a regular file after the rename"
}
# A config that sets hash_file to exactly the old path, not in a comment.
OLD_IN_CONFIG=no
TAB=$(printf '\t')
if grep -Eq "^[ $TAB]*hash_file[ $TAB]*=[ $TAB]*[\"']/etc/pfarm/admin\\.hash[\"'][ $TAB]*(#.*)?\$" \
    "$ROOT/etc/pfarm/pfarm.toml"; then
    OLD_IN_CONFIG=yes
fi
if [ "$OLD_IN_CONFIG" = no ] && [ -f "$OLD_HASH" ] && [ ! -L "$OLD_HASH" ] && [ -s "$OLD_HASH" ] &&
    [ ! -s "$HASH" ]; then
    cp -- "$OLD_HASH" "$STAGE/admin.hash"
    place "$STAGE/admin.hash"
    rm -f -- "$OLD_HASH"
    printf 'moved: /etc/pfarm/admin.hash to /var/lib/pfarm/admin.hash\n'
elif [ -e "$HASH" ]; then
    printf 'kept: /var/lib/pfarm/admin.hash\n'
else
    : >"$STAGE/admin.hash"
    place "$STAGE/admin.hash"
fi
rmdir -- "$STAGE"
if [ "$OLD_IN_CONFIG" = yes ]; then
    printf 'note: /etc/pfarm/pfarm.toml sets hash_file to /etc/pfarm/admin.hash, the old place, so pfarm.service is left stopped: remove that line, then run install.sh again (it moves the hash file to /var/lib/pfarm/admin.hash)\n'
elif [ -e "$OLD_HASH" ]; then
    printf 'note: /etc/pfarm/admin.hash is not used any more (the hash is in /var/lib/pfarm/admin.hash); remove it\n'
fi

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
