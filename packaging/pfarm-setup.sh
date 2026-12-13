# pfARM shared setup. pfARM comes with ABSOLUTELY NO WARRANTY.
#
# Sourced, never run: by packaging/install.sh from its own folder, and by the package's
# postinst from /usr/share/pfarm/pfarm-setup.sh. One implementation of the account, /etc/pfarm,
# /var/lib/pfarm and the hash file for both install routes.
#
# It defines functions only. The caller runs with set -eu, PATH=/usr/sbin:/usr/bin:/sbin:/bin,
# LC_ALL=C and umask 022, and sets these before it calls a function:
#   PROG     the name in messages (install.sh, pfarm postinst)
#   AGAIN    what to do once a problem that stopped the setup is fixed ("run install.sh again";
#            the package: "run sudo dpkg --configure pfarm")
#   RERUN    what runs the setup again after it succeeded (install.sh: the same as AGAIN; the
#            package: a reinstall)
#   ROOT     empty on the real system. Otherwise a staging folder (install.sh --root, the
#            tests): everything is written under it, no user, group or systemctl command runs
#            (each is printed as "skip: ..."), and every owner is printed as
#            "owner USER:GROUP MODE PATH" instead of set.
#   SYSTEMD  yes when systemctl may run (install.sh: always; postinst: when systemd runs)
# It needs an mv with -T (GNU coreutils, or a busybox that has it) and stat -c.
#
# The steps, in the order the callers run them:
#   pfarm_account          the system user and group pfarm
#   pfarm_config_dir SRC   /etc/pfarm, and SRC copied to /etc/pfarm/pfarm.toml when that is absent
#   pfarm_state_dir        /var/lib/pfarm when absent
#   pfarm_hash             console stopped, the hash file; sets HASH and OLD_IN_CONFIG

die() {
    printf '%s: %s\n' "$PROG" "$1" >&2
    exit 1
}

# run CMD...: runs a system command; with ROOT it is printed, and without systemd it is left out.
run() {
    if [ "$SYSTEMD" != yes ]; then
        return 0
    elif [ -n "$ROOT" ]; then
        printf 'skip: %s\n' "$*"
    else
        "$@"
    fi
}

# own USER:GROUP MODE PATH [FINAL]: sets the mode, and the owner (printed with ROOT). FINAL
# is the path a staged file is then renamed to; the printed line names it.
own() {
    chmod -- "$2" "$3"
    if [ -n "$ROOT" ]; then
        OWN_SHOWN=${4:-$3}
        printf 'owner %s %s %s\n' "$1" "$2" "${OWN_SHOWN#"$ROOT"}"
    else
        chown -- "$1" "$3"
    fi
}

# put SRC DEST USER:GROUP MODE: copies through a temporary name and renames, so a running
# binary is replaced, never written in place. A temporary name left by an earlier run (a
# file or a link) is removed first, so cp never writes through it.
put() {
    rm -f -- "$2.pfarm-new"
    cp -- "$1" "$2.pfarm-new"
    chmod -- "$4" "$2.pfarm-new"
    mv -f -- "$2.pfarm-new" "$2"
    own "$3" "$4" "$2"
}

# system_account KIND ENTRY: an existing user or group pfarm (ENTRY is its getent line) is
# kept only when it is a system account: id 1 to 999 and, for the user, a nologin or false
# shell. Anything else may be a person's account, and the setup stops.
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

# The system user and group pfarm: no login shell, no home. An existing one must be a
# system account (system_account); both are checked before anything is created.
pfarm_account() {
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
}

# /etc/pfarm: the console reads it and cannot change it. Mode and owner are set on every run;
# the config is copied from SRC only when absent, so an administrator's edits stay.
pfarm_config_dir() {
    [ -d "$ROOT/etc/pfarm" ] || mkdir "$ROOT/etc/pfarm"
    own root:pfarm 0750 "$ROOT/etc/pfarm"
    if [ -e "$ROOT/etc/pfarm/pfarm.toml" ]; then
        printf 'kept: /etc/pfarm/pfarm.toml\n'
    else
        put "$1" "$ROOT/etc/pfarm/pfarm.toml" root:pfarm 0640
    fi
}

# /var/lib/pfarm: made here when absent; the console unit (StateDirectory) keeps it.
pfarm_state_dir() {
    if [ ! -d "$ROOT/var/lib/pfarm" ]; then
        mkdir "$ROOT/var/lib/pfarm"
        own pfarm:pfarm 0750 "$ROOT/var/lib/pfarm"
    fi
}

not_regular() {
    [ -L "$1" ] || { [ -e "$1" ] && [ ! -f "$1" ]; }
}

# place SRC: SRC (in STAGE) becomes the hash file, pfarm:pfarm 0600.
place() {
    own pfarm:pfarm 0600 "$1" "$HASH"
    mv -fT -- "$1" "$HASH"
    ! not_regular "$HASH" || die "/var/lib/pfarm/admin.hash is not a regular file after the rename"
}

# The hash file /var/lib/pfarm/admin.hash, pfarm:pfarm 0600, which the console replaces when
# the admin secret changes. The user pfarm may write in /var/lib/pfarm, so:
# - the console (the only thing that runs as pfarm) is stopped first, so nothing can swap a
#   link or a directory in at that name while this section runs; the caller starts it again;
# - this never writes, chmods or chowns through a name in /var/lib/pfarm. The file is made in
#   STAGE, a root-owned 0700 directory in /var/lib (outside /var/lib/pfarm, so on the same
#   filesystem as long as /var/lib/pfarm is not a mount point of its own, which is checked),
#   given its owner and mode there, then renamed into place;
# - the rename is mv -T, which replaces the name itself and never moves into a directory found
#   there, and the name is checked to be a regular file after it.
# A hash file in /etc/pfarm (v0.4.0 and before) is moved once. While the config still sets
# hash_file to it, it is left where it is and nothing is copied: a note says what to do.
pfarm_hash() {
    HASH=$ROOT/var/lib/pfarm/admin.hash
    OLD_HASH=$ROOT/etc/pfarm/admin.hash
    STAGE=$ROOT/var/lib/pfarm-install
    run systemctl stop pfarm.service
    ! not_regular "$HASH" || die "/var/lib/pfarm/admin.hash is not a regular file; remove it, then $AGAIN"
    # STAGE: only root can make a name in /var/lib, so a directory there is a leftover of an
    # interrupted run.
    [ ! -L "$STAGE" ] || die "$STAGE is a symbolic link; remove it, then $AGAIN"
    rm -rf -- "$STAGE"
    mkdir -m 0700 -- "$STAGE"
    [ "$(stat -c %d -- "$STAGE")" = "$(stat -c %d -- "$ROOT/var/lib/pfarm")" ] ||
        die "/var/lib/pfarm is on another filesystem than /var/lib; the hash file cannot be renamed into it"
    : >"$STAGE/probe"
    mv -fT -- "$STAGE/probe" "$STAGE/probe.moved" 2>/dev/null ||
        die "this mv has no -T (needed: GNU coreutils mv, or a busybox mv with -T)"
    rm -f -- "$STAGE/probe" "$STAGE/probe.moved"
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
        printf 'note: /etc/pfarm/pfarm.toml sets hash_file to /etc/pfarm/admin.hash, the old place, so pfarm.service is left stopped: remove that line, then %s (it moves the hash file to /var/lib/pfarm/admin.hash)\n' "$RERUN"
    elif [ -e "$OLD_HASH" ]; then
        printf 'note: /etc/pfarm/admin.hash is not used any more (the hash is in /var/lib/pfarm/admin.hash); remove it\n'
    fi
}
