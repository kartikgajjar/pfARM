#!/bin/sh
# pfARM: builds the Debian package pfarm_VERSION_arm64.deb. pfARM comes with ABSOLUTELY NO
# WARRANTY.
#
# Usage: build-deb.sh BIN_DIR VERSION OUT_DIR
#
#   BIN_DIR   holds pfarm and pfarm-helper (the aarch64 binaries of a release)
#   VERSION   the package version: digits and dots only (for example 0.5.0)
#   OUT_DIR   an existing folder; pfarm_VERSION_arm64.deb is written there
#
# The package: /usr/bin/pfarm and /usr/bin/pfarm-helper; both units in
# /usr/lib/systemd/system, made from packaging/systemd/ with only the binary paths changed to
# /usr/bin; the default config /usr/share/pfarm/pfarm.toml and the shared setup
# /usr/share/pfarm/pfarm-setup.sh (postinst copies the config to /etc/pfarm/pfarm.toml when
# that is absent: it is not a conffile); copyright and changelog in /usr/share/doc/pfarm; the
# maintainer scripts of this folder. Never the capture drop-in.
#
# Runs as a normal user (no root, no fakeroot). Needs dpkg-deb with --root-owner-group
# (dpkg 1.19.0 or later), gzip, md5sum, and GNU touch and date (-d @SECONDS). Every file time
# is SOURCE_DATE_EPOCH (default: the time of the last commit of this checkout), every mode is
# set here, not taken from the umask, so two builds of the same files are byte-identical.
set -eu
unset CDPATH
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
TZ=UTC
export TZ
umask 022

MAINTAINER='pfARM maintainers <kartikgajjar@users.noreply.github.com>'

die() {
    printf 'build-deb.sh: %s\n' "$1" >&2
    exit 1
}

usage() {
    printf 'usage: build-deb.sh BIN_DIR VERSION OUT_DIR\n' >&2
    exit 2
}

[ $# -eq 3 ] || usage
BIN_DIR=$1
VERSION=$2
OUT_DIR=$3
case $VERSION in
    '' | *[!0-9.]* | .* | *. | *..*) die "the version must be digits and dots, like 0.5.0: '$VERSION'" ;;
esac
HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
PACKAGING=$(cd -- "$HERE/.." && pwd -P)
for f in "$BIN_DIR/pfarm" "$BIN_DIR/pfarm-helper" "$PACKAGING/systemd/pfarm.service" \
    "$PACKAGING/systemd/pfarm-helper.service" "$PACKAGING/pfarm.toml" \
    "$PACKAGING/pfarm-setup.sh" "$HERE/copyright" "$HERE/preinst" "$HERE/postinst" \
    "$HERE/prerm" "$HERE/postrm"; do
    [ -f "$f" ] || die "missing $f"
done
[ -d "$OUT_DIR" ] || die "no folder $OUT_DIR"
# A relative OUT_DIR gets ./ so that dpkg-deb never reads it as an option.
case $OUT_DIR in
    /*) ;;
    *) OUT_DIR=./$OUT_DIR ;;
esac
command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is not installed"

if [ -z "${SOURCE_DATE_EPOCH-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$HERE" log -1 --format=%ct 2>/dev/null) ||
        die "set SOURCE_DATE_EPOCH (seconds since 1970); this is not a git checkout"
fi
case $SOURCE_DATE_EPOCH in
    '' | *[!0-9]*) die "SOURCE_DATE_EPOCH must be seconds since 1970: '$SOURCE_DATE_EPOCH'" ;;
esac
export SOURCE_DATE_EPOCH

# A fresh folder of this user's (mktemp -d makes it 0700), removed at the end.
TMP=$(mktemp -d)
trap 'rm -rf -- "$TMP"' EXIT
trap 'exit 1' HUP INT TERM
TMP=$(cd -- "$TMP" && pwd -P)
PKG=$TMP/pfarm
mkdir -p -- "$PKG/DEBIAN" "$PKG/usr/bin" "$PKG/usr/lib/systemd/system" "$PKG/usr/share/pfarm" \
    "$PKG/usr/share/doc/pfarm"

cp -- "$BIN_DIR/pfarm" "$PKG/usr/bin/pfarm"
cp -- "$BIN_DIR/pfarm-helper" "$PKG/usr/bin/pfarm-helper"
for u in pfarm.service pfarm-helper.service; do
    sed -e 's#/usr/local/bin/pfarm#/usr/bin/pfarm#g' "$PACKAGING/systemd/$u" \
        >"$PKG/usr/lib/systemd/system/$u"
    # The comments name both routes; no directive may name /usr/local/bin.
    if grep -v '^ *#' "$PKG/usr/lib/systemd/system/$u" | grep -q /usr/local/bin; then
        die "$u still names /usr/local/bin"
    fi
done
cp -- "$PACKAGING/pfarm.toml" "$PKG/usr/share/pfarm/pfarm.toml"
cp -- "$PACKAGING/pfarm-setup.sh" "$PKG/usr/share/pfarm/pfarm-setup.sh"
cp -- "$HERE/copyright" "$PKG/usr/share/doc/pfarm/copyright"
# A native package (the version has no Debian revision): changelog.gz, one entry.
DATE=$(date -u -d "@$SOURCE_DATE_EPOCH" '+%a, %d %b %Y %H:%M:%S +0000')
printf 'pfarm (%s) unstable; urgency=medium\n\n  * pfARM %s.\n\n -- %s  %s\n' \
    "$VERSION" "$VERSION" "$MAINTAINER" "$DATE" | gzip -9n >"$PKG/usr/share/doc/pfarm/changelog.gz"
for s in preinst postinst prerm postrm; do
    cp -- "$HERE/$s" "$PKG/DEBIAN/$s"
done

# Sizes and sums of the files, in a fixed order.
BYTES=$(find "$PKG/usr" -type f -exec cat {} + | wc -c)
KIB=$(((BYTES + 1023) / 1024))
(cd -- "$PKG" && find usr -type f | sort | while IFS= read -r f; do md5sum -- "$f"; done) \
    >"$PKG/DEBIAN/md5sums"
# Depends: what the maintainer scripts call outside the essential set (groupadd, useradd,
# usermod, userdel, groupdel). systemctl runs only when systemd runs.
{
    printf 'Package: pfarm\n'
    printf 'Version: %s\n' "$VERSION"
    printf 'Architecture: arm64\n'
    printf 'Maintainer: %s\n' "$MAINTAINER"
    printf 'Installed-Size: %s\n' "$KIB"
    printf 'Depends: passwd\n'
    printf 'Section: net\n'
    printf 'Priority: optional\n'
    printf 'Description: read-only firewall and router console for ARM boards\n'
    printf ' pfARM shows the firewall rules, the devices, the traffic and the health of\n'
    printf ' a Debian router in a web console behind a login. It does not change the\n'
    printf ' firewall, DHCP or DNS.\n'
    printf ' .\n'
    printf ' pfARM comes with ABSOLUTELY NO WARRANTY.\n'
} >"$PKG/DEBIAN/control"

# Fixed modes and times, whatever the umask and the clock.
find "$PKG" -type d -exec chmod 0755 {} +
find "$PKG" -type f -exec chmod 0644 {} +
chmod 0755 "$PKG/usr/bin/pfarm" "$PKG/usr/bin/pfarm-helper" "$PKG/DEBIAN/preinst" \
    "$PKG/DEBIAN/postinst" "$PKG/DEBIAN/prerm" "$PKG/DEBIAN/postrm"
find "$PKG" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

OUT=$OUT_DIR/pfarm_${VERSION}_arm64.deb
dpkg-deb --root-owner-group -Zgzip -z9 --build "$PKG" "$OUT"
printf 'built: %s\n' "$OUT"
