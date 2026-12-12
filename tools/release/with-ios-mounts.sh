#!/bin/bash
# Run a build against read-only iOS DMGs without copying their contents.
# usage: ACE6_IPSW_DIR=... tools/release/with-ios-mounts.sh command [args...]
set -euo pipefail
cd "$(dirname "$0")/../.."
[ $# -gt 0 ] || { echo 'usage: ACE6_IPSW_DIR=DIR tools/release/with-ios-mounts.sh command [args...]' >&2; exit 1; }
ACE6_IPSW_DIR=${ACE6_IPSW_DIR:?set ACE6_IPSW_DIR to the three decrypted iOS DMGs}
for name in os systemos appos; do
    [ -f "$ACE6_IPSW_DIR/$name.dmg" ] || { echo "missing $name.dmg in ACE6_IPSW_DIR" >&2; exit 1; }
done
if command -v 7zz >/dev/null 2>&1; then seven=7zz
elif command -v 7z >/dev/null 2>&1; then seven=7z
else echo '7-Zip with APFS support is required on PATH' >&2; exit 1
fi
mounts=$(mktemp -d "${TMPDIR:-/tmp}/ace6-ios-ro.XXXXXX")
listing=
cleanup() {
    if [ -n "$listing" ] && [ -f "$listing" ]; then rm -f "$listing"; fi
    for name in appos systemos os; do
        hdiutil detach -quiet "$mounts/$name" 2>/dev/null || true
        rmdir "$mounts/$name" 2>/dev/null || true
    done
    rmdir "$mounts" 2>/dev/null || true
}
trap cleanup EXIT
for name in os systemos appos; do
    mkdir "$mounts/$name"
    hdiutil attach -readonly -nobrowse -noautoopen -mountpoint "$mounts/$name" "$ACE6_IPSW_DIR/$name.dmg" >/dev/null
done
listing=$(mktemp "$mounts/rootfs-listing.XXXXXX")
"$seven" l -slt "$ACE6_IPSW_DIR/os.dmg" > "$listing"
export ACE6_IPSW_DIR
export ACE6_IOS_OS_ROOT="$mounts/os"
export ACE6_IOS_SYSTEMOS_ROOT="$mounts/systemos"
export ACE6_IOS_APPOS_ROOT="$mounts/appos"
export ACE6_IOS_ROOTFS_SLT="$listing"
"$@"
