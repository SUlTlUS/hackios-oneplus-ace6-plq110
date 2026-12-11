#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "$0")" && pwd -P)
device_model=$(adb shell getprop ro.product.model | tr -d '\r')
if [[ "$device_model" != PLQ110 ]]; then
    printf 'Expected a OnePlus Ace 6 (PLQ110) in Android.\n' >&2
    exit 1
fi
adb shell 'su -c id' | grep '^uid=0(root)' >/dev/null

dest="$here/firmware"
mkdir -p "$dest"
capture=$(mktemp -d "$dest/capture.XXXXXXXX")
for name in gen80000_gmu.bin gen80000_sqe.fw gen80000_aqe.fw gen80000_zap.mbn; do
    remote="/vendor/firmware/$name"
    adb exec-out "su -c 'cat $remote'" > "$capture/$name"
    test -s "$capture/$name"
    expected=$(adb shell "su -c 'sha256sum $remote'" | cut -d ' ' -f1)
    actual=$(sha256sum "$capture/$name" | cut -d ' ' -f1)
    test "$expected" = "$actual"
done
adb exec-out "su -c 'cd /vendor/firmware_mnt/image && tar -cf - adsp.mdt adsp.b[0-9][0-9] adsp_dtb.mdt adsp_dtb.b[0-9][0-9]'" > "$capture/adsp-firmware.tar"
tar -tf "$capture/adsp-firmware.tar" >/dev/null
printf 'Firmware copied locally to %s\n' "$capture"
