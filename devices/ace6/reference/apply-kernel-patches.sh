#!/usr/bin/env bash
set -euo pipefail

device=$(cd -- "$(dirname -- "$0")" && pwd -P)
common=$(cd -- "$device/../.." && pwd -P)
base=63fc2b4633bac3af8e57dadab9f5a8d4cb940438

if [[ "$device" != "$common/devices/ace6" || $(git -C "$common" rev-parse HEAD) != "$base" ]]; then
    printf 'Use devices/ace6 inside HakiOS at %s.\n' "$base" >&2
    exit 1
fi
if ! git -C "$common" diff --quiet HEAD -- . ':(exclude)devices/manifest.conf'; then
    printf 'Use a clean common checkout before applying the Ace 6 sources.\n' >&2
    exit 1
fi

files="$device/patches/kernel-files"
while IFS= read -r -d '' file; do
    relative=${file#"$files/"}
    if [[ -e "$common/$relative" || -L "$common/$relative" ]]; then
        if ! git -C "$common" ls-files --error-unmatch -- "$relative" >/dev/null 2>&1; then
            printf 'Refusing to overwrite existing local file: %s\n' "$relative" >&2
            exit 1
        fi
    fi
done < <(find "$files" -type f -print0)
git -C "$common" apply --check "$device/patches/kernel-common.patch"
git -C "$common" apply "$device/patches/kernel-common.patch"
cp -R "$files/." "$common/"
