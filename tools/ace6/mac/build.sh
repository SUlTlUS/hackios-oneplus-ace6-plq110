#!/bin/bash
# Build a candidate on the Mac. No signing, packaging or phone communication.
set -euo pipefail
[ "$(uname -s)" = Darwin ] || { echo 'macOS with Xcode 26 is required.' >&2; exit 1; }
root=$(cd "$1" && pwd -P)
work="$root/out/ace6/kernel-src"
expected=$(git -C "$root" rev-parse HEAD:hackios-xnu-kernel)
[ "$(git -C "$work" rev-parse HEAD)" = "$expected" ] || { echo 'Kernel revision differs.' >&2; exit 1; }
patch="$root/devices/ace6/xnu26/board-id.patch"
git -C "$work" apply --reverse --check "$patch"
target=xnu/files/bsd/dev/annibale/annibale_input.c
[ "$(git -C "$work" diff --name-only HEAD)" = "$target" ] || { echo 'Inspect extra kernel changes before building.' >&2; exit 1; }
export XNU26_SRC="$work/xnu-src/xnu-12377.121.6" XNU26_DEPS="$work/xnu-deps/26"
export NO_WIFI=1 MACHINE=BCM2837 KERNEL_CONFIG=DEVELOPMENT
[ ! -e "$work/xnu-deps/build/ath12k/out/ath12k.o" ] || { echo 'This early candidate excludes cached Wi-Fi objects.' >&2; exit 1; }
out="$root/out/ace6/mac-build"
mkdir -p "$out"
logs=$(mktemp -d "$out/run-XXXXXXXX")
printf 'Full build logs are in %s\n' "$logs"
step() {
  local name=$1; shift
  printf '%s\n' "$name"
  if ! "$@" >"$logs/$name.log" 2>&1; then
    tail -n 16 "$logs/$name.log" >&2
    exit 1
  fi
}
cd "$work"
if [ ! -d "$XNU26_SRC" ]; then
  step apply bash xnu26/apply.sh "$XNU26_SRC"
fi
[ "$(git -C "$XNU26_SRC" rev-parse HEAD)" = ac9718fb1af618d5ce8678d0dc6e8a58f252216f ] || { echo 'Unexpected Apple XNU base.' >&2; exit 1; }
cmp -s "$work/$target" "$XNU26_SRC/bsd/dev/annibale/annibale_input.c" || { echo 'Board patch missing from XNU source.' >&2; exit 1; }
step dependencies bash xnu26/deps-macos.sh --stage1
step headers bash xnu26/build-macos.sh exporthdrs installhdrs
step libraries bash xnu26/deps-macos.sh --stage2
step kernel bash xnu26/build-macos.sh
kernel="$XNU26_SRC/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
[ -s "$kernel" ] && [ "$(xcrun lipo -archs "$kernel")" = arm64 ] || { echo 'ARM64 XNU output missing.' >&2; exit 1; }
cp "$kernel" "$logs/ace6-xnu26-candidate.bin"
(cd "$logs" && shasum -a 256 ace6-xnu26-candidate.bin > SHA256SUMS)
printf 'Candidate and checksum saved in %s. It has not been cleared for a device boot.\n' "$logs"
