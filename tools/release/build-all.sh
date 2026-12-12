#!/bin/bash
# Build all OnePlus Ace 6 (PLQ110) artifacts on macOS (docs/development.md §3, §6):
#   md1      patch_md1_align.py -> out/ace6/mac-build/ios-volumes-align-*/ace6-ios-md1.apfs
#   volumes  k90_ios_volumes.py -> base helper volumes
#   kernel   k90_board_kernel.py -> out/ace6/mac-build/k90-board-kernel-*/mach.k90-board.bin
#   mu       k90_mu_package.py -> out/ace6/mac-build/ace6-k90-mu-*/{boot.img,ram-verify.img}
#   android  hackios-xnu-kernel/tools/android/build.sh -> f2fs-resize
#   release  tools/release/build-release.py -> out/release/hackios-ace6-$RELEASE_VERSION.tar.gz
# usage: [RELEASE_VERSION=v0.1.0] [ACE6_TAG=osmuv54u] [ACE6_DTB=out/ace6/private/runtime.dtb] \
#        [ACE6_WIFI_MAC_FILE=out/ace6/inputs/wifi-mac.txt] tools/release/build-all.sh [PHASE ...]
set -euo pipefail
cd "$(dirname "$0")/../.."
R=$PWD
LOGS=$R/out/release-build
mkdir -p "$LOGS"

ACE6_TAG=${ACE6_TAG:-osmuv54u}
ACE6_DISPLAY=${ACE6_DISPLAY:-1320x2868}
ACE6_DTB=${ACE6_DTB:-$R/out/ace6/private/runtime.dtb}
ACE6_WIFI_MAC_FILE=${ACE6_WIFI_MAC_FILE:-$R/out/ace6/inputs/wifi-mac.txt}
ACE6_IPSW_DIR=${ACE6_IPSW_DIR:-$R/out/ace6/inputs/ios26-23G90}
export ACE6_IPSW_DIR

phase() {
	local name=$1 t0 rc=0
	t0=$(date +%s)
	echo "== $name"
	"$name" > "$LOGS/$name.log" 2>&1 &
	wait $! || rc=$?
	if [ $rc != 0 ]; then
		tail -20 "$LOGS/$name.log" >&2
		echo "== $name failed after $(( $(date +%s) - t0 )) s; log: $LOGS/$name.log" >&2
		return 1
	fi
	echo "== $name done in $(( $(date +%s) - t0 )) s"
}

md1() {
	python3 "$R/tools/ace6/mac/local/patch_md1_align.py"
}

volumes() {
	python3 "$R/tools/ace6/mac/local/k90_ios_volumes.py"
}

kernel() {
	python3 "$R/tools/ace6/mac/ram/k90_board_kernel.py"
}

mu() {
	local extra=()
	[ -f "$ACE6_WIFI_MAC_FILE" ] && extra+=(--wifi-mac-file "$ACE6_WIFI_MAC_FILE")
	python3 "$R/tools/ace6/mac/local/k90_mu_package.py" \
		--tag "$ACE6_TAG" \
		--identity v54 \
		--display "$ACE6_DISPLAY" \
		--dtb "$ACE6_DTB" \
		${extra[@]+"${extra[@]}"}
}

android() {
	if ! command -v ld.lld >/dev/null 2>&1; then
		echo "Android tools require ld.lld on PATH (install LLVM/LLD and add its bin directory)." >&2
		return 1
	fi
	bash "$R/hackios-xnu-kernel/tools/android/build.sh"
}

release() {
	local ver=${RELEASE_VERSION:?set RELEASE_VERSION=vX.Y.Z for release phase}
	local latest_mu latest_vols
	latest_mu=$(ls -dt "$R"/out/ace6/mac-build/ace6-k90-mu-* | head -n 1)
	latest_vols=$(python3 -c 'import json, pathlib, sys; print(json.loads((pathlib.Path(sys.argv[1]) / "manifest.json").read_text())["volumes_dir"])' "$latest_mu")
	local extra=()
	[ "${ACE6_ALLOW_DIRTY:-0}" != 1 ] || extra+=(--allow-dirty)
	python3 "$R/tools/release/build-release.py" "$ver" \
		--mu-dir "$latest_mu" \
		--root-dir "$latest_vols/root" \
		--ipsw-dir "$ACE6_IPSW_DIR" \
		-o "$R/out/release" \
		${extra[@]+"${extra[@]}"}
}

if [ $# -gt 0 ]; then
	for name in "$@"; do phase "$name"; done
	exit 0
fi

[ -f "$ACE6_DTB" ] || { echo "build-all.sh: missing ACE6_DTB=$ACE6_DTB" >&2; exit 1; }
phase volumes
phase md1
phase kernel
phase mu
phase android
if [ -n "${RELEASE_VERSION:-}" ]; then
	phase release
else
	echo "next: RELEASE_VERSION=v0.1.0 tools/release/build-all.sh release"
fi
