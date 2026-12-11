#!/bin/bash
# Restore into a new directory only. This entry point never accesses a phone.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
workspace="$here/ace6-work"
die() { printf '%s\n' "$*" >&2; exit 1; }

doctor() {
  [ "$(uname -s)" = Darwin ] || die 'Run doctor on the Mac. Source restoration also works on other hosts.'
  printf 'macOS %s, model %s, architecture %s\n' "$(sw_vers -productVersion)" "$(sysctl -n hw.model)" "$(uname -m)"
  df -h "$here" | awk 'END {print "Disk available", $4}'
  xcode-select -p >/dev/null 2>&1 || die 'Install full Xcode 26 for this macOS version and launch it once.'
  local xc sdk tmp rc
  xc=$(xcodebuild -version) || die 'Select full Xcode 26 with DEVELOPER_DIR or xcode-select.'
  printf '%s\n' "$xc"
  case "$xc" in "Xcode 26."*|"Xcode 26"$'\n'*) ;; *) die 'The tested project profile uses Xcode 26.x.';; esac
  sdk=$(xcrun --sdk iphoneos --show-sdk-version) || die 'Install iOS device platform support in Xcode.'
  case "$sdk" in 26|26.*) ;; *) die "Unexpected iPhoneOS SDK $sdk";; esac
  tmp=$(mktemp -d)
  rc=0
  printf 'unsigned ace6_target(void) { return sizeof(void *); }\n' > "$tmp/arm.c"
  xcrun --sdk iphoneos clang -target arm64-apple-ios26.0 -ffreestanding -c "$tmp/arm.c" -o "$tmp/arm.o" || rc=1
  if [ "$rc" -eq 0 ]; then
    [ "$(xcrun lipo -archs "$tmp/arm.o")" = arm64 ] || rc=1
  fi
  rm -f "$tmp/arm.c" "$tmp/arm.o"
  rmdir "$tmp"
  [ "$rc" -eq 0 ] || die 'The iPhoneOS ARM64 object check failed.'
  printf 'iPhoneOS SDK %s, device ARM64 object OK\n' "$sdk"
  command -v gmake >/dev/null || die 'GNU make is missing. With Homebrew installed, run brew install make.'
  command -v python3 >/dev/null || die 'python3 is required.'
  gmake --version | sed -n '1p'
  python3 --version
}

restore() {
  local name=$1 dest=$2 rev
  IFS= read -r rev < "$here/$name.rev"
  [[ "$rev" =~ ^[0-9a-f]{40}$ ]] || die 'Invalid snapshot commit'
  [ ! -e "$dest/.git" ] || die "Destination already has a Git repository"
  mkdir -p "$dest"
  git init -q "$dest"
  # index-pack reads only the supplied pack. The historical parent of this
  # commit is deliberately absent from the local, shallow snapshot.
  git -C "$dest" index-pack --stdin < "$here/$name.pack" >/dev/null
  printf '%s\n' "$rev" > "$dest/.git/shallow"
  git -C "$dest" -c advice.detachedHead=false checkout -q --detach "$rev"
  [ "$(git -C "$dest" rev-parse HEAD)" = "$rev" ] || die 'Restored commit mismatch'
  git -C "$dest" fsck --connectivity-only --no-reflogs
}

prepare() {
  [ ! -e "$workspace" ] || die 'ace6-work already exists. It has been left unchanged.'
  (cd "$here" && shasum -a 256 -c SHA256SUMS) || die 'Archive integrity check failed.'
  restore project "$workspace"
  git -C "$workspace" checkout -q -b codex/ace6-mac
  git -C "$workspace" submodule init -- hackios-xnu-kernel devices/ace6/reference
  restore kernel "$workspace/hackios-xnu-kernel"
  restore reference "$workspace/devices/ace6/reference"
  for sub in hackios-xnu-kernel devices/ace6/reference; do
    [ "$(git -C "$workspace" rev-parse "HEAD:$sub")" = "$(git -C "$workspace/$sub" rev-parse HEAD)" ] || die 'Submodule mismatch'
  done
  git -C "$workspace" submodule absorbgitdirs -- hackios-xnu-kernel devices/ace6/reference
  local work="$workspace/out/ace6/kernel-src"
  mkdir -p "$workspace/out/ace6"
  git -C "$workspace/hackios-xnu-kernel" worktree add -q --detach "$work" HEAD
  git -C "$work" apply --check "$workspace/devices/ace6/xnu26/board-id.patch"
  git -C "$work" apply "$workspace/devices/ace6/xnu26/board-id.patch"
  printf '%s\n' 'Port sources restored. The isolated kernel source has the PLQ110 board separation patch.'
}

case "${1:-doctor}" in
  doctor) doctor ;;
  prepare) prepare ;;
  build) doctor; bash "$here/build.sh" "$workspace" ;;
  *) die 'Usage: bash start.sh doctor|prepare|build' ;;
esac
