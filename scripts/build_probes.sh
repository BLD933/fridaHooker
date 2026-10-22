#!/bin/sh
# Build every arm64 probe from the ONLEAVE-PTRACE investigation.
# Sources are tracked, binaries are not -- a stale binary on a device is worse than
# no binary, because the md5 in a result then describes code that is not the source.
set -e
# The sources live in src/; the binaries land in the repo root, which is where every
# driver looks for them. Run from either directory.
cd "$(dirname "$0")/.."
NDK=${NDK:-/home/bld/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin}
CC="$NDK/aarch64-linux-android33-clang"

[ -x "$CC" ] || { echo "no NDK clang at $CC"; exit 1; }

rc=0
for f in ptrace_onleave pt_target pt_diag pt_syscall pt_cross pt_hwbreak pt_slots; do
  if ! "$CC" -O1 -g -Wall -o "$f" "src/$f.c"; then
    echo "FAILED: $f"
    rc=1
  else
    echo "built $f"
  fi
done
exit $rc
