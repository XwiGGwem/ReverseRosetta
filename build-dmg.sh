#!/bin/bash
# Rebuilds everything from source and refreshes the latest one-click DMG + checksum in the project root.
# Run this after every modification:  ./build-dmg.sh
# Optional nativeizer presets: NATIVEIZER_PRESETS=/path/to/presets WITH_NATIVEIZER=1 ./build-dmg.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
cd "$ROOT"
echo "==> rebuild all (setup.sh)"
mkdir -p "$ROOT/build"
./setup.sh > "$ROOT/build/setup.log" 2>&1 || { tail -30 "$ROOT/build/setup.log" 2>/dev/null || true; exit 1; }
cp "$ROOT/dist/ReverseRosetta.dmg" "$ROOT/ReverseRosetta.dmg"
( cd "$ROOT" && shasum -a 256 ReverseRosetta.dmg | awk '{print $1 "  ReverseRosetta.dmg"}' > ReverseRosetta.dmg.sha256 )
rm -rf "$ROOT/build"
echo "==> latest DMG refreshed in project root:"
ls -lh "$ROOT/ReverseRosetta.dmg" "$ROOT/ReverseRosetta.dmg.sha256"
cat "$ROOT/ReverseRosetta.dmg.sha256"
