#!/bin/bash
# Build rebar (the reverse-Rosetta engine) from source and stage a self-contained dist/.
# Usage: ./setup.sh            (uses candidates/rosetta2, cloning it if missing)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
SRC=${REBAR_SRC:-$ROOT/candidates/rosetta2}
OUT=$ROOT/dist

if [ ! -f "$SRC/rebar.c" ]; then
    mkdir -p "$(dirname "$SRC")"
    git clone --depth 1 https://github.com/OverlordDev/rebar "$SRC"
fi

echo "==> building rebar"
(cd "$SRC" && sh ./build.sh)

echo "==> staging dist/"
rm -rf "$OUT"
mkdir -p "$OUT/tools"
install -m 755 "$SRC/rebar" "$SRC/rebar-ios" "$OUT/"
install -m 644 "$SRC/librebar_sec.dylib" "$OUT/"
install -m 755 "$SRC/tools/rebar-wrap" "$SRC/tools/ipa.py" "$SRC/tools/rebar-wrapped-run" "$SRC/tools/rebrew.py" "$OUT/tools/"
install -m 644 "$SRC/tools/rebar_wrap_shim.c" "$SRC/LICENSE" "$OUT/"

# Injected into host shells/tools started from a guest, so arm64 helpers they spawn also go through rebar.
clang -arch x86_64 -mmacosx-version-min=11.0 -dynamiclib -O2 -Wno-everything "$SRC/execshim.c" -o "$OUT/librebar_exec.dylib"
codesign --force -s - "$OUT/librebar_exec.dylib" >/dev/null 2>&1
clang -arch x86_64 -mmacosx-version-min=11.0 -O2 -Wall "$SRC/tools/rebar_wrap_shim.c" -o "$OUT/tools/rebar_wrap_shim"
codesign --force -s - "$OUT/tools/rebar_wrap_shim" >/dev/null 2>&1
chmod 755 "$OUT/tools/rebar-wrap" "$OUT/tools/ipa.py" "$OUT/tools/rebar-wrapped-run" "$OUT/tools/rebrew.py" "$OUT/tools/rebar_wrap_shim"

echo "==> building Rebar.app launcher"
(cd "$SRC/launcher" && sh ./build.sh >/dev/null)
cp -R "$SRC/launcher/dist/Rebar.app" "$OUT/Rebar.app"
cp "$SRC/launcher/dist/RebarLauncher.zip" "$OUT/RebarLauncher.zip"
rm -rf "$SRC/launcher/dist"

echo "==> building GUI installer + ReverseRosetta.dmg"
sh "$ROOT/installer/build.sh" >/dev/null

echo "==> verifying engine identity across all bundles"
REF=$(shasum -a 256 "$OUT/rebar" | awk '{print $1}')
for f in "$SRC/rebar" "$OUT/rebar" \
         "$OUT/Apple Silicon Installer.app/Contents/Resources/engine/rebar" \
         "$OUT/Reverse Rosetta Installer.app/Contents/Resources/payload/engine/rebar"; do
    [ -f "$f" ] || { echo "missing engine: $f"; exit 1; }
    H=$(shasum -a 256 "$f" | awk '{print $1}')
    [ "$H" = "$REF" ] || { echo "engine hash mismatch: $f ($H != $REF)"; exit 1; }
done
codesign --verify "$OUT/Apple Silicon Installer.app" || exit 1
codesign --verify "$OUT/Reverse Rosetta Installer.app" || exit 1

echo "built: $OUT/rebar"
echo "       $OUT/Rebar.app"
echo "       $OUT/Apple Silicon Installer.app"
echo "       $OUT/ReverseRosetta.dmg"
file "$OUT/rebar" "$OUT/Rebar.app/Contents/MacOS/RebarLauncher" "$OUT/Apple Silicon Installer.app/Contents/MacOS/Arm64Installer"
