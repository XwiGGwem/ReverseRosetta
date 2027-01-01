#!/bin/bash
# Builds:
#   dist/Reverse Rosetta.app             drag-and-drop arm64 app installer
#   dist/Reverse Rosetta Manager.app one-click setup app (payload: Rebar.zip + ReverseRosetta.zip + engine + arm64 self-test)
#   dist/ReverseRosetta.dmg            final one-click DMG (Reverse Rosetta Manager.app + Applications symlink)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=$ROOT/installer
OUT=$ROOT/build/installer
DIST=$ROOT/dist
SDK=$(xcrun --show-sdk-path)
APPNAME="Reverse Rosetta"
EXE=Arm64Installer
APP="$OUT/$APPNAME.app"
OC_NAME="Reverse Rosetta Manager"
OC_EXE="ReverseRosettaManager"
OC_APP="$OUT/$OC_NAME.app"
DMG="$DIST/ReverseRosetta.dmg"

[ -x "$DIST/rebar" ] || { echo "missing $DIST/rebar; run ./setup.sh first"; exit 1; }
[ -d "$DIST/Rebar.app" ] || { echo "missing $DIST/Rebar.app; run ./setup.sh first"; exit 1; }
rm -rf "$DIST/Apple Silicon Installer.app" "$DIST/Reverse Rosetta Installer.app"
rm -rf "$OUT"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/engine/tools" "$OC_APP/Contents/MacOS" "$OC_APP/Contents/Resources/payload/engine/tools" "$OC_APP/Contents/Resources/selftest" "$OUT/icon.iconset" "$DIST"

echo "==> icon"
if swiftc -O -target x86_64-apple-macos13.0 "$SRC/make_icon.swift" -o "$OUT/make_icon" 2>"$OUT/icon.err" \
   && "$OUT/make_icon" "$OUT/icon.iconset" 2>>"$OUT/icon.err" \
   && iconutil -c icns "$OUT/icon.iconset" -o "$OUT/AppIcon.icns" 2>>"$OUT/icon.err"; then
    echo "    AppIcon.icns"
else
    echo "    icon skipped ($(tail -1 "$OUT/icon.err"))"
fi

echo "==> compiling Reverse Rosetta (x86_64, macOS 13+)"
swiftc -O -swift-version 5 -target x86_64-apple-macos13.0 "$SRC/Sources/InstallerCore.swift" "$SRC/Sources/ManagerCore.swift" "$SRC/Sources/App.swift" "$SRC/Sources/main.swift" \
    -o "$APP/Contents/MacOS/$EXE" -framework AppKit -framework UniformTypeIdentifiers
cp "$SRC/Info.plist" "$APP/Contents/Info.plist"
[ -f "$OUT/AppIcon.icns" ] && cp "$OUT/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"

echo "==> bundling nativeizer backend into Reverse Rosetta"
NZ_SRC="$ROOT/candidates/nativeizer"
NZ_BIN="$NZ_SRC/nativeizer_rs/target/release/nativeizer"
NZ_DST="$APP/Contents/Resources/nativeizer"
( cd "$NZ_SRC/nativeizer_rs" && cargo build --release ) || { echo "nativeizer build failed" >&2; exit 1; }
[ -x "$NZ_BIN" ] || { echo "missing nativeizer binary: $NZ_BIN" >&2; exit 1; }
if ! ls "$NZ_SRC/guestrt/lib/"*.dylib >/dev/null 2>&1; then
    echo "==> building guestrt runtime"
    ( cd "$NZ_SRC/guestrt" && ./build.sh ) || { echo "guestrt build failed" >&2; exit 1; }
fi
CAP="${GDYLD_LIBCAPSTONE:-}"
if [ -z "$CAP" ]; then
    for p in "$NZ_SRC/vendor/libcapstone.dylib" \
             "$NZ_SRC"/sbtenv/lib/python*/site-packages/capstone/lib/libcapstone.dylib \
             /usr/local/lib/libcapstone.dylib /opt/homebrew/lib/libcapstone.dylib \
             /usr/local/opt/capstone/lib/libcapstone.dylib /opt/homebrew/opt/capstone/lib/libcapstone.dylib; do
        [ -f "$p" ] && CAP="$p" && break
    done
fi
[ -n "$CAP" ] && [ -f "$CAP" ] || { echo "missing libcapstone.dylib; install capstone 5.0.7 or set GDYLD_LIBCAPSTONE" >&2; exit 1; }
CLANG_LIB="${GDYLD_LIBCLANG:-}"
if [ -z "$CLANG_LIB" ]; then
    for p in "$NZ_SRC"/sbtenv/lib/python*/site-packages/clang/native/libclang.dylib \
             /Library/Developer/CommandLineTools/usr/lib/libclang.dylib \
             /Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/libclang.dylib; do
        [ -f "$p" ] && CLANG_LIB="$p" && break
    done
fi
[ -n "$CLANG_LIB" ] && [ -f "$CLANG_LIB" ] || { echo "missing libclang.dylib; install Xcode Command Line Tools or set GDYLD_LIBCLANG" >&2; exit 1; }
mkdir -p "$NZ_DST/sbt/build" "$NZ_DST/guestrt/lib" "$NZ_DST/lib"
cp "$NZ_BIN" "$NZ_DST/nativeizer"
for f in gbridge.hpp gbridge_abi.hpp gbridge_main.hpp gbridge_specials.hpp gobjc.hpp gobjc_abi.hpp gswift.hpp gvarargs.h swift_sigs.json; do
    cp "$NZ_SRC/sbt/$f" "$NZ_DST/sbt/"
done
ditto "$NZ_SRC/sbt/swift_corpus" "$NZ_DST/sbt/swift_corpus"
for f in "$NZ_SRC/sbt/build"/swift_derived-*.json; do
    [ -f "$f" ] && cp "$f" "$NZ_DST/sbt/build/"
done
cp -a "$NZ_SRC/guestrt/lib/." "$NZ_DST/guestrt/lib/"
cp "$CAP" "$NZ_DST/lib/libcapstone.dylib"
cp "$CLANG_LIB" "$NZ_DST/lib/libclang.dylib"
cp "$NZ_SRC/LICENSE" "$NZ_SRC/THIRD_PARTY_NOTICES.md" "$NZ_DST/"
chmod 755 "$NZ_DST/nativeizer"
for f in "$NZ_DST/nativeizer" "$NZ_DST/lib/libcapstone.dylib" "$NZ_DST/lib/libclang.dylib"; do
    codesign --force -s - "$f" >/dev/null 2>&1 || true
done

echo "==> bundling rebar engine into Reverse Rosetta"
cp "$DIST/rebar" "$DIST/rebar-ios" "$DIST/librebar_exec.dylib" "$DIST/librebar_sec.dylib" "$APP/Contents/Resources/engine/"
cp "$DIST/tools/rebar-wrap" "$DIST/tools/rebar_wrap_shim" "$APP/Contents/Resources/engine/tools/"
chmod 755 "$APP/Contents/MacOS/$EXE" "$APP/Contents/Resources/engine/rebar" "$APP/Contents/Resources/engine/rebar-ios" \
    "$APP/Contents/Resources/engine/tools/rebar-wrap" "$APP/Contents/Resources/engine/tools/rebar_wrap_shim"
xattr -cr "$APP"
codesign --force --deep --sign - "$APP" >/dev/null 2>&1

echo "==> staging dist/$APPNAME.app"
rm -rf "$DIST/$APPNAME.app"
ditto "$APP" "$DIST/$APPNAME.app"

echo "==> compiling Reverse Rosetta Manager (one-click, x86_64, macOS 13+)"
swiftc -O -swift-version 5 -target x86_64-apple-macos13.0 "$SRC/oneclick/main.swift" \
    -o "$OC_APP/Contents/MacOS/$OC_EXE" -framework AppKit
cp "$SRC/oneclick/Info.plist" "$OC_APP/Contents/Info.plist"
[ -f "$OUT/AppIcon.icns" ] && cp "$OUT/AppIcon.icns" "$OC_APP/Contents/Resources/AppIcon.icns"

echo "==> packing one-click payload"
# Apps travel as zips so LaunchServices/Spotlight do not register copies nested inside the installer bundle.
ditto -c -k --sequesterRsrc --keepParent "$DIST/$APPNAME.app" "$OC_APP/Contents/Resources/payload/ReverseRosetta.zip"
ditto -c -k --sequesterRsrc --keepParent "$DIST/Rebar.app" "$OC_APP/Contents/Resources/payload/Rebar.zip"
cp "$DIST/rebar" "$DIST/rebar-ios" "$DIST/librebar_exec.dylib" "$DIST/librebar_sec.dylib" "$OC_APP/Contents/Resources/payload/engine/"
cp "$DIST/tools/rebar-wrap" "$DIST/tools/rebar_wrap_shim" "$DIST/tools/rebrew.py" "$DIST/tools/ipa.py" "$DIST/tools/rebar-wrapped-run" \
    "$OC_APP/Contents/Resources/payload/engine/tools/"
chmod 755 "$OC_APP/Contents/MacOS/$OC_EXE" \
    "$OC_APP/Contents/Resources/payload/engine/rebar" "$OC_APP/Contents/Resources/payload/engine/rebar-ios" \
    "$OC_APP/Contents/Resources/payload/engine/tools/rebar-wrap" "$OC_APP/Contents/Resources/payload/engine/tools/rebar_wrap_shim" \
    "$OC_APP/Contents/Resources/payload/engine/tools/rebrew.py" "$OC_APP/Contents/Resources/payload/engine/tools/ipa.py" \
    "$OC_APP/Contents/Resources/payload/engine/tools/rebar-wrapped-run"
cat > "$OUT/hello.c" <<'EOF'
#include <stdio.h>
int main(int argc, char **argv) {
    printf("hello from arm64; argc=%d\n", argc);
    return 0;
}
EOF
clang -arch arm64 -mmacosx-version-min=13.0 -isysroot "$SDK" -O2 "$OUT/hello.c" -o "$OC_APP/Contents/Resources/selftest/hello_arm64"
rm -f "$OUT/hello.c"
codesign --force -s - "$OC_APP/Contents/Resources/selftest/hello_arm64" >/dev/null 2>&1
xattr -cr "$OC_APP"   # cloud-sync xattrs on payload files break codesign
codesign --force --deep --sign - "$OC_APP" >/dev/null 2>&1

echo "==> staging dist/$OC_NAME.app"
rm -rf "$DIST/$OC_NAME.app"
ditto "$OC_APP" "$DIST/$OC_NAME.app"

echo "==> building dist/ReverseRosetta.dmg (one-click installer)"
STAGE="$OUT/dmg/Reverse Rosetta"
mkdir -p "$STAGE"
ditto "$DIST/$OC_NAME.app" "$STAGE/$OC_NAME.app"
ln -s /Applications "$STAGE/Applications"
xattr -cr "$STAGE/$OC_NAME.app"   # cloud-sync xattrs must not travel inside the distributable DMG
rm -f "$DMG"
hdiutil create -volname "Reverse Rosetta" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null

rm -rf "$OUT"   # staging copies must not linger and get registered by LaunchServices
echo "built: $DIST/$APPNAME.app"
echo "       $DIST/$OC_NAME.app"
echo "       $DMG"
ls -lh "$DMG"
