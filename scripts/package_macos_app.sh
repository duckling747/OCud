#!/usr/bin/env bash
set -euo pipefail

APP_NAME="${1:-OCud}"
SRC_ICON="${2:-assets/icon-squircle.png}"

dune build @install

APP_DIR="dist/${APP_NAME}.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RES_DIR="$APP_DIR/Contents/Resources"
rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RES_DIR"

cp _build/default/daemon/torrentd.exe "$MACOS_DIR/torrentd"
cp _build/default/ui-raylib/main.exe "$MACOS_DIR/torrent-hud"

RAYLIB_DYLIB=$(otool -L "$MACOS_DIR/torrent-hud" | awk '/libraylib.*\.dylib/ {print $1; exit}')
if [ -n "${RAYLIB_DYLIB:-}" ] && [ -f "$RAYLIB_DYLIB" ]; then
  DYLIB_NAME=$(basename "$RAYLIB_DYLIB")
  cp "$RAYLIB_DYLIB" "$MACOS_DIR/$DYLIB_NAME"
  chmod 755 "$MACOS_DIR/$DYLIB_NAME"
  install_name_tool -change "$RAYLIB_DYLIB" "@executable_path/$DYLIB_NAME" "$MACOS_DIR/torrent-hud"
  install_name_tool -id "@executable_path/$DYLIB_NAME" "$MACOS_DIR/$DYLIB_NAME"
fi

ICON_PLIST_ENTRY=""
if [ -f "$SRC_ICON" ]; then
  TMP_ICONSET="/tmp/${APP_NAME}_AppIcon.iconset"
  rm -rf "$TMP_ICONSET"
  mkdir -p "$TMP_ICONSET"
  for sz in 16 32 128 256 512; do
    sips -z $sz $sz "$SRC_ICON" --out "$TMP_ICONSET/icon_${sz}x${sz}.png" >/dev/null
    dbl=$((sz * 2))
    sips -z $dbl $dbl "$SRC_ICON" --out "$TMP_ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "$TMP_ICONSET" -o "$RES_DIR/AppIcon.icns"
  rm -rf "$TMP_ICONSET"
  ICON_PLIST_ENTRY="<key>CFBundleIconFile</key><string>AppIcon</string>"
  echo "Bundled AppIcon.icns directly from $SRC_ICON"
fi

cat <<PLIST > "$APP_DIR/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>org.ocaml.${APP_NAME}</string>
  <key>CFBundleName</key><string>${APP_NAME}</string>
  <key>CFBundleDisplayName</key><string>${APP_NAME}</string>
  <key>CFBundleVersion</key><string>0.1.0</string>
  <key>CFBundleExecutable</key><string>launcher</string>
  ${ICON_PLIST_ENTRY}
  <key>NSHighResolutionCapable</key><true/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key><string>BitTorrent Magnet URI</string>
      <key>CFBundleURLSchemes</key><array><string>magnet</string></array>
    </dict>
  </array>
</dict>
</plist>
PLIST

cat <<'LAUNCHER' > "$MACOS_DIR/launcher"
#!/usr/bin/env bash
DIR="$(cd "$(dirname "$0")" && pwd)"
DAEMON_PID=""
cleanup() {
  if [ -n "$DAEMON_PID" ]; then
    kill "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM
SOCK_DIR="${XDG_RUNTIME_DIR:-$HOME/.local/state}/ocud"
mkdir -p "$SOCK_DIR" && chmod 700 "$SOCK_DIR"
if ! pgrep -x torrentd >/dev/null 2>&1; then
  "$DIR/torrentd" >"$SOCK_DIR/torrentd.log" 2>&1 &
  DAEMON_PID=$!
  sleep 0.5
fi
if [ -n "${1:-}" ]; then
  PAY=$(printf 'l6:MAGNET%d:%se' "${#1}" "$1")
  printf 'B%08d%s' "${#PAY}" "$PAY" | nc -U "$SOCK_DIR/torrentd.sock" >/dev/null 2>&1 || true
fi
"$DIR/torrent-hud"
LAUNCHER
chmod +x "$MACOS_DIR/launcher" "$MACOS_DIR/torrentd" "$MACOS_DIR/torrent-hud"

codesign --force --deep --sign - "$APP_DIR" >/dev/null 2>&1 || true
echo "Built standalone macOS bundle: $APP_DIR"
