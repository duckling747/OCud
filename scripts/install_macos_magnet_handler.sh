#!/usr/bin/env bash
set -euo pipefail
APP_DIR="$HOME/Applications/TorrentML.app"
mkdir -p "$APP_DIR/Contents/MacOS"
cat <<'PLIST' > "$APP_DIR/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://apple.com">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>org.ocaml.torrentml</string>
  <key>CFBundleName</key><string>TorrentML</string>
  <key>CFBundleExecutable</key><string>magnet-open</string>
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
cat <<'BIN' > "$APP_DIR/Contents/MacOS/magnet-open"
#!/usr/bin/env bash
printf "MAGNET %s\n" "$1" | nc -U /tmp/torrentd.sock >/dev/null 2>&1 || true
BIN
chmod +x "$APP_DIR/Contents/MacOS/magnet-open"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_DIR"
echo "Installed macOS magnet: URI handler at $APP_DIR"
