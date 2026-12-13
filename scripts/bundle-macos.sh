#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="/opt/homebrew/bin:$HOME/.cargo/bin:$PATH"

echo "==> Building pinnace-desktop (release)..."
if [ ! -f "$ROOT_DIR/target/release/pinnace-desktop" ] || [ "${REBUILD:-0}" = "1" ]; then
  cargo build --release -p pinnace-desktop
fi

APP_DIR="$ROOT_DIR/dist/PinnaceDesktop.app"
rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp "$ROOT_DIR/target/release/pinnace-desktop" "$APP_DIR/Contents/MacOS/pinnace-desktop"
chmod +x "$APP_DIR/Contents/MacOS/pinnace-desktop"

cat > "$APP_DIR/Contents/Info.plist" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>Pinnace Desktop</string>
  <key>CFBundleExecutable</key>
  <string>pinnace-desktop</string>
  <key>CFBundleIdentifier</key>
  <string>app.pinnace.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>PinnaceDesktop</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSLocalNetworkUsageDescription</key>
  <string>Pinnace Desktop 需要访问本地网络以发现并连接局域网内的 Mac。</string>
</dict>
</plist>
EOF

echo "==> Built: $APP_DIR"
