#!/usr/bin/env bash
set -euo pipefail

# Build WeChatSync.app (LSBackgroundOnly native wrapper) and optionally install
# a per-user launchd plist so wechat_sync.py runs continuously in the background.

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$REPO_DIR/WeChatSync.app"
BUNDLE_ID="local.wechat-archive-kit.sync"
PYTHON_BIN="${WECHAT_ARCHIVE_PYTHON:-$REPO_DIR/.venv/bin/python}"
CONFIG_PATH="$REPO_DIR/config.json"
INSTALL_PLIST=0

usage() {
  cat <<EOF
Usage: $0 [options]

Options:
  --python <path>      Python interpreter path (default: <repo>/.venv/bin/python)
  --config <path>      config.json path (default: <repo>/config.json)
  --bundle-id <id>     CFBundleIdentifier & launchd Label (default: $BUNDLE_ID)
  --app-dir <path>     Output .app bundle path (default: <repo>/WeChatSync.app)
  --install-plist      Write ~/Library/LaunchAgents/<bundle-id>.plist
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --python) PYTHON_BIN="$2"; shift 2 ;;
    --config) CONFIG_PATH="$2"; shift 2 ;;
    --bundle-id) BUNDLE_ID="$2"; shift 2 ;;
    --app-dir) APP_DIR="$2"; shift 2 ;;
    --install-plist) INSTALL_PLIST=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "Error: Python binary not executable: $PYTHON_BIN" >&2
  echo "Create .venv first or pass --python /path/to/python3" >&2
  exit 1
fi

PYTHON_BIN="$(cd "$(dirname "$PYTHON_BIN")" && pwd)/$(basename "$PYTHON_BIN")"
SCRIPT_PATH="$REPO_DIR/wechat_sync.py"
CONFIG_PATH="$(python3 -c 'import os,sys; print(os.path.abspath(os.path.expanduser(sys.argv[1])))' "$CONFIG_PATH")"

mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources" "$REPO_DIR/data"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>zh_CN</string>
    <key>CFBundleExecutable</key>
    <string>WeChatSync</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>WeChatSync</string>
    <key>CFBundleDisplayName</key>
    <string>WeChatSync</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSBackgroundOnly</key>
    <true/>
    <key>LSUIElement</key>
    <true/>
</dict>
</plist>
EOF

clang -O2 -Wall -Wextra -Werror \
  -DPYTHON_BIN="\"${PYTHON_BIN}\"" \
  -DSCRIPT_PATH="\"${SCRIPT_PATH}\"" \
  -DCONFIG_PATH="\"${CONFIG_PATH}\"" \
  -o "$APP_DIR/Contents/MacOS/WeChatSync" \
  "$REPO_DIR/macos/launcher.c"

codesign --force --sign - --identifier "$BUNDLE_ID" "$APP_DIR"
codesign --verify --deep --strict "$APP_DIR"

echo "Built and signed: $APP_DIR (identifier=$BUNDLE_ID)"
echo "Note: Recompiling changes the ad-hoc CDHash. If upgrading an existing setup,"
echo "      remove and re-add $APP_DIR in Full Disk Access to avoid TCC PermissionError."

if [[ "$INSTALL_PLIST" -eq 1 ]]; then
  PLIST_DIR="$HOME/Library/LaunchAgents"
  PLIST_PATH="$PLIST_DIR/${BUNDLE_ID}.plist"
  mkdir -p "$PLIST_DIR"
  python3 - "$REPO_DIR/macos/launchd.plist.template" "$PLIST_PATH" \
    "$BUNDLE_ID" "$APP_DIR/Contents/MacOS/WeChatSync" "$REPO_DIR" \
    "$REPO_DIR/data/launchd.stdout.log" "$REPO_DIR/data/launchd.stderr.log" <<'PY'
import pathlib, sys
tpl = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
repl = {
    "{{LABEL}}": sys.argv[3],
    "{{APP_EXEC}}": sys.argv[4],
    "{{WORKDIR}}": sys.argv[5],
    "{{STDOUT_LOG}}": sys.argv[6],
    "{{STDERR_LOG}}": sys.argv[7],
}
for k, v in repl.items():
    tpl = tpl.replace(k, v)
pathlib.Path(sys.argv[2]).write_text(tpl, encoding="utf-8")
PY
  echo "Installed launchd plist: $PLIST_PATH"
  echo
  echo "Next steps:"
  echo "  1. Open System Settings -> Privacy & Security -> Full Disk Access"
  echo "     Click '+' and add: $APP_DIR"
  echo "  2. Load the background service:"
  echo "     launchctl bootstrap gui/\$(id -u) \"$PLIST_PATH\""
  echo "  3. Check status:"
  echo "     ./wx status"
fi
