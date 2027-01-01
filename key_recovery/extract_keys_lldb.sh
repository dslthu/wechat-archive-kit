#!/usr/bin/env bash
set -euo pipefail

# Zero-sudo, non-destructive macOS ARM64 WeChat 4.x SQLCipher 4 key extractor via /usr/bin/lldb.
#
# Never modifies /Applications/WeChat.app and never prints raw key hex.
#
# Mode 1 (attach to an already-running get-task-allow WeChat process):
#   ./key_recovery/extract_keys_lldb.sh \
#     --pid <PID> \
#     --db-dir "<wechat_account_dir>/db_storage" \
#     --out-keys ~/.wechat-cli/all_keys.json \
#     [--existing-keys /path/to/old_keys.json]
#
# Mode 2 (isolated APFS clone of a WeChat 4.1.8 helper .app + zero-byte APFS clone of db_storage):
#   ./key_recovery/extract_keys_lldb.sh \
#     --helper-app /path/to/WeChat_4.1.8.app \
#     --account-dir ~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<wxid_xxxx> \
#     --out-keys ~/.wechat-cli/all_keys.json \
#     [--existing-keys /path/to/old_keys.json]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DYLIB="$SCRIPT_DIR/keyscan_core.dylib"
CORE_C="$SCRIPT_DIR/keyscan_core.c"
LLDB_PY="$SCRIPT_DIR/lldb_scan_keys.py"
ENT_PLIST="$SCRIPT_DIR/entitlements-unsandboxed.plist"

PID=""
HELPER_APP=""
ACCOUNT_DIR=""
DB_DIR=""
OUT_KEYS=""
EXISTING_KEYS=""

usage() {
  cat <<EOF
Usage:
  Mode 1 (attach to existing get-task-allow process):
    $0 --pid <PID> --db-dir <db_storage> --out-keys <out.json> [--existing-keys <old.json>]

  Mode 2 (isolated zero-byte APFS clone using a helper WeChat 4.1.8 .app):
    $0 --helper-app <WeChat_4.1.8.app> --account-dir <xwechat_files/wxid_xxxx> --out-keys <out.json> [--existing-keys <old.json>]

Notes:
  - Requires zero sudo (uses Apple-signed /usr/bin/lldb).
  - Never modifies /Applications/WeChat.app or your live WeChat databases.
  - Output JSON is written atomically with mode 0600 and verified via SQLCipher 4 HMAC-SHA512.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pid) PID="$2"; shift 2 ;;
    --helper-app) HELPER_APP="$2"; shift 2 ;;
    --account-dir) ACCOUNT_DIR="$2"; shift 2 ;;
    --db-dir) DB_DIR="$2"; shift 2 ;;
    --out-keys) OUT_KEYS="$2"; shift 2 ;;
    --existing-keys) EXISTING_KEYS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "$OUT_KEYS" ]]; then
  echo "Error: --out-keys is required." >&2
  usage
  exit 2
fi

if [[ ! -f "$DYLIB" || "$CORE_C" -nt "$DYLIB" ]]; then
  echo "[build] Compiling $DYLIB ..."
  clang -shared -O2 -Wall -Wextra -Werror -o "$DYLIB" "$CORE_C"
fi

if [[ -n "$PID" ]]; then
  if [[ -z "$DB_DIR" && -n "$ACCOUNT_DIR" ]]; then
    DB_DIR="$ACCOUNT_DIR/db_storage"
  fi
  if [[ -z "$DB_DIR" || ! -d "$DB_DIR" ]]; then
    echo "Error: --db-dir (or --account-dir) is required with --pid." >&2
    exit 2
  fi
  echo "[scan] Attaching /usr/bin/lldb to PID=$PID (zero sudo) ..."
  WX_DB_DIR="$DB_DIR" \
  WX_OUT_KEYS="$OUT_KEYS" \
  WX_EXISTING_KEYS="$EXISTING_KEYS" \
  WX_CORE_DYLIB="$DYLIB" \
    /usr/bin/lldb -b -p "$PID" \
      -o "command script import $LLDB_PY" \
      -o "detach" \
      -o "quit"
  exit 0
fi

# Mode 2: Isolated APFS clone of helper .app + zero-byte APFS clone of db_storage (skipping msg/)
if [[ -z "$HELPER_APP" || ! -d "$HELPER_APP" || -z "$ACCOUNT_DIR" || ! -d "$ACCOUNT_DIR/db_storage" ]]; then
  echo "Error: Provide either (--pid + --db-dir) or (--helper-app + --account-dir)." >&2
  usage
  exit 2
fi

ACCOUNT_DIR="$(cd "$ACCOUNT_DIR" && pwd)"
ACCOUNT_NAME="$(basename "$ACCOUNT_DIR")"
XWECHAT_ROOT="$(dirname "$ACCOUNT_DIR")"
DB_DIR="$ACCOUNT_DIR/db_storage"

TMP_ROOT="$(mktemp -d /tmp/wx-lldb-keyscan-XXXXXX)"
CLONE_APP="$TMP_ROOT/WeChat_scan.app"
FAKE_HOME="$TMP_ROOT/home"
HELPER_PID=""

cleanup() {
  if [[ -n "$HELPER_PID" ]] && kill -0 "$HELPER_PID" 2>/dev/null; then
    kill -TERM "$HELPER_PID" 2>/dev/null || true
    sleep 1
    kill -KILL "$HELPER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

echo "[1/4] Creating zero-byte APFS clone of db_storage & config (skipping msg/ media) ..."
CLONE_XWECHAT="$FAKE_HOME/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"
mkdir -p "$CLONE_XWECHAT/$ACCOUNT_NAME"
if [[ -d "$XWECHAT_ROOT/all_users" ]]; then
  /bin/cp -cRp "$XWECHAT_ROOT/all_users" "$CLONE_XWECHAT/all_users"
fi
/bin/cp -cRp "$ACCOUNT_DIR/db_storage" "$CLONE_XWECHAT/$ACCOUNT_NAME/db_storage"
if [[ -d "$ACCOUNT_DIR/config" ]]; then
  /bin/cp -cRp "$ACCOUNT_DIR/config" "$CLONE_XWECHAT/$ACCOUNT_NAME/config"
fi

echo "[2/4] Creating temporary APFS clone of helper app & ad-hoc signing ONLY the clone ..."
/bin/cp -cRp "$HELPER_APP" "$CLONE_APP"
rm -rf "$CLONE_APP/Contents/_MASReceipt"
codesign --force --deep --sign - --entitlements "$ENT_PLIST" "$CLONE_APP"

echo "[3/4] Launching isolated helper clone (official /Applications/WeChat.app is untouched) ..."
echo "      If prompted, log in and open old chats from earlier years to load all message_*.db shards."
HOME="$FAKE_HOME" "$CLONE_APP/Contents/MacOS/WeChat" >/dev/null 2>&1 &
HELPER_PID=$!

read -r -p "Press Enter once logged in and historical shards are loaded (Ctrl-C to abort): " _

echo "[4/4] Scanning PID=$HELPER_PID via /usr/bin/lldb (zero sudo, HMAC-SHA512 verified) ..."
WX_DB_DIR="$DB_DIR" \
WX_OUT_KEYS="$OUT_KEYS" \
WX_EXISTING_KEYS="$EXISTING_KEYS" \
WX_CORE_DYLIB="$DYLIB" \
  /usr/bin/lldb -b -p "$HELPER_PID" \
    -o "command script import $LLDB_PY" \
    -o "detach" \
    -o "quit"

echo "[done] Verified keys saved to: $OUT_KEYS (mode 0600)"
