#!/bin/bash
# Builds the Rust core and the Swift app, assembles build/SSHush.app and
# ad-hoc signs it (no Developer ID needed for local use).
#
#   scripts/build-app.sh [--debug]
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

config=release
[[ "${1:-}" == "--debug" ]] && config=debug

echo "==> Rust core"
(cd core && cargo build --release --lib -q)

echo "==> Swift app ($config)"
log=$(mktemp)
if ! (cd app && swift build -c "$config" >"$log" 2>&1); then
  grep -E "error:" "$log" | sed 's/\x1b\[[0-9;]*m//g' | sort -u >&2
  rm -f "$log"
  echo "Swift build failed" >&2
  exit 1
fi
rm -f "$log"
bin="app/.build/$config/SSHush"

echo "==> Bundle"
APP="$ROOT/build/SSHush.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp app/Resources/Info.plist "$APP/Contents/Info.plist"
cp "$bin" "$APP/Contents/MacOS/SSHush"

echo "==> Sign (ad-hoc)"
codesign --force --options runtime --timestamp=none --sign - "$APP"
codesign --verify --strict "$APP"
echo "Built $APP"
