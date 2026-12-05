#!/bin/sh
# Render a page to PNG with headless Chrome.
#   scripts/screenshot.sh URL OUT.png [WIDTH] [HEIGHT]
set -eu
BIN="${CHROME_BIN:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
PROFILE="$(mktemp -d)"
"$BIN" --headless=new --use-mock-keychain --password-store=basic --no-first-run \
  --user-data-dir="$PROFILE" --hide-scrollbars --force-device-scale-factor=2 \
  --virtual-time-budget=8000 --window-size="${3:-1100},${4:-1800}" \
  --screenshot="$2" "$1" >/dev/null 2>&1
rm -rf "$PROFILE"
ls -la "$2"
