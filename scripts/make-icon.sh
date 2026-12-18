#!/bin/bash
# Regenerates app/Resources/AppIcon.icns from scripts/make-icon.swift.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
swift scripts/make-icon.swift "$tmp/AppIcon.iconset"
iconutil -c icns "$tmp/AppIcon.iconset" -o app/Resources/AppIcon.icns
echo "Wrote app/Resources/AppIcon.icns"
