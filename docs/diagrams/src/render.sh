#!/usr/bin/env bash
# Build HTML/SVG sources and render PNGs (2x) with headless Chromium.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(dirname "$HERE")"
CHROME="${CHROME:-$(ls -d "$HOME"/.cache/ms-playwright/chromium_headless_shell-*/chrome-*/chrome-headless-shell 2>/dev/null | tail -n1)}"
python3 -I -B "$HERE/diagrams.py" "$OUT" | while read -r name w h; do
  "$CHROME" --headless --no-sandbox --disable-gpu --hide-scrollbars \
    --force-device-scale-factor=2 --window-size="$w,$h" \
    --screenshot="$OUT/$name.png" "file://$OUT/$name.html" >/dev/null 2>&1
  echo "rendered $OUT/$name.png (${w}x${h} @2x)"
done
