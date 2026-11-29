#!/usr/bin/env bash
# Renders the site's link preview, site/og.jpg (1200x630), from
# scripts/og-image.html. Needs wkhtmltoimage and the DejaVu fonts.
set -euo pipefail
cd "$(dirname "$0")/.."
wkhtmltoimage --quiet --width 1200 --height 630 \
  --enable-local-file-access --format jpg --quality 90 scripts/og-image.html site/og.jpg
echo "wrote site/og.jpg"
