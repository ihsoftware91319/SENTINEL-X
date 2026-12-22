#!/usr/bin/env bash
# Backend plus a hot-reloading dashboard on http://localhost:3000
source "$(dirname "$0")/common.sh"
SENTINEL_DEV_ORIGINS=http://localhost:3000 "$BIN/sentinel-backend" serve &
trap 'kill $!' EXIT
cd dashboard && npm run dev
