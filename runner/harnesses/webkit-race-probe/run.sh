#!/bin/bash
# Launch the webkit-race-probe in a WebKit MiniBrowser.
# Usage: run.sh /path/to/WebKit/WebKitBuild/Release/MiniBrowser.app [PORT] [QUERY_STRING]

set -euo pipefail

MINIBROWSER="${1:-${APPLEWORM_MINIBROWSER:-}}"
if [[ -z "$MINIBROWSER" ]]; then
  echo "usage: run.sh /path/to/MiniBrowser.app [PORT] [QUERY_STRING] (or set APPLEWORM_MINIBROWSER)" >&2
  exit 2
fi
PORT="${2:-18080}"
QUERY="${3:-}"

ROOT="$(cd "$(dirname "$0")" && pwd)"

# Disable background throttling so the race loop keeps running.
defaults write org.webkit.MiniBrowser PageVisibilityBasedProcessSuppressionEnabled -bool false || true
defaults write org.webkit.MiniBrowser HiddenPageDOMTimerThrottlingEnabled -bool false || true

# Start a local server for the harness.
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$ROOT" &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null || true' EXIT

sleep 1

URL="http://127.0.0.1:${PORT}/race.html"
if [[ -n "$QUERY" ]]; then
    URL="${URL}?${QUERY}"
fi

echo "Opening $URL in $MINIBROWSER"
open -n "$MINIBROWSER" --args --url "$URL"

# Keep script alive so the server stays up; user can Ctrl-C.
echo "Server running on PID $SERVER_PID. Press Ctrl-C to stop."
wait "$SERVER_PID"
