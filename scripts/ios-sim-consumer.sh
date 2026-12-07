#!/bin/zsh -l
# APPLEWORM iOS simulator consumer harness.
# Treats a booted CoreSimulator iOS device as an APPLEWORM consumer boundary.
set -u
export PATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/Applications/Xcode.app/Contents/Developer/usr/bin:/Applications/Xcode.app/Contents/Developer/usr/sbin:$PATH"

UDID=""
PAYLOAD=""
TRIGGER=""
OBSERVER=""
APP_ID=""
ARTIFACT=""
BOOT=0
TIMEOUT=60

while [[ $# -gt 0 ]]; do
  case "$1" in
    --udid) UDID="$2"; shift 2 ;;
    --payload) PAYLOAD="$2"; shift 2 ;;
    --trigger) TRIGGER="$2"; shift 2 ;;
    --observer) OBSERVER="$2"; shift 2 ;;
    --app-id) APP_ID="$2"; shift 2 ;;
    --artifact) ARTIFACT="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --boot) BOOT=1; shift ;;
    -h|--help)
      echo "Usage: $0 [--udid UDID] [--boot] --payload PATH --trigger CMD --observer CMD [--app-id BUNDLE] [--artifact PATH] [--timeout SEC]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$TRIGGER" || -z "$OBSERVER" ]]; then
  echo "ios-sim-consumer: --trigger and --observer required" >&2
  exit 2
fi
if [[ -n "$PAYLOAD" && ! -f "$PAYLOAD" ]]; then
  echo "ios-sim-consumer: payload not found: $PAYLOAD" >&2
  exit 2
fi

if [[ -z "$UDID" ]]; then
  UDID="$(xcrun simctl list devices 'available' | grep -E 'iPhone.*\(Booted\)' | head -1 | sed -E 's/.*\(([0-9A-Fa-f-]+)\) \(Booted\).*/\1/')"
  if [[ -z "$UDID" ]]; then
    if [[ "$BOOT" -eq 0 ]]; then
      echo "ios-sim-consumer: no booted simulator found; pass --udid or --boot" >&2
      exit 2
    fi
    UDID="$(xcrun simctl list devices 'available' | grep -E 'iPhone' | head -1 | sed -E 's/.*\(([0-9A-Fa-f-]+)\).*/\1/')"
    if [[ -z "$UDID" ]]; then
      echo "ios-sim-consumer: no available iOS simulator found" >&2
      exit 2
    fi
    echo "ios-sim-consumer: booting simulator $UDID"
    xcrun simctl boot "$UDID"
  fi
elif [[ "$BOOT" -eq 1 ]]; then
  echo "ios-sim-consumer: booting simulator $UDID"
  xcrun simctl boot "$UDID"
fi

echo "ios-sim-consumer: using simulator $UDID"

for i in $(seq 1 $TIMEOUT); do
  state="$(xcrun simctl list devices "$UDID" | grep "$UDID" | sed -E 's/.*\((Booted|Shutdown)\).*/\1/')"
  if [[ "$state" == "Booted" ]]; then break; fi
  sleep 1
done

if [[ "$(xcrun simctl list devices "$UDID" | grep "$UDID" | sed -E 's/.*\((Booted|Shutdown)\).*/\1/')" != "Booted" ]]; then
  echo "ios-sim-consumer: simulator did not boot in ${TIMEOUT}s" >&2
  exit 1
fi

if [[ -n "$APP_ID" && -n "$PAYLOAD" ]]; then
  if [[ -d "$PAYLOAD" ]]; then
    echo "ios-sim-consumer: installing app $PAYLOAD"
    xcrun simctl install "$UDID" "$PAYLOAD" || { echo "ios-sim-consumer: app install failed" >&2; exit 1; }
  else
    container="$(xcrun simctl get_app_container "$UDID" "$APP_ID" documents 2>/dev/null || true)"
    if [[ -z "$container" ]]; then
      echo "ios-sim-consumer: could not get app container for $APP_ID" >&2
      exit 1
    fi
    xcrun simctl push "$UDID" "$APP_ID" "$PAYLOAD" documents/ || { echo "ios-sim-consumer: payload push failed" >&2; exit 1; }
  fi
fi

if [[ -z "$ARTIFACT" ]]; then
  ARTIFACT="work/ios-sim-artifacts/artifact-$(date -u +%Y%m%d-%H%M%S).log"
fi
mkdir -p "$(dirname "$ARTIFACT")"

echo "ios-sim-consumer: arming observer"
(
  eval "$OBSERVER"
) > "$ARTIFACT" 2>&1 &
OBS_PID=$!
echo "ios-sim-consumer: observer pid=$OBS_PID"
sleep 1
if ! kill -0 "$OBS_PID" 2>/dev/null; then
  echo "ios-sim-consumer: observer exited before trigger" >&2
  exit 1
fi

echo "ios-sim-consumer: running trigger"
TRIGGER_RC=0
if [[ -n "$APP_ID" ]]; then
  xcrun simctl launch --console-pty --terminate-running-process "$UDID" "$APP_ID" > >(tee -a "$ARTIFACT") 2>&1 || TRIGGER_RC=$?
else
  (eval "$TRIGGER") > >(tee -a "$ARTIFACT") 2>&1 || TRIGGER_RC=$?
fi
echo "ios-sim-consumer: trigger exit=$TRIGGER_RC"

sleep 2
if kill -0 "$OBS_PID" 2>/dev/null; then
  kill -TERM "$OBS_PID" 2>/dev/null || true
  sleep 1
  kill -KILL "$OBS_PID" 2>/dev/null || true
fi
wait "$OBS_PID" 2>/dev/null || true

ARTIFACT_SIZE=0
if [[ -f "$ARTIFACT" ]]; then
  ARTIFACT_SIZE="$(wc -c < "$ARTIFACT" | tr -d ' ')"
fi
echo "ios-sim-consumer: artifact=$ARTIFACT size=$ARTIFACT_SIZE bytes"
exit 0
