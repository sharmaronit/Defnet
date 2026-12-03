#!/bin/zsh
# DefendNet macOS endpoint agent (heartbeat only).
#
# It reports the Mac as a real connected endpoint. It does NOT collect security
# telemetry and cannot be quarantined: the dashboard shows it as
# response_capable=false. Use a Windows laptop with the Sysmon forwarder for
# live detection and containment.
#
# Optional: DEFENDNET_EMIT_SIMULATED_DETECTION=1 sends one clearly labelled,
# harmless rehearsal detection (no file or malware is created) and exits.

set -eu

API_URL="${DEFENDNET_API_URL:-}"
API_KEY="${DEFENDNET_INGEST_API_KEY:-}"
ENDPOINT_ID="${DEFENDNET_ENDPOINT_ID:-}"
TOPOLOGY="${DEFENDNET_TOPOLOGY:-enterprise_20n}"
POLL_SECONDS="${DEFENDNET_POLL_SECONDS:-5}"
EMIT_SIMULATED="${DEFENDNET_EMIT_SIMULATED_DETECTION:-0}"

if [[ -z "$ENDPOINT_ID" ]]; then
  # One ID per Mac, from its network name, so a shared bundle never collides.
  ENDPOINT_ID="$(/usr/sbin/scutil --get LocalHostName 2>/dev/null || /bin/hostname -s)"
  ENDPOINT_ID="$(print -rn -- "${ENDPOINT_ID:l}" | /usr/bin/tr -c 'a-z0-9_.-' '-')"
  [[ -n "$ENDPOINT_ID" ]] || ENDPOINT_ID="macbook"
fi
if [[ -z "$API_URL" || -z "$API_KEY" ]]; then
  print "Set DEFENDNET_API_URL and DEFENDNET_INGEST_API_KEY before starting this agent."
  exit 1
fi
if [[ "$ENDPOINT_ID" == *[^A-Za-z0-9_.-]* ]]; then
  print -u2 "ERROR: Endpoint ID may contain only letters, numbers, dot, dash, and underscore."
  exit 1
fi

# Keep only characters that are safe inside the JSON payload.
json_safe() { print -rn -- "$1" | /usr/bin/tr -cd 'A-Za-z0-9 _.:-'; }

API_URL="${API_URL%/}"
HOSTNAME_VALUE="$(json_safe "$(/usr/sbin/scutil --get ComputerName 2>/dev/null || /bin/hostname)")"
[[ -n "$HOSTNAME_VALUE" ]] || HOSTNAME_VALUE="macbook"
IP_ADDRESS="$(json_safe "$(/usr/sbin/ipconfig getifaddr en0 2>/dev/null || /usr/sbin/ipconfig getifaddr en1 2>/dev/null || true)")"
PLATFORM_VALUE="$(json_safe "macOS $(/usr/bin/sw_vers -productVersion 2>/dev/null || print unknown)")"

post_json() {
  # $1 = API path, $2 = JSON body. Prints the HTTP status code.
  local code
  code="$(/usr/bin/curl --silent --output /dev/null --write-out '%{http_code}' \
    --connect-timeout 5 --max-time 15 \
    -X POST "$API_URL$1" \
    -H "Authorization: Bearer $API_KEY" \
    -H "Content-Type: application/json" \
    --data "$2" 2>/dev/null)" || true
  print -n "${code:-000}"
}

HEARTBEAT="{\"endpoint_id\":\"$ENDPOINT_ID\",\"hostname\":\"$HOSTNAME_VALUE\",\"ip_address\":\"$IP_ADDRESS\",\"topology\":\"$TOPOLOGY\",\"agent_version\":\"macos-heartbeat-1.1.0\",\"platform\":\"$PLATFORM_VALUE\",\"quarantined\":false,\"metadata\":{\"telemetry_mode\":\"heartbeat_only\",\"response_capable\":false}}"

report() {
  case "$1" in
    200) print "[$(/bin/date '+%H:%M:%S')] $2" ;;
    401) print -u2 "[$(/bin/date '+%H:%M:%S')] ERROR 401: the telemetry key was rejected. Ask for a fresh bundle." ;;
    000) print -u2 "[$(/bin/date '+%H:%M:%S')] Network connection to $API_URL failed; retrying." ;;
    *)   print -u2 "[$(/bin/date '+%H:%M:%S')] Server returned HTTP $1" ;;
  esac
}

if [[ "$EMIT_SIMULATED" == "1" ]]; then
  report "$(post_json /api/endpoints/heartbeat "$HEARTBEAT")" "Registered with DefendNet"
  EVENT_ID="safe-sim-mac-$(/usr/bin/uuidgen | /usr/bin/tr -d '-' | /usr/bin/tr 'A-Z' 'a-z')"
  NOW="$(/bin/date -u '+%Y-%m-%dT%H:%M:%SZ')"
  DETECTION="{\"source\":\"safe_local_simulator\",\"topology\":\"$TOPOLOGY\",\"events\":[{\"event_id\":\"$EVENT_ID\",\"timestamp\":\"$NOW\",\"source_node\":\"$ENDPOINT_ID\",\"target_node\":\"defendnet_control_server\",\"event_type\":\"malware_detected\",\"confidence\":1.0,\"blocked\":false,\"reached_critical\":false,\"raw\":{\"threat_name\":\"DefendNet Safe Demo Detection\",\"path\":\"No file created; operator-triggered rehearsal\",\"simulated_detection\":true,\"provenance\":\"safe_local_simulator\"}}]}"
  CODE="$(post_json /api/telemetry/ingest "$DETECTION")"
  report "$CODE" "Safe simulated detection sent. No malware or test file was created."
  [[ "$CODE" == "200" ]] && exit 0 || exit 1
fi

print "DefendNet agent started as $ENDPOINT_ID (heartbeat only). Press Ctrl+C to stop."
while true; do
  report "$(post_json /api/endpoints/heartbeat "$HEARTBEAT")" "Connected to DefendNet"
  /bin/sleep "$POLL_SECONDS"
done
