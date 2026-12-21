#!/bin/sh
# keryx-healthcheck: one timer tick of the keryx watchdog.
#
# 1. GET /health on loopback with a short timeout. 200 means the daemon can
#    serve; exit 0 and touch nothing.
# 2. On a failed /health, ask `keryx status --json` for the disk credential
#    state and `systemctl --user is-active` for the service state:
#      - status exit 0 (OK/EXPIRING): the credential is not human-blocked. If
#        keryx.service is active, try-restart it; otherwise (failed/inactive)
#        restart it. Then exit 1: the health check that ran still failed.
#      - status exit 2 (human decision required: absent/unreadable authority,
#        quarantine, regression, challenge, corrupt/unreplayable journal,
#        state_changing, ...): do NOT restart; an automatic restart cannot fix
#        it and keryx.service's RestartPreventExitStatus=2 protects the same
#        state. Log the closed state/reason words and exit 1.
#      - any other status exit (4, missing binary, ...): cannot determine
#        whether a restart is safe; do not restart; exit 1.
# 3. This script never stops, disables, masks or resets keryx-health.timer or
#    keryx.service: a failed /health must not disable the timer that restarts
#    the daemon. Logs contain only closed state words (never tokens, bodies,
#    headers or fingerprints); the /health body is discarded.
set -u

if [ -z "${KERYX_BIN:-}" ]; then
    KERYX_BIN="${HOME:-}/.local/bin/keryx"
fi
HEALTH_URL="${KERYX_HEALTH_URL:-http://127.0.0.1:8686/health}"
CURL_TIMEOUT="${KERYX_CURL_TIMEOUT:-5}"

log() {
    printf 'keryx-healthcheck: %s\n' "$*" >&2
}

if curl -fsS --noproxy '*' --connect-timeout 2 --max-time "$CURL_TIMEOUT" \
    -o /dev/null "$HEALTH_URL" 2>/dev/null; then
    exit 0
fi

log "GET $HEALTH_URL failed; checking keryx status --json and service state"

status_out=$("$KERYX_BIN" status --json 2>/dev/null)
status_code=$?

# Extract only the closed-set words from the JSON. Anything else is discarded,
# so even an unexpected extra field can never reach the log.
state=$(printf '%s\n' "$status_out" | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([A-Z][A-Z]*\)".*/\1/p' | head -n 1)
reason=$(printf '%s\n' "$status_out" | sed -n 's/.*"reason"[[:space:]]*:[[:space:]]*"\([a-z_][a-z_]*\)".*/\1/p' | head -n 1)

service_state=$(systemctl --user is-active keryx.service 2>/dev/null)
service_state=${service_state:-unknown}

case "$status_code" in
    0)
        if [ -n "$reason" ]; then
            log "status exit 0 (state=${state:-UNKNOWN}, reason=$reason); service=$service_state"
        else
            log "status exit 0 (state=${state:-UNKNOWN}); service=$service_state"
        fi
        if [ "$service_state" = "active" ]; then
            if systemctl --user try-restart keryx.service; then
                log "requested try-restart of active keryx.service after failed /health"
            else
                log "systemctl --user try-restart keryx.service failed"
            fi
        else
            if systemctl --user restart keryx.service; then
                log "requested restart of keryx.service (service state: $service_state) after failed /health"
            else
                log "systemctl --user restart keryx.service failed"
            fi
        fi
        exit 1
        ;;
    2)
        log "status exit 2 (state=${state:-UNKNOWN}${reason:+ reason=$reason}); human action required; not restarting keryx.service"
        exit 1
        ;;
    *)
        log "status --json exited $status_code; cannot decide safely; not restarting keryx.service"
        exit 1
        ;;
esac
