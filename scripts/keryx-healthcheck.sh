#!/bin/sh
# keryx-healthcheck: one timer tick of the keryx watchdog.
#
# 1. GET /health on loopback with a short timeout. Healthy requires an exact
#    HTTP 200 whose body is the closed keryx health JSON (ok:true with closed
#    enums) AND keryx.service is active: a different local service on the port
#    or a redirect must not look like a healthy managed daemon. On success exit
#    0 and touch nothing. If a keryx health 200 answers while the managed unit
#    is not active (for example a manual `keryx serve` trial or a lingering
#    process), warn and exit 1 without restarting: a restart would only collide
#    with the listener already holding the port (EADDRINUSE), and starting the
#    unit on every tick would loop.
# 2. Otherwise ask `keryx status --json` for the disk credential state (we
#    already read systemctl --user is-active keryx.service):
#      - status exit 0 (OK/EXPIRING): the credential is not human-blocked. If
#        keryx.service is active, try-restart it; otherwise (failed/inactive)
#        restart it. Then exit 1: the health check that ran still failed.
#      - status exit 2 (human decision required: absent/unreadable authority,
#        quarantine, regression, challenge, corrupt/unreplayable journal,
#        chain_unvouched, state_changing, ...): do NOT restart; an automatic
#        restart cannot fix it and keryx.service's RestartPreventExitStatus=2
#        protects the same state. Log closed state/reason words and exit 1.
#      - any other status exit (4, missing binary, ...): cannot determine
#        whether a restart is safe; do not restart; exit 1.
# 3. This script never stops, disables, masks or resets keryx-health.timer or
#    keryx.service: a failed /health must not disable the timer that restarts
#    the daemon. Logs contain only closed state words (never tokens, bodies,
#    headers or fingerprints); the /health body is never logged.
set -u

if [ -z "${KERYX_BIN:-}" ]; then
    KERYX_BIN="${HOME:-}/.local/bin/keryx"
fi
HEALTH_URL="${KERYX_HEALTH_URL:-http://127.0.0.1:8686/health}"
CURL_TIMEOUT="${KERYX_CURL_TIMEOUT:-5}"

log() {
    printf 'keryx-healthcheck: %s\n' "$*" >&2
}

# Capture the body and exact HTTP status in one request. curl without -f exits
# 0 for HTTP errors, so the status code is checked explicitly; redirects are
# not followed (no -L) and any non-200 is a failure.
response=$(curl -sS --noproxy '*' --connect-timeout 2 --max-time "$CURL_TIMEOUT" \
    -w '\n%{http_code}' "$HEALTH_URL" 2>/dev/null) || response=""
code=$(printf '%s\n' "$response" | tail -n 1)
body=$(printf '%s\n' "$response" | sed '$d' | tr -d '\n')

# A healthy /health body is one of the proxy's normalized 200 shapes. Validate
# the closed contract here rather than trusting any listener that looks roughly
# like keryx: reason on OK/EXPIRING must be absent, UNKNOWN may carry only a
# healthy reason, the journal phase must match that state/reason, and
# checked_at must be an RFC 3339 timestamp. `ok:false` and unhealthy or
# contradictory combinations (for example UNKNOWN chain_unvouched, corrupt
# journal with OK, or an arbitrary reason) are not healthy.
TS_RE='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})'

health_ok=0
if [ "$code" = "200" ] && printf '%s\n' "$body" | grep -Eq \
    -e '^\{"ok":true,"state":"(OK|EXPIRING)","journal_phase":"(none|sent|answered)","checked_at":"'"$TS_RE"'"\}$' \
    -e '^\{"ok":true,"state":"UNKNOWN","reason":"journal_sent","journal_phase":"sent","checked_at":"'"$TS_RE"'"\}$' \
    -e '^\{"ok":true,"state":"UNKNOWN","reason":"journal_possibly_spent","journal_phase":"answered","checked_at":"'"$TS_RE"'"\}$' \
    -e '^\{"ok":true,"state":"UNKNOWN","reason":"state_changing","journal_phase":"unknown","checked_at":"'"$TS_RE"'"\}$'; then
    health_ok=1
fi

# The listener alone does not prove the managed unit is healthy: another local
# service can occupy the port, or an old process could linger. Require the
# managed unit to be active as well.
service_state=$(systemctl --user is-active keryx.service 2>/dev/null)
service_state=${service_state:-unknown}

if [ "$health_ok" = 1 ] && [ "$service_state" = "active" ]; then
    exit 0
fi

# A real keryx /health 200 with an inactive unit means something else (a manual
# run or a leftover process) already serves the port. Do not restart: the
# managed unit cannot bind while that listener holds the port, and Restart=
# would turn every tick into an EADDRINUSE loop.
if [ "$health_ok" = 1 ]; then
    log "GET $HEALTH_URL returned keryx health 200 but keryx.service is $service_state; not restarting (a keryx listener already holds the port; stop the manual run or fix the unit)"
    exit 1
fi

# Only a three-digit HTTP status from curl may reach the log; never arbitrary
# bytes a foreign listener might have placed on loopback.
log_code=none
case "$code" in
    [0-9][0-9][0-9]) log_code="$code" ;;
esac
log "GET $HEALTH_URL failed (HTTP $log_code); checking keryx status --json and service state"

status_out=$("$KERYX_BIN" status --json 2>/dev/null)
status_code=$?

# Extract only the closed-set words from the JSON. Anything else is discarded,
# so even an unexpected extra field can never reach the log.
state=$(printf '%s\n' "$status_out" | sed -n 's/.*"state"[[:space:]]*:[[:space:]]*"\([A-Z][A-Z]*\)".*/\1/p' | head -n 1)
reason=$(printf '%s\n' "$status_out" | sed -n 's/.*"reason"[[:space:]]*:[[:space:]]*"\([a-z_][a-z_]*\)".*/\1/p' | head -n 1)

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
