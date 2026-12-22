#!/bin/sh
# Verify the shipped systemd user units with systemd-analyze verify.
#
# %h in ExecStart expands to the invoking user's home, and the real
# ~/.local/bin is not touched: stage a throwaway home with placeholder
# executables at the documented install paths and point HOME/XDG at it. That
# way a missing-binary failure means the unit names the wrong path, not that
# this machine has not installed keryx yet.
set -eu

if ! command -v systemd-analyze >/dev/null 2>&1; then
    echo "unit-check: systemd-analyze is not installed; cannot verify contrib/systemd units" >&2
    exit 1
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/keryx-unit-check.XXXXXX")
trap 'rm -rf "$stage"' EXIT INT TERM

mkdir -p "$stage/.local/bin" "$stage/.config" "$stage/run"
chmod 700 "$stage/run"
: > "$stage/.local/bin/keryx"
chmod 755 "$stage/.local/bin/keryx"
install -m 755 "$root/scripts/keryx-healthcheck.sh" "$stage/.local/bin/keryx-healthcheck.sh"

env HOME="$stage" XDG_CONFIG_HOME="$stage/.config" XDG_RUNTIME_DIR="$stage/run" \
    systemd-analyze verify \
        "$root/contrib/systemd/keryx.service" \
        "$root/contrib/systemd/keryx-health.service" \
        "$root/contrib/systemd/keryx-health.timer"
