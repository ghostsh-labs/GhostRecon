#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"

if ! mkdir .ghostrecon-ui.lock 2>/dev/null; then
    echo 'Another GhostRecon dashboard launcher operation holds .ghostrecon-ui.lock.' >&2
    exit 1
fi
trap 'rmdir .ghostrecon-ui.lock' EXIT
trap 'exit 1' HUP INT TERM

if [ ! -f ghostrecon-ui.pid ]; then
    echo 'No GhostRecon dashboard PID recorded.'
    exit 0
fi
pid=$(cat ghostrecon-ui.pid)
case "$pid" in
    ''|0*|*[!0-9]*) rm -f ghostrecon-ui.pid; echo 'Removed stale dashboard PID file.'; exit 0 ;;
esac

is_dashboard() {
    [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$root/ghostrecon-ui" ]
}
if is_dashboard; then
    kill -TERM "$pid" || { if is_dashboard; then exit 1; fi; }
    remaining=10
    while is_dashboard; do
        if [ "$remaining" -eq 0 ]; then
            echo "GhostRecon dashboard PID $pid did not stop." >&2
            exit 1
        fi
        sleep 1
        remaining=$((remaining - 1))
    done
fi
rm -f ghostrecon-ui.pid
echo 'GhostRecon dashboard is stopped.'
