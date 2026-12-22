#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$root"
export PATH="$HOME/.local/bin:$HOME/.npm-global/bin:$HOME/go/bin:$PATH"

env_file="${XDG_CONFIG_HOME:-$HOME/.config}/ghostrecon/env"
if [ -f "$env_file" ]; then
    set -a
    # shellcheck disable=SC1090
    . "$env_file"
    set +a
fi

binary="$root/ghostrecon-ui"
port=${GHOSTRECON_PORT:-8788}
case "$port" in
    ''|*[!0-9]*) echo 'GHOSTRECON_PORT must be an integer from 1 to 65535.' >&2; exit 1 ;;
esac
if ! [ "$port" -ge 1 ] || ! [ "$port" -le 65535 ]; then
    echo 'GHOSTRECON_PORT must be an integer from 1 to 65535.' >&2
    exit 1
fi

if ! mkdir .ghostrecon-ui.lock 2>/dev/null; then
    echo 'Another GhostRecon dashboard launcher operation holds .ghostrecon-ui.lock.' >&2
    exit 1
fi
pid=
trap '[ -z "$pid" ] || kill "$pid" 2>/dev/null || :; rm -f .ghostrecon-ui.build .ghostrecon-ui.pid.tmp; rmdir .ghostrecon-ui.lock' EXIT
trap 'exit 1' HUP INT TERM

if [ -f ghostrecon-ui.pid ]; then
    old_pid=$(cat ghostrecon-ui.pid)
    case "$old_pid" in
        ''|0*|*[!0-9]*) ;;
        *)
            if [ "$(readlink "/proc/$old_pid/exe" 2>/dev/null || :)" = "$binary" ]; then
                echo "GhostRecon dashboard is already running (PID $old_pid)."
                exit 0
            fi ;;
    esac
    rm -f ghostrecon-ui.pid
fi

if [ ! -x "$binary" ] || [ -n "$(find ghost -type f \
    \( -name '*.go' -o -name go.mod -o -name go.sum -o -path 'ghost/server/ui/*' -o -path 'ghost/db/migrations/*' \) \
    -newer "$binary" -print -quit)" ]; then
    (cd ghost && go build -o "$root/.ghostrecon-ui.build" ./cmd/ghost)
    mv -f .ghostrecon-ui.build "$binary"
fi

python=$(command -v "${GHOSTRECON_PYTHON:-python3}")
nohup "$binary" -root "$root" -python "$python" -port "$port" \
    </dev/null >ghostrecon-ui.log 2>&1 &
pid=$!
sleep 1
if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" != "$binary" ]; then
    echo 'GhostRecon dashboard did not start. See ghostrecon-ui.log.' >&2
    exit 1
fi
printf '%s\n' "$pid" > .ghostrecon-ui.pid.tmp
mv -f .ghostrecon-ui.pid.tmp ghostrecon-ui.pid
echo "GhostRecon dashboard at http://127.0.0.1:$port/ (PID $pid)"
pid=
