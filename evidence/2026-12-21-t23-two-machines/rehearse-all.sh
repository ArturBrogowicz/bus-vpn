#!/usr/bin/env bash
# T23, stage 1: every rehearsal of client.py, server.py and crosscheck.py in one go.
#
#   evidence/2026-12-21-t23-two-machines/rehearse-all.sh [PREFIX [STEPS]]
#
# STEPS is a list of the numbers below, "1 2 3" for the parts that do not need the lab (default:
# all four).
#
# What it does, in this order, and what each part proves:
#   1. ruff, mypy and shellcheck on the scripts.
#   2. The refusals of client.py and server.py on this (real) VM. They read only; each must end
#      with exit code 2 and the right reason, and leave nothing behind.
#   3. `server.py check` on this VM: reads only. Nothing is started.
#   4. In the namespace lab (rehearse.py): one full run with the plan of the real run (the default
#      route of the client on another interface, as on the real VM), one quick run with the plain
#      lab, each deliberate damage once (quick plan), the interrupted client (Ctrl+C twice) and the
#      killed client (the negative control), then the mutations of crosscheck.py.
# Results of the lab runs: evidence/2026-12-21-t23-two-machines/runs/PREFIX-*. Takes about 25
# minutes, nearly all of it the full run (10 minutes) and the damaged runs (1 minute each).
# Needs `sudo -n`. Does not change this VM: the lab is built and removed by rehearse.py, which
# also proves that the real system is the same afterwards.
set -u -o pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PREFIX="${1:-final}"
STEPS="${2:-1 2 3 4}"
PY="$ROOT/.venv/bin/python"
RUNS="$HERE/runs"
failed=()
passed=0

cd "$ROOT" || exit 2

want() { [[ " $STEPS " == *" $1 "* ]]; }

result() { # result NAME STATUS-CODE
  if [[ $2 -eq 0 ]]; then
    printf 'PASS  %s\n' "$1"
    passed=$((passed + 1))
  else
    printf 'FAIL  %s (exit code %s)\n' "$1" "$2"
    failed+=("$1")
  fi
}

# --- 1. static checks ----------------------------------------------------------------------------
if want 1; then
printf '\n== 1. static checks\n'
"$ROOT/.venv/bin/ruff" check "$HERE"
result "ruff check" $?
"$ROOT/.venv/bin/ruff" format --check "$HERE"
result "ruff format --check" $?
# --follow-imports=silent: rehearse.py imports the harness of the tests, which has its own check.
MYPYPATH="$ROOT/tests" "$ROOT/.venv/bin/mypy" --follow-imports=silent \
  "$HERE"/client.py "$HERE"/server.py \
  "$HERE"/crosscheck.py "$HERE"/common.py "$HERE"/rehearse.py
result "mypy" $?
shellcheck "$HERE/rehearse-all.sh"
result "shellcheck" $?
fi

# --- 2. refusals on this VM ----------------------------------------------------------------------
if want 2; then
printf '\n== 2. refusals (read only)\n'
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf 'server = "192.168.56.10"\n' >"$work/client.toml"

refuses() { # refuses NAME REASON COMMAND...   exit code 2 and REASON in the message
  local name=$1 reason=$2 out code
  shift 2
  out="$("$@" 2>&1)"
  code=$?
  if [[ $code -eq 2 && $out == *"REFUSED"*"$reason"* ]]; then
    result "refusal: $name" 0
  else
    printf '%s\n' "$out" | head -5
    result "refusal: $name (wanted exit 2 with '$reason')" 1
  fi
}

refuses "not root" "run it as root" "$PY" -B "$HERE/client.py" --check-only
refuses "this is the server VM" "this is the server VM" \
  sudo -n "$PY" -B "$HERE/client.py" --check-only
refuses "no busvpn" "missing or not executable" \
  sudo -n "$PY" -B "$HERE/client.py" --check-only --unit-dirs /nonexistent \
  --busvpn /nonexistent/busvpn --config "$work/client.toml"
refuses "no config" "is missing" \
  sudo -n "$PY" -B "$HERE/client.py" --check-only --unit-dirs /nonexistent \
  --busvpn /bin/true --config /nonexistent/client.toml
mkdir "$work/withserver"
cp "$work/client.toml" "$work/withserver/client.toml"
: >"$work/withserver/server.toml"
refuses "server.toml next to the config" "server.toml" \
  sudo -n "$PY" -B "$HERE/client.py" --check-only --unit-dirs /nonexistent \
  --busvpn /bin/true --config "$work/withserver/client.toml"
# Another client: a small program of this script that looks like `busvpn client` to the script, and nothing else.
cat >"$work/busvpn" <<'SCRIPT'
#!/bin/sh
trap 'kill $child 2>/dev/null; exit 0' TERM
sleep 60 &
child=$!
wait
SCRIPT
chmod +x "$work/busvpn"
"$work/busvpn" client &
fake=$!
sleep 0.5 # until the shell of the fake client runs; nothing else to wait for
refuses "another client is running" "already running" \
  sudo -n "$PY" -B "$HERE/client.py" --check-only --unit-dirs /nonexistent \
  --busvpn /bin/true --config "$work/client.toml"
kill "$fake" 2>/dev/null
wait "$fake" 2>/dev/null
refuses "server.py as a normal user" "not root" "$PY" -B "$HERE/server.py" run --label refused
if compgen -G "$RUNS/refused*" >/dev/null || compgen -G "/tmp/t23-*" >/dev/null; then
  result "the refusals left files behind" 1
else
  result "the refusals left nothing behind" 0
fi
fi

# --- 3. server.py check on this VM -----------------------------------------------------------------
if want 3; then
printf '\n== 3. server.py check (read only)\n'
out="$(sudo -n "$PY" -B "$HERE/server.py" check 2>&1)"
code=$?
printf '%s\n' "$out"
[[ $out == *"READY for \`run\`"* ]]
result "server.py check says READY (exit $code)" $((code + $?))
fi

# --- 4. the lab ----------------------------------------------------------------------------------
if want 4; then
printf '\n== 4. namespace lab\n'
lab() { # lab NAME ARGS...
  local name=$1
  shift
  rm -rf "${RUNS:?}/$PREFIX-$name"
  # The log is written by this shell, so that it belongs to the user and not to root.
  {
    sudo -n "$PY" -B "$HERE/rehearse.py" --label "$PREFIX-$name" "$@"
  } >"$RUNS/$PREFIX-$name.log" 2>&1
  result "lab $name ($*)" $?
}
mkdir -p "$RUNS"
# The full run with the default route of the client on another interface than the one to the
# server, which is what the real client VM probably has (enp0s3 and enp0s8).
lab full --split-default
lab quick --quick
lab client-ping-via-default-route-split --quick --split-default --client-break ping-via-default-route
for damage in ping-around-tunnel control-in-tunnel no-key-log keep-keylog tunnel-bypass \
  baseline-through-tunnel busy-vm; do
  # "keylog" in a name is ignored by git (.gitignore), so the label says "key-log".
  lab "client-${damage/keylog/key-log}" --quick --client-break "$damage"
done
for damage in leave-iperf3 change-node; do
  lab "server-$damage" --quick --server-break "$damage"
done
lab interrupt-sigint --quick --interrupt-client sigint
lab interrupt-sigkill --quick --interrupt-client sigkill
for mutation in counters session-missing extra-iperf nat marker cipher; do
  "$PY" -B "$HERE/rehearse.py" --mutate "$mutation" --from-run "$RUNS/$PREFIX-full" \
    >"$RUNS/$PREFIX-mutate-$mutation.log" 2>&1
  result "crosscheck mutation $mutation" $?
done
fi

# --- summary -------------------------------------------------------------------------------------
printf '\n%s passed, %s failed' "$passed" "${#failed[@]}"
if [[ ${#failed[@]} -gt 0 ]]; then
  printf ': %s\n' "${failed[*]}"
  exit 1
fi
printf '\n'
