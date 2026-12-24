#!/usr/bin/env bash
# PID-namespace isolation tests. Linux-only; auto-skip elsewhere.
#
# These verify the actual confinement properties: the sandboxed process
# can't see, signal, or affect host processes.
set -uo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/lib.sh
source "$DIR/lib.sh"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "pidns.sh: not Linux, skipping entire suite"
  exit 0
fi

require_tools true echo sleep sh cat ps wc kill grep

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/wsp"

# Helper: invoke uj with the standard sandbox triplet plus --best-effort.
# /dev/null is granted for the background jobs of sh, which read from it.
# Background runs use the array, so $! is agent-jail itself.
UJ=("$BIN" --best-effort --system-ro --rw "$TMP/wsp" --rw /dev/null --)
uj() {
  "${UJ[@]}" "$@"
}

# Count host processes whose command line is exactly "$*".
count_procs() {
  ps -eo args | grep -cx -- "$*"
}

# Up-front capability probe: agent-jail's pickPlan() runs its own probe
# and silently disables PID-ns when it can't be set up. Detect the same
# decision here by reading the command's PID: agent-jail's init is PID 1
# of a fresh PID namespace and the command it starts is PID 2; anything
# else means PID-ns didn't activate, and the entire suite skips.
probe_out=$(uj /bin/sh -c 'echo $$' 2>/dev/null || echo "")
if [[ "$probe_out" != "2" ]]; then
  echo "pidns.sh: PID-namespace isolation not active on this host (\$\$=$probe_out)."
  echo "  Likely cause: unprivileged user namespaces disabled, uid_map writes"
  echo "  restricted (some CI runners), or a /proc that cannot be mounted again."
  echo "  Skipping suite."
  echo
  echo "0 passed, 0 failed, 1 skipped"
  exit 0
fi

echo "PID-ns active (probe child saw \$\$=2). Running confinement tests."
echo

test_pid_two_inside_namespace() {
  echo "test: the command is PID 2, agent-jail's init PID 1"
  out=$("$BIN" --best-effort --system-ro --rw "$TMP/wsp" --ro /proc -- /bin/sh -c 'echo $$; cat /proc/1/comm' 2>/dev/null)
  [[ "$out" == $'2\nagent-jail' ]] && ok "got PID 2 under init" || fail "got '$out'"
}

test_proc_only_shows_own_subtree() {
  echo "test: /proc inside namespace only shows the agent's own subtree"
  # A fresh PID namespace should only contain the agent's own subtree.
  # Grant --ro /proc so Landlock doesn't deny the read; the count we see
  # then reflects the PID namespace, not the LSM filter.
  count=$("$BIN" --best-effort --system-ro --rw "$TMP/wsp" --ro /proc \
    -- /bin/sh -c 'ls /proc | grep -E "^[0-9]+$" | wc -l' 2>/dev/null)
  if [[ "$count" -ge 1 ]] && [[ "$count" -le 10 ]]; then
    ok "/proc shows $count entries (host has hundreds)"
  else
    fail "unexpected count: $count"
  fi
}

test_cant_signal_host_pid() {
  echo "test: sandboxed process cannot kill a host PID"
  sleep 60 &
  host_pid=$!
  trap 'kill $host_pid 2>/dev/null; rm -rf "$TMP"' EXIT

  # ESRCH (rc=1) means the PID doesn't exist in our namespace. Permission
  # denied (rc=1 too in shell, but kill prints "Operation not permitted")
  # would only happen if PID-ns failed and uid blocked us — the upfront
  # probe ruled that out.
  out=$(uj /bin/sh -c "kill -0 $host_pid 2>&1; echo rc=\$?" 2>&1)
  kill "$host_pid" 2>/dev/null
  trap 'rm -rf "$TMP"' EXIT

  if echo "$out" | grep -q "rc=1"; then
    ok "host PID $host_pid invisible from inside"
  else
    fail "unexpected output: '$out'"
  fi
}

test_leftovers_end_with_command() {
  echo "test: processes the command leaves behind end when it exits"
  # A background job, a daemon in its own session and a double-forked
  # orphan; the command exits at once with status 3.
  uj /bin/sh -c 'sleep 3101 & setsid sleep 3102 & (sleep 3103 &) ; exit 3' >/dev/null 2>&1
  rc=$?
  sleep 0.3
  left=$(( $(count_procs sleep 3101) + $(count_procs sleep 3102) + $(count_procs sleep 3103) ))
  if [[ $rc -eq 3 && $left -eq 0 ]]; then
    ok "exit status 3 kept, nothing left"
  else
    fail "rc=$rc, $left processes left"
  fi
}

test_term_reaches_command() {
  echo "test: SIGTERM to agent-jail reaches the command through init"
  "${UJ[@]}" /bin/sh -c "trap 'echo term > $TMP/wsp/term; exit 5' TERM; sleep 3104 & wait" >/dev/null 2>&1 &
  local launcher=$!
  sleep 0.5
  kill -TERM "$launcher"
  wait "$launcher"
  rc=$?
  sleep 0.2
  if [[ $rc -eq 5 && "$(cat "$TMP/wsp/term" 2>/dev/null)" == term && $(count_procs sleep 3104) -eq 0 ]]; then
    ok "the trap ran, exit status 5, the background sleep ended"
  else
    fail "rc=$rc term='$(cat "$TMP/wsp/term" 2>/dev/null)' left=$(count_procs sleep 3104)"
  fi
}

test_sigkill_launcher_ends_tree() {
  echo "test: SIGKILL to agent-jail ends the command and what it started"
  "${UJ[@]}" /bin/sh -c 'sleep 3105 & sleep 3106' >/dev/null 2>&1 &
  local launcher=$!
  sleep 0.5
  local before=$(( $(count_procs sleep 3105) + $(count_procs sleep 3106) ))
  kill -KILL "$launcher"
  wait "$launcher" 2>/dev/null
  sleep 0.3
  local left=$(( $(count_procs sleep 3105) + $(count_procs sleep 3106) ))
  if [[ $before -eq 2 && $left -eq 0 ]]; then
    ok "2 processes before, none after"
  else
    fail "$before before, $left left"
  fi
}

test_signal_exit_status() {
  echo "test: a command killed by a signal gives 128 + signal"
  uj /bin/sh -c 'kill -KILL $$' >/dev/null 2>&1
  rc=$?
  [[ $rc -eq 137 ]] && ok "exit status 137" || fail "exit status $rc"
}

test_leftovers_end_with_command
test_pid_two_inside_namespace
test_proc_only_shows_own_subtree
test_cant_signal_host_pid
test_term_reaches_command
test_sigkill_launcher_ends_tree
test_signal_exit_status

summary_and_exit
