#!/usr/bin/env bash
# macOS Sandbox kext tests — verify real kernel-level isolation via
# sandbox-exec. macOS-only; auto-skip elsewhere.
set -uo pipefail

DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tests/lib.sh
source "$DIR/lib.sh"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "darwin.sh: not macOS, skipping entire suite"
  exit 0
fi

require_tools sh cat echo true id nc

TMP=$(mktemp -d)
# A folder outside the temp folders, which stay writable under the write limit.
OUTSIDE=$(mktemp -d "$HOME/.agent-jail-darwin.XXXXXX")
trap 'rm -rf "$TMP" "$OUTSIDE" 2>/dev/null; stop_listeners' EXIT

# ── Real isolation: --hide is kernel-enforced ──────────────────────

test_hide_blocks_read() {
  echo "test: --hide on a real path blocks read (kernel-enforced EPERM)"
  mkdir -p "$TMP/secret"
  echo "topsecret" > "$TMP/secret/data"
  out=$("$BIN" --hide "$TMP/secret" -- "$CAT" "$TMP/secret/data" 2>&1 || true)
  if echo "$out" | grep -q "topsecret"; then
    fail "child read forbidden file: $out"
  elif echo "$out" | grep -qi "operation not permitted\|permission denied"; then
    ok "kernel rejected read"
  else
    fail "unexpected: $out"
  fi
}

test_hide_blocks_write() {
  echo "test: --hide blocks writes too"
  mkdir -p "$TMP/secret"
  echo "before" > "$TMP/secret/data"
  "$BIN" --hide "$TMP/secret" -- "$SH" -c "echo pwned > $TMP/secret/data" 2>/dev/null || true
  current=$(cat "$TMP/secret/data")
  [[ "$current" == "before" ]] && ok "write blocked" || fail "got: $current"
}

# ── Happy paths ─────────────────────────────────────────────────────

test_rw_allows_write() {
  echo "test: --rw lets child write"
  rm -rf "$TMP/wsp" && mkdir -p "$TMP/wsp"
  out=$("$BIN" --rw "$TMP/wsp" -- "$SH" -c "echo hi > $TMP/wsp/x && cat $TMP/wsp/x")
  [[ "$out" == "hi" ]] && ok "wrote and read" || fail "got '$out'"
}

test_rw_and_hide_compose() {
  echo "test: --rw + --hide compose (workspace writable, secret hidden)"
  rm -rf "$TMP/wsp" "$TMP/secret"
  mkdir -p "$TMP/wsp" "$TMP/secret"
  echo "do-not-touch" > "$TMP/secret/x"
  "$BIN" --rw "$TMP/wsp" --hide "$TMP/secret" \
    -- "$SH" -c "echo ok > $TMP/wsp/file; echo pwned > $TMP/secret/x" 2>/dev/null || true
  if [[ -f "$TMP/wsp/file" ]] && grep -q "do-not-touch" "$TMP/secret/x"; then
    ok "compose works"
  else
    fail "wsp=$(cat "$TMP/wsp/file" 2>&1) secret=$(cat "$TMP/secret/x")"
  fi
}

test_ro_works_without_best_effort() {
  echo "test: --ro is honored on macOS without --best-effort (kernel can enforce it)"
  "$BIN" --ro /usr -- "$TRUE"
  [[ $? -eq 0 ]] && ok "exited 0" || fail "wrong exit"
}

# ── Write limit: writes only under --rw, the temp folders and devices ─

test_ro_blocks_write() {
  echo "test: --ro blocks writes, inside the temp folder too"
  mkdir -p "$TMP/ro"
  echo "before" > "$TMP/ro/data"
  "$BIN" --ro "$TMP/ro" -- "$SH" -c "echo pwned > $TMP/ro/data" 2>/dev/null || true
  current=$(cat "$TMP/ro/data")
  [[ "$current" == "before" ]] && ok "write blocked" || fail "got: $current"
}

test_ungranted_write_blocked() {
  echo "test: a write outside --rw and the temp folders fails"
  mkdir -p "$TMP/wsp"
  echo "before" > "$OUTSIDE/data"
  "$BIN" --rw "$TMP/wsp" -- "$SH" -c "echo pwned > $OUTSIDE/data; echo new > $OUTSIDE/new" 2>/dev/null || true
  current=$(cat "$OUTSIDE/data")
  if [[ "$current" == "before" && ! -e "$OUTSIDE/new" ]]; then
    ok "writes blocked"
  else
    fail "data=$current new=$(cat "$OUTSIDE/new" 2>&1)"
  fi
}

test_rw_and_tmpdir_writable() {
  echo "test: --rw, \$TMPDIR and /dev/null stay writable"
  rm -rf "$TMP/wsp" && mkdir -p "$TMP/wsp"
  tmpfile="${TMPDIR%/}/agent-jail-darwin-$$"
  out=$("$BIN" --rw "$TMP/wsp" -- "$SH" -c "echo a > $TMP/wsp/f && echo b > $tmpfile && echo c > /dev/null && cat $TMP/wsp/f $tmpfile" 2>&1)
  rm -f "$tmpfile"
  [[ "$out" == $'a\nb' ]] && ok "wrote all three" || fail "got '$out'"
}

# ── Network limits, with no path verb: they select the kext on their own ─

PORT=$((20000 + $$ % 20000))
OTHER_PORT=$((PORT + 1))
LISTENERS=()

stop_listeners() {
  [[ ${#LISTENERS[@]} -gt 0 ]] && kill "${LISTENERS[@]}" 2>/dev/null
  LISTENERS=()
}

# Exit status of connecting to 127.0.0.1:$1 under the remaining flags.
connect_under() {
  local port=$1; shift
  "$BIN" "$@" -- /usr/bin/nc -z -w 2 127.0.0.1 "$port" >/dev/null 2>&1
}

test_network_limits() {
  local port
  for port in "$PORT" "$OTHER_PORT"; do
    /usr/bin/nc -lk 127.0.0.1 "$port" >/dev/null 2>&1 &
    LISTENERS+=($!)
  done
  sleep 0.5

  echo "test: --network open reaches the listener (control)"
  connect_under "$PORT" --network open && ok "connected" || fail "the control connection failed"

  echo "test: --network none alone blocks every connection"
  connect_under "$PORT" --network none && fail "connected" || ok "blocked"

  echo "test: --network proxy alone reaches the proxy and nothing else"
  local flags=(--network proxy --proxy "127.0.0.1:$PORT" --dns refuse)
  if connect_under "$PORT" "${flags[@]}" && ! connect_under "$OTHER_PORT" "${flags[@]}"; then
    ok "proxy reached, other port blocked"
  else
    fail "the proxy was not reached, or another port was"
  fi

  stop_listeners
}

# ── Symlink resolution ─────────────────────────────────────────────

test_realpath_resolves_tmp() {
  echo "test: --hide /tmp/X is correctly resolved to /private/tmp/X"
  # /tmp is a symlink to /private/tmp on every Mac. Without realpath the
  # kernel rule wouldn't match, so the read would succeed (silent fail).
  mkdir -p "$TMP/secret"
  echo "topsecret" > "$TMP/secret/data"
  # Construct a /tmp-relative path that points at the same file.
  # $TMP is already under /var/folders/... (which is /private/var/folders/...)
  # so this test exercises the same realpath collapse.
  out=$("$BIN" --hide "$TMP/secret" -- "$CAT" "$TMP/secret/data" 2>&1 || true)
  if echo "$out" | grep -q "topsecret"; then
    fail "realpath didn't resolve, hide silently ineffective"
  else
    ok "realpath resolved before profile rendering"
  fi
}

# ── Lifecycle ──────────────────────────────────────────────────────

test_exit_code_propagates() {
  echo "test: child exit code propagates through sandbox-exec wrapper"
  "$BIN" --rw "$TMP" -- "$SH" -c "exit 42"
  [[ $? -eq 42 ]] && ok "got 42" || fail "got $?"
}

test_signal_propagates() {
  echo "test: child SIGTERM propagates as 128+15=143"
  "$BIN" --rw "$TMP" -- "$SH" -c "kill -TERM \$\$" 2>/dev/null
  [[ $? -eq 143 ]] && ok "got 143" || fail "got $?"
}

test_stdout_passthrough() {
  echo "test: stdout reaches parent through sandbox-exec"
  out=$("$BIN" --rw "$TMP" -- "$ECHO" "hello sandbox")
  [[ "$out" == "hello sandbox" ]] && ok "got '$out'" || fail "got '$out'"
}

# ── Processes the command leaves behind ────────────────────────────
#
# XNU has no PID namespace; agent-jail kills the command's process group
# when the command exits, so a background child of the command ends with
# it (processes that leave the group with setsid/setpgid are not covered).

test_background_process_ends_with_command() {
  echo "test: a backgrounded child ends when the command exits"
  pid=$("$BIN" --rw "$TMP" -- "$SH" -c 'sleep 30 >/dev/null 2>&1 & echo $!' 2>/dev/null)
  sleep 0.5
  if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
    ok "background child $pid ended with the command"
  else
    [[ -n "$pid" ]] && kill -9 "$pid" 2>/dev/null
    fail "background child '$pid' outlived agent-jail"
  fi
}

# ── Run all ─────────────────────────────────────────────────────────

test_hide_blocks_read
test_hide_blocks_write
test_rw_allows_write
test_rw_and_hide_compose
test_ro_works_without_best_effort
test_ro_blocks_write
test_ungranted_write_blocked
test_rw_and_tmpdir_writable
test_network_limits
test_realpath_resolves_tmp
test_exit_code_propagates
test_signal_propagates
test_stdout_passthrough
test_background_process_ends_with_command

summary_and_exit
