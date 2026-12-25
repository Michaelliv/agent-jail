#!/usr/bin/env bash
# Runs the Linux test setups back to back:
#   1. directly on this host (seccomp handler; mount namespace and Landlock)
#   2. docker run with no security flags, as root (seccomp handler; uid switch; Landlock)
#   3. docker run with the Landlock calls refused (seccomp handler; uid switch only)
#   4. directly, with the network namespace forced (mount namespace and Landlock)
#   5. docker run with --cap-add SYS_PTRACE, as root: the probe tests only (Docker's default profile then allows
#      pidfd_getfd, which setup 2 lacks)
#   6. docker run with Landlock and pidfd_getfd refused, as root: the probe tests only (the listen fallback without
#      Landlock TCP rules)
# Each setup fails when the probe does not report its mechanisms and whether pidfd_getfd is allowed. Setups 1 and 4 run the debug build, whose safety
# checks stop on an overflow or a bad index; setups 2, 3, 5 and 6 run the build the release ships.
#
# Environment:
#   ZIG, BUN                 tool paths (default: zig and bun on PATH)
#   AGENT_JAIL_TEST_IMAGE    image for setups 2, 3, 5 and 6; default: build tests/docker/Dockerfile as agent-jail-test
#   SETUPS                   which setups to run, e.g. "1 4" (default: all)
#   SSHD_GOPROXY             GOPROXY for building the test SSH server (tests/sshd); default off, so only Go's
#                            module cache is used. Without Go or the cached modules the ssh session test is skipped.
#   AGENT_JAIL_TSC, AGENT_JAIL_TYPES
#                            a tsc and a node_modules folder holding @types/bun for the consumer typecheck of setup 1
#                            (test/typecheck.test.ts); without them it is skipped.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
zig="${ZIG:-zig}"
bun="${BUN:-bun}"
bun="$(command -v "$bun")"
setups="${SETUPS:-1 2 3 4 5 6}"
pkg="$repo/npm/agent-jail"
bypass="$repo/zig-out/test-bin/bypass"
arch="$(uname -m)"

echo "== build"
(cd "$repo" && nice "$zig" build && nice "$zig" build test)
(cd "$repo" && nice "$zig" build -Dtarget="$arch"-linux-musl -Doptimize=ReleaseSmall --prefix zig-out/musl)
mkdir -p "$repo/zig-out/test-bin"
nice "$zig" cc -static -O2 -target "$arch"-linux-musl -o "$bypass" "$repo/tests/bypass/bypass.c"
sshd="$repo/zig-out/test-bin/sshd"
rm -f "$sshd"
if command -v go >/dev/null; then
  (cd "$repo/tests/sshd" && GOPROXY="${SSHD_GOPROXY:-off}" GOFLAGS=-mod=mod CGO_ENABLED=0 nice go build -o "$sshd" .) ||
    echo "test SSH server not built; the ssh session test is skipped"
fi
sshd_env=()
[[ -x "$sshd" ]] && sshd_env=(AGENT_JAIL_SSHD_BIN="$sshd")

image="${AGENT_JAIL_TEST_IMAGE:-}"
if [[ " $setups " == *" 2 "* || " $setups " == *" 3 "* || " $setups " == *" 5 "* || " $setups " == *" 6 "* ]] && [[ -z "$image" ]]; then
  image=agent-jail-test
  docker build -t "$image" "$repo/tests/docker"
fi

failed=()
run_setup() {
  local name="$1"
  shift
  echo "== setup $name"
  if "$@"; then echo "== setup $name: passed"; else echo "== setup $name: FAILED"; failed+=("$name"); fi
}

in_docker() {
  docker run --rm --pull=never \
    -v "$repo:/src:ro" -v "$(dirname "$bun"):/opt/bun:ro" \
    -e AGENT_JAIL_BIN=/src/zig-out/musl/bin/agent-jail \
    -e AGENT_JAIL_BYPASS_BIN=/src/zig-out/test-bin/bypass \
    -e AGENT_JAIL_SSHD_BIN="$([[ -x "$sshd" ]] && echo /src/zig-out/test-bin/sshd)" \
    -e AGENT_JAIL_EXPECT_NETWORK=seccomp-handler \
    -w /src/npm/agent-jail "$@"
}

for s in $setups; do
  case "$s" in
    1) run_setup "1 direct" env -C "$pkg" "${sshd_env[@]}" AGENT_JAIL_BYPASS_BIN="$bypass" AGENT_JAIL_EXPECT_NETWORK=seccomp-handler \
         AGENT_JAIL_EXPECT_FILES=mount-namespace AGENT_JAIL_EXPECT_PIDFD_GETFD=allowed "$bun" test test/ ;;
    2) run_setup "2 docker default" in_docker -e AGENT_JAIL_EXPECT_FILES=landlock -e AGENT_JAIL_EXPECT_PIDFD_GETFD=refused "$image" \
         /opt/bun/bun test test/network.test.ts test/flags.test.ts test/files.test.ts test/processes.test.ts ;;
    3) run_setup "3 docker without Landlock" in_docker -e AGENT_JAIL_EXPECT_FILES=uid-only -e AGENT_JAIL_EXPECT_PIDFD_GETFD=allowed \
         --security-opt seccomp="$repo/tests/docker/no-landlock.json" "$image" /opt/bun/bun test test/network.test.ts test/flags.test.ts test/files.test.ts test/processes.test.ts ;;
    4) run_setup "4 network namespace" env -C "$pkg" "${sshd_env[@]}" AGENT_JAIL_NETWORK_MECHANISM=network-namespace \
         AGENT_JAIL_EXPECT_NETWORK=network-namespace AGENT_JAIL_EXPECT_FILES=mount-namespace AGENT_JAIL_EXPECT_PIDFD_GETFD=allowed \
         "$bun" test test/network.test.ts test/flags.test.ts test/files.test.ts test/processes.test.ts ;;
    5) run_setup "5 docker with SYS_PTRACE" in_docker --cap-add SYS_PTRACE -e AGENT_JAIL_EXPECT_FILES=landlock \
         -e AGENT_JAIL_EXPECT_PIDFD_GETFD=allowed "$image" /opt/bun/bun test test/network.test.ts -t probe ;;
    6) run_setup "6 docker without Landlock and pidfd_getfd" in_docker -e AGENT_JAIL_EXPECT_FILES=uid-only \
         -e AGENT_JAIL_EXPECT_PIDFD_GETFD=refused --security-opt seccomp="$repo/tests/docker/no-landlock-no-pidfd-getfd.json" \
         "$image" /opt/bun/bun test test/network.test.ts -t probe ;;
    *) echo "unknown setup $s" >&2; exit 2 ;;
  esac
done

if (( ${#failed[@]} > 0 )); then
  echo "failed setups: ${failed[*]}"
  exit 1
fi
echo "all setups passed"
