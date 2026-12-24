# agent-jail

A portable filesystem sandbox for spawning untrusted subprocesses.

One static binary, ~215 KB, no runtime dependencies. Picks the strongest
backend available at runtime and fails loud when the requested guarantee
can't be delivered — unless you pass `--best-effort`, in which case it
warns and continues with what the host can do.

## The one-line invocation

One command, runs everywhere — macOS, Linux, default Docker container,
managed platforms (Render, Fly), Oracle Linux:

```
agent-jail \
  --best-effort --system-ro \
  --rw /data/workspace \
  --rw /data/session \
  --hide /data/secrets \
  -- /app/agent
```

agent-jail applies every layer the host supports and warns on stderr for
every layer it can't. On Linux with Landlock: a kernel-enforced sandbox.
On macOS: a kernel-enforced sandbox via the Sandbox kext (sandbox-exec).
On managed container platforms: a Landlock sandbox with no root required.

## The flags

Three verbs describe what the sandbox can do with a path:

| Flag | Meaning |
|---|---|
| `--rw PATH` | Sandbox can read and write under `PATH`. Created if missing. Repeatable. |
| `--ro PATH` | Sandbox can read (and execute) under `PATH`. Enforced by Landlock or the macOS Sandbox kext. Repeatable. |
| `--hide PATH` | Sandbox can't touch `PATH`. Enforced by the macOS Sandbox kext (the more specific path wins: a hidden folder inside an `--rw` tree stays denied, an `--rw` folder inside a hidden tree is open), the uid switch (0700, owned by the caller), or Landlock (default-deny) when `PATH` lies outside every granted path: Landlock only grants, so inside an `--rw`/`--ro` tree it cannot deny. Repeatable. |

Plus one shorthand and some operational knobs:

| Flag | Meaning |
|---|---|
| `--system-ro` | Expands to `--ro` on `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc`, `/usr/sbin`. Paths that don't exist on this host are skipped. |
| `--uid N` | Drop to uid `N` before exec. Needs root. Each `--rw` path is handed to `N` at mode 0700, except a world-writable one (`/dev/null`, `/tmp`): `N` can already write it and other users share it, so it keeps its owner and mode. |
| `--gid N` | Drop to gid `N` (defaults to `--uid`). |
| `--cwd PATH` | Working directory for the child. |
| `--unix-socket PATH` | Restrict outbound Unix socket connections to the listed existing paths. Repeatable. Enforced on macOS; other hosts refuse in strict mode or warn under `--best-effort`. No flag means no socket restriction. With `--network endpoints`, a further socket the sandbox may connect to (below). |
| `--best-effort` | Don't fail when a requested protection can't be delivered. Warn once on stderr and continue with whatever backend(s) do apply. Without this flag, missing capabilities are fatal. |
| `-h, --help` | Show help. |
| `-V, --version` | Show version. |

The network limits and the require level are flags too, one per field of
the policy's `network` and its `require` ("Policy, probe and the
TypeScript API", below). Any of them runs the flags as that policy: the
path flags are its `files`, `--uid`/`--gid` its `identity`, paths must be
absolute, the probe picks the mechanisms, and `--probe` and `--refused-fd`
work as with `--policy-fd`.

| Flag | Meaning |
|---|---|
| `--network MODE` | `open` (default), `none` (no connection at all) or `endpoints`. |
| `--endpoint ADDR` | With `endpoints`, required: the only destination, a listener the caller owns: `127.0.0.1:PORT`, `[::1]:PORT` or an absolute Unix socket path. |
| `--dns MODE` | With `endpoints`, required: `synthetic` (names get addresses from 198.18.0.0/15 whose names travel in the PROXY header; Linux) or `refuse`. |
| `--redirect` | With `endpoints`: TCP connections to other destinations arrive at the endpoint with a PROXY protocol v2 header carrying the original destination (Linux); without it they are refused. |
| `--unix-socket PATH` | With `endpoints`: a further Unix socket the sandbox may connect to. Repeatable. |
| `--allow-loopback-listen` | With `endpoints`: the sandbox may listen on loopback. |
| `--require LEVEL` | `all` (default): a limit no mechanism enforces stops the spawn; `best-effort`: one warning line per such limit. `--best-effort` is `--require best-effort`. |

```
agent-jail --system-ro --rw /data/workspace --list / \
  --network endpoints --endpoint 127.0.0.1:8080 --redirect --dns synthetic \
  --refused-fd 3 -- /app/agent 3>refused.jsonl
```

## The layers

agent-jail composes up to four layers in one child, picked at runtime
from host support and flags.

| Layer | When it's used | What it does |
|---|---|---|
| **uid switch** | `--uid N` and caller is root | `setgroups(0)` / `setresgid` / `setresuid` in the child before exec; POSIX permission check enforces the boundary. Works on any UNIX kernel. |
| **Landlock** | `--rw` / `--ro` / `--system-ro` on Linux 5.13+ with the LSM enabled | Kernel-enforced path-beneath rules applied in the child before exec. Works **unprivileged** — no root, no caps, no `--privileged` container flag. The only mechanism that works on Render, Fly, and other managed platforms. |
| **PID namespace** | Any sandboxing flags on Linux with unprivileged user namespaces enabled (default on most distros; not in a default Docker container, whose seccomp profile refuses them) | Double-fork through `unshare(CLONE_NEWUSER \| CLONE_NEWNS \| CLONE_NEWPID)`: agent-jail's init is PID 1 of a fresh PID namespace, mounts that namespace's `/proc`, and runs the command as PID 2. The command's `/proc` only shows its own subtree, and `kill(2)` can only reach processes it itself spawned — sibling agents and the host are invisible and unreachable. When the command exits, init exits with its status and the kernel ends every other process of the namespace (background jobs, daemons, orphans). The command keeps its uid inside. |
| **Sandbox kext** | Any path verb on macOS | Renders an SBPL profile from `--rw`/`--ro`/`--hide` and exec's `sandbox-exec(1)`. The macOS kernel honors the rules the same way it does for Chromium and Docker. Works unprivileged. |

### Processes the command leaves behind

Every process a sandboxed command starts ends when the command exits, and
agent-jail exits with the command's status:

- With the PID namespace, the kernel ends the namespace's processes when
  init exits after the command.
- Without it (Linux), agent-jail is the tree's subreaper (orphans become its
  children) and kills every process left when the command exits; on macOS
  it kills the command's process group.

SIGTERM, SIGINT, SIGHUP and SIGQUIT sent to agent-jail are forwarded to
the command's process group (through init with the PID namespace). A
SIGKILL to agent-jail kills the command too (the parent-death signal); with
the PID namespace every process of the tree ends with it, without it only
the command does, and processes it started keep running.

### Strict vs. best-effort

By default, agent-jail refuses to run when a requested guarantee (e.g.
`--ro` without Landlock) can't be enforced. `--best-effort` prints a
one-line stderr warning per missing layer and continues with what the
host can deliver. Capture stderr in production — that's how you find
out when a kernel update drops Landlock.

### Unix socket connections

```sh
agent-jail --best-effort --unix-socket /tmp/session.sock -- my-agent
```

On macOS, the sandbox denies outbound Unix socket connections except to the
listed paths, including connections made by descendants. Paths are resolved
before spawning; a missing path is an error, including under `--best-effort`.
The socket must remain at a trusted path: protect its parent directory from
replacement by the child. This is a path allowlist, not server identity validation.

Linux's current Landlock filesystem rules do **not** mediate Unix socket
connections. `MAKE_SOCK` controls creation of socket files, not connections to
existing sockets. The Linux backend therefore refuses `--unix-socket` in strict
mode; `--best-effort` warns and continues **without socket isolation**. Filesystem
and process restrictions still apply where supported. A successful best-effort
launch is not evidence that socket isolation is available.

This flag does not restrict TCP/UDP, listening sockets, or socket creation.

## Policy, probe and the TypeScript API

In place of the flags, the launcher reads a policy as JSON from a
descriptor, and the npm package wraps it in a TypeScript API that runs on
Bun and Node:

```ts
import { spawn, probe, report } from "agent-jail";

const policy = {
  files: { readOnly: ["/usr", "/etc"], readWrite: [workspace], listOnly: ["/"] },
  network: { mode: "open" },            // or "none", or "endpoints" (below)
  identity: { uid: 1001, gid: 1001 },   // Linux, when started as root
  require: "all",                       // or "best-effort"
};
await probe(policy);   // { files: "landlock", network: "none", redirects: false, notEnforced: [] }
const jailed = await spawn("bash", ["-lc", "make test"], policy, { cwd: workspace, stdio: ["ignore", "pipe", "pipe"] });
jailed.onRefused((r) => console.log(`refused ${r.protocol} ${r.address}:${r.port} from pid ${r.pid}`));
```

- `spawn` starts `agent-jail --policy-fd 3 --refused-fd 4 -- COMMAND ...`:
  the policy goes on descriptor 3, refused connections come back as JSON
  lines on descriptor 4, and the command keeps the caller's stdio.
- `probe(policy)` runs `agent-jail --probe --policy-fd 3` once per policy
  shape and returns which mechanism enforces each limit on this host;
  `report()` returns the last result for a dashboard. With
  `require: "all"`, a limit no mechanism enforces makes `spawn` reject
  with a `JailError` carrying the report (the launcher refuses too).
- With `network: { mode: "endpoints", endpoint, redirect, dns }`, the
  processes reach only `endpoint` (a loopback port or a Unix socket);
  other TCP connections arrive there with a PROXY protocol v2 header that
  carries the original destination and, for names agent-jail answered
  with a synthetic address (198.18.0.0/15), the name.
- On Linux with unprivileged user namespaces, a policy's file rules are
  enforced by a **mount namespace** (`files: "mount-namespace"`), with
  Landlock inside it where present: the child gets a new root (a
  read-only tmpfs) holding only the policy's paths, read-only paths as
  read-only mounts, list-only paths as empty directories that list only
  the granted entries below them, and hidden paths inside a granted tree
  covered by an empty read-only directory or file. Every other path does
  not exist for the sandbox. A working directory outside the policy is
  replaced by `/` with a warning on stderr. Without Landlock,
  `/proc/PID/root` of the uid's processes outside the sandbox stays
  reachable (reported in `notEnforced`). The flag form uses it only with
  the network or require flags.
- Where Landlock alone enforces the file rules (`files: "landlock"`, no
  user namespaces and no uid switch), hidden paths inside a read-only or
  read-write path stay readable, and the entries of hidden paths inside a
  list-only path (`listOnly: ["/"]`) stay listable: Landlock only grants.
  Both are reported in `notEnforced`, so `require: "all"` refuses such a
  policy there.
- `spawn(..., { detached: true })` makes the launcher lead its own process
  group, as for any detached child: `process.kill(-pid, "SIGTERM")` reaches
  the command through the launcher, and a later `SIGKILL` to the group
  does not leave the command running (see "Processes the command leaves
  behind").
- `agent-jail/testing` exports `startReferenceEndpoint`, a listener that
  records each connection with its header and can forward it to the
  original destination, for tests and local development.

The launcher binary is found through `AGENT_JAIL_BIN`, the platform
package of the same version, or the repository's `zig-out/bin/agent-jail`.

### How the network limit is enforced

| Host | Mechanism | Redirect and names |
|---|---|---|
| Linux with seccomp user notification and descriptor injection (5.9+), the default Docker container included | **seccomp handler**: a static filter refuses raw and packet sockets, io_uring, foreign architectures and TCP Fast Open; `connect`, `bind`, `listen` and addressed datagrams go to the launcher's parent process, which reads the address once, connects itself and installs its socket over the caller's descriptor. Landlock adds the endpoint port rule and the signal and abstract-socket scopes. | yes; the header also carries the process id (TLV `0xE0`); glibc gets `RES_OPTIONS=use-vc` |
| Linux with unprivileged user namespaces, where the handler is missing | **network namespace**: only loopback inside, an nftables redirect of other TCP to a relay that runs outside and joins the sockets with `splice`, a resolver on 127.0.0.1:53 and its own `resolv.conf` | yes; Unix socket connections are not limited (reported in `notEnforced`) |
| macOS | **Seatbelt**: refuses every network operation except the endpoint, the listed Unix sockets and loopback listening when asked; refuses the name-lookup service, allows `trustd` | no: other destinations and names are refused |

Refused attempts (seccomp handler) reach `onRefused` as
`{protocol, address, port, pid, at}`. If the handler or relay dies,
the next connection fails; it never connects directly. Known limits of
the seccomp handler: datagrams to pathname Unix sockets through
`sendmsg` are not checked; a redirected socket reports the endpoint as its
peer (`getpeername`) and loses socket options set before `connect`. A
process that outlives the launcher (only possible after a SIGKILL to the
launcher on a host without the PID namespace) can no longer connect.

## What it doesn't do

agent-jail covers filesystem isolation (everywhere) and process-tree
isolation (Linux). It explicitly does NOT:

- Filter the network by destination: a limited network (`--policy-fd` or
  the network flags, above) reaches only one endpoint the caller owns,
  which decides what to do with redirected connections
- Limit resources (use cgroups or ulimit)
- Filter system calls beyond the network filter of the seccomp handler
- Sanitize the environment (env vars pass through — sanitize before invoking)
- Resolve users by name (pass numeric `--uid` / `--gid`)

Layer agent-jail with the right tool when you need more.

## Why not bwrap / firejail / nsjail directly?

Every sandboxing tool depends on a specific kernel mechanism:

- **bwrap / firejail / nsjail** — mount namespaces, need `CAP_SYS_ADMIN`
  or unprivileged user namespaces. Don't work on Render, Fly, Cloud Run,
  or any managed container platform that blocks namespace creation.
- **sandbox-exec** — macOS only, profile DSL is Scheme with sparse docs.
- **Landlock** — Linux 5.13+ with the LSM enabled. Off by default on
  some enterprise distros (Oracle Linux UEK, some RHEL builds).
- **POSIX uid + permissions** — universal but requires root.

agent-jail treats these as a dispatch table: the caller states the
guarantee they want; agent-jail picks what the host can deliver, errors
clearly, or warns under `--best-effort`. On macOS it does drive
sandbox-exec under the hood — but you write `--rw`/`--ro`/`--hide` and
never touch SBPL.

## Install

```
zig build -Doptimize=ReleaseSmall
sudo cp zig-out/bin/agent-jail /usr/local/bin/
```

Cross-compile:

```
zig build -Dtarget=x86_64-linux-musl  -Doptimize=ReleaseSmall
zig build -Dtarget=aarch64-linux-musl -Doptimize=ReleaseSmall
zig build -Dtarget=x86_64-macos       -Doptimize=ReleaseSmall
zig build -Dtarget=aarch64-macos      -Doptimize=ReleaseSmall
```

Requires Zig 0.16+. Single static binary ~215 KB stripped, no runtime deps.

## Tests

```
zig build test                              # unit (Zig)
python3 tests/unix-socket.py                 # real connections + fallback contract
./tests/integration.sh                      # 13 end-to-end
./tests/security.sh                         # 27 probes (4 root-only)
./tests/harder.sh                           # 18 adversarial (4 root-only)
./tests/landlock.sh                         # 11 Landlock-backend probes
./tests/pidns.sh                            # 7 PID-namespace probes: PID 2 under init, /proc,
                                            #   kill, leftovers, SIGTERM and SIGKILL (Linux only)
./tests/darwin.sh                           # 10 Sandbox-kext probes (macOS only)
./tests/edge.sh                             # 17 edge cases: SBPL injection,
                                            #   dotdot paths, stdin/stdout
                                            #   size, fork-bomb reaping,
                                            #   weird unicode, path-max, ...

# Policy API: files, network, processes, capabilities (npm and bun install
# from a local registry, git over HTTP, HTTPS and SSH, curl, node, python3)
# in the four Linux setups back to back (direct, docker run with no flags,
# docker run without Landlock, network namespace). The ssh session test
# needs the test SSH server, built from tests/sshd with Go's module cache;
# the consumer typecheck (setup 1) needs AGENT_JAIL_TSC and AGENT_JAIL_TYPES.
./tests/run-linux-setups.sh

# Root-only probes (prove the sandbox actually isolates):
sudo ./tests/security.sh
sudo ./tests/harder.sh
sudo ./tests/landlock.sh
```

CI runs all suites on macOS and Linux on every push.

## License

MIT.
