# agent-jail

A portable sandbox for spawning untrusted subprocesses: files everywhere,
the process tree on Linux, and the network (flags or a policy).

One binary, no runtime dependencies: ~380 KB static on Linux (musl
targets), ~250 KB on macOS. Picks the strongest backend available at
runtime and fails loud when the requested guarantee can't be delivered —
unless you pass `--best-effort`, in which case it warns and continues with
what the host can do.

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
On macOS: the Sandbox kext (sandbox-exec) limits writes to the `--rw`
paths, the temp folders and the usual devices, denies the `--hide` paths,
and leaves other reads open (see the layers below).
On managed container platforms: a Landlock sandbox with no root required.

## The flags

Three verbs describe what the sandbox can do with a path:

| Flag | Meaning |
|---|---|
| `--rw PATH` | Sandbox can read and write under `PATH`. Created if missing. Repeatable. |
| `--ro PATH` | Sandbox can read (and execute) under `PATH`, and not write. Enforced by Landlock or the macOS Sandbox kext (there, paths outside the verbs stay readable). A missing path is an error unless `--best-effort`. Repeatable. |
| `--hide PATH` | Sandbox can't touch `PATH`. Enforced by the macOS Sandbox kext (the more specific path wins: a hidden folder inside an `--rw` tree stays denied, an `--rw` folder inside a hidden tree is open), the uid switch (0700, owned by the caller), or Landlock (default-deny) when `PATH` lies outside every granted path: Landlock only grants, so inside an `--rw`/`--ro` tree it cannot deny. A `PATH` also given to `--rw`/`--ro`/`--list` stays hidden on every backend (the grant is dropped). An existing `PATH` is set to mode 0700 on the host when agent-jail may change it. Repeatable. |

Plus one shorthand, a directory-listing grant and some operational knobs:

| Flag | Meaning |
|---|---|
| `--system-ro` | Expands to `--ro` on `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc`, `/usr/sbin`. Paths that don't exist on this host are skipped. |
| `--list PATH` | Sandbox can open `PATH` as a directory and list its entries, but read no file under it (Landlock `READ_DIR`). Typically `--list /`, for runtimes that open `/` at start (Bun, Node, Python). No-op on macOS. Repeatable. |
| `--uid N` | Drop to uid `N` before exec. Needs root. Each `--rw` path is handed to `N` at mode 0700, except a world-writable one (`/dev/null`, `/tmp`): `N` can already write it and other users share it, so it keeps its owner and mode. |
| `--gid N` | Drop to gid `N` (defaults to `--uid`). |
| `--cwd PATH` | Working directory for the child. |
| `--unix-socket PATH` | Restrict outbound Unix socket connections to the listed existing paths. Repeatable. Enforced on macOS; other hosts refuse in strict mode or warn under `--best-effort`. No flag means no socket restriction. With `--network proxy`, a further socket the sandbox may connect to (below). |
| `--best-effort` | Don't fail when a requested protection can't be delivered. Warn once on stderr and continue with whatever backend(s) do apply. Without this flag, missing capabilities are fatal. |
| `--policy-fd N` | Read a policy as JSON from descriptor `N` (to end of file, at most 1 MiB) in place of the path, identity, socket, network and require flags and `--best-effort`; passing both exits with status 2. See "Policy, probe and the TypeScript API". |
| `--refused-fd N` | Write one JSON line per refused connection to descriptor `N`, with `--policy-fd` or the network flags (seccomp handler only). |
| `--probe` | Print what the host offers as JSON and exit; with `--policy-fd` or the network and require flags, also the mechanism per limit and what is not enforced. |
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
| `--network MODE` | `open` (default), `none` (no connection at all) or `proxy`. agent-jail does not proxy anything itself; the caller runs the listener. |
| `--proxy ADDR` | With `proxy`, required: the only destination, a listener the caller owns: `127.0.0.1:PORT`, `[::1]:PORT` or an absolute Unix socket path. |
| `--dns MODE` | With `proxy`, required: `synthetic` (names get addresses from 198.18.0.0/15 whose names travel in the PROXY header; Linux) or `refuse`. |
| `--redirect` | With `proxy`: TCP connections to other destinations arrive at the proxy with a PROXY protocol v2 header carrying the original destination (Linux); without it they are refused. |
| `--unix-socket PATH` | With `proxy`: a further Unix socket the sandbox may connect to. Repeatable. |
| `--allow-loopback-listen` | With `proxy`: the sandbox may listen on loopback. |
| `--require LEVEL` | `all` (default): a limit no mechanism enforces stops the spawn; `best-effort`: one warning line per such limit. `--best-effort` is `--require best-effort`. |

```
agent-jail --system-ro --rw /data/workspace --list / \
  --network proxy --proxy 127.0.0.1:8080 --redirect --dns synthetic \
  --refused-fd 3 -- /app/agent 3>refused.jsonl
```

## The layers

agent-jail composes up to four layers in one child, picked at runtime
from host support and flags. A policy (`--policy-fd`, below) adds the
mount namespace file layer and the network layers.

| Layer | When it's used | What it does |
|---|---|---|
| **uid switch** | `--uid N` and caller is root | `setgroups(0)` / `setresgid` / `setresuid` in the child before exec; POSIX permission check enforces the boundary. Works on any UNIX kernel. |
| **Landlock** | `--rw` / `--ro` / `--system-ro` / `--list` on Linux 5.13+ with the LSM enabled | Kernel-enforced path-beneath rules applied in the child before exec. Works **unprivileged** — no root, no caps, no `--privileged` container flag. The only mechanism that works on Render, Fly, and other managed platforms. |
| **PID namespace** | The uid switch or Landlock applies, on Linux with unprivileged user namespaces enabled (default on most distros; not in a default Docker container, whose seccomp profile refuses them) | Double-fork through `unshare(CLONE_NEWUSER \| CLONE_NEWNS \| CLONE_NEWPID)`: agent-jail's init is PID 1 of a fresh PID namespace, mounts that namespace's `/proc`, and runs the command as PID 2. The command's `/proc` only shows its own subtree, and `kill(2)` can only reach processes it itself spawned — sibling agents and the host are invisible and unreachable. When the command exits, init exits with its status and the kernel ends every other process of the namespace (background jobs, daemons, orphans). The command keeps its uid inside. |
| **Sandbox kext** | Any path verb, `--unix-socket` or a network limit on macOS | Renders an SBPL profile from `--rw`/`--ro`/`--hide` and exec's `sandbox-exec(1)`. The macOS kernel honors the rules the same way it does for Chromium and Docker. Works unprivileged. With any path verb the profile denies every write except under `--rw`, the temp folders (`/private/tmp` and `$TMPDIR`'s per-user folder) and the devices a shell writes (`/dev/null`, `/dev/tty`, `/dev/fd`, ...); `--ro` paths are read-only, `--hide` paths are denied, and the more specific path wins. Reads start from `(allow default)`: paths outside the verbs stay readable. |

### Processes the command leaves behind

Every process a sandboxed command starts ends when the command exits, and
agent-jail exits with the command's status:

- With the PID namespace, the kernel ends the namespace's processes when
  init exits after the command.
- Without it (Linux), agent-jail is the tree's subreaper (orphans become its
  children) and kills every process left when the command exits; on macOS
  it kills the command's process group, and processes that left the group
  (`setsid`, `setpgid`) keep running.

SIGTERM, SIGINT, SIGHUP and SIGQUIT sent to agent-jail are forwarded to
the command's process group (through init with the PID namespace). On
Linux, a SIGKILL to agent-jail kills the command too (the parent-death
signal); with the PID namespace every process of the tree ends with it,
without it only the command does, and processes it started keep running.
On macOS a SIGKILL to agent-jail leaves the command running.

### Strict vs. best-effort

By default, agent-jail refuses to run when a requested guarantee can't
be enforced. In the flag form the checked guarantees are `--ro` /
`--system-ro` (Landlock or the Sandbox kext) and `--unix-socket` (macOS);
`--rw` and `--hide` on a Linux host without Landlock, and without
`--uid`, run unrestricted and without a warning. A policy checks every limit (see
`notEnforced` below). `--best-effort` prints a stderr warning per missing
layer and continues with what the host can deliver. Capture stderr in
production — that's how you find out when a kernel update drops Landlock.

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
  files: {
    readOnly: ["/usr", "/bin", "/lib", "/lib64", "/etc", "/proc"],
    readWrite: [workspace, "/dev/null"],
    listOnly: ["/"],
  },
  network: { mode: "open" },            // or "none", or "proxy" (below)
  identity: { uid: 1001, gid: 1001 },   // needs root; otherwise reported in notEnforced
  require: "all",                       // or "best-effort"
};
await probe(policy);   // as root on a host with user namespaces:
                       // { files: "mount-namespace", network: "none", redirects: false, notEnforced: [] }
const jailed = await spawn("bash", ["-lc", "make test"], policy, { cwd: workspace, stdio: ["ignore", "pipe", "pipe"] });
jailed.onRefused((r) => console.log(`refused ${r.protocol} ${r.address}:${r.port} from pid ${r.pid}`));
```

- The launcher reads the same shape as the TypeScript `JailPolicy`
  (npm/agent-jail/src/index.ts). `files.readOnly`, `files.readWrite`,
  `network` and `require` are required; an unknown key, a relative path or
  a value of the wrong type exits with status 2 and names the key. A limit
  no mechanism enforces exits with status 1 under `require: "all"`.
- `spawn` starts `agent-jail --policy-fd 3 --refused-fd 4 -- COMMAND ...`:
  the policy goes on descriptor 3, refused connections come back as JSON
  lines on descriptor 4 (seccomp handler only), and the command keeps the
  caller's stdio.
- `probe(policy)` runs `agent-jail --probe --policy-fd 3` once per policy
  shape and returns which mechanism enforces each limit on this host;
  `report()` returns the last result for a dashboard, `hostReport()` what
  the host offers (among others `pidfdGetfd`: no system-call filter
  refuses `pidfd_getfd`, so the seccomp handler listens on the caller's
  socket itself; see the known limits below). With `require: "all"`, a limit no mechanism enforces
  makes `spawn` reject with a `JailError` carrying the report (the
  launcher refuses too).
- As with the flags, `readWrite` paths are created when missing (mode
  0700), existing `hidden` paths are set to mode 0700 on the host where
  the caller may change them, and a `readOnly` path that does not exist
  stops the launch unless `require` is `"best-effort"`.
- With `network: { mode: "proxy", proxy, redirect, dns }`, the
  processes reach only `proxy` (a loopback port or a Unix socket), the
  Unix sockets listed in `unixSockets`, and with `allowLoopbackListen`
  their own loopback listeners. With `redirect: true` (Linux), other TCP
  connections arrive at the proxy with a PROXY protocol v2 header that
  carries the original destination and, for names agent-jail answered
  with a synthetic address (198.18.0.0/15, `dns: "synthetic"`), the name;
  otherwise they are refused.
- On Linux with unprivileged user namespaces, a policy's file rules are
  enforced by a **mount namespace** (`files: "mount-namespace"`), with
  Landlock inside it where present: the child gets a new root (a
  read-only tmpfs) holding only the policy's paths, read-only paths as
  read-only mounts, list-only paths as empty directories that list only
  the granted entries below them, and hidden paths inside a granted tree
  covered by an empty read-only file or a read-only directory that holds
  only the grants inside the hidden path. Every other path does
  not exist for the sandbox, so the policy names what the command needs:
  the dynamic loader's directories (`/lib`, `/lib64`, also where they are
  links into `/usr`), `/proc`, `/dev/null`; without the loader's
  directories the launch fails with `agent-jail: exec failed`. A policy
  that grants `/` itself keeps the host's root and only covers the hidden
  paths (grants inside them stay reachable). A path both granted and
  hidden is hidden; a grant inside a hidden path is reachable, except with
  the uid switch: a hidden directory is then 0700 and owned by the caller, so
  the uid cannot enter it and the launch is refused. A working directory
  outside the policy is replaced by `/` with a warning on stderr. Without
  Landlock, `/proc/PID/root` of the uid's processes outside the sandbox
  stays reachable (reported in `notEnforced`). The flag form uses it only
  with the network or require flags.
- Where Landlock alone enforces the file rules (`files: "landlock"`, no
  user namespaces and no uid switch), hidden paths inside a read-only or
  read-write path stay readable, and the entries of hidden paths inside a
  list-only path (`listOnly: ["/"]`) stay listable: Landlock only grants.
  Both are reported in `notEnforced`, so `require: "all"` refuses such a
  policy there.
- `spawn(..., { detached: true })` makes the launcher lead its own process
  group, as for any detached child: `process.kill(-pid, "SIGTERM")` reaches
  the command through the launcher, and a later `SIGKILL` to the group
  does not leave the command running on Linux (see "Processes the command
  leaves behind").
- On macOS the Seatbelt profile limits writes to `readWrite`, the temp
  folders and the usual devices, and denies `hidden` paths; reads start
  from `(allow default)`, so paths outside the policy stay readable.
  `notEnforced` reports that, so `require: "all"` refuses a policy with
  file rules there.
- `agent-jail/testing` exports `startReferenceProxy`, a listener that
  records each connection with its header and can forward it to the
  original destination, for tests and local development.

The launcher binary is found through `AGENT_JAIL_BIN`, the platform
package of the same version, or the repository's `zig-out/bin/agent-jail`.

### How the network limit is enforced

| Host | Mechanism | Redirect and names |
|---|---|---|
| Linux with seccomp user notification and descriptor injection (5.9+), the default Docker container included | **seccomp handler**: a static filter refuses raw and packet sockets, io_uring, foreign architectures and TCP Fast Open; `connect`, `bind`, `listen`, TCP and datagram sockets and addressed datagrams go to the launcher, which stays outside the sandbox, reads the address once, connects itself and installs its socket over the caller's descriptor. For `listen` it takes the caller's socket itself (`pidfd_getfd`), checks that socket and listens on it, so swapping descriptors between threads gains nothing (see the known limits where `pidfd_getfd` is refused). The sockets a process creates itself reach nothing: TCP sockets are parked on a loopback port where they cannot listen, datagram sockets are Unix seqpacket sockets that ignore addresses. Landlock adds the proxy port rule (ABI 4+) and the signal and abstract-socket scopes (ABI 6+). | yes; the header also carries the process id (TLV `0xE0`); with `dns: "synthetic"` glibc gets `RES_OPTIONS=use-vc` |
| Linux with unprivileged user namespaces, where the handler is missing | **network namespace**: only loopback inside, an nftables redirect of other TCP to a relay that runs outside and joins the sockets with `splice`, with `dns: "synthetic"` a resolver on 127.0.0.1:53, and its own `resolv.conf` | yes where the kernel takes the nftables redirect (`namespaceRedirect` in the probe), else other destinations and names are refused (synthetic names reported in `notEnforced`); Unix socket connections are not limited (reported in `notEnforced`); loopback listeners are the namespace's own |
| macOS | **Seatbelt**: refuses every network operation except the proxy and the listed Unix sockets; with `allowLoopbackListen`, listening on and connecting to every loopback port (reported in `notEnforced`); refuses the name-lookup service, allows `trustd` | no: other destinations and names are refused |

`AGENT_JAIL_NETWORK_MECHANISM=seccomp-handler` or `network-namespace`
forces one Linux mechanism (for tests).

Refused attempts (seccomp handler only) reach `onRefused` as
`{protocol, address, port, pid, at}`: `protocol` is `tcp`, `udp` or
`unix`, `port` is absent for Unix sockets, `pid` is the process id as the
host sees it. If the handler or relay dies, the next connection fails; it
never connects directly. Known limits of
the seccomp handler: Unix datagram sockets do not work, so `unixSockets`
reaches stream and seqpacket sockets only (not `/dev/log`) and a Unix
datagram `socketpair` fails; a listed socket is the one its path named at
launch, and a path that becomes a symbolic link afterwards is refused; a
redirected socket reports the proxy as its
peer (`getpeername`) and loses socket options set before `connect`; a
loopback address and port the command listened on stay reachable for it
after it closes them, also when a service of the host takes them. Where
a system-call filter around agent-jail refuses `pidfd_getfd` (Docker's
default profile allows it only with `--cap-add SYS_PTRACE`), the handler
checks the descriptor and lets `listen` continue. The probe reports this
host as `pidfdGetfd: false`, and names the gap in `notEnforced` (so
`require: "all"` refuses) only where it breaks what the policy asked:

| Policy | What a program that swaps descriptors between threads can get | In `notEnforced` |
|---|---|---|
| `allowLoopbackListen`, Landlock with TCP rules (6.7+) | a loopback listener, which the policy allows | nothing |
| `allowLoopbackListen`, Landlock without TCP rules (kernels before 6.7, or Landlock refused) | during `bind` and `listen`, an IPv6 socket listening on every interface, reachable from other machines | that |
| listening forbidden (network `none`, or `proxy` without `allowLoopbackListen`) | during `listen`, a TCP socket listening on a loopback port, which the policy forbids | that |

A process that outlives the launcher (only possible after a SIGKILL to the
launcher on a host without the PID namespace) can no longer connect.

## Known issues

### Intel containers on Apple-chip Macs

An Intel (`linux/amd64`) container on an Apple-chip Mac runs through a
translator that does not pass on the system calls agent-jail needs (seen with
OrbStack: no Landlock, no seccomp user notification). Neither file nor network
limits are enforced there. By default agent-jail refuses to start when
`--ro`, `--system-ro`, a network limit or a policy asks for them; with
`--best-effort` it warns and runs the command **without protection**. With
only `--rw` or `--hide` it runs without protection and **without a warning**;
add `--require all` to have it refuse. Use the `linux/arm64` image, or a real
Intel machine.

### Network limits in a default Docker container

Docker's default profile refuses `pidfd_getfd`, so `--network none`, and
`proxy` without `--allow-loopback-listen`, refuse to start. Add
`--cap-add SYS_PTRACE` to the container, or accept the gap with
`--best-effort` (see "How the network limit is enforced").

### File owners in a user namespace

Inside the user namespace of the PID, mount and network namespace layers
only the command's own uid exists, so files of root show as owned by
`nobody`. Programs that check the owner refuse them: where the host has
files in `/etc/ssh/ssh_config.d` (Fedora, Ubuntu), `ssh` and git over SSH
stop with "Bad owner or permissions". `ssh -F none`, or
`GIT_SSH_COMMAND="ssh -F none"` for git, skips the system's settings; `-F`
with a file of the user's works too.

## What it doesn't do

agent-jail covers filesystem isolation (everywhere), process-tree
isolation (Linux) and network limits (flags or a policy). It explicitly
does NOT:

- Filter the network by destination: a limited network (`--policy-fd` or
  the network flags, above) reaches only one proxy the caller owns,
  which decides what to do with redirected connections
- Limit resources (use cgroups or ulimit)
- Filter system calls beyond the network filter of the seccomp handler
- Sanitize the environment (env vars pass through — sanitize before invoking)
- Resolve users by name (pass numeric `--uid` / `--gid`)
- Limit reads on macOS beyond the hidden paths: Seatbelt limits writes,
  reads outside the policy stay open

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
clearly, or warns under `--best-effort`. It uses user, mount, PID and
network namespaces where the host allows them, and Landlock, seccomp and
the uid switch where it does not. On macOS it does drive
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

Requires Zig 0.16+. The binary links libc: the `-linux-musl` targets give
a static binary (~380 KB, as the release builds), a native build on a glibc
host links glibc dynamically; macOS builds are ~250 KB. No other runtime deps.

## Tests

```
zig build test                              # unit (Zig)
python3 tests/unix-socket.py                 # real connections + fallback contract
./tests/integration.sh                      # 13 end-to-end
./tests/probe.sh                            # 12 syscall-level probes through zig-out/bin/probe (2 root-only)
./tests/security.sh                         # 34 probes (11 root-only)
./tests/harder.sh                           # 18 adversarial (4 root-only)
./tests/landlock.sh                         # 11 Landlock-backend probes (1 root-only)
./tests/pidns.sh                            # 7 PID-namespace probes: PID 2 under init, /proc,
                                            #   kill, leftovers, SIGTERM, SIGKILL and the
                                            #   128 + signal status (Linux only)
./tests/darwin.sh                           # 16 Sandbox-kext probes (macOS only)
./tests/edge.sh                             # 17 edge cases: SBPL injection,
                                            #   dotdot paths, stdin/stdout
                                            #   size, fork-bomb reaping,
                                            #   weird unicode, path-max, ...

# Policy API: files, network, processes, capabilities (npm and bun install
# from a local registry, git over HTTP, HTTPS and SSH, curl, node, python3)
# in the four Linux setups back to back (direct, docker run with no flags,
# docker run without Landlock, network namespace). ZIG and BUN name the
# tools; setups 2 and 3 need Docker and build tests/docker/Dockerfile unless
# AGENT_JAIL_TEST_IMAGE names an image; SETUPS="1 4" picks setups. The
# git-over-SSH test needs the test SSH server, built from tests/sshd with
# Go's module cache; the consumer typecheck (setup 1) needs AGENT_JAIL_TSC
# and AGENT_JAIL_TYPES.
./tests/run-linux-setups.sh

# Root-only probes (prove the sandbox actually isolates):
sudo ./tests/security.sh
sudo ./tests/harder.sh
sudo ./tests/landlock.sh
sudo ./tests/probe.sh
```

CI runs on pushes to `main` and on pull requests: the Zig unit tests,
`unix-socket.py`, `integration.sh`, `probe.sh`, `security.sh`, `harder.sh`,
`edge.sh` and the TypeScript API and reference proxy tests on macOS and
Linux; `landlock.sh` and `pidns.sh` on Linux, `darwin.sh` on macOS;
`security.sh`, `harder.sh` and `probe.sh` as root on Linux; the four Linux
setups, and the direct one again as root, in a separate Linux job; and the
cross-compile of the four targets.

## License

MIT.
