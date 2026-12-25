# agent-jail

A sandbox for agent processes: one static launcher binary that limits what a
command may reach, and a TypeScript API for Bun and Node. It picks the
strongest mechanism the host offers at runtime and reports what it cannot
enforce.

- Files: a mount namespace (Linux with unprivileged user namespaces),
  Landlock (Linux 5.13+), the uid switch (root), Seatbelt (macOS: limits
  writes, denies hidden paths, leaves other reads open).
- Network: a seccomp handler (Linux 5.9+, the default Docker container
  included), a network namespace (Linux with user namespaces), Seatbelt
  (macOS).
- Processes (Linux): a PID namespace where user namespaces are allowed;
  every process the command leaves behind ends when it exits.

Full docs: https://github.com/Michaelliv/agent-jail

## Install

```sh
npm install agent-jail
```

This installs the platform-specific binary via `optionalDependencies`.
One of `agent-jail-linux-x64`, `agent-jail-linux-arm64`,
`agent-jail-darwin-x64`, `agent-jail-darwin-arm64` will be installed;
the rest are skipped by npm's `os`/`cpu` gating. The launcher is found
through `AGENT_JAIL_BIN`, then the platform package of the same version,
then `zig-out/bin/agent-jail` when the package is used from a git checkout.

## Policy and spawn

```ts
import { spawn, probe, report, type JailPolicy } from "agent-jail";

const policy: JailPolicy = {
  files: {
    readOnly: ["/usr", "/bin", "/lib", "/lib64", "/etc", "/proc"], // readable and executable trees
    readWrite: [workspace, "/dev/null"], // readable and writable trees
    listOnly: ["/"],               // directories that may be listed, not read through
    hidden: [`${workspace}/.secrets`], // denied even inside a granted tree
  },
  network: { mode: "open" },       // or { mode: "none" }, or proxy (below)
  identity: { uid: 1001, gid: 1001 }, // needs root; otherwise reported in notEnforced
  require: "all",                  // or "best-effort"
};

const jailed = await spawn("bash", ["-lc", "make test"], policy, {
  cwd: workspace,
  stdio: ["ignore", "pipe", "pipe"],
  detached: true,
});
jailed.process.on("close", (code) => console.log("exit", code));
jailed.onRefused((r) => console.log(`refused ${r.protocol} ${r.address}:${r.port} from pid ${r.pid}`));
```

- `spawn(command, args, policy, options)` starts the launcher with the
  policy on descriptor 3; the command keeps the caller's stdio (at most
  three entries: the launcher uses descriptors 3 and 4). `options` takes
  `cwd`, `env`, `stdio` and `detached`. It resolves to
  `{ process, onRefused }`: `process` is the launcher's `ChildProcess`,
  which exits with the command's status. What the launcher refuses after
  the probe (a relative path, a missing `readOnly` path) shows as its
  exit status (2 or 1) and a line on its stderr, not as a rejection.
- With `require: "all"`, a limit no mechanism enforces on this host makes
  `spawn` reject with a `JailError` whose `report` names it; with
  `"best-effort"` the command starts and the launcher prints one warning
  line per such limit.
- Paths are absolute. A hidden path inside a granted tree is enforced by
  the mount namespace, the uid switch and Seatbelt (the more specific path
  wins; a path both granted and hidden is hidden on every mechanism); where
  Landlock alone enforces the file rules it stays readable (inside a
  list-only path: listable), which `notEnforced` reports.
- Under the mount namespace a path outside the policy does not exist, so
  the policy names what the command needs: the dynamic loader's
  directories (`/lib`, `/lib64`, also where they are links into `/usr`),
  `/proc`, `/dev/null`. Without the loader's directories the launch fails
  with `agent-jail: exec failed`.
- On macOS, Seatbelt limits writes to `readWrite`, the temp folders
  (`/private/tmp`, `$TMPDIR`'s per-user folder) and the usual devices, and
  denies `hidden` paths; reads start from `(allow default)`, so paths
  outside the policy stay readable. `notEnforced` reports that, so
  `require: "all"` refuses a policy with file rules there.
- The launcher changes the host: `readWrite` paths are created when
  missing (mode 0700), existing `hidden` paths are set to mode 0700 where
  the caller may change them. A `readOnly` path that does not exist stops
  the launch (exit status 1) unless `require` is `"best-effort"`.

## Processes

When the command exits, every process it started ends: with the PID
namespace the kernel ends the namespace (the command runs as PID 2 under
agent-jail's init and sees only its own processes); without it the
launcher kills what is left. SIGTERM, SIGINT, SIGHUP and SIGQUIT sent to
the launcher reach the command's process group. With `detached: true` the
launcher leads its own process group, so the caller can stop it the usual
way:

```ts
process.kill(-jailed.process.pid!, "SIGTERM"); // the command gets SIGTERM
process.kill(-jailed.process.pid!, "SIGKILL"); // later, if it is still running
```

On Linux a SIGKILL to the launcher kills the command too. With the PID
namespace every process of the tree ends with it; without it (a default
Docker container) processes the command started keep running. On macOS
the launcher kills the command's process group when the command exits,
and a SIGKILL to the launcher leaves the command running.

## Probe and report

```ts
const r = await probe(policy);
// as root on a host with user namespaces:
// { files: "mount-namespace", network: "none", redirects: false, notEnforced: [] }
report();      // the last probe result, for a dashboard
hostReport();  // what the host offers: Landlock ABI, user, PID and network namespaces, seccomp, ...
```

`probe` runs `agent-jail --probe` once per policy shape (whether there are
file rules, whether hidden paths lie inside granted ones, the network
settings other than the proxy and Unix sockets, the identity,
`require`) and returns which mechanism enforces each limit (`files`, `network`),
whether other destinations are redirected (`redirects`), and one line per
limit that was asked for and is not enforced (`notEnforced`). `spawn` calls
it first.

## Network modes

- `{ mode: "open" }`: no limit.
- `{ mode: "none" }`: no connection at all (under the network namespace,
  Unix socket connections stay open, which `notEnforced` reports).
- `{ mode: "proxy", proxy, redirect, dns, unixSockets?, allowLoopbackListen? }`:
  the processes reach only `proxy`, a listener the caller owns
  (`{ tcp: { host: "127.0.0.1" | "::1", port } }` or `{ unix: path }`),
  and the listed Unix sockets (under the seccomp handler stream and
  seqpacket sockets, not datagram ones such as `/dev/log`). agent-jail does
  not proxy anything itself; the caller runs the listener.
  - `redirect: true`: TCP connections to any other destination arrive at
    the proxy with a PROXY protocol v2 header carrying the original
    destination (Linux; under the network namespace where the kernel
    takes the nftables redirect); otherwise they are refused.
  - `dns: "synthetic"`: name lookups get addresses from 198.18.0.0/15
    whose names travel in the header (Linux); `"refuse"` refuses them.
  - `allowLoopbackListen`: the processes may listen on loopback and
    connect to their own listeners (dev servers, test runners). Under the
    network namespace that is the namespace's own loopback; on macOS it
    opens every loopback port, which `notEnforced` reports.

Refused connections reach `onRefused` as
`{ protocol, address, port, pid, at }` under the seccomp handler only:
`protocol` is `tcp`, `udp` or `unix`, `port` is absent for Unix sockets,
`pid` is the process id as the host sees it.

## agent-jail/testing

```ts
import { startReferenceProxy } from "agent-jail/testing";

const ep = await startReferenceProxy({ forward: true, allow: (t) => t.host === "127.0.0.1" });
const policy = { /* ... */ network: { mode: "proxy", proxy: ep.proxy, redirect: true, dns: "synthetic" } };
// ep.connections: each connection with its PROXY header, the proxy request of programs that use proxy settings,
// and the first bytes; ep.waitFor(predicate) resolves with the first match.
```

A reference proxy for tests and local development: it records each
connection and, with `forward`, connects it to the original destination
(a name from the header, a CONNECT request or an absolute URL). It also
exports `parseProxyHeader` and `encodeProxyHeader`.

## The flag form

The launcher also takes flags in place of a policy (without the network
flags below, no network limits besides the macOS `--unix-socket`
allowlist):

```js
import { path } from "agent-jail";
import { spawn } from "node:child_process";

spawn(path, ["--best-effort", "--system-ro", "--rw", workspace, "--hide", secrets, "--", "my-agent"], { stdio: "inherit" });
```

```sh
npx agent-jail --version
npx agent-jail --best-effort --system-ro --rw /tmp/work -- /usr/bin/true
```

The policy's network fields and `require` have one flag each. Any of them
runs the flags as that policy (the path flags are its `files`,
`--uid`/`--gid` its `identity`; paths are absolute), with the same checks,
probe and report; `--refused-fd N` writes the refused connections to
descriptor N as JSON lines.

| Flag | Policy field |
|---|---|
| `--network open\|none\|proxy` | `network.mode` (default `open`) |
| `--proxy 127.0.0.1:PORT\|[::1]:PORT\|PATH` | `network.proxy`: `{ tcp }`, or `{ unix }` for an absolute path |
| `--redirect` | `network.redirect: true` |
| `--dns synthetic\|refuse` | `network.dns` (required with `proxy`) |
| `--unix-socket PATH` (repeatable) | `network.unixSockets` |
| `--allow-loopback-listen` | `network.allowLoopbackListen: true` |
| `--require all\|best-effort` | `require` (default `all`; `--best-effort` is `best-effort`) |

```sh
npx agent-jail --system-ro --rw /tmp/work --list / \
  --network proxy --proxy 127.0.0.1:8080 --redirect --dns synthetic -- curl http://example.com/
npx agent-jail --probe --network none   # which mechanism enforces each limit here
```

## Known issues

### Intel containers on Apple-chip Macs

An Intel (`linux/amd64`) container on an Apple-chip Mac runs through a
translator that does not pass on the system calls agent-jail needs (seen with
OrbStack: no Landlock, no seccomp user notification). Neither file nor network
limits are enforced there. With `require: "all"`, `spawn` rejects such a
policy; with `"best-effort"` the launcher warns and runs the command
**without protection**. Use the `linux/arm64` image, or a real Intel machine.

### Network limits in a default Docker container

Docker's default profile refuses `pidfd_getfd`, so network mode
`none`, and `proxy` without `allowLoopbackListen`, are refused under
`require: "all"`. Add `--cap-add SYS_PTRACE` to the container, or accept the
gap with `"best-effort"`.

### File owners in a user namespace

Inside a Linux user namespace files of root show as owned by `nobody`, so
`ssh` refuses files in `/etc/ssh/ssh_config.d` ("Bad owner or
permissions"). Use `ssh -F none`, or `GIT_SSH_COMMAND="ssh -F none"` for git.

## License

MIT.
