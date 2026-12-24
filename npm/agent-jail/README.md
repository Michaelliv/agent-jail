# agent-jail

A sandbox for agent processes: one static launcher binary that limits what a
command may reach, and a TypeScript API for Bun and Node. It picks the
strongest mechanism the host offers at runtime and reports what it cannot
enforce.

- Files: a mount namespace (Linux with unprivileged user namespaces),
  Landlock (Linux 5.13+), the uid switch (root), Seatbelt (macOS).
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
through `AGENT_JAIL_BIN`, then the platform package of the same version.

## Policy and spawn

```ts
import { spawn, probe, report, type JailPolicy } from "agent-jail";

const policy: JailPolicy = {
  files: {
    readOnly: ["/usr", "/etc"],    // readable and executable trees
    readWrite: [workspace],        // readable and writable trees
    listOnly: ["/"],               // directories that may be listed, not read through
    hidden: [`${workspace}/.secrets`], // denied even inside a granted tree
  },
  network: { mode: "open" },       // or { mode: "none" }, or endpoints (below)
  identity: { uid: 1001, gid: 1001 }, // Linux, when started as root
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
  which exits with the command's status.
- With `require: "all"`, a limit no mechanism enforces on this host makes
  `spawn` reject with a `JailError` whose `report` names it; with
  `"best-effort"` the command starts and the launcher prints one warning
  line per such limit.
- Paths are absolute. A hidden path inside a granted tree is enforced by
  the mount namespace, the uid switch and Seatbelt (the more specific path
  wins); where Landlock alone enforces the file rules it stays readable
  (inside a list-only path: listable), which `notEnforced` reports.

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

A SIGKILL to the launcher kills the command too. With the PID namespace
every process of the tree ends with it; without it (a default Docker
container) processes the command started keep running.

## Probe and report

```ts
const r = await probe(policy);
// { files: "mount-namespace", network: "none", redirects: false, notEnforced: [] }
report();      // the last probe result, for a dashboard
hostReport();  // what the host offers: Landlock ABI, user, PID and network namespaces, seccomp, ...
```

`probe` runs `agent-jail --probe` once per policy shape (the network mode,
whether an identity is set, whether hidden paths lie inside granted ones)
and returns which mechanism enforces each limit (`files`, `network`),
whether other destinations are redirected (`redirects`), and one line per
limit that was asked for and is not enforced (`notEnforced`). `spawn` calls
it first.

## Network modes

- `{ mode: "open" }`: no limit.
- `{ mode: "none" }`: no connection at all.
- `{ mode: "endpoints", endpoint, redirect, dns, unixSockets?, allowLoopbackListen? }`:
  the processes reach only `endpoint`, a listener the caller owns
  (`{ tcp: { host: "127.0.0.1" | "::1", port } }` or `{ unix: path }`),
  and the listed Unix sockets.
  - `redirect: true`: TCP connections to any other destination arrive at
    the endpoint with a PROXY protocol v2 header carrying the original
    destination (Linux); otherwise they are refused.
  - `dns: "synthetic"`: name lookups get addresses from 198.18.0.0/15
    whose names travel in the header (Linux); `"refuse"` refuses them.
  - `allowLoopbackListen`: the processes may listen on loopback (dev
    servers, test runners).

Refused connections reach `onRefused` as
`{ protocol, address, port, pid, at }`.

## agent-jail/testing

```ts
import { startReferenceEndpoint } from "agent-jail/testing";

const ep = await startReferenceEndpoint({ forward: true, allow: (t) => t.host === "127.0.0.1" });
const policy = { /* ... */ network: { mode: "endpoints", endpoint: ep.endpoint, redirect: true, dns: "synthetic" } };
// ep.connections: each connection with its PROXY header, the proxy request of programs that use proxy settings,
// and the first bytes; ep.waitFor(predicate) resolves with the first match.
```

A reference endpoint for tests and local development: it records each
connection and, with `forward`, connects it to the original destination
(a name from the header, a CONNECT request or an absolute URL). It also
exports `parseProxyHeader` and `encodeProxyHeader`.

## The flag form

The launcher also takes flags in place of a policy:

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
| `--network open\|none\|endpoints` | `network.mode` (default `open`) |
| `--endpoint 127.0.0.1:PORT\|[::1]:PORT\|PATH` | `network.endpoint`: `{ tcp }`, or `{ unix }` for an absolute path |
| `--redirect` | `network.redirect: true` |
| `--dns synthetic\|refuse` | `network.dns` (required with `endpoints`) |
| `--unix-socket PATH` (repeatable) | `network.unixSockets` |
| `--allow-loopback-listen` | `network.allowLoopbackListen: true` |
| `--require all\|best-effort` | `require` (default `all`; `--best-effort` is `best-effort`) |

```sh
npx agent-jail --system-ro --rw /tmp/work --list / \
  --network endpoints --endpoint 127.0.0.1:8080 --redirect --dns synthetic -- curl http://example.com/
npx agent-jail --probe --network none   # which mechanism enforces each limit here
```

## License

MIT.
