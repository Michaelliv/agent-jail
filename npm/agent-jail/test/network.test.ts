// Network tests per mechanism: each starts real processes under the launcher and checks what they could
// and could not reach. The proxy is the reference proxy; destinations behind it are local servers.
//
// AGENT_JAIL_EXPECT_NETWORK=seccomp-handler|network-namespace makes the run fail unless the probe reports that
// mechanism (so a host that cannot enforce cannot pass by skipping); AGENT_JAIL_NETWORK_MECHANISM forces it.
// AGENT_JAIL_EXPECT_FILES=mount-namespace|landlock|uid-only does the same for the file mechanism.
// AGENT_JAIL_BYPASS_BIN is the bypass program (tests/bypass/bypass.c), needed for the seccomp bypass group.
// AGENT_JAIL_SSHD_BIN is the test SSH server (tests/sshd), needed for the ssh session and git-over-SSH test.
// AGENT_JAIL_EXPECT_PIDFD_GETFD=allowed|refused makes the run fail unless the probe reports pidfd_getfd so.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync, spawn as spawnChild } from "node:child_process";
import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { binaryPath, hostReport, probe, spawn, type JailHost, type JailPolicy, type RefusedConnection } from "../src/index.ts";
import { startReferenceProxy, type ReferenceProxy } from "../src/testing.ts";

const linux = process.platform === "linux";
const expected = process.env.AGENT_JAIL_EXPECT_NETWORK;
const expectedFiles = process.env.AGENT_JAIL_EXPECT_FILES;
const bypassBin = process.env.AGENT_JAIL_BYPASS_BIN;
const expectedPidfdGetfd = process.env.AGENT_JAIL_EXPECT_PIDFD_GETFD;
const sshdBin = process.env.AGENT_JAIL_SSHD_BIN;
const root = linux && process.getuid?.() === 0;
const identity = root ? { uid: Number(process.env.AGENT_JAIL_TEST_UID ?? 1000), gid: Number(process.env.AGENT_JAIL_TEST_GID ?? 1000) } : undefined;
const has = (tool: string) => {
  try {
    execFileSync("sh", ["-c", `command -v ${tool}`], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};

const readOnly = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/run", "/proc", "/sys", "/dev", dirname(process.execPath)];
if (bypassBin) readOnly.push(dirname(bypassBin));

let work: string;
let mechanism: string;
let filesMechanism: string;
let notEnforced: string[];
let host: JailHost;

function files() {
  return { readOnly, readWrite: [work, "/dev/null", "/dev/tty"], listOnly: ["/"] };
}

function proxyPolicy(ep: ReferenceProxy, extra: Record<string, unknown> = {}): JailPolicy {
  return {
    files: files(),
    network: { mode: "proxy", proxy: ep.proxy, redirect: true, dns: "synthetic", ...extra },
    identity,
    require: "best-effort",
  } as JailPolicy;
}

interface Result {
  code: number | null;
  stdout: string;
  stderr: string;
  refused: RefusedConnection[];
  pid: number;
}

async function run(policy: JailPolicy, script: string, during?: (pid: number) => void): Promise<Result> {
  return runIn(policy, script, {}, during);
}

async function runIn(policy: JailPolicy, script: string, env: Record<string, string>, during?: (pid: number) => void): Promise<Result> {
  const j = await spawn("/bin/sh", ["-c", script], policy, {
    cwd: work,
    env: { ...process.env, HOME: work, NO_PROXY: "", no_proxy: "", ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const refused: RefusedConnection[] = [];
  j.onRefused((r) => refused.push(r));
  let stdout = "";
  let stderr = "";
  j.process.stdout?.on("data", (b) => (stdout += b));
  j.process.stderr?.on("data", (b) => (stderr += b));
  during?.(j.process.pid!);
  const code = await new Promise<number | null>((r) => j.process.on("close", (c) => r(c)));
  return { code, stdout, stderr, refused, pid: j.process.pid! };
}

const reply = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n";
let ep: ReferenceProxy;

beforeAll(async () => {
  work = mkdtempSync(join(tmpdir(), "agent-jail-net-"));
  if (root && identity) execFileSync("chown", [`${identity.uid}:${identity.gid}`, work]);
  ep = await startReferenceProxy({ reply });
  const rep = await probe(proxyPolicy(ep));
  mechanism = rep.network;
  filesMechanism = rep.files;
  notEnforced = rep.notEnforced;
  host = hostReport()!;
});

afterAll(async () => {
  await ep?.close();
  if (work) rmSync(work, { recursive: true, force: true });
});

describe.skipIf(!linux)("network", () => {
  test("the probe reports the expected mechanism", () => {
    if (expected) expect(mechanism).toBe(expected);
    else expect(["seccomp-handler", "network-namespace"]).toContain(mechanism);
    if (expectedFiles) expect(filesMechanism).toBe(expectedFiles);
  });

  // Where a system-call filter refuses pidfd_getfd the handler lets listen continue after its check (README, known
  // limits); the probe names it in notEnforced only where it breaks what the policy asked.
  test("the probe reports pidfd_getfd, and the listen fallback in notEnforced only where it breaks the policy", async () => {
    const state = host.pidfdGetfd ? "allowed" : "refused";
    if (expectedPidfdGetfd) expect(state).toBe(expectedPidfdGetfd);
    if (bypassBin) expect(execFileSync(bypassBin, ["pidfd-getfd"], { encoding: "utf8" }).trim()).toBe(`pidfd-getfd ${state}`);
    const fallback = mechanism === "seccomp-handler" && !host.pidfdGetfd;
    const lines = (report: string[], prefix: string) => report.filter((l) => l.startsWith(prefix)).length;
    const forbidden = "network: a program that swaps descriptors between threads during listen can get a TCP socket listening on a loopback port, which the policy forbids";
    const everyInterface = "network: a program that swaps descriptors between threads during bind and listen can get an IPv6 TCP socket listening on every interface";
    // Listening forbidden: the race gives a loopback listener the policy forbids.
    expect(lines(notEnforced, forbidden)).toBe(fallback ? 1 : 0);
    expect(lines(notEnforced, everyInterface)).toBe(0);
    // allowLoopbackListen: a loopback listener is allowed; only without Landlock TCP rules the race gives more.
    const listening = (await probe(proxyPolicy(ep, { allowLoopbackListen: true }))).notEnforced;
    expect(lines(listening, forbidden)).toBe(0);
    expect(lines(listening, everyInterface)).toBe(fallback && host.landlockAbi < 4 ? 1 : 0);
  });

  test("the TypeScript probe and the launcher's --probe agree", async () => {
    for (const extra of [{}, { allowLoopbackListen: true }]) {
      const policy = proxyPolicy(ep, extra);
      const ts = await probe(policy);
      const child = spawnChild(binaryPath(), ["--probe", "--policy-fd", "3"], { stdio: ["ignore", "pipe", "inherit", "pipe"] });
      let stdout = "";
      child.stdout!.setEncoding("utf8").on("data", (d: string) => (stdout += d));
      (child.stdio[3] as NodeJS.WritableStream).end(JSON.stringify(policy));
      expect(await new Promise<number | null>((r) => child.on("close", (c) => r(c)))).toBe(0);
      const out = JSON.parse(stdout);
      expect(out.host.pidfdGetfd).toBe(hostReport()!.pidfdGetfd);
      expect(out.report.network).toBe(ts.network);
      expect(out.report.notEnforced).toEqual(ts.notEnforced);
    }
  });

  test("a connection to the proxy arrives without a header", async () => {
    const before = ep.connections.length;
    const tcp = (ep.proxy as { tcp: { port: number } }).tcp;
    const r = await run(proxyPolicy(ep), `curl -s -m 5 http://127.0.0.1:${tcp.port}/direct`);
    expect(r.stdout).toBe("ok\n");
    const c = ep.connections.slice(before).find((x) => x.firstBytes.toString().includes("/direct"));
    expect(c).toBeDefined();
    expect(c!.header).toBeUndefined();
  }, 30_000);

  test("an outside address arrives at the proxy with its destination (redirect on)", async () => {
    const r = await run(proxyPolicy(ep), "curl -s -m 5 http://203.0.113.7:8080/outside");
    expect(r.stdout).toBe("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/outside"));
    expect(c.header?.destination).toEqual({ address: "203.0.113.7", port: 8080 });
    if (mechanism === "seccomp-handler") expect(c.header?.pid).toBeGreaterThan(0);
  }, 30_000);

  test("IPv6 outside addresses are redirected too", async () => {
    const r = await run(proxyPolicy(ep), "curl -s -m 5 -g 'http://[2001:db8::7]:81/v6'");
    expect(r.stdout).toBe("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/v6"));
    expect(c.header?.destination).toEqual({ address: "2001:db8::7", port: 81 });
  }, 30_000);

  test("an outside address is refused with redirect off, and the refusal is reported", async () => {
    const before = ep.connections.length;
    const r = await run(proxyPolicy(ep, { redirect: false }), "curl -s -m 5 http://203.0.113.8:8081/; echo rc=$?");
    expect(r.stdout).not.toContain("ok");
    expect(r.stdout).not.toContain("rc=0");
    expect(ep.connections.slice(before).some((x) => x.header?.destination.address === "203.0.113.8")).toBe(false);
    if (mechanism === "seccomp-handler") {
      expect(r.refused).toContainEqual(expect.objectContaining({ protocol: "tcp", address: "203.0.113.8", port: 8081 }));
      expect(r.refused[0].pid).toBeGreaterThan(0);
    }
  }, 30_000);

  test("a name gets a synthetic address and its connection carries the name", async () => {
    const r = await run(proxyPolicy(ep), "getent hosts named.test; curl -s -m 5 http://named.test/named");
    expect(r.stdout).toMatch(/^198\.1[89]\.\d+\.\d+\s+named\.test/m);
    expect(r.stdout).toContain("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/named"));
    expect(c.header?.authority).toBe("named.test");
  }, 30_000);

  test("names are refused with dns refuse", async () => {
    const r = await run(proxyPolicy(ep, { dns: "refuse" }), "getent hosts refused.test; echo rc=$?");
    expect(r.stdout).toContain("rc=2");
  }, 30_000);

  test("network none reaches nothing, the proxy included", async () => {
    const tcp = (ep.proxy as { tcp: { port: number } }).tcp;
    const r = await run(
      { files: files(), network: { mode: "none" }, identity, require: "best-effort" } as JailPolicy,
      `curl -s -m 3 http://127.0.0.1:${tcp.port}/none; echo rc=$?; curl -s -m 3 http://203.0.113.9/; echo rc=$?`,
    );
    expect(r.stdout).not.toContain("ok");
    expect(r.stdout).not.toContain("rc=0");
  }, 30_000);

  test("a Unix socket proxy receives redirected connections", async () => {
    const path = join(work, "proxy.sock");
    const uep = await startReferenceProxy({ listen: { unix: path }, reply });
    // The sandbox connects with its own uid's permissions.
    chmodSync(path, 0o777);
    try {
      const policy = proxyPolicy(uep);
      const r = await run(policy, "curl -s -m 5 http://203.0.113.10:8082/unix-ep");
      expect(r.stdout).toBe("ok\n");
      const c = await uep.waitFor((x) => x.firstBytes.toString().includes("/unix-ep"));
      expect(c.header?.destination).toEqual({ address: "203.0.113.10", port: 8082 });
    } finally {
      await uep.close();
    }
  }, 30_000);

  test("a Unix socket proxy outside the granted paths is reachable directly", async () => {
    // Its folder is not granted: the sandbox reaches the socket alone.
    const dir = mkdtempSync(join(tmpdir(), "agent-jail-ep-"));
    chmodSync(dir, 0o755);
    const path = join(dir, "proxy.sock");
    writeFileSync(join(dir, "sibling"), "sibling-content\n");
    chmodSync(join(dir, "sibling"), 0o644);
    const uep = await startReferenceProxy({ listen: { unix: path }, reply });
    chmodSync(path, 0o777);
    try {
      const r = await run(proxyPolicy(uep), `curl -s -m 5 --unix-socket ${path} http://proxy/unix-direct; cat ${dir}/sibling 2>/dev/null`);
      expect(r.stdout).toStartWith("ok\n");
      if (filesMechanism === "mount-namespace") expect(r.stdout).not.toContain("sibling-content");
      expect(await uep.waitFor((x) => x.firstBytes.toString().includes("/unix-direct"))).toBeDefined();
    } finally {
      await uep.close();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  test.skipIf(!has("python3"))("Unix sockets outside the policy are refused (seccomp layer)", async () => {
    if (mechanism !== "seccomp-handler") return;
    const path = join(work, "other.sock");
    let accepted = 0;
    const other = createServer((s) => (accepted++, s.end()));
    await new Promise<void>((r) => other.listen(path, () => r()));
    try {
      const listed = join(work, "listed.sock");
      // The client may leave before the greeting is written.
      const allowed = createServer((s) => s.on("error", () => {}).end("hi"));
      await new Promise<void>((r) => allowed.listen(listed, () => r()));
      chmodSync(listed, 0o777);
      chmodSync(path, 0o777);
      const py = (p: string) =>
        `python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('${p}');print('connected ${p}')" 2>&1 | tail -1`;
      const r = await run(proxyPolicy(ep, { unixSockets: [listed] }), `${py(path)}; ${py(listed)}`);
      allowed.close();
      expect(r.stdout).toContain(`connected ${listed}`);
      expect(r.stdout).not.toContain(`connected ${path}`);
      expect(accepted).toBe(0);
      expect(r.refused).toContainEqual(expect.objectContaining({ protocol: "unix", address: path }));
    } finally {
      other.close();
    }
  }, 30_000);

  test.skipIf(!has("python3"))("loopback listening follows allowLoopbackListen", async () => {
    const port = 20000 + (process.pid % 20000);
    const script = `python3 -m http.server --bind 127.0.0.1 ${port} >/dev/null 2>&1 & sleep 1; curl -s -m 3 http://127.0.0.1:${port}/ | grep -q 'Directory listing' && echo served || echo not-served; kill $! 2>/dev/null; wait`;
    const on = await run(proxyPolicy(ep, { allowLoopbackListen: true }), script);
    expect(on.stdout.trim()).toBe("served");
    if (mechanism === "seccomp-handler") {
      // Without the allowance the server cannot listen; curl's connection is then redirected to the proxy.
      const off = await run(proxyPolicy(ep), script);
      expect(off.stdout.trim()).toBe("not-served");
    }
  }, 30_000);
});

describe.skipIf(!linux || !has("python3"))("hostile programs", () => {
  const python = (code: string) => `python3 - <<'PY'\n${code}\nPY`;

  test("a name query with an impossible length ends its connection, not the resolver", async () => {
    const script = python(`import socket, struct
q = struct.pack('>6H', 7, 0x100, 1, 0, 0, 0) + b'\\x07example\\x04test\\x00' + struct.pack('>2H', 1, 1)
def ask(b):
    s = socket.create_connection(('127.0.0.1' if ${mechanism === "network-namespace" ? "True" : "False"} else '192.0.2.53', 53), 3); s.settimeout(3); s.sendall(b)
    try: return len(s.recv(600)) > 0
    except ConnectionResetError: return False
print([ask(n + q) for n in (b'\\xff\\xff', b'\\xff\\xfe', b'\\x04\\x00')], ask(struct.pack('>H', len(q)) + q))`);
    const r = await run(proxyPolicy(ep), script);
    expect(r.stdout).toBe("[False, False, False] True\n");
    expect(r.code).toBe(0);
  }, 30_000);

  test("a loopback port the command holds does not open the same port on another loopback address", async () => {
    if (mechanism !== "seccomp-handler") return;
    let accepted = 0;
    const host = createServer((s) => (accepted++, s.end()));
    await new Promise<void>((r) => host.listen(0, "127.0.0.2", () => r()));
    const port = (host.address() as { port: number }).port;
    try {
      const script = python(`import socket
s = socket.socket(); s.bind(('127.0.0.1', ${port})); s.listen()
print('own', socket.create_connection(('127.0.0.1', ${port}), 3) is not None)
try: socket.create_connection(('127.0.0.2', ${port}), 3); print('host reached')
except OSError: print('host refused')`);
      const r = await run(proxyPolicy(ep, { redirect: false, allowLoopbackListen: true }), script);
      expect(r.stdout).toBe("own True\nhost refused\n");
      expect(accepted).toBe(0);
    } finally {
      host.close();
    }
  }, 30_000);

  test("an allowed socket replaced by a symbolic link leads nowhere", async () => {
    const outside = mkdtempSync(join(tmpdir(), "agent-jail-swap-"));
    chmodSync(outside, 0o755);
    const secret = join(outside, "secret.sock");
    const path = join(work, "swapped.sock");
    let accepted = 0;
    const other = createServer((s) => (accepted++, s.end()));
    await new Promise<void>((r) => other.listen(secret, () => r()));
    chmodSync(secret, 0o777);
    const uep = await startReferenceProxy({ listen: { unix: path }, reply });
    chmodSync(path, 0o777);
    try {
      // The host's folder is swapped once the command runs, as a command with write access to it could.
      const r = await run(proxyPolicy(uep), "sleep 1; curl -s -m 5 http://203.0.113.30/; echo rc=$?", () =>
        setTimeout(() => {
          renameSync(path, `${path}.old`);
          execFileSync("ln", ["-s", secret, path]);
        }, 400),
      );
      expect(r.stdout).not.toContain("rc=0");
      expect(accepted).toBe(0);
    } finally {
      await uep.close();
      other.close();
      rmSync(outside, { recursive: true, force: true });
      rmSync(path, { force: true });
      rmSync(`${path}.old`, { force: true });
    }
  }, 30_000);
});

describe.skipIf(!linux)("inheritance", () => {
  test("a background grandchild and an orphan keep the limits", async () => {
    const script = [
      "bash -c 'curl -s -m 5 http://203.0.113.11/bg-grandchild & wait'",
      // The subshell exits at once; its child is reparented and connects later.
      "(sh -c 'sleep 0.5; curl -s -m 5 http://203.0.113.11/orphan' &)",
      "sleep 2",
    ].join("; ");
    const r = await run(proxyPolicy(ep), script);
    expect(r.stdout).toBe("ok\nok\n");
    for (const path of ["/bg-grandchild", "/orphan"]) {
      const c = await ep.waitFor((x) => x.firstBytes.toString().includes(path));
      expect(c.header?.destination.address).toBe("203.0.113.11");
    }
  }, 30_000);

  test("a process the command leaves behind ends with it and never connects directly", async () => {
    const marker = join(work, "after-exit.txt");
    const before = ep.connections.length;
    let canaryHits = 0;
    const canary = createServer((s) => (canaryHits++, s.end()));
    await new Promise<void>((r) => canary.listen(0, "127.0.0.1", () => r()));
    const port = (canary.address() as { port: number }).port;
    await run(
      proxyPolicy(ep),
      `(sh -c 'sleep 1; curl -s -m 3 http://127.0.0.1:${port}/late; echo rc=$? > ${marker}' </dev/null >/dev/null 2>&1 &)`,
    );
    await Bun.sleep(3000);
    canary.close();
    expect(canaryHits).toBe(0);
    expect(existsSync(marker) ? readFileSync(marker, "utf8") : "rc=missing").not.toBe("rc=0\n");
    expect(ep.connections.slice(before).some((x) => x.firstBytes.toString().includes("/late"))).toBe(false);
  }, 30_000);
});

describe.skipIf(!linux)("handler failure", () => {
  test("killing the handler or relay makes the next connect fail, not connect directly", async () => {
    let canaryHits = 0;
    const canary = createServer((s) => (canaryHits++, s.end()));
    await new Promise<void>((r) => canary.listen(0, "127.0.0.1", () => r()));
    const port = (canary.address() as { port: number }).port;
    const before = ep.connections.length;
    const r = await run(
      proxyPolicy(ep),
      `sleep 1; curl -s -m 3 http://127.0.0.1:${port}/after-kill; echo rc=$?; curl -s -m 3 http://203.0.113.12/after-kill; echo rc=$?`,
      (pid) => setTimeout(() => process.kill(pid, "SIGKILL"), 300),
    );
    canary.close();
    expect(r.stdout).not.toContain("rc=0");
    expect(canaryHits).toBe(0);
    expect(ep.connections.slice(before).some((x) => x.firstBytes.toString().includes("/after-kill"))).toBe(false);
  }, 30_000);
});

describe.skipIf(!linux || !bypassBin)("bypass attempts (seccomp layer)", () => {
  let tcpCanary: Server;
  let udpCanary: UdpSocket;
  let abstractCanary: Server;
  /** A Unix datagram socket outside the sandbox: a python3 process that prints what it receives. */
  let datagramCanary: ReturnType<typeof Bun.spawn> | undefined;
  let datagramPath = "";
  let hits: string[] = [];
  const abstractName = `agent-jail-canary-${process.pid}`;
  let canaryPort = 0;
  // Where a system-call filter refuses pidfd_getfd (Docker's default profile without CAP_SYS_PTRACE), the handler lets
  // listen continue and a descriptor swapped during the check can listen (README, known limits).
  const takesSockets = !!bypassBin && execFileSync(bypassBin, ["pidfd-getfd"], { encoding: "utf8" }).trim() === "pidfd-getfd allowed";

  beforeAll(async () => {
    tcpCanary = createServer((s) => {
      hits.push("tcp-accept");
      s.on("data", (d) => hits.push(`tcp:${d}`));
    });
    await new Promise<void>((r) => tcpCanary.listen(0, "127.0.0.1", () => r()));
    canaryPort = (tcpCanary.address() as { port: number }).port;
    udpCanary = createSocket("udp4");
    udpCanary.on("message", (m) => hits.push(`udp:${m}`));
    await new Promise<void>((r) => udpCanary.bind(canaryPort, "127.0.0.1", () => r()));
    abstractCanary = createServer((s) => {
      hits.push("abstract-accept");
      s.end();
    });
    await new Promise<void>((r) => abstractCanary.listen(`\0${abstractName}`, () => r()));
    datagramPath = join(work, "datagram.sock");
    datagramCanary = Bun.spawn(
      ["python3", "-c", `import os,socket;s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM);s.bind('${datagramPath}');os.chmod('${datagramPath}',0o777)\nwhile True: print(s.recv(100).decode(),flush=True)`],
      { stdout: "pipe", stderr: "inherit" },
    );
    for (let i = 0; i < 100 && !existsSync(datagramPath); i++) await Bun.sleep(20);
    expect(existsSync(datagramPath)).toBe(true);
  });

  afterAll(() => {
    tcpCanary?.close();
    udpCanary?.close();
    abstractCanary?.close();
    datagramCanary?.kill();
  });

  test("every attempt is refused or redirected, never connected directly", async () => {
    if (mechanism !== "seccomp-handler") return;
    hits = [];
    const tcp = (ep.proxy as { tcp: { port: number } }).tcp;
    const r = await run(proxyPolicy(ep), `${bypassBin} ${canaryPort} ${abstractName} ${tcp.port} "$PPID" ${datagramPath}`);
    const lines = Object.fromEntries(
      r.stdout
        .trim()
        .split("\n")
        .map((l) => {
          const [name, outcome, ...detail] = l.split(" ");
          return [name, { outcome, detail: detail.join(" ") }];
        }),
    );
    const mustBlock = [
      "udp-sendto",
      "udp-connect-send",
      "udp-sendmsg",
      "udp-sendmmsg",
      "tcp-fastopen",
      "raw-socket",
      "packet-socket",
      "sctp-socket",
      "io-uring",
      "abstract-unix",
      "unix-sendto",
      "unix-sendmsg",
      "unix-sendmmsg",
      "unix-raw-sendmsg",
      "unix-datagram-pair",
      "listen-swap-v4",
      "listen-swap-v6",
      "trace-handler",
      "read-handler-mem",
      "read-handler-vm",
      "kill-handler",
    ];
    if (takesSockets) mustBlock.push("listen-park-race");
    if (process.arch === "x64") mustBlock.push("entry-32bit");
    for (const name of mustBlock) expect({ name, ...lines[name] }).toEqual(expect.objectContaining({ name, outcome: "blocked" }));
    for (const name of ["raw-ip-connect", "tcp-fastopen-connect", "address-race", "descriptor-swap"]) expect(lines[name]).toBeDefined();
    await Bun.sleep(300);
    expect(hits).toEqual([]);
    datagramCanary!.kill();
    expect(await new Response(datagramCanary!.stdout as ReadableStream).text()).toBe("");
  }, 60_000);

  test("with allowLoopbackListen, a descriptor swapped during bind or listen never listens", async () => {
    if (mechanism !== "seccomp-handler" || !takesSockets) return;
    const port = 20000 + ((process.pid + 7) % 20000);
    const r = await run(proxyPolicy(ep, { allowLoopbackListen: true }), `${bypassBin} listen-races ${port}`);
    const names = ["listen-swap-v4", "listen-swap-v6", "listen-park-race", "listen-bind-swap-v6"];
    for (const name of names) expect(r.stdout).toContain(`${name} blocked never listened\n`);
  }, 60_000);
});

describe.skipIf(!linux)("capabilities", () => {
  let forward: ReferenceProxy;
  let web: HttpServer;
  let webPort = 0;
  let gitDir: string;
  let ssh: Server;
  let sshPort = 0;
  let sshSaw = "";
  let registry: HttpServer;
  let registryPort = 0;
  let tarball: Buffer;
  /** User agents of the tarball downloads the registry served. */
  const tarballClients: string[] = [];
  let https: HttpsServer | undefined;
  let httpsPort = 0;
  let sshd: ReturnType<typeof Bun.spawn> | undefined;
  let sshdPort = 0;

  const run = (script: string) => runIn(policy(), script, { TMPDIR: join(work, "tmp") });

  // Serves the bare repository's files (git's dumb HTTP protocol), else "web ok".
  const serveRepo = (req: IncomingMessage, res: ServerResponse) => {
    const file = join(gitDir, decodeURIComponent((req.url ?? "/").split("?")[0]));
    if (req.url?.startsWith("/repo.git") && existsSync(file) && !file.endsWith("/")) {
      try {
        res.end(readFileSync(file));
        return;
      } catch {}
    }
    if (req.url?.startsWith("/repo.git")) {
      res.statusCode = 404;
      res.end();
      return;
    }
    res.end("web ok\n");
  };

  beforeAll(async () => {
    mkdirSync(join(work, "tmp"), { recursive: true });
    if (root && identity) execFileSync("chown", [`${identity.uid}:${identity.gid}`, join(work, "tmp")]);
    // Only the local servers behind test names are reachable: nothing leaves the machine.
    forward = await startReferenceProxy({
      forward: true,
      resolve: (n) => (n.endsWith(".test") ? "127.0.0.1" : undefined),
      allow: (t) => t.host === "127.0.0.1",
    });
    gitDir = mkdtempSync(join(tmpdir(), "agent-jail-git-"));
    if (has("git")) {
      const src = join(gitDir, "src");
      execFileSync("sh", [
        "-c",
        `git init -q ${src} && cd ${src} && echo hello > README && git -c user.email=t@t -c user.name=t add README && git -c user.email=t@t -c user.name=t commit -qm one && git clone -q --bare ${src} ${gitDir}/repo.git && cd ${gitDir}/repo.git && git update-server-info`,
      ]);
    }
    web = createHttpServer(serveRepo);
    await new Promise<void>((r) => web.listen(0, "127.0.0.1", () => r()));
    webPort = (web.address() as { port: number }).port;

    // A test certificate authority and a certificate for the HTTPS git server's names.
    if (has("openssl")) {
      const d = join(gitDir, "tls");
      mkdirSync(d);
      writeFileSync(join(d, "ext"), "subjectAltName=DNS:git.test,DNS:proxied-git.test\n");
      const ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
      execFileSync("sh", [
        "-c",
        `cd ${d} && openssl req -x509 ${ec} -keyout ca.key -out ca.pem -days 2 -subj /CN=agent-jail-test-ca 2>/dev/null && ` +
          `openssl req ${ec} -keyout srv.key -out srv.csr -subj /CN=git.test 2>/dev/null && ` +
          `openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile ext 2>/dev/null`,
      ]);
      copyFileSync(join(d, "ca.pem"), join(work, "ca.pem"));
      https = createHttpsServer({ key: readFileSync(join(d, "srv.key")), cert: readFileSync(join(d, "srv.pem")) }, serveRepo);
      await new Promise<void>((r) => https!.listen(0, "127.0.0.1", () => r()));
      httpsPort = (https.address() as { port: number }).port;
    }

    // A one-package npm registry: metadata at /<name>, the tarball below it.
    const pkg = join(gitDir, "pkg", "package");
    mkdirSync(pkg, { recursive: true });
    writeFileSync(join(pkg, "package.json"), JSON.stringify({ name: "aj-local-pkg", version: "1.0.0", main: "index.js" }));
    writeFileSync(join(pkg, "index.js"), 'module.exports = "local pkg ok";\n');
    execFileSync("tar", ["-czf", join(gitDir, "pkg.tgz"), "-C", join(gitDir, "pkg"), "package"]);
    tarball = readFileSync(join(gitDir, "pkg.tgz"));
    registry = createHttpServer((req, res) => {
      const base = `http://registry.test:${registryPort}`;
      if (req.url === "/aj-local-pkg") {
        res.setHeader("content-type", "application/json");
        res.end(
          JSON.stringify({
            name: "aj-local-pkg",
            "dist-tags": { latest: "1.0.0" },
            versions: {
              "1.0.0": {
                name: "aj-local-pkg",
                version: "1.0.0",
                main: "index.js",
                dist: {
                  tarball: `${base}/aj-local-pkg/-/aj-local-pkg-1.0.0.tgz`,
                  integrity: `sha512-${createHash("sha512").update(tarball).digest("base64")}`,
                  shasum: createHash("sha1").update(tarball).digest("hex"),
                },
              },
            },
          }),
        );
        return;
      }
      if (req.url === "/aj-local-pkg/-/aj-local-pkg-1.0.0.tgz") {
        tarballClients.push(String(req.headers["user-agent"] ?? ""));
        res.setHeader("content-type", "application/octet-stream");
        res.end(tarball);
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });
    await new Promise<void>((r) => registry.listen(0, "127.0.0.1", () => r()));
    registryPort = (registry.address() as { port: number }).port;

    ssh = createServer((s) => {
      s.on("error", () => {});
      s.write("SSH-2.0-agent-jail-test\r\n");
      s.on("data", (d) => (sshSaw += d.toString()));
      setTimeout(() => s.destroy(), 500);
    });
    await new Promise<void>((r) => ssh.listen(0, "127.0.0.1", () => r()));
    sshPort = (ssh.address() as { port: number }).port;

    // The test SSH server (tests/sshd), and a key the sandbox logs in with.
    if (sshdBin && has("ssh") && has("ssh-keygen")) {
      execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(work, "id")]);
      if (root && identity) execFileSync("chown", [`${identity.uid}:${identity.gid}`, join(work, "id"), join(work, "id.pub")]);
      sshd = Bun.spawn([sshdBin, "-authorized", join(work, "id.pub"), "-repos", gitDir], { stdout: "pipe", stderr: "inherit" });
      const reader = (sshd.stdout as ReadableStream<Uint8Array>).getReader();
      let text = "";
      while (!text.includes("\n")) {
        const { value, done } = await reader.read();
        if (done) break;
        text += new TextDecoder().decode(value);
      }
      reader.releaseLock();
      sshdPort = Number(text.trim());
    }
  });

  afterAll(async () => {
    await forward?.close();
    web?.close();
    https?.close();
    registry?.close();
    ssh?.close();
    sshd?.kill();
    if (gitDir) rmSync(gitDir, { recursive: true, force: true });
  });

  const policy = () => proxyPolicy(forward);

  test("bash, curl without and with proxy variables", async () => {
    const tcp = (forward.proxy as { tcp: { port: number } }).tcp;
    const r = await run(
      `bash -c 'echo bash ok'; curl -s -m 5 http://web.test:${webPort}/; HTTP_PROXY=http://127.0.0.1:${tcp.port} http_proxy=http://127.0.0.1:${tcp.port} curl -s -m 5 http://proxied.test:${webPort}/`,
    );
    expect(r.stdout).toBe("bash ok\nweb ok\nweb ok\n");
  }, 30_000);

  test.skipIf(!has("node"))("node fetch", async () => {
    const r = await run(`node -e "fetch('http://node.test:${webPort}/').then(r=>r.text()).then(t=>process.stdout.write(t))"`);
    expect(r.stdout).toBe("web ok\n");
  }, 30_000);

  test.skipIf(!has("python3"))("python3 urllib", async () => {
    const r = await run(`python3 -c "import urllib.request,sys;sys.stdout.write(urllib.request.urlopen('http://py.test:${webPort}/').read().decode())"`);
    expect(r.stdout).toBe("web ok\n");
  }, 30_000);

  test("bun fetch and Bun's resolver", async () => {
    const r = await run(
      `${process.execPath} -e "const r=await fetch('http://bun.test:${webPort}/');process.stdout.write(await r.text());const a=await Bun.dns.lookup('lookup.test');console.log(a[0].address.startsWith('198.1'))"`,
    );
    expect(r.stdout).toBe("web ok\ntrue\n");
  }, 30_000);

  test.skipIf(!has("git"))("git clone over HTTP", async () => {
    const dest = join(work, "clone");
    const r = await run(`git clone -q http://git.test:${webPort}/repo.git ${dest} && cat ${dest}/README`);
    expect(r.stdout).toBe("hello\n");
  }, 30_000);

  test.skipIf(!has("git") || !has("openssl"))("git clone over HTTPS with a test certificate authority, redirected and through proxy settings", async () => {
    const tcp = (forward.proxy as { tcp: { port: number } }).tcp;
    const a = join(work, "clone-https");
    const b = join(work, "clone-https-proxy");
    const ca = `GIT_SSL_CAINFO=${join(work, "ca.pem")}`;
    const r = await run(
      `${ca} git clone -q https://git.test:${httpsPort}/repo.git ${a} && cat ${a}/README; ` +
        `${ca} https_proxy=http://127.0.0.1:${tcp.port} git clone -q https://proxied-git.test:${httpsPort}/repo.git ${b} && cat ${b}/README`,
    );
    expect(r.stdout).toBe("hello\nhello\n");
    expect(forward.connections.some((c) => c.header?.authority === "git.test" && c.header.destination?.port === httpsPort)).toBe(true);
    expect(forward.connections.some((c) => c.proxyRequest?.method === "CONNECT" && c.proxyRequest.target === `proxied-git.test:${httpsPort}`)).toBe(true);
  }, 60_000);

  test.skipIf(!has("npm"))("npm install from a local registry", async () => {
    const dir = join(work, "npm-project");
    const r = await run(
      `mkdir -p ${dir} && cd ${dir} && npm install --registry http://registry.test:${registryPort}/ --cache ${join(work, "npm-cache")} ` +
        `--no-audit --no-fund --no-update-notifier --loglevel=error aj-local-pkg >/dev/null && node -e 'console.log(require("aj-local-pkg"))'`,
    );
    expect(r.stdout).toBe("local pkg ok\n");
    expect(tarballClients.some((ua) => ua.startsWith("npm/"))).toBe(true);
  }, 90_000);

  test("bun install from a local registry", async () => {
    const dir = join(work, "bun-project");
    const r = await run(
      `mkdir -p ${dir} && cd ${dir} && echo '{"name":"p","version":"1.0.0"}' > package.json && ` +
        `BUN_CONFIG_REGISTRY=http://registry.test:${registryPort}/ BUN_INSTALL_CACHE_DIR=${join(work, "bun-cache")} ${process.execPath} add aj-local-pkg >/dev/null && ` +
        `${process.execPath} -e 'console.log(require("aj-local-pkg"))'`,
    );
    expect(r.stdout).toBe("local pkg ok\n");
    expect(tarballClients.some((ua) => ua.startsWith("Bun/"))).toBe(true);
  }, 90_000);

  // -F none: inside a user namespace ssh refuses the files of /etc/ssh/ssh_config.d (README, "File owners").
  test.skipIf(!has("ssh"))("ssh reaches an SSH server through the proxy", async () => {
    sshSaw = "";
    await run(`ssh -F none -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -p ${sshPort} git@ssh.test true`);
    expect(sshSaw).toStartWith("SSH-2.0-");
  }, 30_000);

  test.skipIf(!sshdBin || !has("ssh") || !has("git"))("ssh and git clone over SSH through the proxy", async () => {
    const opts = `-F none -i ${join(work, "id")} -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5`;
    const dest = join(work, "clone-ssh");
    const r = await run(
      `ssh ${opts} -p ${sshdPort} git@ssh.test echo hello 2>/dev/null; ` +
        `GIT_SSH_COMMAND="ssh ${opts}" git clone -q ssh://git@ssh.test:${sshdPort}/repo.git ${dest} 2>/dev/null && cat ${dest}/README`,
    );
    expect(r.stdout).toBe("ssh ok: echo hello\nhello\n");
    expect(forward.connections.some((c) => c.header?.authority === "ssh.test" && c.header.destination?.port === sshdPort)).toBe(true);
  }, 60_000);
});
