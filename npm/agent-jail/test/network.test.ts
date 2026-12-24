// Network tests per mechanism (PLAN 11.1): each starts real processes under the launcher and checks what they could
// and could not reach. The endpoint is the reference endpoint; destinations behind it are local servers.
//
// AGENT_JAIL_EXPECT_NETWORK=seccomp-handler|network-namespace makes the run fail unless the probe reports that
// mechanism (so a host that cannot enforce cannot pass by skipping); AGENT_JAIL_NETWORK_MECHANISM forces it.
// AGENT_JAIL_EXPECT_FILES=landlock|uid-only does the same for the file mechanism.
// AGENT_JAIL_BYPASS_BIN is the bypass program (tests/bypass/bypass.c), needed for the seccomp bypass group.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { probe, spawn, type JailPolicy, type RefusedConnection } from "../src/index.ts";
import { startReferenceEndpoint, type ReferenceEndpoint } from "../src/testing.ts";

const linux = process.platform === "linux";
const expected = process.env.AGENT_JAIL_EXPECT_NETWORK;
const expectedFiles = process.env.AGENT_JAIL_EXPECT_FILES;
const bypassBin = process.env.AGENT_JAIL_BYPASS_BIN;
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

function files() {
  return { readOnly, readWrite: [work, "/dev/null", "/dev/tty"], listOnly: ["/"] };
}

function endpointsPolicy(ep: ReferenceEndpoint, extra: Record<string, unknown> = {}): JailPolicy {
  return {
    files: files(),
    network: { mode: "endpoints", endpoint: ep.endpoint, redirect: true, dns: "synthetic", ...extra },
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
  const j = await spawn("/bin/sh", ["-c", script], policy, {
    cwd: work,
    env: { ...process.env, HOME: work, NO_PROXY: "", no_proxy: "" },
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
let ep: ReferenceEndpoint;

beforeAll(async () => {
  work = mkdtempSync(join(tmpdir(), "agent-jail-net-"));
  if (root && identity) execFileSync("chown", [`${identity.uid}:${identity.gid}`, work]);
  ep = await startReferenceEndpoint({ reply });
  const rep = await probe(endpointsPolicy(ep));
  mechanism = rep.network;
  filesMechanism = rep.files;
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

  test("a connection to the endpoint arrives without a header", async () => {
    const before = ep.connections.length;
    const tcp = (ep.endpoint as { tcp: { port: number } }).tcp;
    const r = await run(endpointsPolicy(ep), `curl -s -m 5 http://127.0.0.1:${tcp.port}/direct`);
    expect(r.stdout).toBe("ok\n");
    const c = ep.connections.slice(before).find((x) => x.firstBytes.toString().includes("/direct"));
    expect(c).toBeDefined();
    expect(c!.header).toBeUndefined();
  }, 30_000);

  test("an outside address arrives at the endpoint with its destination (redirect on)", async () => {
    const r = await run(endpointsPolicy(ep), "curl -s -m 5 http://203.0.113.7:8080/outside");
    expect(r.stdout).toBe("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/outside"));
    expect(c.header?.destination).toEqual({ address: "203.0.113.7", port: 8080 });
    if (mechanism === "seccomp-handler") expect(c.header?.pid).toBeGreaterThan(0);
  }, 30_000);

  test("IPv6 outside addresses are redirected too", async () => {
    const r = await run(endpointsPolicy(ep), "curl -s -m 5 -g 'http://[2001:db8::7]:81/v6'");
    expect(r.stdout).toBe("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/v6"));
    expect(c.header?.destination).toEqual({ address: "2001:db8::7", port: 81 });
  }, 30_000);

  test("an outside address is refused with redirect off, and the refusal is reported", async () => {
    const before = ep.connections.length;
    const r = await run(endpointsPolicy(ep, { redirect: false }), "curl -s -m 5 http://203.0.113.8:8081/; echo rc=$?");
    expect(r.stdout).not.toContain("ok");
    expect(r.stdout).not.toContain("rc=0");
    expect(ep.connections.slice(before).some((x) => x.header?.destination.address === "203.0.113.8")).toBe(false);
    if (mechanism === "seccomp-handler") {
      expect(r.refused).toContainEqual(expect.objectContaining({ protocol: "tcp", address: "203.0.113.8", port: 8081 }));
      expect(r.refused[0].pid).toBeGreaterThan(0);
    }
  }, 30_000);

  test("a name gets a synthetic address and its connection carries the name", async () => {
    const r = await run(endpointsPolicy(ep), "getent hosts named.test; curl -s -m 5 http://named.test/named");
    expect(r.stdout).toMatch(/^198\.1[89]\.\d+\.\d+\s+named\.test/m);
    expect(r.stdout).toContain("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/named"));
    expect(c.header?.authority).toBe("named.test");
  }, 30_000);

  test("names are refused with dns refuse", async () => {
    const r = await run(endpointsPolicy(ep, { dns: "refuse" }), "getent hosts refused.test; echo rc=$?");
    expect(r.stdout).toContain("rc=2");
  }, 30_000);

  test("network none reaches nothing, the endpoint included", async () => {
    const tcp = (ep.endpoint as { tcp: { port: number } }).tcp;
    const r = await run(
      { files: files(), network: { mode: "none" }, identity, require: "best-effort" } as JailPolicy,
      `curl -s -m 3 http://127.0.0.1:${tcp.port}/none; echo rc=$?; curl -s -m 3 http://203.0.113.9/; echo rc=$?`,
    );
    expect(r.stdout).not.toContain("ok");
    expect(r.stdout).not.toContain("rc=0");
  }, 30_000);

  test("a Unix socket endpoint receives redirected connections", async () => {
    const path = join(work, "endpoint.sock");
    const uep = await startReferenceEndpoint({ listen: { unix: path }, reply });
    // The sandbox connects with its own uid's permissions.
    chmodSync(path, 0o777);
    try {
      const policy = endpointsPolicy(uep);
      const r = await run(policy, "curl -s -m 5 http://203.0.113.10:8082/unix-ep");
      expect(r.stdout).toBe("ok\n");
      const c = await uep.waitFor((x) => x.firstBytes.toString().includes("/unix-ep"));
      expect(c.header?.destination).toEqual({ address: "203.0.113.10", port: 8082 });
    } finally {
      await uep.close();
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
      const allowed = createServer((s) => s.end("hi"));
      await new Promise<void>((r) => allowed.listen(listed, () => r()));
      chmodSync(listed, 0o777);
      chmodSync(path, 0o777);
      const py = (p: string) =>
        `python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('${p}');print('connected ${p}')" 2>&1 | tail -1`;
      const r = await run(endpointsPolicy(ep, { unixSockets: [listed] }), `${py(path)}; ${py(listed)}`);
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
    const on = await run(endpointsPolicy(ep, { allowLoopbackListen: true }), script);
    expect(on.stdout.trim()).toBe("served");
    if (mechanism === "seccomp-handler") {
      // Without the allowance the server cannot listen; curl's connection is then redirected to the endpoint.
      const off = await run(endpointsPolicy(ep), script);
      expect(off.stdout.trim()).toBe("not-served");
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
    const r = await run(endpointsPolicy(ep), script);
    expect(r.stdout).toBe("ok\nok\n");
    for (const path of ["/bg-grandchild", "/orphan"]) {
      const c = await ep.waitFor((x) => x.firstBytes.toString().includes(path));
      expect(c.header?.destination.address).toBe("203.0.113.11");
    }
  }, 30_000);

  test("a process left after the launcher exits cannot connect directly", async () => {
    const marker = join(work, "after-exit.txt");
    const before = ep.connections.length;
    let canaryHits = 0;
    const canary = createServer((s) => (canaryHits++, s.end()));
    await new Promise<void>((r) => canary.listen(0, "127.0.0.1", () => r()));
    const port = (canary.address() as { port: number }).port;
    await run(
      endpointsPolicy(ep),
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
      endpointsPolicy(ep),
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
  let hits: string[] = [];
  const abstractName = `agent-jail-canary-${process.pid}`;
  let canaryPort = 0;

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
  });

  afterAll(() => {
    tcpCanary?.close();
    udpCanary?.close();
    abstractCanary?.close();
  });

  test("every attempt is refused or redirected, never connected directly", async () => {
    if (mechanism !== "seccomp-handler") return;
    hits = [];
    const tcp = (ep.endpoint as { tcp: { port: number } }).tcp;
    const r = await run(endpointsPolicy(ep), `${bypassBin} ${canaryPort} ${abstractName} ${tcp.port} "$PPID"`);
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
      "trace-handler",
      "read-handler-mem",
      "read-handler-vm",
      "kill-handler",
    ];
    if (process.arch === "x64") mustBlock.push("entry-32bit");
    for (const name of mustBlock) expect({ name, ...lines[name] }).toEqual(expect.objectContaining({ name, outcome: "blocked" }));
    for (const name of ["raw-ip-connect", "tcp-fastopen-connect", "address-race", "descriptor-swap"]) expect(lines[name]).toBeDefined();
    await Bun.sleep(300);
    expect(hits).toEqual([]);
  }, 60_000);
});

describe.skipIf(!linux)("capabilities", () => {
  let forward: ReferenceEndpoint;
  let web: HttpServer;
  let webPort = 0;
  let gitDir: string;
  let ssh: Server;
  let sshPort = 0;
  let sshSaw = "";

  beforeAll(async () => {
    forward = await startReferenceEndpoint({ forward: true, resolve: (n) => (n.endsWith(".test") ? "127.0.0.1" : undefined) });
    gitDir = mkdtempSync(join(tmpdir(), "agent-jail-git-"));
    if (has("git")) {
      const src = join(gitDir, "src");
      execFileSync("sh", [
        "-c",
        `git init -q ${src} && cd ${src} && echo hello > README && git -c user.email=t@t -c user.name=t add README && git -c user.email=t@t -c user.name=t commit -qm one && git clone -q --bare ${src} ${gitDir}/repo.git && cd ${gitDir}/repo.git && git update-server-info`,
      ]);
    }
    web = createHttpServer((req, res) => {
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
    });
    await new Promise<void>((r) => web.listen(0, "127.0.0.1", () => r()));
    webPort = (web.address() as { port: number }).port;
    ssh = createServer((s) => {
      s.write("SSH-2.0-agent-jail-test\r\n");
      s.on("data", (d) => (sshSaw += d.toString()));
      setTimeout(() => s.destroy(), 500);
    });
    await new Promise<void>((r) => ssh.listen(0, "127.0.0.1", () => r()));
    sshPort = (ssh.address() as { port: number }).port;
  });

  afterAll(async () => {
    await forward?.close();
    web?.close();
    ssh?.close();
    if (gitDir) rmSync(gitDir, { recursive: true, force: true });
  });

  const policy = () => endpointsPolicy(forward);

  test("bash, curl without and with proxy variables", async () => {
    const tcp = (forward.endpoint as { tcp: { port: number } }).tcp;
    const r = await run(
      policy(),
      `bash -c 'echo bash ok'; curl -s -m 5 http://web.test:${webPort}/; HTTP_PROXY=http://127.0.0.1:${tcp.port} http_proxy=http://127.0.0.1:${tcp.port} curl -s -m 5 http://proxied.test:${webPort}/`,
    );
    expect(r.stdout).toBe("bash ok\nweb ok\nweb ok\n");
  }, 30_000);

  test.skipIf(!has("node"))("node fetch", async () => {
    const r = await run(policy(), `node -e "fetch('http://node.test:${webPort}/').then(r=>r.text()).then(t=>process.stdout.write(t))"`);
    expect(r.stdout).toBe("web ok\n");
  }, 30_000);

  test.skipIf(!has("python3"))("python3 urllib", async () => {
    const r = await run(policy(), `python3 -c "import urllib.request,sys;sys.stdout.write(urllib.request.urlopen('http://py.test:${webPort}/').read().decode())"`);
    expect(r.stdout).toBe("web ok\n");
  }, 30_000);

  test("bun fetch and Bun's resolver", async () => {
    const r = await run(
      policy(),
      `${process.execPath} -e "const r=await fetch('http://bun.test:${webPort}/');process.stdout.write(await r.text());const a=await Bun.dns.lookup('lookup.test');console.log(a[0].address.startsWith('198.1'))"`,
    );
    expect(r.stdout).toBe("web ok\ntrue\n");
  }, 30_000);

  test.skipIf(!has("git"))("git clone over HTTP", async () => {
    const dest = join(work, "clone");
    const r = await run(policy(), `git clone -q http://git.test:${webPort}/repo.git ${dest} && cat ${dest}/README`);
    expect(r.stdout).toBe("hello\n");
  }, 30_000);

  test.skipIf(!has("ssh"))("ssh reaches an SSH server through the endpoint", async () => {
    sshSaw = "";
    await run(policy(), `ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -p ${sshPort} git@ssh.test true`);
    expect(sshSaw).toStartWith("SSH-2.0-");
  }, 30_000);
});
