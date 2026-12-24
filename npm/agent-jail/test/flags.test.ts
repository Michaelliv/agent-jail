// The network and require flags of the flag form: each runs the launcher directly with the flags and checks what the
// processes could reach, as network.test.ts does for the same fields in a policy. The endpoint is the reference
// endpoint.
//
// AGENT_JAIL_EXPECT_NETWORK and AGENT_JAIL_EXPECT_FILES make the run fail unless the probe of the flags reports those
// mechanisms; AGENT_JAIL_NETWORK_MECHANISM forces the network mechanism.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync, spawn as spawnChild, spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { binaryPath, type RefusedConnection } from "../src/index.ts";
import { startReferenceEndpoint, type ReferenceEndpoint } from "../src/testing.ts";

const linux = process.platform === "linux";
const expected = process.env.AGENT_JAIL_EXPECT_NETWORK;
const expectedFiles = process.env.AGENT_JAIL_EXPECT_FILES;
const root = linux && process.getuid?.() === 0;
const uid = Number(process.env.AGENT_JAIL_TEST_UID ?? 1000);
const gid = Number(process.env.AGENT_JAIL_TEST_GID ?? 1000);
const has = (tool: string) => spawnSync("sh", ["-c", `command -v ${tool}`], { stdio: "ignore" }).status === 0;

const readOnly = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/run", "/proc", "/sys", "/dev", dirname(process.execPath)];
const reply = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n";

let bin: string;
let work: string;
let ep: ReferenceEndpoint;
let port: number;
let mechanism: string;

/** The path and identity flags every run passes. */
function baseFlags(): string[] {
  const out = readOnly.flatMap((p) => ["--ro", p]);
  out.push("--rw", work, "--rw", "/dev/null", "--list", "/");
  if (root) out.push("--uid", String(uid), "--gid", String(gid));
  return out;
}

/** The endpoint flags with redirect and synthetic names, the defaults of these tests. */
function endpointFlags(endpoint = `127.0.0.1:${port}`): string[] {
  return ["--network", "endpoints", "--endpoint", endpoint, "--redirect", "--dns", "synthetic", "--require", "best-effort"];
}

interface Result {
  code: number | null;
  stdout: string;
  stderr: string;
  refused: RefusedConnection[];
}

/** Runs `sh -c script` under the base flags plus `flags`, with refused connections on descriptor 3. */
function run(flags: string[], script: string): Promise<Result> {
  const child = spawnChild(bin, [...baseFlags(), ...flags, "--refused-fd", "3", "--", "/bin/sh", "-c", script], {
    cwd: work,
    env: { ...process.env, HOME: work, NO_PROXY: "", no_proxy: "" },
    stdio: ["ignore", "pipe", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let refusedText = "";
  child.stdout!.on("data", (b) => (stdout += b));
  child.stderr!.on("data", (b) => (stderr += b));
  (child.stdio[3] as NodeJS.ReadableStream).on("data", (b) => (refusedText += b));
  return new Promise((resolve) =>
    child.on("close", (code) => {
      const refused = refusedText
        .split("\n")
        .filter((l) => l.trim())
        .map((l) => JSON.parse(l) as RefusedConnection);
      resolve({ code, stdout, stderr, refused });
    }),
  );
}

/** Runs the launcher with `args` alone and returns its exit status and output. */
function launcher(args: string[]) {
  const r = spawnSync(bin, args, { cwd: work, encoding: "utf8" });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

beforeAll(async () => {
  if (!linux) return;
  bin = binaryPath();
  work = mkdtempSync(join(tmpdir(), "agent-jail-flags-"));
  if (root) execFileSync("chown", [`${uid}:${gid}`, work]);
  ep = await startReferenceEndpoint({ reply });
  port = (ep.endpoint as { tcp: { port: number } }).tcp.port;
  const probed = launcher(["--probe", ...baseFlags(), ...endpointFlags()]);
  expect(probed.code).toBe(0);
  mechanism = JSON.parse(probed.stdout).report.network;
});

afterAll(async () => {
  await ep?.close();
  if (work) rmSync(work, { recursive: true, force: true });
});

describe.skipIf(!linux)("network flags", () => {
  test("--probe with the flags reports the mechanism per limit", () => {
    const r = JSON.parse(launcher(["--probe", ...baseFlags(), ...endpointFlags()]).stdout).report;
    if (expected) expect(r.network).toBe(expected);
    else expect(["seccomp-handler", "network-namespace"]).toContain(r.network);
    if (expectedFiles) expect(r.files).toBe(expectedFiles);
    expect(r.redirects).toBe(true);
    expect(JSON.parse(launcher(["--probe", "--network", "open", "--require", "all"]).stdout).report.network).toBe("none");
  });

  test("--endpoint: a connection to the endpoint arrives without a header", async () => {
    const before = ep.connections.length;
    const r = await run(endpointFlags(), `curl -s -m 5 http://127.0.0.1:${port}/flag-direct`);
    expect(r.stdout).toBe("ok\n");
    const c = ep.connections.slice(before).find((x) => x.firstBytes.toString().includes("/flag-direct"));
    expect(c?.header).toBeUndefined();
  }, 30_000);

  test("--redirect: an outside address arrives at the endpoint with its destination", async () => {
    const r = await run(endpointFlags(), "curl -s -m 5 http://203.0.113.21:8080/flag-redirect");
    expect(r.stdout).toBe("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/flag-redirect"));
    expect(c.header?.destination).toEqual({ address: "203.0.113.21", port: 8080 });
  }, 30_000);

  test("without --redirect an outside address is refused, and --refused-fd reports it", async () => {
    const flags = endpointFlags().filter((f) => f !== "--redirect");
    const before = ep.connections.length;
    const r = await run(flags, "curl -s -m 5 http://203.0.113.22:8081/; echo rc=$?");
    expect(r.stdout).not.toContain("ok");
    expect(r.stdout).not.toContain("rc=0");
    expect(ep.connections.slice(before).some((x) => x.header?.destination.address === "203.0.113.22")).toBe(false);
    if (mechanism === "seccomp-handler") {
      expect(r.refused).toContainEqual(expect.objectContaining({ protocol: "tcp", address: "203.0.113.22", port: 8081 }));
    }
  }, 30_000);

  test("--dns synthetic: a name gets a synthetic address and its connection carries the name", async () => {
    const r = await run(endpointFlags(), "getent hosts flag-named.test; curl -s -m 5 http://flag-named.test/flag-named");
    expect(r.stdout).toMatch(/^198\.1[89]\.\d+\.\d+\s+flag-named\.test/m);
    expect(r.stdout).toContain("ok\n");
    const c = await ep.waitFor((x) => x.firstBytes.toString().includes("/flag-named"));
    expect(c.header?.authority).toBe("flag-named.test");
  }, 30_000);

  test("--dns refuse: names are refused", async () => {
    const flags = endpointFlags().map((f) => (f === "synthetic" ? "refuse" : f));
    const r = await run(flags, "getent hosts flag-refused.test; echo rc=$?");
    expect(r.stdout).toContain("rc=2");
  }, 30_000);

  test("--network none: nothing is reachable, the endpoint included", async () => {
    const r = await run(
      ["--network", "none", "--require", "best-effort"],
      `curl -s -m 3 http://127.0.0.1:${port}/flag-none; echo rc=$?; curl -s -m 3 http://203.0.113.23/; echo rc=$?`,
    );
    expect(r.stdout).not.toContain("ok");
    expect(r.stdout).not.toContain("rc=0");
  }, 30_000);

  test("--endpoint with a Unix socket path receives redirected connections", async () => {
    const path = join(work, "flag-endpoint.sock");
    const uep = await startReferenceEndpoint({ listen: { unix: path }, reply });
    chmodSync(path, 0o777);
    try {
      const r = await run(endpointFlags(path), "curl -s -m 5 http://203.0.113.24:8082/flag-unix-ep");
      expect(r.stdout).toBe("ok\n");
      const c = await uep.waitFor((x) => x.firstBytes.toString().includes("/flag-unix-ep"));
      expect(c.header?.destination).toEqual({ address: "203.0.113.24", port: 8082 });
    } finally {
      await uep.close();
    }
  }, 30_000);

  test.skipIf(!has("python3"))("--unix-socket: a listed socket is reachable, another is refused (seccomp layer)", async () => {
    if (mechanism !== "seccomp-handler") return;
    const other = join(work, "flag-other.sock");
    const listed = join(work, "flag-listed.sock");
    let accepted = 0;
    const otherServer = createServer((s) => (accepted++, s.end()));
    const listedServer = createServer((s) => s.end("hi"));
    await new Promise<void>((r) => otherServer.listen(other, () => r()));
    await new Promise<void>((r) => listedServer.listen(listed, () => r()));
    chmodSync(other, 0o777);
    chmodSync(listed, 0o777);
    try {
      const py = (p: string) =>
        `python3 -c "import socket;s=socket.socket(socket.AF_UNIX);s.connect('${p}');print('connected ${p}')" 2>&1 | tail -1`;
      const r = await run([...endpointFlags(), "--unix-socket", listed], `${py(other)}; ${py(listed)}`);
      expect(r.stdout).toContain(`connected ${listed}`);
      expect(r.stdout).not.toContain(`connected ${other}`);
      expect(accepted).toBe(0);
      expect(r.refused).toContainEqual(expect.objectContaining({ protocol: "unix", address: other }));
    } finally {
      otherServer.close();
      listedServer.close();
    }
  }, 30_000);

  test.skipIf(!has("python3"))("--allow-loopback-listen: the sandbox may serve on loopback", async () => {
    const listenPort = 20000 + ((process.pid + 7) % 20000);
    const script = `python3 -m http.server --bind 127.0.0.1 ${listenPort} >/dev/null 2>&1 & sleep 1; curl -s -m 3 http://127.0.0.1:${listenPort}/ | grep -q 'Directory listing' && echo served || echo not-served; kill $! 2>/dev/null; wait`;
    const on = await run([...endpointFlags(), "--allow-loopback-listen"], script);
    expect(on.stdout.trim()).toBe("served");
    if (mechanism === "seccomp-handler") {
      const off = await run(endpointFlags(), script);
      expect(off.stdout.trim()).toBe("not-served");
    }
  }, 30_000);
});

describe.skipIf(!linux)("require flag", () => {
  // Without root the identity is a limit no mechanism enforces.
  test.skipIf(root)("--require all refuses an unenforced limit; best-effort warns and runs", () => {
    const strict = launcher(["--require", "all", "--uid", "4242", "--", "/bin/echo", "ran"]);
    expect(strict.code).toBe(1);
    expect(strict.stderr).toContain("agent-jail: not enforced: identity");
    expect(strict.stdout).toBe("");
    for (const level of [["--require", "best-effort"], ["--best-effort", "--network", "open"]]) {
      const lenient = launcher([...level, "--uid", "4242", "--", "/bin/echo", "ran"]);
      expect(lenient.code).toBe(0);
      expect(lenient.stderr).toContain("agent-jail: warning: not enforced: identity");
      expect(lenient.stdout).toBe("ran\n");
    }
  });

  test("the network flags default to --require all", () => {
    const probed = JSON.parse(launcher(["--probe", "--network", "none"]).stdout);
    expect(probed.report.notEnforced).toEqual([]);
    if (!root) expect(launcher(["--network", "none", "--uid", "4242", "--", "/bin/true"]).code).toBe(1);
  });

  test("the flags are checked like the policy and name the flag", () => {
    const cases: [string[], string][] = [
      [["--endpoint", `127.0.0.1:${port}`], "agent-jail: --endpoint: needs --network endpoints"],
      [["--network", "endpoints", "--endpoint", `127.0.0.1:${port}`], "agent-jail: --network endpoints: needs --dns"],
      [["--network", "endpoints", "--endpoint", "10.0.0.1:80", "--dns", "refuse"], "agent-jail: --endpoint: must be"],
      [["--network", "everything"], "agent-jail: --network: must be open, none or endpoints"],
      [["--network", "none", "--unix-socket", "/tmp/x.sock"], "agent-jail: --unix-socket: needs --network endpoints"],
      [["--require", "all", "--rw", "relative"], "agent-jail: --rw: every path must be absolute"],
      [["--policy-fd", "0", "--network", "none"], "--policy-fd replaces"],
    ];
    for (const [args, message] of cases) {
      const r = launcher([...args, "--", "/bin/true"]);
      expect(r.code).toBe(2);
      expect(r.stderr).toContain(message);
    }
  });
});
