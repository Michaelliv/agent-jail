// The TypeScript API against the real launcher (zig-out/bin/agent-jail or AGENT_JAIL_BIN): probe, report, spawn,
// the policy descriptor, stdio, and the PROXY header encoder and parser the reference proxy uses.
import { afterAll, describe, expect, test } from "bun:test";
import { spawn as spawnChild } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type JailPolicy, JailError, binaryPath, hostReport, probe, report, spawn } from "../src/index.ts";
import { encodeProxyHeader, parseProxyHeader } from "../src/proxy-header.ts";

const scratch = mkdtempSync(join(tmpdir(), "agent-jail-api-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const systemReadOnly = ["/usr", "/bin", "/lib", "/lib64", "/etc", "/sbin"].filter((p) => {
  try {
    readFileSync(p);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EISDIR";
  }
});

function openPolicy(readWrite: string[], require: JailPolicy["require"] = "best-effort"): JailPolicy {
  return { files: { readOnly: systemReadOnly, readWrite: [...readWrite, "/dev/null"], listOnly: ["/"] }, network: { mode: "open" }, require };
}

function collect(stream: NodeJS.ReadableStream | null): Promise<string> {
  return new Promise((resolve) => {
    let s = "";
    if (!stream) return resolve(s);
    stream.setEncoding("utf8");
    stream.on("data", (d: string) => {
      s += d;
    });
    stream.on("end", () => resolve(s));
  });
}

function exitCode(child: import("node:child_process").ChildProcess): Promise<number | null> {
  return new Promise((resolve) => child.on("close", (code) => resolve(code)));
}

describe("probe and report", () => {
  test("probe returns a report for the policy, report() keeps it, hostReport() the host", async () => {
    const r = await probe(openPolicy([scratch]));
    expect(r.network).toBe("none");
    expect(r.redirects).toBe(false);
    expect(Array.isArray(r.notEnforced)).toBe(true);
    if (process.platform === "linux") expect(["mount-namespace", "landlock", "uid-only", "none"]).toContain(r.files);
    if (process.platform === "darwin") expect(r.files).toBe("seatbelt");
    expect(report()).toEqual(r);
    const host = hostReport();
    expect(host?.os).toBe(process.platform === "darwin" ? "macos" : process.platform);
    expect(typeof host?.landlockAbi).toBe("number");
  });

  test("the same policy shape is probed once", async () => {
    const a = probe(openPolicy([scratch]));
    const b = probe(openPolicy([join(scratch, "other")]));
    expect(await a).toEqual(await b);
  });
});

describe("spawn", () => {
  test("runs the command with the caller's stdio and exit status", async () => {
    const jailed = await spawn("/bin/sh", ["-c", "read line; echo got:$line; exit 7"], openPolicy([scratch]), { stdio: ["pipe", "pipe", "pipe"] });
    jailed.process.stdin?.end("hello\n");
    const [out, code] = await Promise.all([collect(jailed.process.stdout), exitCode(jailed.process)]);
    expect(out).toBe("got:hello\n");
    expect(code).toBe(7);
  });

  test("cwd and env reach the command", async () => {
    const jailed = await spawn("/bin/sh", ["-c", 'echo "$PWD $AJ_TEST"'], openPolicy([scratch]), {
      cwd: scratch,
      env: { PATH: "/usr/bin:/bin", AJ_TEST: "value" },
      stdio: ["ignore", "pipe", "inherit"],
    });
    const [out] = await Promise.all([collect(jailed.process.stdout), exitCode(jailed.process)]);
    // The shell names its directory without symbolic links; macOS reaches its temp folder through one.
    expect(out.trim()).toBe(`${realpathSync(scratch)} value`);
  });

  test("file rules apply when the host has Landlock", async () => {
    const r = await probe(openPolicy([scratch]));
    if (r.files !== "landlock") return;
    const outside = mkdtempSync(join(tmpdir(), "agent-jail-outside-"));
    try {
      const jailed = await spawn(
        "/bin/sh",
        ["-c", `echo ok > ${scratch}/inside && echo inside-ok; echo no 2>/dev/null > ${outside}/f || echo outside-denied`],
        openPolicy([scratch]),
        { stdio: ["ignore", "pipe", "inherit"] },
      );
      const [out] = await Promise.all([collect(jailed.process.stdout), exitCode(jailed.process)]);
      expect(out).toBe("inside-ok\noutside-denied\n");
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });

  test("more than three stdio entries are rejected", async () => {
    await expect(spawn("/bin/true", [], openPolicy([scratch]), { stdio: ["pipe", "pipe", "pipe", "pipe"] })).rejects.toThrow(JailError);
  });

  test("require 'all' rejects a limit the host cannot enforce, with the report", async () => {
    // A uid switch needs root, so a non-root caller always has one limit it cannot enforce.
    if (process.getuid?.() === 0) return;
    const policy: JailPolicy = { ...openPolicy([scratch], "all"), identity: { uid: 4242, gid: 4242 } };
    const err = await spawn("/bin/true", [], policy).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(JailError);
    expect((err as JailError).report?.notEnforced.some((l) => l.startsWith("identity:"))).toBe(true);
  });
});

describe("a launcher that does not start", () => {
  test("probe rejects with the reason", async () => {
    // The binary's path is read at import, so another process sets it.
    const script = `import { probe } from ${JSON.stringify(join(import.meta.dir, "../src/index.ts"))};
      await probe({ files: { readOnly: [], readWrite: [] }, network: { mode: "open" }, require: "all" }).catch((e) => console.log(e.code));`;
    const child = spawnChild(process.execPath, ["-e", script], { env: { ...process.env, AGENT_JAIL_BIN: join(scratch, "missing") }, stdio: ["ignore", "pipe", "inherit"] });
    const [out] = await Promise.all([collect(child.stdout), exitCode(child)]);
    expect(out.trim()).toBe("ENOENT");
  });
});

describe("launcher input", () => {
  function runLauncher(args: string[], policyText: string): Promise<{ code: number | null; stderr: string; stdout: string }> {
    const child = spawnChild(binaryPath(), args, { stdio: ["ignore", "pipe", "pipe", "pipe"] });
    // The launcher may refuse its arguments and exit before it reads the policy, which breaks the pipe.
    const policyPipe = child.stdio[3] as NodeJS.WritableStream;
    policyPipe.on("error", () => {});
    policyPipe.end(policyText);
    return Promise.all([exitCode(child), collect(child.stderr), collect(child.stdout)]).then(([code, stderr, stdout]) => ({ code, stderr, stdout }));
  }

  test("a malformed policy is refused with the failing key", async () => {
    const r = await runLauncher(["--policy-fd", "3", "--", "/bin/true"], JSON.stringify({ files: { readOnly: ["relative"], readWrite: [] }, network: { mode: "open" }, require: "all" }));
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("invalid policy: policy.files.readOnly: every path must be absolute");
  });

  test("flags and a policy descriptor are exclusive", async () => {
    const r = await runLauncher(["--policy-fd", "3", "--rw", scratch, "--", "/bin/true"], JSON.stringify(openPolicy([scratch])));
    expect(r.code).toBe(2);
  });

  test("--probe prints the host and, with a policy, the report", async () => {
    const r = await runLauncher(["--probe", "--policy-fd", "3"], JSON.stringify(openPolicy([scratch])));
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout);
    const zon = readFileSync(join(import.meta.dir, "../../../build.zig.zon"), "utf8");
    expect(out.version).toBe(zon.match(/\.version = "([^"]+)"/)?.[1]);
    expect(out.report.network).toBe("none");
    expect(typeof out.host.seccompNotify).toBe("boolean");
  });

  test("the flag form keeps working", async () => {
    const f = join(scratch, "flag-form");
    writeFileSync(f, "");
    const child = spawnChild(binaryPath(), ["--best-effort", "--system-ro", "--rw", scratch, "--", "/bin/sh", "-c", `echo flag > ${f}`], { stdio: "inherit" });
    expect(await exitCode(child)).toBe(0);
    expect(readFileSync(f, "utf8")).toBe("flag\n");
  });
});

describe("PROXY protocol v2 header", () => {
  test("IPv4 with authority and pid: the exact bytes", () => {
    const b = encodeProxyHeader({ source: { address: "127.0.0.1", port: 40000 }, destination: { address: "198.18.0.7", port: 22 }, authority: "github.com", pid: 4242 });
    const expected = Buffer.concat([
      Buffer.from("0d0a0d0a000d0a515549540a", "hex"),
      Buffer.from([0x21, 0x11, 0x00, 12 + 3 + 10 + 3 + 4]),
      Buffer.from([127, 0, 0, 1, 198, 18, 0, 7, 0x9c, 0x40, 0x00, 0x16]),
      Buffer.from([0x02, 0x00, 0x0a]),
      Buffer.from("github.com"),
      Buffer.from([0xe0, 0x00, 0x04, 0x00, 0x00, 0x10, 0x92]),
    ]);
    expect(b.equals(expected)).toBe(true);
    const parsed = parseProxyHeader(Buffer.concat([b, Buffer.from("SSH-2.0-x\r\n")]));
    expect(parsed.kind).toBe("header");
    if (parsed.kind !== "header") return;
    expect(parsed.header.destination).toEqual({ address: "198.18.0.7", port: 22 });
    expect(parsed.header.authority).toBe("github.com");
    expect(parsed.header.pid).toBe(4242);
    expect(parsed.header.length).toBe(b.length);
  });

  test("IPv6 destination, incomplete and absent headers", () => {
    const b = encodeProxyHeader({ source: { address: "::1", port: 1 }, destination: { address: "2001:db8::1", port: 443 } });
    expect(b[13]).toBe(0x21);
    const parsed = parseProxyHeader(b);
    expect(parsed.kind === "header" && parsed.header.destination?.address).toBe("2001:db8:0:0:0:0:0:1".replace(/(^|:)0(:0)+(:|$)/, "::"));
    expect(parseProxyHeader(b.subarray(0, 20)).kind).toBe("incomplete");
    expect(parseProxyHeader(Buffer.from("CONNECT example.com:443 HTTP/1.1\r\n")).kind).toBe("none");
  });
});
