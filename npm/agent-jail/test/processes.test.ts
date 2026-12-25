// Process tests: processes a sandboxed command leaves behind end with it, termination signals reach the command, and
// a SIGKILL to the launcher (as `process.kill(-pid)` on a detached launcher sends it) does not leave the command
// running. With the PID namespace layer (host.pidNamespace) the command also sees only its own processes and every
// process of the tree ends with the launcher; without it the launcher kills what is left when the command exits.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { hostReport, probe, spawn, type JailedProcess, type JailPolicy, type SpawnOptions } from "../src/index.ts";

const linux = process.platform === "linux";
const root = linux && process.getuid?.() === 0;
const identity = root ? { uid: Number(process.env.AGENT_JAIL_TEST_UID ?? 1000), gid: Number(process.env.AGENT_JAIL_TEST_GID ?? 1000) } : undefined;
const system = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", dirname(process.execPath)];

let work: string;
let pidNamespace = false;

function policy(): JailPolicy {
  return { files: { readOnly: system, readWrite: [work, "/dev/null"], listOnly: ["/"] }, network: { mode: "open" }, identity, require: "best-effort" };
}

/** Host pids of the processes whose command line is exactly `argv`. */
function findProcesses(...argv: string[]): number[] {
  const want = `${argv.join("\0")}\0`;
  const found: number[] = [];
  for (const name of readdirSync("/proc")) {
    if (!/^\d+$/.test(name)) continue;
    try {
      if (readFileSync(`/proc/${name}/cmdline`, "latin1") === want) found.push(Number(name));
    } catch {
      // The process ended while the list was read.
    }
  }
  return found;
}

/** Kill what a failed test left, so a failure does not leave sleeps behind. */
function killAll(...markers: string[]): void {
  for (const m of markers) for (const pid of findProcesses("sleep", m)) process.kill(pid, "SIGKILL");
}

async function start(script: string, options: SpawnOptions = {}, jailPolicy: JailPolicy = policy()): Promise<JailedProcess> {
  return spawn("/bin/sh", ["-c", script], jailPolicy, { cwd: work, stdio: ["ignore", "pipe", "pipe"], ...options });
}

function exited(j: JailedProcess): Promise<{ code: number | null; signal: NodeJS.Signals | null; stdout: string }> {
  let stdout = "";
  j.process.stdout?.on("data", (b) => (stdout += b));
  return new Promise((r) => j.process.on("close", (code, signal) => r({ code, signal, stdout })));
}

async function until(check: () => boolean, ms = 5000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error("timed out");
    await Bun.sleep(20);
  }
}

beforeAll(async () => {
  work = mkdtempSync(join(tmpdir(), "agent-jail-processes-"));
  if (root && identity) {
    const { chownSync } = await import("node:fs");
    chownSync(work, identity.uid, identity.gid);
  }
  await probe(policy());
  pidNamespace = hostReport()?.pidNamespace ?? false;
});

afterAll(() => {
  if (work) rmSync(work, { recursive: true, force: true });
});

describe.skipIf(!linux)("processes", () => {
  test("processes the command leaves behind end when it exits", async () => {
    try {
      // A background job, a process in its own session and a double-forked orphan.
      const j = await start("sleep 3201 & setsid sleep 3202 & (sleep 3203 &); sleep 0.2; exit 3");
      const r = await exited(j);
      expect(r.code).toBe(3);
      await Bun.sleep(200);
      expect([...findProcesses("sleep", "3201"), ...findProcesses("sleep", "3202"), ...findProcesses("sleep", "3203")]).toEqual([]);
    } finally {
      killAll("3201", "3202", "3203");
    }
  }, 15_000);

  test("SIGTERM to the launcher reaches the command", async () => {
    try {
      const marker = join(work, "term");
      const j = await start(`trap 'echo term > ${marker}; exit 5' TERM; sleep 3204 & wait`);
      const done = exited(j);
      await until(() => findProcesses("sleep", "3204").length === 1);
      j.process.kill("SIGTERM");
      const r = await done;
      expect(r.code).toBe(5);
      expect(readFileSync(marker, "utf8")).toBe("term\n");
      await Bun.sleep(200);
      expect(findProcesses("sleep", "3204")).toEqual([]);
    } finally {
      killAll("3204");
    }
  }, 15_000);

  test("a SIGKILL to a detached launcher's group does not leave the command running", async () => {
    try {
      const j = await start("sleep 3205 & exec sleep 3206", { detached: true });
      // "exit", not "close": without the PID namespace the surviving background sleep keeps the stdio pipes open.
      const done = new Promise<{ signal: NodeJS.Signals | null }>((r) => j.process.on("exit", (_code, signal) => r({ signal })));
      await until(() => findProcesses("sleep", "3205").length === 1 && findProcesses("sleep", "3206").length === 1);
      process.kill(-j.process.pid!, "SIGKILL");
      const r = await done;
      expect(r.signal).toBe("SIGKILL");
      await until(() => findProcesses("sleep", "3206").length === 0, 2000);
      await Bun.sleep(200);
      // Without the PID namespace a process the command started in its own process group outlives a SIGKILL to the
      // launcher (no process is left to end it); with it the whole namespace ends.
      if (pidNamespace) expect(findProcesses("sleep", "3205")).toEqual([]);
    } finally {
      killAll("3205", "3206");
    }
  }, 15_000);

  test("with the PID namespace the command sees only its own processes", async () => {
    if (!pidNamespace) return;
    const j = await start("echo $$; cat /proc/1/comm; ls /proc | grep -c '^[0-9]*$'");
    const r = await exited(j);
    const [pid, init, count] = r.stdout.trim().split("\n");
    expect(pid).toBe("2");
    expect(init).toBe("agent-jail");
    // init, sh, ls and grep.
    expect(Number(count)).toBeLessThanOrEqual(5);
  });

  test("the PID namespace does not depend on file rules", async () => {
    if (!pidNamespace) return;
    const noFiles: JailPolicy = { files: { readOnly: [], readWrite: [] }, network: { mode: "open" }, identity, require: "best-effort" };
    const r = await exited(await start("echo $$; cat /proc/1/comm", {}, noFiles));
    expect(r.stdout.trim().split("\n")).toEqual(["2", "agent-jail"]);
  });
});
