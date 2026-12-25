// File tests: each starts a real process under the launcher and checks which paths it
// could read and write. AGENT_JAIL_EXPECT_FILES=mount-namespace|landlock|uid-only makes the run fail unless the probe
// reports that mechanism.

import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { binaryPath, probe, spawn, type JailPolicy } from "../src/index.ts";

const linux = process.platform === "linux";
const expectedFiles = process.env.AGENT_JAIL_EXPECT_FILES;
const root = linux && process.getuid?.() === 0;
const identity = root ? { uid: Number(process.env.AGENT_JAIL_TEST_UID ?? 1000), gid: Number(process.env.AGENT_JAIL_TEST_GID ?? 1000) } : undefined;
// Only what exists: the launcher warns on stderr about the others (/lib64 on arm64).
const system = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/dev", dirname(process.execPath)].filter((p) => existsSync(p));

let work: string;
let readOnlyDir: string;
let outside: string;
let hidden: string;
let mechanism: string;

function policy(extraReadWrite: string[] = []): JailPolicy {
  return {
    files: { readOnly: [...system, readOnlyDir], readWrite: [work, "/dev/null", ...extraReadWrite], listOnly: ["/"], hidden: [hidden] },
    network: { mode: "open" },
    identity,
    require: "best-effort",
  };
}

async function run(script: string, cwd = work, p = policy()): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const j = await spawn("/bin/sh", ["-c", script], p, { cwd, env: { ...process.env, HOME: work }, stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  j.process.stdout?.on("data", (b) => (stdout += b));
  j.process.stderr?.on("data", (b) => (stderr += b));
  const code = await new Promise<number | null>((r) => j.process.on("close", (c) => r(c)));
  return { code, stdout, stderr };
}

beforeAll(async () => {
  // mkdtemp makes 0700 directories: without a file mechanism only the uid switch keeps them closed.
  work = mkdtempSync(join(tmpdir(), "agent-jail-files-"));
  readOnlyDir = mkdtempSync(join(tmpdir(), "agent-jail-ro-"));
  outside = mkdtempSync(join(tmpdir(), "agent-jail-outside-"));
  writeFileSync(join(readOnlyDir, "file"), "read only\n");
  writeFileSync(join(outside, "secret"), "outside secret\n");
  hidden = join(work, "hidden");
  mkdirSync(hidden);
  writeFileSync(join(hidden, "secret"), "hidden secret\n");
  mkdirSync(join(hidden, "granted"));
  writeFileSync(join(hidden, "granted", "file"), "granted inside hidden\n");
  symlinkSync(join(outside, "secret"), join(work, "link"));
  if (root && identity) {
    execFileSync("chown", [`${identity.uid}:${identity.gid}`, work]);
    execFileSync("chmod", ["755", readOnlyDir]);
  }
  mechanism = (await probe(policy())).files;
});

afterAll(() => {
  for (const d of [work, readOnlyDir, outside]) if (d) rmSync(d, { recursive: true, force: true });
});

describe.skipIf(!linux)("files", () => {
  test("the probe reports the expected mechanism", () => {
    if (expectedFiles) expect(mechanism).toBe(expectedFiles);
    else expect(["mount-namespace", "landlock", "uid-only"]).toContain(mechanism);
  });

  test("read-only paths cannot be written, read-write paths can", async () => {
    const r = await run(`cat ${readOnlyDir}/file; echo x > ${readOnlyDir}/file 2>/dev/null && echo written; echo y > ${work}/new && cat ${work}/new`);
    expect(r.stdout).toBe("read only\ny\n");
  });

  test("paths outside the policy cannot be read", async () => {
    const r = await run(`cat ${outside}/secret 2>/dev/null; ls ${outside} 2>/dev/null`);
    // Under Landlock alone the list-only "/" of the policy lets every directory below it be listed, names only.
    expect(r.stdout).toBe(mechanism === "landlock" && !root ? "secret\n" : "");
  });

  test("a symbolic link or .. out of an allowed tree is refused", async () => {
    const r = await run(`cat ${work}/link 2>/dev/null; cat ${work}/../${basename(outside)}/secret 2>/dev/null; cd .. && cat ${basename(outside)}/secret 2>/dev/null`);
    expect(r.stdout).toBe("");
  });

  test("hidden paths inside an allowed tree cannot be read", async () => {
    if (mechanism !== "mount-namespace" && !root) return;
    const r = await run(`cat ${hidden}/secret 2>/dev/null; ls ${hidden} 2>/dev/null`);
    expect(r.stdout).toBe("");
  });

  test("a path both granted and hidden stays hidden", async () => {
    if (mechanism !== "mount-namespace" && !root) return;
    const r = await run(`cat ${hidden}/secret 2>/dev/null; ls ${hidden} 2>/dev/null`, work, policy([hidden]));
    expect(r.stdout).toBe("");
  });

  test("hidden paths left open are reported in notEnforced", async () => {
    // Landlock only grants: without the mount namespace or the uid switch, a hidden path inside a grant stays open.
    const left = mechanism === "landlock" && !root;
    const inGrant = (await probe(policy())).notEnforced.filter((l) => l.startsWith("files: hidden paths inside a granted path"));
    expect(inGrant.length).toBe(left ? 1 : 0);
    const listed = (await probe({ ...policy(), files: { readOnly: system, readWrite: [work], listOnly: ["/"], hidden: [outside] } })).notEnforced;
    expect(listed.filter((l) => l.startsWith("files: the entries of hidden paths inside a list-only path")).length).toBe(left ? 1 : 0);
    const closed = (await probe({ ...policy(), files: { readOnly: system, readWrite: [work], hidden: [outside] } })).notEnforced;
    expect(closed.filter((l) => l.includes("hidden paths"))).toEqual([]);
    // The grant of a path that is also hidden is dropped, so it leaves nothing open.
    const both = (await probe({ ...policy(), files: { readOnly: system, readWrite: [work, outside], hidden: [`${outside}/`] } })).notEnforced;
    expect(both.filter((l) => l.includes("hidden paths"))).toEqual([]);
  });

  test("the mount namespace shows only the policy's paths", async () => {
    if (mechanism !== "mount-namespace") return;
    const r = await run(`[ -e ${outside} ] || echo outside-absent; [ -e /var ] || echo var-absent; ls -a ${hidden}; ls / | tr '\\n' ' '`);
    expect(r.stdout).toStartWith("outside-absent\nvar-absent\n.\n..\n");
    // The root lists the granted top-level entries only (and the parents of granted paths, such as /tmp).
    const top = r.stdout.split("\n")[4].trim().split(" ");
    const allowed = new Set([...system, readOnlyDir, work].map((p) => p.split("/")[1]));
    for (const name of top) expect(allowed.has(name)).toBe(true);
  });

  // With the uid switch a hidden directory is 0700 and the caller's, so the uid reaches nothing below it (README).
  test("a grant inside a hidden path inside a grant is reachable under the mount namespace, the rest stays hidden", async () => {
    if (mechanism !== "mount-namespace" || root) return;
    const granted = join(hidden, "granted");
    const r = await run(`cat ${granted}/file && echo y > ${granted}/new && cat ${granted}/new; cat ${hidden}/secret 2>/dev/null; ls ${hidden}`, work, policy([granted]));
    expect(r.stderr).toBe("");
    expect(r.stdout).toBe("granted inside hidden\ny\ngranted\n");
  });

  test("under a grant of / a grant inside a hidden path is reachable, the rest stays hidden", async () => {
    if (mechanism !== "mount-namespace" || root) return;
    const granted = join(hidden, "granted");
    const p: JailPolicy = { ...policy(), files: { readOnly: ["/"], readWrite: [granted, "/dev/null"], hidden: [hidden] } };
    const r = await run(`cat ${granted}/file && echo z > ${granted}/new2 && cat ${granted}/new2; cat ${hidden}/secret 2>/dev/null; ls ${hidden}`, work, p);
    expect(r.stderr).toBe("");
    expect(r.stdout).toBe("granted inside hidden\nz\ngranted\n");
  });

  test("a hidden path named through a symbolic link hides what the link leads to", async () => {
    if (mechanism !== "mount-namespace") return;
    const link = join(work, "hidden-link");
    symlinkSync(hidden, link);
    const r = await run(`cat ${hidden}/secret ${link}/secret 2>/dev/null`, work, { ...policy(), files: { ...policy().files, hidden: [link] } });
    expect(r.stdout).toBe("");
  });

  describe("a grant named through a symbolic link to its parent folder", () => {
    // base/real/proj holds .env (hidden) and file; base/link leads to base/real. Each shape names the grant and the
    // hidden file through the link or by the real path.
    let base: string;
    const shapes = [
      ["grant and hidden through the link", "link", "link"],
      ["grant through the link, hidden by its real path", "link", "real"],
      ["grant by its real path, hidden through the link", "real", "link"],
      ["grant and hidden by the real path", "real", "real"],
    ] as const;
    // Hidden is enforced under the mount namespace and by the uid switch; Landlock alone must report it.
    const enforced = () => mechanism === "mount-namespace" || root;
    const hiddenLines = (notEnforced: string[]) => notEnforced.filter((l) => l.startsWith("files: hidden paths inside a granted path"));

    beforeAll(() => {
      base = mkdtempSync(join(tmpdir(), "agent-jail-linked-"));
      mkdirSync(join(base, "real", "proj"), { recursive: true });
      writeFileSync(join(base, "real", "proj", ".env"), "linked secret\n");
      writeFileSync(join(base, "real", "proj", "file"), "linked visible\n");
      symlinkSync(join(base, "real"), join(base, "link"));
      execFileSync("chmod", ["755", base, join(base, "real"), join(base, "real", "proj")]);
    });

    afterAll(() => {
      if (base) rmSync(base, { recursive: true, force: true });
    });

    for (const [shape, grantVia, hiddenVia] of shapes) {
      const grant = () => join(base, grantVia, "proj");
      const hiddenFile = () => join(base, hiddenVia, "proj", ".env");
      const script = () => `cat ${grant()}/.env 2>/dev/null; cat ${grant()}/file`;

      test(`policy form: ${shape}`, async () => {
        const p: JailPolicy = { ...policy(), files: { readOnly: system, readWrite: [grant(), "/dev/null"], hidden: [hiddenFile()] } };
        const notEnforced = hiddenLines((await probe(p)).notEnforced);
        expect(notEnforced.length).toBe(enforced() ? 0 : 1);
        const r = await run(script(), grant(), p);
        if (enforced()) expect(r.stdout).toBe("linked visible\n");
      });

      test(`flag form: ${shape}`, () => {
        const flags = [...system.flatMap((s) => ["--ro", s]), "--rw", grant(), "--rw", "/dev/null", "--hide", hiddenFile(), "--require", "best-effort"];
        if (identity) flags.push("--uid", String(identity.uid), "--gid", String(identity.gid));
        const probed = spawnSync(binaryPath(), ["--probe", ...flags], { encoding: "utf8" });
        expect(hiddenLines(JSON.parse(probed.stdout).report.notEnforced).length).toBe(enforced() ? 0 : 1);
        const r = spawnSync(binaryPath(), [...flags, "--", "/bin/sh", "-c", script()], { cwd: grant(), encoding: "utf8", env: { ...process.env, HOME: grant() } });
        if (enforced()) expect(r.stdout).toBe("linked visible\n");
      });
    }
  });

  test("a command started in a hidden directory does not keep it", async () => {
    if (mechanism !== "mount-namespace") return;
    const r = await run("cat ./secret 2>/dev/null; ls", hidden, { ...policy(), files: { readOnly: ["/"], readWrite: ["/dev/null"], hidden: [hidden] } });
    expect(r.stdout).toBe("");
  });

  test("files of processes outside the sandbox stay closed through /proc", async () => {
    if (mechanism !== "mount-namespace") return;
    // The test runner has the sandbox's uid; its /proc entry leads to the host's root.
    const r = await run(`ls /proc/${process.pid}/root/ 2>/dev/null; cat /proc/${process.pid}/root${outside}/secret 2>/dev/null; cat /proc/${process.pid}/cwd/../${basename(outside)}/secret 2>/dev/null`);
    expect(r.stdout).toBe("");
  });

  test("a working directory outside the policy is not entered under the mount namespace", async () => {
    if (mechanism !== "mount-namespace") return;
    const r = await run("/bin/pwd -P", outside);
    expect(r.stdout).toBe("/\n");
    expect(r.stderr).toContain(`the working directory ${outside} is outside the policy`);
  });

  test("the uid switch keeps another uid's 0700 folder closed", async () => {
    if (!root) return;
    const r = await run(`id -u; cat ${outside}/secret 2>/dev/null; ls ${outside} 2>/dev/null`);
    expect(r.stdout).toBe(`${identity!.uid}\n`);
  });
});
