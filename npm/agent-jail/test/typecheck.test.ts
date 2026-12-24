// Consumers typecheck the package's sources (its "types" point at src/): a project with a standard TypeScript
// configuration, without allowImportingTsExtensions, imports "agent-jail" and "agent-jail/testing" under NodeNext and
// Bundler module resolution and must get no error.
//
// The compiler and the type packages are not dependencies of this package: AGENT_JAIL_TSC names a tsc (default:
// typescript resolved from here), AGENT_JAIL_TYPES a node_modules folder holding @types/bun (default: this package's
// node_modules). Without them the test is skipped with a note.

import { afterAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const pkg = dirname(import.meta.dir);

function findTsc(): string | undefined {
  if (process.env.AGENT_JAIL_TSC) return process.env.AGENT_JAIL_TSC;
  try {
    return createRequire(join(pkg, "package.json")).resolve("typescript/bin/tsc");
  } catch {
    return undefined;
  }
}

const tsc = findTsc();
const typesRoot = process.env.AGENT_JAIL_TYPES ?? join(pkg, "node_modules");
const ready = tsc !== undefined && existsSync(join(typesRoot, "@types", "bun"));
if (!ready) console.log("typecheck: skipped (no tsc or @types/bun; set AGENT_JAIL_TSC and AGENT_JAIL_TYPES)");

const scratch = mkdtempSync(join(tmpdir(), "agent-jail-typecheck-"));
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

const consumer = `import { spawn, probe, type JailPolicy, type SpawnOptions } from "agent-jail";
import { startReferenceEndpoint, parseProxyHeader } from "agent-jail/testing";
const policy: JailPolicy = { files: { readOnly: ["/usr"], readWrite: [], hidden: ["/usr/share"] }, network: { mode: "open" }, require: "all" };
const options: SpawnOptions = { detached: true, stdio: "ignore" };
export const used = [spawn, probe, startReferenceEndpoint, parseProxyHeader, policy, options];
`;

function project(name: string, module: string, moduleResolution: string): string {
  const dir = join(scratch, name);
  mkdirSync(join(dir, "node_modules"), { recursive: true });
  symlinkSync(pkg, join(dir, "node_modules", "agent-jail"));
  symlinkSync(join(typesRoot, "@types"), join(dir, "node_modules", "@types"));
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: `consumer-${name}`, type: "module", private: true }));
  writeFileSync(
    join(dir, "tsconfig.json"),
    JSON.stringify({
      compilerOptions: { strict: true, noEmit: true, target: "ES2022", module, moduleResolution, types: ["bun"], skipLibCheck: true },
      files: ["consumer.ts"],
    }),
  );
  writeFileSync(join(dir, "consumer.ts"), consumer);
  return dir;
}

describe.skipIf(!ready)("typecheck", () => {
  for (const [name, module, resolution] of [
    ["nodenext", "NodeNext", "NodeNext"],
    ["bundler", "ESNext", "Bundler"],
  ] as const) {
    test(`a consumer with ${resolution} resolution typechecks without errors`, () => {
      const dir = project(name, module, resolution);
      const r = spawnSync(tsc!, ["-p", dir], { encoding: "utf8" });
      expect(`${r.stdout}${r.stderr}`.trim()).toBe("");
      expect(r.status).toBe(0);
    }, 60_000);
  }
});
