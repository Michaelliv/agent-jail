#!/usr/bin/env node
// Runs the launcher binary with this process's arguments and stdio, and exits
// with its status (128 + signal number when it was killed by a signal).
import { spawnSync } from "node:child_process";
import { constants } from "node:os";
import { binaryPath } from "../dist/index.js";

const r = spawnSync(binaryPath(), process.argv.slice(2), { stdio: "inherit" });
if (r.error) {
  process.stderr.write(`agent-jail: ${r.error.message}\n`);
  process.exit(1);
}
if (r.signal) {
  const n = constants.signals[r.signal];
  process.exit(128 + (typeof n === "number" ? n : 15));
}
process.exit(r.status ?? 1);
