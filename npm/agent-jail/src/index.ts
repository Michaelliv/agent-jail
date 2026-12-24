/**
 * agent-jail's TypeScript API: start a command under a policy (`spawn`), find
 * out which mechanism enforces each limit on this host (`probe`, `report`),
 * and hear about refused connections (`onRefused`).
 *
 * `spawn` starts the launcher binary with `node:child_process`, so it runs the
 * same on Bun and Node. The policy travels as JSON on descriptor 3; the
 * launcher writes refused connections as JSON lines on descriptor 4. After the
 * launcher applies the limits, the command keeps the caller's stdio.
 *
 * @example
 * import { spawn } from "agent-jail";
 * const jailed = await spawn("bash", ["-lc", "curl -s https://example.com"], {
 *   files: { readOnly: ["/usr", "/etc"], readWrite: [workspace], listOnly: ["/"] },
 *   network: { mode: "open" },
 *   identity: { uid: 1001, gid: 1001 },
 *   require: "best-effort",
 * }, { cwd: workspace, stdio: ["ignore", "pipe", "pipe"] });
 * jailed.onRefused((r) => console.log("refused", r.address, r.port));
 */
import { type ChildProcess, spawn as spawnChild, type SpawnOptions as NodeSpawnOptions, type StdioOptions } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

/** What the sandboxed processes may reach. Paths are absolute and canonical. */
export interface JailPolicy {
  files: {
    /** Readable and executable subtrees: system directories, the caller's code. */
    readOnly: string[];
    /** Readable and writable subtrees: workspace, session, private temp. */
    readWrite: string[];
    /** Directories that may be opened but not read through (`--list /`). */
    listOnly?: string[];
    /** Trees denied even inside an allowed parent. Needed where the mechanism allows by default (macOS). */
    hidden?: string[];
  };
  network:
    | { mode: "open" }
    | { mode: "none" }
    | {
        mode: "endpoints";
        /** The one listener the processes may reach, owned by the caller: a loopback address and port, or a Unix
         *  socket path. */
        endpoint: { tcp: { host: "127.0.0.1" | "::1"; port: number } } | { unix: string };
        /** Other Unix socket paths that may be connected. */
        unixSockets?: string[];
        /** Send TCP connections to any other destination to the endpoint, with a PROXY protocol v2 header that
         *  carries the original destination, where the mechanism can; otherwise refuse them. */
        redirect: boolean;
        /** Name lookups: answered by agent-jail with synthetic addresses whose names travel in the PROXY header,
         *  where the mechanism can; otherwise refused. */
        dns: "synthetic" | "refuse";
        /** May the processes listen on loopback (dev servers, test runners)? */
        allowLoopbackListen?: boolean;
      };
  /** Linux: the uid and gid the processes run as. */
  identity?: { uid: number; gid: number };
  /** "all": refuse to start when a requested limit cannot be enforced. "best-effort": start and report. */
  require: "all" | "best-effort";
}

/** Which mechanism enforces each limit on this host, decided once per policy shape. */
export interface JailReport {
  files: "mount-namespace" | "landlock" | "seatbelt" | "windows-acl" | "uid-only" | "none";
  network: "network-namespace" | "seccomp-handler" | "seatbelt" | "wfp" | "none";
  /** True when connections of programs that ignore proxy settings are redirected; false when they are refused. */
  redirects: boolean;
  /** One line per limit that was asked for and is not enforced. */
  notEnforced: string[];
}

/** What the host offers, as `agent-jail --probe` measured it. */
export interface JailHost {
  os: string;
  arch: string;
  kernel: string;
  root: boolean;
  /** 0 when Landlock is missing or disabled. */
  landlockAbi: number;
  /** Unprivileged user namespaces (with a network namespace) can be created. */
  userNamespaces: boolean;
  /** agent-jail's PID namespace layer (user + mount + PID namespace with its own /proc) works. */
  pidNamespace: boolean;
  networkNamespaces: boolean;
  /** An nftables redirect rule works inside such a namespace. */
  namespaceRedirect: boolean;
  seccompFilter: boolean;
  seccompNotify: boolean;
  seccompAddfd: boolean;
  seccompAddfdSend: boolean;
  conntrack: boolean;
  capNetAdmin: boolean;
  capSysPtrace: boolean;
  gvisor: boolean;
  container: boolean;
}

/** A connection attempt the sandbox refused. */
export interface RefusedConnection {
  protocol: "tcp" | "udp" | "unix" | "raw";
  /** IP address or Unix socket path the process tried to reach. */
  address: string;
  port?: number;
  pid: number;
  at: Date;
}

/** The child-process options of the launcher. With `detached: true` the launcher leads its own process group, so the
 *  caller can signal the group (`process.kill(-pid, signal)`), as for any detached child: the launcher forwards SIGTERM,
 *  SIGINT, SIGHUP and SIGQUIT to the command, and a SIGKILL to the launcher kills the command too. */
export type SpawnOptions = Pick<NodeSpawnOptions, "cwd" | "env" | "stdio" | "detached">;

export interface JailedProcess {
  /** The launcher's process; after the launcher applies the limits it waits for the command and exits with its
   *  status. Its stdio are the command's. When the command exits, every process it left behind is ended (Linux). */
  process: ChildProcess;
  /** Called for each refused connection: the hint to the agent and the log. */
  onRefused(callback: (refused: RefusedConnection) => void): void;
}

/** The error `spawn` and `probe` reject with when the launcher refuses a policy. */
export class JailError extends Error {
  constructor(
    message: string,
    /** The probe's report when the refusal comes from a limit that cannot be enforced. */
    readonly report?: JailReport,
  ) {
    super(message);
    this.name = "JailError";
  }
}

const PLATFORM_PACKAGES: Record<string, string> = {
  "linux-x64": "agent-jail-linux-x64",
  "linux-arm64": "agent-jail-linux-arm64",
  "darwin-x64": "agent-jail-darwin-x64",
  "darwin-arm64": "agent-jail-darwin-arm64",
};

/**
 * Absolute path of the launcher binary, looked up in this order: `AGENT_JAIL_BIN`; the platform package that npm
 * installed (`agent-jail-<os>-<arch>`) when its version equals this package's (so a stale copy, for example in Bun's
 * global cache, is never used); the repository build (`zig-out/bin/agent-jail`) when the package is used from a git
 * checkout. Throws when none exists.
 */
export function binaryPath(): string {
  const fromEnv = process.env.AGENT_JAIL_BIN;
  if (fromEnv) return fromEnv;
  const here = dirname(fileURLToPath(import.meta.url));
  const pkg = PLATFORM_PACKAGES[`${process.platform}-${process.arch}`];
  if (pkg) {
    try {
      const require = createRequire(import.meta.url);
      const own = JSON.parse(readFileSync(join(here, "../package.json"), "utf8")) as { version: string };
      const platformManifest = require.resolve(`${pkg}/package.json`);
      const theirs = JSON.parse(readFileSync(platformManifest, "utf8")) as { version: string };
      if (theirs.version === own.version) return join(dirname(platformManifest), "bin/agent-jail");
    } catch {
      // Not installed: fall through to the repository build.
    }
  }
  const repoBuild = join(here, "../../../zig-out/bin/agent-jail");
  if (existsSync(repoBuild)) return repoBuild;
  throw new Error(
    `agent-jail: no launcher binary for ${process.platform}-${process.arch}: set AGENT_JAIL_BIN, install agent-jail ` +
      "with its optional dependencies, or run `zig build` in the agent-jail repository",
  );
}

/** The launcher binary's path, resolved at import; empty when none was found (`spawn` then throws). */
export const path: string = (() => {
  try {
    return binaryPath();
  } catch {
    return "";
  }
})();

/** True when `path` is one of `grants` or lies below one. */
function underAny(path: string, grants: string[] | undefined): boolean {
  const p = path.replace(/\/+$/, "");
  return (grants ?? []).some((raw) => {
    const g = raw.replace(/\/+$/, "");
    return g === "" || p === g || p.startsWith(`${g}/`);
  });
}

/** What a mechanism that can only grant (Landlock) leaves open of the hidden paths (the launcher's
 *  `hiddenUnderGrants`): readable inside a read-only or read-write path, listable inside a list-only path. */
function hiddenUnderGrants(f: JailPolicy["files"]): "none" | "listable" | "readable" {
  let result: "none" | "listable" | "readable" = "none";
  for (const h of f.hidden ?? []) {
    if (underAny(h, f.readOnly) || underAny(h, f.readWrite)) return "readable";
    if (underAny(h, f.listOnly)) result = "listable";
  }
  return result;
}

/** The parts of a policy the probe's decision depends on. */
function shapeKey(policy: JailPolicy): string {
  const f = policy.files;
  const hasFiles = f.readOnly.length + f.readWrite.length + (f.listOnly?.length ?? 0) + (f.hidden?.length ?? 0) > 0;
  const n = policy.network;
  const net =
    n.mode === "endpoints"
      ? { mode: n.mode, redirect: n.redirect, dns: n.dns, listen: n.allowLoopbackListen ?? false }
      : { mode: n.mode };
  return JSON.stringify({ hasFiles, hidden: hiddenUnderGrants(f), net, identity: policy.identity !== undefined, require: policy.require });
}

/** The policy the probe decides on: the shape of `policy`, with placeholder paths, so probing never touches the file
 *  system. */
function probePolicy(policy: JailPolicy): JailPolicy {
  const f = policy.files;
  const hasFiles = f.readOnly.length + f.readWrite.length + (f.listOnly?.length ?? 0) + (f.hidden?.length ?? 0) > 0;
  const n = policy.network;
  const hidden = hiddenUnderGrants(f);
  const files: JailPolicy["files"] =
    hidden === "readable"
      ? { readOnly: ["/"], readWrite: [], hidden: ["/hidden"] }
      : hidden === "listable"
        ? { readOnly: [], readWrite: [], listOnly: ["/"], hidden: ["/hidden"] }
        : { readOnly: hasFiles ? ["/"] : [], readWrite: [] };
  return {
    files,
    network: n.mode === "endpoints" ? { ...n, unixSockets: [] } : n,
    ...(policy.identity ? { identity: policy.identity } : {}),
    require: policy.require,
  };
}

interface ProbeOutput {
  version: string;
  host: JailHost;
  report: JailReport & { landlockPortRule?: boolean };
}

const probes = new Map<string, Promise<ProbeOutput>>();
let lastReport: JailReport | undefined;
let lastHost: JailHost | undefined;

function runProbe(policy: JailPolicy): Promise<ProbeOutput> {
  const bin = path || binaryPath();
  return new Promise((resolve, reject) => {
    const child = spawnChild(bin, ["--probe", "--policy-fd", "3"], { stdio: ["ignore", "pipe", "pipe", "pipe"] });
    let out = "";
    let err = "";
    child.stdout?.setEncoding("utf8").on("data", (d: string) => {
      out += d;
    });
    child.stderr?.setEncoding("utf8").on("data", (d: string) => {
      err += d;
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new JailError(`agent-jail --probe failed (exit ${code}): ${err.trim()}`));
        return;
      }
      try {
        const parsed = JSON.parse(out) as ProbeOutput;
        resolve(parsed);
      } catch (e) {
        reject(new JailError(`agent-jail --probe printed no JSON: ${String(e)}`));
      }
    });
    const policyPipe = child.stdio[3] as NodeJS.WritableStream;
    policyPipe.end(JSON.stringify(probePolicy(policy)));
  });
}

function toReport(r: ProbeOutput["report"]): JailReport {
  return { files: r.files, network: r.network, redirects: r.redirects, notEnforced: r.notEnforced };
}

/** Checks the host and picks a mechanism per limit. `spawn` calls it on its first call and keeps the result. */
export async function probe(policy: JailPolicy): Promise<JailReport> {
  const key = shapeKey(policy);
  let pending = probes.get(key);
  if (!pending) {
    pending = runProbe(policy);
    probes.set(key, pending);
    pending.catch(() => probes.delete(key));
  }
  const out = await pending;
  lastReport = toReport(out.report);
  lastHost = out.host;
  return lastReport;
}

/** The kept probe result, for the dashboard; undefined before the first probe. */
export function report(): JailReport | undefined {
  return lastReport;
}

/** What the host offers, from the last probe; undefined before the first probe. */
export function hostReport(): JailHost | undefined {
  return lastHost;
}

function normalizeStdio(stdio: StdioOptions | undefined): unknown[] {
  if (stdio === undefined) return ["pipe", "pipe", "pipe"];
  if (typeof stdio === "string") return [stdio, stdio, stdio];
  const list = [...stdio];
  if (list.length > 3) {
    throw new JailError("agent-jail: stdio may name at most three descriptors; the launcher uses 3 and 4 itself");
  }
  while (list.length < 3) list.push("pipe");
  return list;
}

function parseRefused(line: string): RefusedConnection | undefined {
  try {
    const r = JSON.parse(line) as { protocol: RefusedConnection["protocol"]; address: string; port?: number; pid: number; at: number };
    return { protocol: r.protocol, address: r.address, ...(r.port !== undefined ? { port: r.port } : {}), pid: r.pid, at: new Date(r.at) };
  } catch {
    return undefined;
  }
}

/** Starts `command` under `policy`. Rejects when `require` is "all" and a limit cannot be enforced. */
export async function spawn(command: string, args: string[], policy: JailPolicy, options: SpawnOptions = {}): Promise<JailedProcess> {
  const rep = await probe(policy);
  if (policy.require === "all" && rep.notEnforced.length > 0) {
    throw new JailError(`agent-jail: not enforced on this host: ${rep.notEnforced.join("; ")}`, rep);
  }
  const bin = path || binaryPath();
  const stdio = normalizeStdio(options.stdio);
  const child = spawnChild(bin, ["--policy-fd", "3", "--refused-fd", "4", "--", command, ...args], {
    ...(options.cwd !== undefined ? { cwd: options.cwd } : {}),
    ...(options.env !== undefined ? { env: options.env } : {}),
    ...(options.detached !== undefined ? { detached: options.detached } : {}),
    stdio: [...stdio, "pipe", "pipe"] as StdioOptions,
  });
  const callbacks: Array<(refused: RefusedConnection) => void> = [];
  const pending: RefusedConnection[] = [];
  const refusedPipe = child.stdio[4] as NodeJS.ReadableStream | null;
  if (refusedPipe) {
    const lines = createInterface({ input: refusedPipe });
    lines.on("line", (line) => {
      const r = parseRefused(line);
      if (!r) return;
      if (callbacks.length === 0) pending.push(r);
      for (const cb of callbacks) cb(r);
    });
  }
  const policyPipe = child.stdio[3] as NodeJS.WritableStream | null;
  policyPipe?.on("error", () => {});
  policyPipe?.end(JSON.stringify(policy));
  return {
    process: child,
    onRefused(callback) {
      callbacks.push(callback);
      if (pending.length > 0) for (const r of pending.splice(0)) callback(r);
    },
  };
}
