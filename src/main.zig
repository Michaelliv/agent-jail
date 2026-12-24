//! agent-jail — portable filesystem sandbox for spawning untrusted subprocesses.
//!
//! Picks the strongest layers available at runtime: uid switch on any POSIX
//! host with root, Landlock on Linux 5.13+, a fresh PID namespace on Linux
//! with unprivileged user namespaces enabled, and the macOS Sandbox kext
//! via sandbox-exec on Darwin. Layers compose.
//!
//! Fail-loud by default: if a requested guarantee can't be delivered, we
//! refuse to run. --best-effort degrades to a stderr warning instead.

const std = @import("std");

const builtin = @import("builtin");
const Args = @import("args.zig");
const sandbox = @import("sandbox.zig");
const policy = @import("policy.zig");
const probe = @import("probe.zig");

pub fn main(init: std.process.Init) !u8 {
    var stderr_buf: [1024]u8 = undefined;
    var stderr_w = std.Io.File.stderr().writer(init.io, &stderr_buf);
    const stderr = &stderr_w.interface;

    var stdout_buf: [256]u8 = undefined;
    var stdout_w = std.Io.File.stdout().writer(init.io, &stdout_buf);
    const stdout = &stdout_w.interface;

    var arena_state = std.heap.ArenaAllocator.init(init.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = try init.minimal.args.toSlice(arena);

    var parsed = Args.parse(arena, argv) catch |err| switch (err) {
        error.HelpRequested => {
            try printUsage(stderr);
            return 0;
        },
        error.VersionRequested => {
            try stdout.writeAll("agent-jail " ++ probe.version ++ "\n");
            try stdout.flush();
            return 0;
        },
        else => |e| {
            try stderr.print("agent-jail: {s}\n", .{@errorName(e)});
            try printUsage(stderr);
            return 2;
        },
    };

    var pol: ?policy.Policy = null;
    if (parsed.policy_fd) |fd| {
        if (parsed.hasPolicyFlags()) {
            try stderr.writeAll("agent-jail: --policy-fd replaces the path, identity, socket, network and require flags and --best-effort; pass one or the other\n");
            try stderr.flush();
            return 2;
        }
        const bytes = readAll(arena, fd) catch {
            try stderr.writeAll("agent-jail: cannot read the policy descriptor\n");
            try stderr.flush();
            return 2;
        };
        var diag: policy.Diagnostic = .{};
        pol = policy.parse(arena, bytes, &diag) catch |err| switch (err) {
            error.OutOfMemory => return err,
            error.InvalidPolicy => {
                if (diag.field.len > 0) {
                    try stderr.print("agent-jail: invalid policy: {s}: {s}\n", .{ diag.field, diag.message });
                } else {
                    try stderr.print("agent-jail: invalid policy: {s}\n", .{diag.message});
                }
                try stderr.flush();
                return 2;
            },
        };
    } else {
        // The network and require flags make the flags a policy, run like one from --policy-fd.
        var diag: policy.Diagnostic = .{};
        pol = Args.policyFromFlags(parsed, &diag) catch |err| switch (err) {
            error.OutOfMemory => return err,
            error.InvalidPolicy => {
                try stderr.print("agent-jail: {s}: {s}\n", .{ diag.field, diag.message });
                try stderr.flush();
                return 2;
            },
        };
    }

    if (parsed.probe) {
        const host = probe.detect(true);
        const report: ?probe.Report = if (pol) |p| probe.decide(host, p, probe.forcedMechanism()) else null;
        var aw: std.Io.Writer.Allocating = .init(arena);
        try probe.writeJson(&aw.writer, host, report);
        try stdout.writeAll(aw.written());
        try stdout.writeAll("\n");
        try stdout.flush();
        return 0;
    }

    if (parsed.command.len == 0) {
        try stderr.writeAll("agent-jail: missing command after --\n");
        try stderr.flush();
        return 2;
    }

    if (pol) |p| return runPolicy(init.gpa, &parsed, p, stderr);

    // --ro is enforced by Landlock (Linux) or the macOS Sandbox kext.
    // Without one of those, the kernel can't honor the read-only contract;
    // refuse to run unless --best-effort.
    const wants_ro = parsed.ro.len > 0;
    const plan = sandbox.pickPlan(parsed);
    const ro_enforced = switch (plan.backend) {
        .landlock, .uid_and_landlock, .sandbox_exec => true,
        .none, .uid_switch => false,
    };
    if (wants_ro and !ro_enforced) {
        if (parsed.best_effort) {
            try stderr.writeAll(
                \\agent-jail: warning: no kernel mechanism available to enforce
                \\  --ro/--system-ro on this host. Continuing under --best-effort.
                \\
            );
            try stderr.flush();
        } else {
            try stderr.writeAll(
                \\agent-jail: --ro needs Landlock (Linux 5.13+) or the macOS
                \\  Sandbox kext. Host lacks both. Pass --best-effort to proceed
                \\  without enforcement.
                \\
            );
            try stderr.flush();
            return 1;
        }
    }

    // Path-based Landlock rules do not mediate connect(2) on Unix sockets.
    // A supported filesystem sandbox is not evidence of socket isolation.
    if (parsed.unix_sockets.len > 0 and plan.backend != .sandbox_exec) {
        if (parsed.best_effort) {
            try stderr.writeAll("agent-jail: warning: Unix socket connection restrictions are unavailable on this host; continuing under --best-effort without socket isolation.\n");
        } else {
            try stderr.writeAll("agent-jail: Unix socket connection restrictions are unavailable on this host. Pass --best-effort to proceed without socket isolation.\n");
        }
        try stderr.flush();
        if (!parsed.best_effort) return 1;
    }

    const ids: sandbox.Ids = .{
        .uid = parsed.uid orelse 0,
        .gid = parsed.gid orelse parsed.uid orelse 0,
    };

    sandbox.applyPermissions(parsed, ids) catch |err| {
        try stderr.print("agent-jail: applyPermissions failed: {s}\n", .{@errorName(err)});
        try stderr.flush();
        return 1;
    };

    return sandbox.spawnAndWait(init.gpa, parsed, ids, plan, .{}) catch |err| {
        try stderr.print("agent-jail: spawn failed: {s}\n", .{@errorName(err)});
        try stderr.flush();
        return 1;
    };
}

/// Spawn under a policy from `--policy-fd` or the flags: the probe decides the
/// mechanisms, and a limit no mechanism enforces stops the spawn under
/// `require: "all"` or prints one warning line under "best-effort".
fn runPolicy(gpa: std.mem.Allocator, parsed: *Args.Parsed, p: policy.Policy, stderr: *std.Io.Writer) !u8 {
    const host = probe.detect(p.network.limited());
    const report = probe.decide(host, p, probe.forcedMechanism());
    for (report.notEnforced()) |line| {
        if (p.require == .all) {
            try stderr.print("agent-jail: not enforced: {s}\n", .{line});
        } else {
            try stderr.print("agent-jail: warning: not enforced: {s}\n", .{line});
        }
    }
    try stderr.flush();
    if (report.notEnforced().len > 0 and p.require == .all) return 1;

    var unix_sockets: std.ArrayList([]const u8) = .empty;
    if (p.network == .endpoints) {
        const e = p.network.endpoints;
        if (e.endpoint == .unix) try unix_sockets.append(gpa, e.endpoint.unix);
        try unix_sockets.appendSlice(gpa, e.unix_sockets);
    }
    defer unix_sockets.deinit(gpa);

    parsed.rw = p.read_write;
    parsed.ro = p.read_only;
    parsed.list = p.list_only;
    parsed.hide = p.hidden;
    parsed.best_effort = p.require == .best_effort;
    parsed.require = p.require;
    parsed.network = p.network;
    parsed.unix_sockets = if (builtin.os.tag == .macos) unix_sockets.items else &.{};
    parsed.uid = null;
    parsed.gid = null;
    if (p.identity) |id| {
        if (host.root) {
            parsed.uid = id.uid;
            parsed.gid = id.gid;
        }
    }

    const plan = sandbox.pickPlanWith(parsed.*, host.pid_namespace);
    const ids: sandbox.Ids = .{ .uid = parsed.uid orelse 0, .gid = parsed.gid orelse parsed.uid orelse 0 };
    sandbox.applyPermissions(parsed.*, ids) catch |err| {
        try stderr.print("agent-jail: applyPermissions failed: {s}\n", .{@errorName(err)});
        try stderr.flush();
        return 1;
    };
    return sandbox.spawnAndWait(gpa, parsed.*, ids, plan, report) catch |err| {
        try stderr.print("agent-jail: spawn failed: {s}\n", .{@errorName(err)});
        try stderr.flush();
        return 1;
    };
}

/// Read descriptor `fd` to EOF (at most 1 MiB), then close it.
fn readAll(arena: std.mem.Allocator, fd: i32) ![]u8 {
    defer _ = std.c.close(fd);
    var out: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = std.c.read(fd, &buf, buf.len);
        if (n < 0) {
            if (std.c._errno().* == @intFromEnum(std.c.E.INTR)) continue;
            return error.ReadFailed;
        }
        if (n == 0) break;
        try out.appendSlice(arena, buf[0..@intCast(n)]);
        if (out.items.len > 1 << 20) return error.TooLarge;
    }
    return out.items;
}

fn printUsage(w: *std.Io.Writer) !void {
    try w.writeAll(
        \\agent-jail — portable filesystem sandbox for spawning untrusted subprocesses
        \\
        \\Usage:
        \\  agent-jail [options] -- COMMAND [ARGS...]
        \\
        \\Paths (each repeatable):
        \\  --rw PATH              Sandbox may read+write under PATH. Created if
        \\                         missing, chmod'd to 0700, chown'd to --uid.
        \\  --ro PATH              Sandbox may read+execute under PATH.
        \\                         Enforced by Landlock only.
        \\  --list PATH            Sandbox may open PATH as a directory handle
        \\                         and list entries, but cannot read any file
        \\                         under it. Typically `--list /` so runtimes
        \\                         (Bun, Node, DuckDB) can resolve cwd without
        \\                         exposing the host filesystem for reads.
        \\                         No-op on macOS (default-allow covers it).
        \\  --hide PATH            Sandbox can't touch PATH. chmod 0700 under
        \\                         uid-switch; on Landlock the same effect is
        \\                         obtained by simply not granting PATH (the
        \\                         allowlist default-denies it).
        \\  --system-ro            Shorthand: --ro on standard system dirs
        \\                         (/usr /lib /lib64 /bin /sbin /etc /usr/sbin).
        \\                         Missing paths are skipped.
        \\
        \\Unix sockets:
        \\  --unix-socket PATH     Allow outbound Unix socket connections only to
        \\                         listed paths. Repeatable; existing paths only.
        \\                         Enforced on macOS. Other hosts refuse unless
        \\                         --best-effort (warns, no socket isolation).
        \\                         Does not restrict TCP/UDP or socket creation.
        \\                         With --network endpoints: see Network.
        \\
        \\Network and require level (the policy's network fields and require;
        \\any of these runs the flags as that policy, as with --policy-fd: the
        \\probe picks the mechanisms, and paths must be absolute):
        \\  --network MODE         open (default), none or endpoints.
        \\  --endpoint ADDR        With endpoints, required: the only destination,
        \\                         a listener the caller owns: 127.0.0.1:PORT,
        \\                         [::1]:PORT or an absolute Unix socket path.
        \\  --dns MODE             With endpoints, required: synthetic (names get
        \\                         198.18.0.0/15 addresses, carried to the endpoint
        \\                         in the PROXY header; Linux) or refuse.
        \\  --redirect             With endpoints: TCP to other destinations
        \\                         arrives at the endpoint with a PROXY v2 header
        \\                         (Linux); without it, it is refused.
        \\  --unix-socket PATH     With endpoints: a further Unix socket the
        \\                         sandbox may connect to. Repeatable.
        \\  --allow-loopback-listen
        \\                         With endpoints: the sandbox may listen on
        \\                         loopback.
        \\  --require LEVEL        all (default): a limit no mechanism enforces
        \\                         stops the spawn; best-effort: one warning line
        \\                         per such limit. --best-effort is best-effort.
        \\
        \\Identity:
        \\  --uid N                Drop to this uid before exec (needs root).
        \\  --gid N                Drop to this gid (defaults to --uid).
        \\
        \\Process:
        \\  --cwd PATH             Working directory for the child.
        \\  --best-effort          Don't fail when a requested protection can't
        \\                         be delivered by the host. Warn once on stderr
        \\                         and continue with whatever backend(s) apply.
        \\
        \\Policy (in place of the path, identity, socket, network and require
        \\flags):
        \\  --policy-fd N          Read the policy JSON from descriptor N: files,
        \\                         network (open | none | endpoints), identity,
        \\                         require. See npm/agent-jail/src/index.ts.
        \\  --refused-fd N         Write one JSON line per refused connection to
        \\                         descriptor N, with --policy-fd or the network
        \\                         flags (seccomp handler only).
        \\  --probe                Print the host's mechanisms as JSON (with
        \\                         --policy-fd or the network and require flags:
        \\                         also the mechanism per limit).
        \\
        \\Info:
        \\  -h, --help             Show this help.
        \\  -V, --version          Show version.
        \\
        \\Layers picked automatically at runtime (any combination):
        \\  uid switch      POSIX host where agent-jail runs as root
        \\  Landlock        Linux 5.13+ with the Landlock LSM enabled
        \\  PID namespace   Linux with unprivileged user namespaces enabled;
        \\                  child sees only its own subtree in /proc and
        \\                  can only signal processes it itself spawned
        \\  Sandbox kext    macOS via sandbox-exec(1); --rw/--ro/--hide are
        \\                  rendered into an SBPL profile the kernel enforces
        \\
        \\Idiomatic single-line invocation (works on every host with --best-effort):
        \\  agent-jail --best-effort --system-ro \\
        \\    --rw /data/workspace --rw /data/session --hide /data/vex \\
        \\    -- /app/agent
        \\
    );
    try w.flush();
}
