/**
 * The reference proxy (`agent-jail/testing`): a listener that stands in for whoever owns a policy's proxy, for
 * tests and local development. It records every connection with its PROXY protocol v2 header (original destination,
 * host name, process id) and can forward it:
 *   - a redirected connection (it starts with a PROXY header) to its original destination, or to the address
 *     `resolve` gives for the header's host name;
 *   - a connection from a program that uses proxy settings (`CONNECT host:port` or an absolute-form HTTP request such
 *     as `GET http://host:port/path`) to that target;
 * and copies bytes both ways.
 *
 * @example
 * import { startReferenceProxy } from "agent-jail/testing";
 * const ep = await startReferenceProxy({ forward: true, resolve: (name) => (name === "git.test" ? "127.0.0.1" : undefined) });
 * const policy = { ..., network: { mode: "proxy", proxy: ep.proxy, redirect: true, dns: "synthetic" } };
 * const conn = await ep.waitFor((c) => c.header?.destination?.port === 22);
 * await ep.close();
 */
import { connect as netConnect, createServer, type AddressInfo, type Server, type Socket } from "node:net";
import { type ProxyHeader, parseProxyHeader } from "./proxy-header.js";

export { encodeProxyHeader, parseProxyHeader, type ProxyAddress, type ProxyHeader, PP2_TYPE_AGENT_JAIL_PID, PP2_TYPE_AUTHORITY, PROXY_V2_SIGNATURE } from "./proxy-header.js";

export interface ReferenceProxyOptions {
  /** Where to listen; default a free TCP port on 127.0.0.1. */
  listen?: { tcp: { host?: "127.0.0.1" | "::1"; port?: number } } | { unix: string };
  /** Connect each connection to its destination and copy bytes both ways. Default false: record only. */
  forward?: boolean;
  /** The address to connect to for a host name (the header's authority, a CONNECT or URL host); undefined: the name
   *  itself. Tests map test names to local servers here, so no lookup leaves the machine. */
  resolve?: (name: string) => string | undefined;
  /** With `forward`: whether the proxy may connect to a target (after `resolve`); a refused connection is closed
   *  and recorded with a `forwardError`. Default: every target. Tests keep everything on the machine with it. */
  allow?: (target: { host: string; port: number }) => boolean;
  /** Without `forward`: bytes written back once the first bytes after any header arrived (or 1 s passed); the
   *  connection then ends. */
  reply?: string | Buffer;
}

export interface RecordedConnection {
  /** 1, 2, 3, ... in arrival order. */
  id: number;
  /** The PROXY header of a redirected connection. */
  header?: ProxyHeader;
  /** The request of a program that used proxy settings. */
  proxyRequest?: { method: string; target: string };
  /** Where the proxy connected, with `forward`. */
  forwardedTo?: { host: string; port: number };
  /** Why forwarding failed, when it did. */
  forwardError?: string;
  /** The first bytes after the header (at most 4 KiB). */
  firstBytes: Buffer;
  /** Bytes received from the sandboxed side after the header. */
  bytesFromClient: number;
  closed: boolean;
}

export interface ReferenceProxy {
  /** The proxy in the shape `JailPolicy.network.proxy` takes. */
  proxy: { tcp: { host: "127.0.0.1" | "::1"; port: number } } | { unix: string };
  connections: RecordedConnection[];
  /** Resolves with the first recorded connection (past or future) that matches; rejects after `timeoutMs`. */
  waitFor(predicate?: (c: RecordedConnection) => boolean, timeoutMs?: number): Promise<RecordedConnection>;
  close(): Promise<void>;
}

const MAX_PREFIX = 64 * 1024;

export async function startReferenceProxy(options: ReferenceProxyOptions = {}): Promise<ReferenceProxy> {
  const connections: RecordedConnection[] = [];
  const waiters: Array<{ predicate: (c: RecordedConnection) => boolean; resolve: (c: RecordedConnection) => void }> = [];
  const sockets = new Set<Socket>();

  const notify = (c: RecordedConnection) => {
    for (const w of waiters.splice(0)) {
      if (w.predicate(c)) w.resolve(c);
      else waiters.push(w);
    }
  };

  const server: Server = createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    const rec: RecordedConnection = { id: connections.length + 1, firstBytes: Buffer.alloc(0), bytesFromClient: 0, closed: false };
    let prefix = Buffer.alloc(0);
    let decided = false;

    const onData = (chunk: Buffer) => {
      if (decided) return;
      prefix = Buffer.concat([prefix, chunk]);
      const parsed = parseProxyHeader(prefix);
      if (parsed.kind === "incomplete" && prefix.length < MAX_PREFIX) return;
      let rest = prefix;
      if (parsed.kind === "header") {
        rec.header = parsed.header;
        rest = prefix.subarray(parsed.header.length);
      } else if (parsed.kind === "none") {
        const text = prefix.toString("latin1");
        const eol = text.indexOf("\r\n");
        if (eol < 0 && prefix.length < MAX_PREFIX && /^[A-Z]{3,8} /.test(text)) return;
        const m = eol >= 0 ? /^([A-Z]{3,8}) (\S+) HTTP\/1\.[01]$/.exec(text.slice(0, eol)) : null;
        // A tunnel starts after the request's blank line; what comes before it is not for the target.
        if (m?.[1] === "CONNECT" && !text.includes("\r\n\r\n") && prefix.length < MAX_PREFIX) return;
        if (m) rec.proxyRequest = { method: m[1], target: m[2] };
      }
      decided = true;
      socket.off("data", onData);
      // Hold later bytes until the forward connection is ready to take them.
      socket.pause();
      rec.firstBytes = Buffer.from(rest.subarray(0, 4096));
      rec.bytesFromClient = rest.length;
      connections.push(rec);
      notify(rec);
      handle(socket, rec, rest);
    };
    socket.on("data", onData);
    socket.on("close", () => {
      rec.closed = true;
    });
  });

  // Count later bytes and keep the first 4 KiB in `firstBytes`, telling waiters each time it grows.
  const record = (rec: RecordedConnection, d: Buffer) => {
    rec.bytesFromClient += d.length;
    if (rec.firstBytes.length < 4096) {
      rec.firstBytes = Buffer.concat([rec.firstBytes, d.subarray(0, 4096 - rec.firstBytes.length)]);
      notify(rec);
    }
  };

  const handle = (socket: Socket, rec: RecordedConnection, rest: Buffer) => {
    if (!options.forward) {
      const replyNow = () => {
        if (options.reply !== undefined && !socket.writableEnded) socket.end(options.reply);
      };
      socket.on("data", (d: Buffer) => {
        record(rec, d);
        replyNow();
      });
      socket.resume();
      // A redirected connection's header arrives before the program's first bytes: reply once they come.
      if (rest.length > 0) replyNow();
      else setTimeout(replyNow, 1000).unref();
      return;
    }
    const resolveName = (name: string) => options.resolve?.(name) ?? name;
    let host: string;
    let port: number;
    let preface: Buffer = rest;
    let connectReply: string | undefined;
    if (rec.header?.destination) {
      host = rec.header.authority !== undefined ? resolveName(rec.header.authority) : rec.header.destination.address;
      port = rec.header.destination.port;
    } else if (rec.proxyRequest?.method === "CONNECT") {
      const [h, p] = splitHostPort(rec.proxyRequest.target, 443);
      host = resolveName(h);
      port = p;
      const end = rest.indexOf("\r\n\r\n");
      preface = end >= 0 ? rest.subarray(end + 4) : Buffer.alloc(0);
      connectReply = "HTTP/1.1 200 Connection Established\r\n\r\n";
    } else if (rec.proxyRequest && /^https?:\/\//.test(rec.proxyRequest.target)) {
      const url = new URL(rec.proxyRequest.target);
      host = resolveName(url.hostname.replace(/^\[|\]$/g, ""));
      port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
      const text = rest.toString("latin1");
      const eol = text.indexOf("\r\n");
      preface = Buffer.concat([Buffer.from(`${rec.proxyRequest.method} ${url.pathname}${url.search} HTTP/1.1`, "latin1"), rest.subarray(eol)]);
    } else {
      rec.forwardError = "no destination: neither a PROXY header nor a proxy request";
      socket.destroy();
      return;
    }
    if (options.allow && !options.allow({ host, port })) {
      rec.forwardError = `target not allowed: ${host}:${port}`;
      if (connectReply) socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      else socket.destroy();
      return;
    }
    rec.forwardedTo = { host, port };
    const upstream = netConnect({ host, port });
    upstream.on("error", (e) => {
      rec.forwardError = e.message;
      if (connectReply) socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      else socket.destroy();
    });
    upstream.on("connect", () => {
      if (connectReply) socket.write(connectReply);
      if (preface.length > 0) upstream.write(preface);
      socket.on("data", (d: Buffer) => record(rec, d));
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    socket.on("close", () => upstream.destroy());
    upstream.on("close", () => socket.end());
  };

  const listen = options.listen ?? { tcp: {} };
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    if ("unix" in listen) server.listen(listen.unix, () => resolve());
    else server.listen(listen.tcp.port ?? 0, listen.tcp.host ?? "127.0.0.1", () => resolve());
  });

  let proxy: ReferenceProxy["proxy"];
  if ("unix" in listen) {
    proxy = { unix: listen.unix };
  } else {
    const a = server.address() as AddressInfo;
    proxy = { tcp: { host: listen.tcp.host ?? "127.0.0.1", port: a.port } };
  }

  return {
    proxy,
    connections,
    waitFor(predicate = () => true, timeoutMs = 5000) {
      const found = connections.find(predicate);
      if (found) return Promise.resolve(found);
      return new Promise((resolve, reject) => {
        const entry = { predicate, resolve: (c: RecordedConnection) => (clearTimeout(timer), resolve(c)) };
        const timer = setTimeout(() => {
          const i = waiters.indexOf(entry);
          if (i >= 0) waiters.splice(i, 1);
          reject(new Error(`reference proxy: no matching connection within ${timeoutMs} ms (${connections.length} recorded)`));
        }, timeoutMs);
        waiters.push(entry);
      });
    },
    close() {
      for (const s of sockets) s.destroy();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

function splitHostPort(target: string, defaultPort: number): [string, number] {
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(target);
  if (v6) return [v6[1], v6[2] ? Number(v6[2]) : defaultPort];
  const i = target.lastIndexOf(":");
  if (i < 0) return [target, defaultPort];
  return [target.slice(0, i), Number(target.slice(i + 1))];
}
