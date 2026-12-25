// The reference proxy: it records PROXY headers and proxy requests, and forwards both to local servers.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createServer, type Server, connect as netConnect } from "node:net";
import { type ReferenceProxy, encodeProxyHeader, startReferenceProxy } from "../src/testing.ts";

let echo: Server;
let echoPort = 0;
beforeAll(async () => {
  echo = createServer((s) => {
    s.on("data", (d) => {
      const text = d.toString("latin1");
      if (text.startsWith("GET ")) s.end(`HTTP/1.1 200 OK\r\nContent-Length: ${text.split("\r\n")[0].length}\r\nConnection: close\r\n\r\n${text.split("\r\n")[0]}`);
      else s.write(`echo:${text}`);
    });
  });
  await new Promise<void>((r) => echo.listen(0, "127.0.0.1", () => r()));
  echoPort = (echo.address() as import("node:net").AddressInfo).port;
});
afterAll(() => echo.close());

function talk(ep: ReferenceProxy, payload: Buffer, until: (s: string) => boolean): Promise<string> {
  if (!("tcp" in ep.proxy)) throw new Error("tcp proxy expected");
  const sock = netConnect(ep.proxy.tcp.port, ep.proxy.tcp.host);
  return new Promise((resolve, reject) => {
    let got = "";
    sock.on("data", (d) => {
      got += d.toString("latin1");
      if (until(got)) {
        sock.destroy();
        resolve(got);
      }
    });
    sock.on("error", reject);
    sock.on("close", () => resolve(got));
    sock.write(payload);
  });
}

describe("reference proxy", () => {
  test("records a redirected connection and forwards it to the name's address", async () => {
    const ep = await startReferenceProxy({ forward: true, resolve: (n) => (n === "echo.test" ? "127.0.0.1" : undefined) });
    try {
      const header = encodeProxyHeader({ source: { address: "127.0.0.1", port: 5 }, destination: { address: "198.18.0.9", port: echoPort }, authority: "echo.test", pid: 77 });
      const got = await talk(ep, Buffer.concat([header, Buffer.from("ping")]), (s) => s.includes("ping"));
      expect(got).toBe("echo:ping");
      const c = await ep.waitFor((c) => c.header?.authority === "echo.test");
      expect(c.header?.destination).toEqual({ address: "198.18.0.9", port: echoPort });
      expect(c.header?.pid).toBe(77);
      expect(c.forwardedTo).toEqual({ host: "127.0.0.1", port: echoPort });
    } finally {
      await ep.close();
    }
  });

  test("forwards CONNECT and absolute-form requests of programs that use proxy settings", async () => {
    const ep = await startReferenceProxy({ forward: true });
    try {
      const tunnel = await talk(ep, Buffer.from(`CONNECT 127.0.0.1:${echoPort} HTTP/1.1\r\nHost: x\r\n\r\nhello`), (s) => s.includes("echo:hello"));
      expect(tunnel).toBe("HTTP/1.1 200 Connection Established\r\n\r\necho:hello");
      const plain = await talk(ep, Buffer.from(`GET http://127.0.0.1:${echoPort}/path?q=1 HTTP/1.1\r\nHost: x\r\n\r\n`), (s) => s.includes("GET /path"));
      expect(plain).toContain("GET /path?q=1 HTTP/1.1");
      expect(ep.connections.map((c) => c.proxyRequest?.method)).toEqual(["CONNECT", "GET"]);
    } finally {
      await ep.close();
    }
  });

  test("a CONNECT request that arrives in pieces keeps its headers from the target", async () => {
    const ep = await startReferenceProxy({ forward: true });
    try {
      if (!("tcp" in ep.proxy)) throw new Error("tcp proxy expected");
      const sock = netConnect(ep.proxy.tcp.port, ep.proxy.tcp.host);
      let got = "";
      const done = new Promise<void>((resolve) => sock.on("data", (d) => ((got += d.toString("latin1")), got.includes("echo:hello") && resolve())));
      sock.write(`CONNECT 127.0.0.1:${echoPort} HTTP/1.1\r\n`);
      await Bun.sleep(50);
      sock.write("Host: x\r\n\r\nhello");
      await done;
      sock.destroy();
      expect(got).toBe("HTTP/1.1 200 Connection Established\r\n\r\necho:hello");
    } finally {
      await ep.close();
    }
  });

  test("without forward it records and replies", async () => {
    const ep = await startReferenceProxy({ reply: "ok\n" });
    try {
      const header = encodeProxyHeader({ source: { address: "127.0.0.1", port: 5 }, destination: { address: "10.1.2.3", port: 5432 } });
      const got = await talk(ep, Buffer.concat([header, Buffer.from("x")]), () => false);
      expect(got).toBe("ok\n");
      const c = await ep.waitFor();
      expect(c.header?.destination).toEqual({ address: "10.1.2.3", port: 5432 });
      expect(c.firstBytes.toString()).toBe("x");
    } finally {
      await ep.close();
    }
  });
});
