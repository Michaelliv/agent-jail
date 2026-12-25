/**
 * PROXY protocol version 2 header, as agent-jail writes it at the start of a redirected connection
 * (https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt, section 2.2).
 *
 * Layout: the 12-byte signature, one byte version and command (0x21: version 2, PROXY), one byte family and
 * transport (0x11: TCP over IPv4, 0x21: TCP over IPv6), a 2-byte big-endian length of what follows, the source and
 * destination addresses and ports, then type-length-value fields. agent-jail sends:
 *   - PP2_TYPE_AUTHORITY (0x02): the host name a synthetic address stands for, when the destination is one;
 *   - PP2_TYPE_AGENT_JAIL_PID (0xE0, a custom type): the process id that connected, 4 bytes big-endian.
 */
import { isIPv4, isIPv6 } from "node:net";

export const PROXY_V2_SIGNATURE = Buffer.from([0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a]);
export const PP2_TYPE_AUTHORITY = 0x02;
export const PP2_TYPE_AGENT_JAIL_PID = 0xe0;

export interface ProxyAddress {
  address: string;
  port: number;
}

export interface ProxyHeader {
  command: "PROXY" | "LOCAL";
  family: "ipv4" | "ipv6" | "unspec";
  source?: ProxyAddress;
  destination?: ProxyAddress;
  /** The host name the destination address stands for (PP2_TYPE_AUTHORITY). */
  authority?: string;
  /** The process id that connected (PP2_TYPE_AGENT_JAIL_PID). */
  pid?: number;
  /** Every type-length-value field, including the two above. */
  tlvs: Array<{ type: number; value: Buffer }>;
  /** Bytes the header occupies at the start of the stream. */
  length: number;
}

/** The result of looking at the first bytes of a connection. */
export type ProxyParse = { kind: "header"; header: ProxyHeader } | { kind: "none" } | { kind: "incomplete" } | { kind: "invalid"; reason: string };

export function parseProxyHeader(buf: Buffer): ProxyParse {
  const sigLen = Math.min(buf.length, PROXY_V2_SIGNATURE.length);
  if (!buf.subarray(0, sigLen).equals(PROXY_V2_SIGNATURE.subarray(0, sigLen))) return { kind: "none" };
  if (buf.length < 16) return { kind: "incomplete" };
  const verCmd = buf[12];
  if (verCmd >> 4 !== 2) return { kind: "invalid", reason: `version ${verCmd >> 4}` };
  const cmd = verCmd & 0x0f;
  if (cmd > 1) return { kind: "invalid", reason: `command ${cmd}` };
  const famByte = buf[13];
  const len = buf.readUInt16BE(14);
  if (buf.length < 16 + len) return { kind: "incomplete" };
  const body = buf.subarray(16, 16 + len);
  const header: ProxyHeader = { command: cmd === 1 ? "PROXY" : "LOCAL", family: "unspec", tlvs: [], length: 16 + len };
  let offset = 0;
  const af = famByte >> 4;
  if (af === 1) {
    if (body.length < 12) return { kind: "invalid", reason: "short IPv4 addresses" };
    header.family = "ipv4";
    header.source = { address: Array.from(body.subarray(0, 4)).join("."), port: body.readUInt16BE(8) };
    header.destination = { address: Array.from(body.subarray(4, 8)).join("."), port: body.readUInt16BE(10) };
    offset = 12;
  } else if (af === 2) {
    if (body.length < 36) return { kind: "invalid", reason: "short IPv6 addresses" };
    header.family = "ipv6";
    header.source = { address: ipv6ToString(body.subarray(0, 16)), port: body.readUInt16BE(32) };
    header.destination = { address: ipv6ToString(body.subarray(16, 32)), port: body.readUInt16BE(34) };
    offset = 36;
  } else if (af !== 0) {
    return { kind: "invalid", reason: `address family ${af}` };
  }
  while (offset + 3 <= body.length) {
    const type = body[offset];
    const vlen = body.readUInt16BE(offset + 1);
    if (offset + 3 + vlen > body.length) return { kind: "invalid", reason: "truncated TLV" };
    const value = body.subarray(offset + 3, offset + 3 + vlen);
    header.tlvs.push({ type, value: Buffer.from(value) });
    if (type === PP2_TYPE_AUTHORITY) header.authority = value.toString("utf8");
    if (type === PP2_TYPE_AGENT_JAIL_PID && vlen === 4) header.pid = value.readUInt32BE(0);
    offset += 3 + vlen;
  }
  if (offset !== body.length) return { kind: "invalid", reason: "trailing bytes in header" };
  return { kind: "header", header };
}

/** Encodes a header the way the launcher does; the unit tests compare both byte for byte. */
export function encodeProxyHeader(h: { source: ProxyAddress; destination: ProxyAddress; authority?: string; pid?: number }): Buffer {
  const v6 = isIPv6(h.destination.address) || isIPv6(h.source.address);
  const addr = v6
    ? Buffer.concat([ipv6ToBytes(h.source.address), ipv6ToBytes(h.destination.address), port(h.source.port), port(h.destination.port)])
    : Buffer.concat([ipv4ToBytes(h.source.address), ipv4ToBytes(h.destination.address), port(h.source.port), port(h.destination.port)]);
  const tlvs: Buffer[] = [];
  if (h.authority !== undefined) tlvs.push(tlv(PP2_TYPE_AUTHORITY, Buffer.from(h.authority, "utf8")));
  if (h.pid !== undefined) {
    const p = Buffer.alloc(4);
    p.writeUInt32BE(h.pid);
    tlvs.push(tlv(PP2_TYPE_AGENT_JAIL_PID, p));
  }
  const rest = Buffer.concat([addr, ...tlvs]);
  const head = Buffer.alloc(4);
  head[0] = 0x21;
  head[1] = v6 ? 0x21 : 0x11;
  head.writeUInt16BE(rest.length, 2);
  return Buffer.concat([PROXY_V2_SIGNATURE, head, rest]);
}

function tlv(type: number, value: Buffer): Buffer {
  const h = Buffer.alloc(3);
  h[0] = type;
  h.writeUInt16BE(value.length, 1);
  return Buffer.concat([h, value]);
}

function port(p: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(p);
  return b;
}

function ipv4ToBytes(a: string): Buffer {
  if (isIPv4(a)) return Buffer.from(a.split(".").map(Number));
  throw new Error(`not an IPv4 address: ${a}`);
}

function ipv6ToBytes(a: string): Buffer {
  if (isIPv4(a)) return Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, ...a.split(".").map(Number)]);
  const [headPart, tailPart] = a.includes("::") ? a.split("::") : [a, undefined];
  const head = headPart ? headPart.split(":") : [];
  const tail = tailPart ? tailPart.split(":") : [];
  const groups = tailPart === undefined ? head : [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail];
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(Number.parseInt(g || "0", 16), i * 2));
  return out;
}

function ipv6ToString(b: Buffer): string {
  if (b.subarray(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff) return `::ffff:${Array.from(b.subarray(12)).join(".")}`;
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(b.readUInt16BE(i).toString(16));
  return groups.join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
}
