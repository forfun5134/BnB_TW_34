#!/usr/bin/env bun
/**
 * Decode a pcap capture of the game port into a readable packet trace.
 *
 * Usage:
 *   bun run tools/decode-pcap.ts capture.pcap [--port 7000] [--dir in|out|both]
 *
 * This is the bridge to real-client verification: run the retail client against
 * the dev server (or against itself through a proxy), capture with tcpdump, and
 * feed the file here.  It understands classic libpcap (no pcapng) with
 * Ethernet/IPv4/TCP, and reconstructs each direction's byte stream before
 * running the wire decoder, so handshake state (keyState +3) stays in sync.
 *
 * The first server packet on a connection teaches the client keyIdx; we learn
 * the client's keyIdx the same way, from its first packet.
 */
import { readFileSync } from 'node:fs';
import { buildStream, reassemble, type Frame } from './pcap.ts';
import { parsePacket, DEGREE, type Parsed } from '../src/protocol/wire.ts';
import { decodePayload, formatFields, type DecodedField } from '../src/protocol/decode.ts';
import { INCOMING, OUTGOING } from '../src/protocol/opcodes.ts';
import { Reader } from '../src/protocol/table.ts';

interface Args {
  file: string;
  port: number;
  dir: 'in' | 'out' | 'both';
}

function parseArgs(argv: string[]): Args {
  const out: Args = { file: '', port: 7000, dir: 'both' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port') out.port = Number(argv[++i]);
    else if (a === '--dir') out.dir = argv[++i] as Args['dir'];
    else if (!a.startsWith('-')) out.file = a;
  }
  if (!out.file) {
    console.error('usage: bun run tools/decode-pcap.ts capture.pcap [--port N] [--dir in|out|both]');
    process.exit(2);
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));

/** Counts of (direction, id, quality) for the work plan at the end. */
const tallyMap = new Map<string, number>();
function tally(pid: number, dir: 'in' | 'out', quality: string) {
  const k = `${dir}:${pid}:${quality}`;
  tallyMap.set(k, (tallyMap.get(k) ?? 0) + 1);
}
const frames: Frame[] = buildStream(readFileSync(args.file));

// group by connection (client ip:port <-> server ip:port on `args.port`)
interface Conn {
  client: string;
  toServer: Frame[];
  toClient: Frame[];
}
const conns = new Map<string, Conn>();

for (const f of frames) {
  const serverIsDst = f.dstPort === args.port;
  const serverIsSrc = f.srcPort === args.port;
  if (!serverIsDst && !serverIsSrc) continue;
  const client = serverIsDst ? `${f.srcIp}:${f.srcPort}` : `${f.dstIp}:${f.dstPort}`;
  const conn = conns.get(client) ?? { client, toServer: [], toClient: [] };
  conns.set(client, conn);
  if (serverIsDst) conn.toServer.push(f);
  else conn.toClient.push(f);
}

function drain(buf: Uint8Array, keystateRef: { v: number }, keyIdxRef: { v: number }, seen: { v: boolean }) {
  const out: Parsed[] = [];
  let rest = buf;
  for (;;) {
    if (rest.length < 5) break;
    let pkt: Parsed | null;
    try {
      pkt = parsePacket(rest, DEGREE.CRC8, keystateRef.v);
    } catch (err) {
      out.push({ pid: -1, payload: new TextEncoder().encode((err as Error).message), consumed: rest.length });
      break;
    }
    if (!pkt) break;
    if (!seen.v) {
      keyIdxRef.v = ((rest[0] ^ (102 + keystateRef.v)) - 231) & 0xff;
      seen.v = true;
    }
    keystateRef.v = (keystateRef.v + 3) & 0xff;
    out.push(pkt);
    rest = rest.subarray(pkt.consumed);
  }
  return out;
}

let total = 0;
for (const [client, conn] of conns) {
  console.log(`\n=== connection ${client} ===`);
  if (args.dir !== 'out') {
    const ks = { v: 40 };
    const ki = { v: 0 };
    const seen = { v: false };
    for (const pkt of drain(reassemble(conn.toServer), ks, ki, seen)) {
      if (pkt.pid === -1) {
        console.log(`  client -> server  [decode error] ${new TextDecoder().decode(pkt.payload)}`);
        continue;
      }
      const d = decodePayload(pkt.pid, pkt.payload, true);
      // The quality tag is the point of this tool when a real capture arrives:
      // 'exact' means our recovered write order reproduces the payload byte for
      // byte, 'trailing'/'ran-out' mean the schema for that id is wrong or
      // version-gated, and 'no-schema' means we never found the sender.
      const tag = OUTGOING[pkt.pid]?.at
        ? `[${OUTGOING[pkt.pid].at} ${d.quality}${d.quality === 'trailing' ? ` +${d.leftover}B` : ''}]`
        : '[no sender recovered]';
      tally(pkt.pid, 'in', d.quality);
      console.log(
        `  client -> server  id=${pkt.pid} len=${pkt.payload.length} ${tag} ` +
          formatFields(d.fields),
      );
      total++;
    }
  }
  if (args.dir !== 'in') {
    const ks = { v: 40 };
    const ki = { v: 0 };
    const seen = { v: false };
    for (const pkt of drain(reassemble(conn.toClient), ks, ki, seen)) {
      if (pkt.pid === -1) {
        console.log(`  server -> client  [decode error] ${new TextDecoder().decode(pkt.payload)}`);
        continue;
      }
      const info = INCOMING[pkt.pid];
      const decoded = decodeIncoming(pkt.pid, pkt.payload);
      tally(pkt.pid, 'out', decoded.quality);
      console.log(
        `  server -> client  id=${pkt.pid} len=${pkt.payload.length} ` +
          (info
 ? `[${info.stage || '?'} ${info.handler}${info.exact ? '' : ' ✱'}] `
 : '[no schema] ') +
          `[${decoded.quality}${decoded.quality === 'trailing' ? ` +${decoded.leftover}B` : ''}] ` +
          formatFields(decoded.fields) +
          ` raw=${hex(pkt.payload)}`,
      );
      total++;
    }
  }
}
console.log(`\n${total} packets decoded from ${frames.length} frames`);

/**
 * The work plan.
 *
 * A capture is only useful if it says what to fix next, so the tail of this
 * output is a summary rather than more packets: which ids we do not know at
 * all, and which ids decoded but with a schema that does not fit.  Anything
 * listed under "clean" needs no attention.
 */
{
  const byReason = new Map<string, number[]>();
  const push = (reason: string, pid: number) => {
    const arr = byReason.get(reason) ?? [];
    if (!arr.includes(pid)) arr.push(pid);
    byReason.set(reason, arr);
  };
  for (const [k, n] of tallyMap) {
    const [dir, pidS, quality] = k.split(':');
    const pid = Number(pidS);
    if (dir === 'in' && quality === 'no-schema') push('client id with no recovered sender', pid);
    else if (dir === 'in' && quality !== 'exact') push(`client id whose schema is ${quality}`, pid);
    else if (dir === 'out' && quality === 'no-schema') push('server id with no recovered reader', pid);
    else if (dir === 'out' && quality !== 'exact') push(`server id whose reader is ${quality}`, pid);
    void n;
  }
  if (!byReason.size) {
    console.log('\nevery packet matched its schema exactly - nothing to fix from this capture');
  } else {
    console.log('\n--- work plan ---');
    for (const [reason, ids] of [...byReason].sort()) {
      console.log(`  ${reason}: ${ids.sort((a, b) => a - b).join(', ')}`);
    }
  }
}

/**
 * Server -> client payload decode using the per-id read sequence recovered from
 * the client's own handler (`tools/incoming2.json` -> `INCOMING`).
 *
 * Mirrors the rules that `decodePayload` follows for the other direction, plus
 * the two extras this table needs:
 *   * `lists`   - a count-driven repeat (`after` is the count field).  Without
 *                 it every multi-entry packet shows as "ran out" past entry 1.
 *   * `require` - the unconditional prefix; running out there is 'partial', not
 *                 an error (id 45 reads its three str16 only on status 2).
 */
function decodeIncoming(pid: number, payload: Uint8Array): {
  fields: DecodedField[];
  complete: boolean;
  quality: 'exact' | 'trailing' | 'ran-out' | 'partial' | 'no-schema';
  leftover: number;
} {
  const schema = INCOMING[pid];
  const fields = schema?.fields ?? [];
  if (!schema) return { fields: [], complete: false, quality: 'no-schema', leftover: 0 };
  const lists = schema.lists ?? [];
  const r = new Reader(payload, true);
  const out: DecodedField[] = [];
  const read1 = (type: string): DecodedField | null => {
    try {
      switch (type) {
        case 'u8': return { type: type as DecodedField['type'], value: r.u8() };
        case 'u16': return { type: type as DecodedField['type'], value: r.u16() };
        case 'u32': return { type: type as DecodedField['type'], value: r.u32() };
        case 'str16': return { type: type as DecodedField['type'], value: r.str() };
        default: {
          const hint = out[out.length - 1];
          const n = hint && hint.type === 'u32' && typeof hint.value === 'number' &&
            hint.value <= r.remaining ? hint.value : r.remaining;
          return { type: type as DecodedField['type'], value: r.bytes(n) };
        }
      }
    } catch {
      return null;
    }
  };
  let complete = true;

  /** Push `reps` copies of `of`, or until the payload runs out. */
  const repeat = (of: string[], reps: number | 'count'): boolean => {
    for (let i = 0; reps === 'count' ? r.remaining > 0 : i < reps; i++) {
      for (const t of of) {
        const f = read1(t);
        if (!f) return false;
        out.push(f);
      }
    }
    return true;
  };

  for (let fi = 0; fi < fields.length; fi++) {
    // A list's `of` fields are a reference copy of ONE entry: they were read by
    // the list handler above, so skip them here.  Without this the payload
    // always looks short by one group, which is a false "ran out".
    if (lists.some((l) => l.after < fi && fi < l.after + 1 + l.of.length)) continue;
    const list = lists.find((l) => l.after === fi);
    if (list) {
      // The count field itself sits at `fields[fi]` and must be read before the
      // entries - reading it inside the loop is how the first attempt lost it.
      const cf = read1(fields[fi]);
      if (!cf) { complete = false; break; }
      out.push(cf);
      const n = typeof cf.value === 'number' ? cf.value : 0;
      const reps = typeof list.slots === 'number' ? list.slots : n;
      if (!repeat(list.of, reps)) { complete = false; break; }
      continue;
    }
    const f = read1(fields[fi]);
    if (!f) { complete = false; break; }
    out.push(f);
  }
  // Lists with after:-1 have no count field: they repeat a fixed number of
  // times, or until the payload ends.
  for (const list of lists.filter((l) => l.after === -1)) {
    const reps = typeof list.slots === 'number' ? list.slots : 'count';
    if (!repeat(list.of, reps)) complete = false;
  }
  const leftover = r.remaining;
  const atPrefix = schema.require !== undefined && out.length === schema.require && leftover === 0;
  let quality: 'exact' | 'trailing' | 'ran-out' | 'partial';
  if (!complete) quality = atPrefix ? 'partial' : 'ran-out';
  else if (leftover > 0) quality = 'trailing';
  else quality = 'exact';
  return { fields: out, complete, quality, leftover };
}

function hex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}
