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
      console.log(
        `  server -> client  id=${pkt.pid} len=${pkt.payload.length} ` +
          (info
 ? `[${info.stage || '?'} ${info.handler}${info.exact ? '' : ' ✱'}` +
   `${info.handler === 'inline' ? ' (opcode only)' : ''}] `
 : '[no schema] ') +
          formatFields(decoded.fields) +
          (decoded.complete ? '' : ' [schema ran out]') +
          ` raw=${hex(pkt.payload)}`,
      );
      total++;
    }
  }
}
console.log(`\n${total} packets decoded from ${frames.length} frames`);

/**
 * Server -> client payload decode using the per-id read sequence recovered from
 * the client's own handler (`tools/incoming2.json` -> `INCOMING`).  Entries
 * flagged `exact: false` are range-inferred, so a mismatch there is expected.
 */
function decodeIncoming(pid: number, payload: Uint8Array): { fields: DecodedField[]; complete: boolean } {
  const fields = INCOMING[pid]?.fields ?? [];
  const r = new Reader(payload, true);
  const out: DecodedField[] = [];
  for (const type of fields) {
    try {
      switch (type) {
        case 'u8': out.push({ type, value: r.u8() }); break;
        case 'u16': out.push({ type, value: r.u16() }); break;
        case 'u32': out.push({ type, value: r.u32() }); break;
        case 'str16': out.push({ type, value: r.str() }); break;
        default: out.push({ type, value: r.bytes(r.remaining) }); break;
      }
    } catch {
      return { fields: out, complete: false };
    }
  }
  return { fields: out, complete: true };
}

function hex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}
