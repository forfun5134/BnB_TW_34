import { expect, test } from 'bun:test';
import { buildPacket, DEGREE } from '../src/protocol/wire.ts';
import { Writer } from '../src/protocol/table.ts';
import { buildStream, reassemble } from '../tools/pcap.ts';

function frame(seq: number, payload: Uint8Array<ArrayBufferLike>, src: string, dst: string, sport: number, dport: number) {
  const eth = new Uint8Array(14);
  eth[12] = 0x08;
  eth[13] = 0x00;
  const total = 40 + payload.length;
  const ip = new Uint8Array(20);
  ip[0] = 0x45;
  ip[2] = total >> 8;
  ip[3] = total & 0xff;
  ip[8] = 64;
  ip[9] = 6;
  ip.set(src.split('.').map(Number), 12);
  ip.set(dst.split('.').map(Number), 16);
  const tcp = new Uint8Array(20);
  tcp[0] = sport >> 8;
  tcp[1] = sport & 0xff;
  tcp[2] = dport >> 8;
  tcp[3] = dport & 0xff;
  tcp[4] = seq >>> 24;
  tcp[5] = (seq >>> 16) & 0xff;
  tcp[6] = (seq >>> 8) & 0xff;
  tcp[7] = seq & 0xff;
  tcp[12] = 0x50;
  const out = new Uint8Array(14 + 20 + 20 + payload.length);
  out.set(eth, 0);
  out.set(ip, 14);
  out.set(tcp, 34);
  out.set(payload, 54);
  return out;
}

function pcap(frames: Uint8Array<ArrayBufferLike>[]): Uint8Array {
  const head = new Uint8Array(24);
  const dv = new DataView(head.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 1, true);
  const parts: Uint8Array<ArrayBufferLike>[] = [head];
  for (const f of frames) {
    const rec = new Uint8Array(16);
    const rv = new DataView(rec.buffer);
    rv.setUint32(0, 1, true);
    rv.setUint32(8, f.length, true);
    rv.setUint32(12, f.length, true);
    parts.push(rec, f);
  }
  const n = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

test('pcap parser reassembles a TCP stream in sequence order', () => {
  const a = buildPacket(4, new Writer(true).u8(0).finish(), { degree: DEGREE.CRC8, keystate: 40 });
  const b = buildPacket(20, new Writer(true).str('hello').finish(), { degree: DEGREE.CRC8, keystate: 43 });
  // out of order on purpose, with a retransmit of `a`
  const file = pcap([
    frame(2000 + a.length, b, '10.0.0.5', '10.0.0.1', 40000, 7000),
    frame(2000, a, '10.0.0.5', '10.0.0.1', 40000, 7000),
    frame(2000, a, '10.0.0.5', '10.0.0.1', 40000, 7000),
  ]);
  const frames = buildStream(file);
  expect(frames).toHaveLength(3);
  const clientToServer = frames.filter((f) => f.dstPort === 7000);
  const stream = reassemble(clientToServer);
  const want = new Uint8Array(a.length + b.length);
  want.set(a, 0);
  want.set(b, a.length);
  expect(Buffer.from(stream).toString('hex')).toBe(Buffer.from(want).toString('hex'));
});

test('rejects pcapng with a helpful message', () => {
  const ng = new Uint8Array([0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0]);
  expect(() => buildStream(ng)).toThrow('pcapng');
});
