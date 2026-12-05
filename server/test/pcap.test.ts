import { expect, test } from 'bun:test';
import { buildPacket, DEGREE } from '../src/protocol/wire.ts';
import { Writer } from '../src/protocol/table.ts';
import { buildStream, reassemble } from '../tools/pcap.ts';
import { writeFileSync } from 'node:fs';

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

test('decode-pcap round-trips a counted list and a conditional tail', () => {
  // The tool is the entry point for a real capture, so it gets the same
  // treatment as the server: a synthetic capture with a 3-entry list (id 237)
  // and a status-0 reply (id 45) must decode without a single false alarm.
  const c2s = buildPacket(4, new Writer(true).u8(0).str('zoe').str('pw').finish(),
    { degree: DEGREE.CRC8, keystate: 40, headerByte: ((0 + 231) ^ (192 + 40)) & 0xff });
  let sks = 40, ski = 0;
  const down = (pid: number, w?: Writer) => {
    const p = buildPacket(pid, w ? w.finish() : new Uint8Array(0),
      { degree: DEGREE.CRC8, keystate: sks, headerByte: ((ski + 231) ^ (192 + sks)) & 0xff });
    sks += 3; ski++;
    return p;
  };
  const w237 = new Writer(true).u16(3);
  for (let i = 0; i < 3; i++) w237.u16(i).u16(i).u16(i).u16(i);
  const up = [c2s];
  const dn = [down(4, new Writer(true).u8(0)), down(237, w237), down(45, new Writer(true).u8(0))];

  // write a minimal classic-pcap file
  const head = Buffer.alloc(24);
  head.writeUInt32LE(0xa1b2c3d4, 0); head.writeUInt16LE(2, 4); head.writeUInt16LE(4, 6);
  head.writeUInt32LE(65535, 16); head.writeUInt32LE(1, 20);
  const chunk = (chunks: Uint8Array[], srcPort: number, dstPort: number, seq0: number) => {
    const out: Buffer[] = [];
    let seq = seq0;
    for (const c of chunks) {
      const tcp = Buffer.alloc(20);
      tcp.writeUInt16BE(srcPort, 0); tcp.writeUInt16BE(dstPort, 2);
      tcp.writeUInt32BE(seq >>> 0, 4); tcp.writeUInt8(0x50, 12); tcp.writeUInt8(0x18, 13);
      tcp.writeUInt16BE(65535, 14);
      seq += c.length;
      const ip = Buffer.alloc(20);
      ip.writeUInt8(0x45, 0); ip.writeUInt16BE(40 + c.length, 2);
      ip.writeUInt8(64, 8); ip.writeUInt8(6, 9);
      ip.writeUInt8(10, 12); ip.writeUInt8(0, 13); ip.writeUInt8(0, 14); ip.writeUInt8(5, 15);
      ip.writeUInt8(10, 16); ip.writeUInt8(0, 17); ip.writeUInt8(0, 18); ip.writeUInt8(1, 19);
      const pkt = Buffer.concat([Buffer.alloc(12), Buffer.from([0x08, 0x00]), ip, tcp, Buffer.from(c)]);
      const rec = Buffer.alloc(16);
      rec.writeUInt32LE(pkt.length, 8); rec.writeUInt32LE(pkt.length, 12);
      out.push(rec, pkt);
    }
    return Buffer.concat(out);
  };
  const file = '/tmp/decode-pcap-test.pcap';
  writeFileSync(file, Buffer.concat([head, chunk(up, 40000, 7000, 1000), chunk(dn, 7000, 40000, 5000)]));

  const proc = Bun.spawnSync({
    cmd: ['/tmp/node_modules/.bin/bun', 'run', 'tools/decode-pcap.ts', file, '--dir', 'both'],
    cwd: new URL('..', import.meta.url).pathname,
    stdout: 'pipe', stderr: 'pipe',
  });
  const out = proc.stdout.toString() + proc.stderr.toString();
  // every id must decode exactly - no false alarms from the synthetic capture
  expect(out).toContain('[exact]');
  expect(out).not.toContain('trailing');
  // id 4's reply is a status byte only, which is legal (require: 1)
  expect(out).toContain('id=45 len=1');
  expect(out).not.toContain('server id whose reader is ran-out: 237');
});
