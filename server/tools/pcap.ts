/**
 * Minimal classic-pcap reader (Ethernet / IPv4 / TCP).  No pcapng, no VLANs,
 * no IP options — enough for a tcpdump capture of the game port, and small
 * enough to audit.
 */
export interface Frame {
  srcIp: string;
  dstIp: string;
  srcPort: number;
  dstPort: number;
  seq: number;
  /** payload bytes in capture order (tcpdump -s 0 keeps the whole packet) */
  payload: Uint8Array;
}

function ip(b: Uint8Array, off: number): string {
  return `${b[off]}.${b[off + 1]}.${b[off + 2]}.${b[off + 3]}`;
}

function u16be(b: Uint8Array, off: number): number {
  return (b[off] << 8) | b[off + 1];
}

function u32be(b: Uint8Array, off: number): number {
  return ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
}

export function buildStream(file: Uint8Array): Frame[] {
  const magics = [
    { bytes: [0xd4, 0xc3, 0xb2, 0xa1], le: true },
    { bytes: [0xa1, 0xb2, 0xc3, 0xd4], le: false },
  ];
  const magic = magics.find((m) => m.bytes.every((v, i) => file[i] === v));
  if (!magic) {
    const s = String.fromCharCode(...file.subarray(0, 4));
    if (s === '\x0a\x0d\x0d\x0a') throw new Error('pcapng is not supported; save with tcpdump -w (classic pcap)');
    throw new Error('not a pcap file');
  }
  const le = magic.le;
  const rd32 = (o: number) =>
    le
      ? (file[o] | (file[o + 1] << 8) | (file[o + 2] << 16) | (file[o + 3] << 24)) >>> 0
      : u32be(file, o);
  const linktype = rd32(20);
  if (linktype !== 1) throw new Error(`unsupported link type ${linktype} (need Ethernet = 1)`);

  const frames: Frame[] = [];
  let off = 24;
  while (off + 16 <= file.length) {
    const tsSec = rd32(off);
    const tsUsec = rd32(off + 4);
    const caplen = rd32(off + 8);
    const len = rd32(off + 12);
    off += 16;
    if (off + caplen > file.length) break;
    const pkt = file.subarray(off, off + caplen);
    off += caplen;
    void len;

    const ethType = u16be(pkt, 12);
    let o = 14;
    if (ethType === 0x8100) {
      o += 4; // VLAN tag
    }
    const type = u16be(pkt, ethType === 0x8100 ? 16 : 12);
    if (type !== 0x0800) continue;

    const ihl = (pkt[o] & 0x0f) * 4;
    const proto = pkt[o + 9];
    if (proto !== 6) continue;
    const totalLen = u16be(pkt, o + 2);
    const srcIp = ip(pkt, o + 12);
    const dstIp = ip(pkt, o + 16);
    const t = o + ihl;
    const srcPort = u16be(pkt, t);
    const dstPort = u16be(pkt, t + 2);
    const seq = u32be(pkt, t + 4);
    const dataOff = ((pkt[t + 12] >> 4) & 0xf) * 4;
    const start = t + dataOff;
    const payloadEnd = Math.min(pkt.length, o + totalLen);
    const payload = start < payloadEnd ? pkt.subarray(start, payloadEnd) : new Uint8Array(0);
    frames.push({ srcIp, dstIp, srcPort, dstPort, seq, payload, ts: tsSec + tsUsec / 1e6 } as Frame & { ts: number });
  }

  return frames;
}

/**
 * Rebuild one direction's byte stream: sort by TCP sequence number, drop
 * retransmitted / overlapping bytes, and concatenate.  Wraparound is handled by
 * treating the first sequence as the origin and comparing 32-bit deltas.
 */
export function reassemble(frames: Frame[]): Uint8Array {
  const payloads = frames.filter((f) => f.payload.length > 0);
  if (payloads.length === 0) return new Uint8Array(0);

  // Work in *signed* deltas from the first frame we saw: that keeps a packet
  // that happens to be captured slightly early (lower sequence) in front of it,
  // and still handles 32-bit wraparound.
  const ref = payloads[0].seq;
  const signed = (a: number) => (a << 0);          // force int32
  const ordered = payloads
    .map((f) => ({ f, delta: signed((f.seq - ref) >>> 0) }))
    .sort((a, b) => a.delta - b.delta);

  const chunks: Uint8Array[] = [];
  let next = ordered[0].delta;                     // next absolute offset to fill
  for (const { f, delta } of ordered) {
    const end = delta + f.payload.length;
    if (end <= next) continue;                     // fully duplicate
    const skip = Math.max(0, next - delta);        // partially overlapping
    chunks.push(skip ? f.payload.subarray(skip) : f.payload);
    next = end;
  }

  const n = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}
