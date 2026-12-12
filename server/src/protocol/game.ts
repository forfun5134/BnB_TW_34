// Game-stage packets — evidence: packet-match-lifecycle §3 + packet-gameplay
//   S→C `137` game start init (RX 0x51EE2C → shared reader sub_51DE10 @ CA.exe.c:252922):
//     u32 clockArgument   → 50C54F two timer objects +20 (stored value; time math uses +16)
//     u32 gameToken       → GameStage+10476 (UDP T = low 8; P generated client-side 62A5DF)
//     u32 timerA; u32 timerB → ×1000 → +14708/+14712 (+14708≠0 gates client TX126, C37)
//     u8  tickMode        → ≠0 → fixed 30ms step, else cfg(56)+144440
//     u32 udpServerIPv4; u16 udpServerPort → 0 IPv4 = skip remote endpoint, port still read
//     u8  localPeerAttribute → 67630E → peer manager +1948
//     repeat PEER_SLOTS_137 (= 50CF08()+2) entries: u8 peerPresent;
//       present≠0 → 3 × (u32 peerIPv4, u16 peerPort)  [assembled client-side, no wire pad]
//     50CF08() = CMapPublicValue record0 dword[1] (ctor table sub_52559A @ CA.exe.c:258807
//     = {12,8,...}; CGameStage::sub_51E591 @ CA.exe.c:253286 copies record0 inline before
//     137 is read → i = 8 → 10 entries; Shop/Square stages copy other records, not Game).
//   C→S `126` spawn/slot notice (builder sub_51A70F @ CA.exe.c:250213): 4 × u8 via 720A40
//     (writer widths: packet-protocol §87–89 — 720A40=u8/720A60=u16/720A80=u32);
//     sent by the client only after +14708≠0 (i.e. after a 137). Semantics of the four
//     bytes (a2, a3, firstFreeSlot, a4) are unevidenced — decode + record only, and the
//     offline evidence shows no server response (unknown replies are not invented).
// IPv4 on the wire follows the 51DE10 consumer: `hostlong = read_u32(); …
// htonl(hostlong) → socket` — the receiver byte-swaps, so the wire value is the
// big-endian form a<<24|b<<16|c<<8|d (same convention as config parseIpv4 /
// S→C 7 redirect: 127.0.0.1 → 0x7F000001).
import { Reader, readScalar, writeScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

/** Peer-entry count on the wire: 50CF08() + 2 = 8 + 2 (see header evidence). */
export const PEER_SLOTS_137 = 10;

export interface PeerAddr {
  ipv4: number; // dword-cast of network bytes (127.0.0.1 → 0x0100007F)
  port: number;
}

export interface StartPeer137 {
  present: boolean;
  /** Exactly 3 slots per present entry; unused slots stay 0 (client skips zeros). */
  addrs: PeerAddr[];
}

export interface StartInit137 {
  clockArgument: number;
  gameToken: number;
  timerA: number;
  timerB: number;
  tickMode: number;
  udpServerIPv4: number;
  udpServerPort: number;
  localPeerAttribute: number;
  peers: StartPeer137[]; // exactly PEER_SLOTS_137
}

/** S→C `137` full body (opcode + schema per sub_51DE10 read order). */
export function buildStartInit137(degree: Degree, m: StartInit137): Uint8Array {
  if (m.peers.length !== PEER_SLOTS_137) {
    throw new Error(`137 needs exactly ${PEER_SLOTS_137} peers, got ${m.peers.length}`);
  }
  const parts: Uint8Array[] = [
    writeScalar(137, 2, degree),
    writeScalar(m.clockArgument >>> 0, 4, degree),
    writeScalar(m.gameToken >>> 0, 4, degree),
    writeScalar(m.timerA >>> 0, 4, degree),
    writeScalar(m.timerB >>> 0, 4, degree),
    writeScalar(m.tickMode & 0xff, 1, degree),
    writeScalar(m.udpServerIPv4 >>> 0, 4, degree),
    writeScalar(m.udpServerPort & 0xffff, 2, degree),
    writeScalar(m.localPeerAttribute & 0xff, 1, degree),
  ];
  for (const peer of m.peers) {
    parts.push(writeScalar(peer.present ? 1 : 0, 1, degree));
    if (peer.present) {
      if (peer.addrs.length !== 3) throw new Error(`137 peer needs 3 addrs, got ${peer.addrs.length}`);
      for (const a of peer.addrs) {
        parts.push(writeScalar(a.ipv4 >>> 0, 4, degree), writeScalar(a.port & 0xffff, 2, degree));
      }
    }
  }
  return concat(parts);
}

/** Parse a dotted IPv4 into the 137 wire dword (BE form — receiver applies htonl). */
export function ipv4ToWireDword(address: string): number {
  const parts = address.split('.').map(Number);
  if (parts.length !== 4 || parts.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return 0;
  const [a, b, c, d] = parts as [number, number, number, number];
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

export interface Spawn126 {
  a: number;
  b: number;
  slot: number;
  c: number;
}

/** C→S `126` — 4 × u8 (720A40 writes; reader 51A70F sends a2, a3, freeSlot, a4). */
export function decodeSpawn126(r: Reader, degree: Degree): Spawn126 {
  return {
    a: readScalar(r, 1, degree),
    b: readScalar(r, 1, degree),
    slot: readScalar(r, 1, degree),
    c: readScalar(r, 1, degree),
  };
}
