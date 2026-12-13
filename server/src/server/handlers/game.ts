// Game-stage handlers — the S→C 137 start-init payload builder (consumed by the
// Prepare 93 start chain) and the record-only C→S 126 notice.
// Evidence: packet-match-lifecycle §3, C121 (137 read order + 10-entry peer loop, 126 = 4×u8).
import { onOpcode } from '../registry';
import {
  decodeCacheRebuild108,
  decodeCacheRebuild135,
  decodeExchangeAction100,
  decodeItemState99,
  decodeShopPass101,
  decodeSpawn126,
  ipv4ToWireDword,
  PEER_SLOTS_137,
  type StartInit137,
  type StartPeer137,
} from '../../protocol/game';
import { getUdpState } from './session';
import { PORT, REDIRECT_IPV4 } from '../../config';
import type { Room } from '../rooms';
import type { Connection } from '../connection';

/** Build the S→C 137 start-init payload for a room. 【Server 決定】field values
 *  (offline evidence fixes the schema, not the values): clockArgument=0 (meaning
 *  unevidenced — 50C54F only stores it at timer +20), gameToken=0x54570001 (low8 = UDP T;
 *  peer UDP relay not implemented yet), timerA=60 (×1000 → +14708=60000ms; MUST be ≠0 —
 *  +14708 gates the client's TX126, C37), timerB=0, tickMode=1 (client takes the fixed
 *  30ms step instead of its cfg(56)+144440 branch), udp endpoint = this server's own UDP
 *  (F09: TCP port+1; IPv4 from the deployment profile), localPeerAttribute=0. Peer
 *  entries: room slots 0..7 from membership (slots 8..9 have no session record → absent);
 *  addresses = per-source-IP UDP endpoint map (the UDP side carries no userId, so
 *  same-IP members share the last-seen endpoint), unused address slots stay zero
 *  (676434 skips the zero sentinel). */
export function buildGameStartInit(room: Room): StartInit137 {
  const udp = getUdpState();
  const bySlot = new Map<number, Connection>();
  for (const [member, slot] of room.slots) bySlot.set(slot, member);
  const peers: StartPeer137[] = [];
  for (let slot = 0; slot < PEER_SLOTS_137; slot++) {
    const member = bySlot.get(slot);
    if (!member) {
      peers.push({ present: false, addrs: [] });
      continue;
    }
    const ip = member.remoteAddress();
    const ep = ip && udp ? udp.endpoints.get(ip) : undefined;
    peers.push({
      present: true,
      addrs: [
        { ipv4: ep ? ipv4ToWireDword(ep.address) : 0, port: ep?.port ?? 0 },
        { ipv4: 0, port: 0 },
        { ipv4: 0, port: 0 },
      ],
    });
  }
  return {
    clockArgument: 0,
    gameToken: 0x54570001,
    timerA: 60,
    timerB: 0,
    tickMode: 1,
    udpServerIPv4: REDIRECT_IPV4,
    udpServerPort: (PORT + 1) & 0xffff,
    localPeerAttribute: 0,
    peers,
  };
}

/** C→S `126` — Game spawn/slot notice (4×u8; the client only sends it after a 137 set
 *  +14708≠0 — C37). The four bytes' meaning is unevidenced, and the offline evidence
 *  shows no server reply — decode and record only 【Server 決定】(unknown responses are
 *  not invented). */
onOpcode(126, (_conn, _opcode, body) => {
  const req = decodeSpawn126(body, 2);
  console.log(
    `[game] spawn 126 a=${req.a} b=${req.b} slot=${req.slot} c=${req.c} — recorded, no reply`,
  );
});

// --- C→S 99 / 100 / 101 (C137 / C138) -----------------------------------------

/** C→S `99` — slot item-state list `u8 slot, u16 n, n×(u32×3)` (C137). The
 *  triples mirror the client's per-item container; no S→C 99 exists → record-only. */
onOpcode(99, (_conn, _opcode, body) => {
  const req = decodeItemState99(body, 2);
  console.log(
    `[game] item state 99 slot=${req.slot} n=${req.triples.length} — recorded, no reply`,
  );
});

/** C→S `100` — CExchangeStage action `u8 kind` (1/2/5 evidenced; C138). */
onOpcode(100, (_conn, _opcode, body) => {
  const req = decodeExchangeAction100(body, 2);
  console.log(`[game] exchange action 100 kind=${req.kind} — recorded, no reply`);
});

/** C→S `101` — shop Nexon-pass dialog submission `str` (C138). */
onOpcode(101, (_conn, _opcode, body) => {
  const req = decodeShopPass101(body, 2);
  console.log(`[game] shop pass 101 len=${req.text.length} — recorded, no reply`);
});

// --- C146 CGameMsgCache rebuild family (C44; all record-only) -----------------

/** C→S `108` — slot-record rebuild from the *(this+31) table (7 fields). */
onOpcode(108, (_conn, _opcode, body) => {
  const rec = decodeCacheRebuild108(body, 2);
  console.log(
    `[game] C→S 108 head=0x${rec.head.toString(16)} a=${rec.a} … f=${rec.f} — recorded, no reply`,
  );
});

/** C→S `135` — sibling rebuild from the *(this+34) table (rec8 = u8). */
onOpcode(135, (_conn, _opcode, body) => {
  const rec = decodeCacheRebuild135(body, 2);
  console.log(
    `[game] C→S 135 head=0x${rec.head.toString(16)} a=${rec.a} … f=${rec.f} — recorded, no reply`,
  );
});
