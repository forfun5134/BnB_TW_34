// UDP inbound dispatch + aux messages — evidence: packet-udp-review.md F04–F10/F19–F24,
// packet-gameplay.md §2.2–2.3.
//   aux messages (raw u16be inside segmentBody, not gameplay frames):
//     `00 05` probe (client→server, cfg25 gate; TW cfg25=0 → off) /
//             probe response (server→client, consumed by stage+228 → 5CAD3E count≥3; U03 residual = real endpoint)
//     `00 02` login continuation (server→client; login override 5CD778 accepts source=TCP host port+1,
//             closes aux, dialog state 1→3; timing = U11 residual external)
//   peer control `[00 00 idx]` / `[00 01 idx]` (CUDPPeerClient +32/+36; server reply = U02 external)
//   direct      `[01][localSlot][gameBody]` (gameBody ≤252; inbound strips 2 bytes → gameplay)
//   peer update `[00][slot]` (client inbound parser path; slot ≤12)
//   timestamp   `[04]` (manager+1956 update, no gameplay)
//   server-status (F10, CUDPPeerServer path, no wrapper): 36 bytes
//     u16be 1, u32 player, u16 mode, u32 attr, 2×(u32 peerKey, u16 port), u32, 2×(u8 slot + 3×u8 | u32 −1)
//   gameplay    gameBody = u16be opcode (F11 table 0–11; 5/6 known no-op M03)

export type UdpInbound =
  | { kind: 'probe' }
  | { kind: 'peer-control'; selector: 0 | 1; peerIndex: number }
  | { kind: 'peer-update'; slot: number }
  | { kind: 'direct'; slot: number; gameBody: Uint8Array }
  | { kind: 'timestamp' }
  | { kind: 'state'; body: State36 }
  | { kind: 'unknown'; bytes: Uint8Array };

export interface State36 {
  player: number;
  mode: number;
  attr: number;
  keys: [number, number];
  ports: [number, number];
  tail: number;
  slots: [number, number];
}

/** server → client aux `00 05` — probe response value (F19/F24 structurally evidenced consumer). */
export function buildProbeResponse(): Uint8Array {
  return Uint8Array.of(0x00, 0x05);
}

/** server → client aux `00 02` — login continuation (F20 value/source; timing = Server decision). */
export function buildLoginContinue(): Uint8Array {
  return Uint8Array.of(0x00, 0x02);
}

/** Dispatch one segmentBody (length + first bytes disambiguate the three `00 xx` families). */
export function parseUdpSegment(body: Uint8Array): UdpInbound {
  const b0 = body[0] ?? -1;
  const b1 = body[1] ?? -1;
  if (body.length === 2 && b0 === 0x00 && b1 === 0x05) return { kind: 'probe' };
  if (body.length === 3 && b0 === 0x00 && (b1 === 0x00 || b1 === 0x01)) {
    return { kind: 'peer-control', selector: b1 as 0 | 1, peerIndex: body[2]! };
  }
  if (body.length === 36 && b0 === 0x00 && b1 === 0x01) return { kind: 'state', body: parseState36(body) };
  if (b0 === 0x01 && body.length >= 2) {
    return { kind: 'direct', slot: b1, gameBody: body.subarray(2) };
  }
  if (b0 === 0x00 && body.length === 2 && b1 >= 0 && b1 <= 12) return { kind: 'peer-update', slot: b1 };
  if (b0 === 0x04 && body.length === 1) return { kind: 'timestamp' };
  return { kind: 'unknown', bytes: body };
}

/** F10 server-status body (36 bytes, big-endian fields). */
export function parseState36(b: Uint8Array): State36 {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u32 = (o: number) => dv.getUint32(o, false);
  const u16 = (o: number) => dv.getUint16(o, false);
  return {
    player: u32(2),
    mode: u16(6),
    attr: u32(8),
    keys: [u32(12), u32(18)],
    ports: [u16(16), u16(22)],
    tail: u32(24),
    slots: [b[28]!, b[32]!],
  };
}

/** gameBody header = u16be opcode (F11 dispatcher). */
export function gameplayOpcode(gameBody: Uint8Array): number {
  if (gameBody.length < 2) return -1;
  return ((gameBody[0]! << 8) | gameBody[1]!) >>> 0;
}
