// Prepare-stage room control codec — evidence: packet-match-lifecycle.md §2
//   C→S `85` Ready (builder 4FCF18): u8 ready(0/1); u32 eventCacheStamp (9192AC+136)
//   C→S `93` Start (builder 4FD1C5 + map segment 50B1C6):
//     u32 selectedMapIndex; u32 mapProperty; u8 zero; u32 requestedMapIndex; u8 mapGroupCheck;
//     [conditional: u8 mapDataCode; (code==0: u32 mapDataCrc)]  ← condition = client state;
//       parsed by REMAINDER (4 = no tail, 5 = code≠0, 9 = code+crc) — unambiguous
//     u32 eventCacheStamp
//   C→S `86` map change (4F9562, owner): u16 mapProperty; u32 selectedMapIndex
//   S→C `105` slot update (5012DD): u8 slot; blob[3] slotBits; u8 slotAttrB
//     slotBits[0] bits[4:2] ((x>>2)&7): 0 = not ready, 1 = ready, 7 = allowed third state,
//     2..6 invalid (4FCF18) — ready(1) sets field=1 → (bits & ~0x1C) | 4
//   S→C `114` Start ack (50151A): u8 result (clears pending 3; NOT the Game body)
//   S→C `111` map update (4FA2E6): u16 mapProperty; u32 mapIndex
//   S→C `115` Game switch (5015A8, NORMAL mode — ladder/special 10-slot block skipped):
//     u32 roundContext; u16 mapNameIndex; str mapText; u32 mapSelector;
//     u8 attrA; u8 attrB; u8 count;
//     count × (u8 slot, u8 attr104, u8 attr80, u8 attr92, u8 ignored, u32 userValue);
//     u8 hasEventData  (+ [≠0: smart event stream] — we always send 0)
//     Client validation (fail → InvalidMapReturnToLobby): mapText non-null AND prefix-matches
//     local name for mapNameIndex (empty string passes: strlen=0 compare) AND
//     5094E2(mapSelector) in-range (0 ≤ idx < local map count → selector 0 OK).
//     Server decisions: mapNameIndex=0, mapText="", mapSelector=0, roundContext=0, hasEventData=0.
import { Reader, decodeString, encodeString, readScalar, writeScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';
import { encodeBlobSlotBits } from './room';

const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

// --- C→S 85 Ready ---------------------------------------------------------------

export interface Ready85 {
  ready: number; // 0/1
  eventCacheStamp: number;
}

export function decodeReady85(r: Reader, degree: Degree): Ready85 {
  return { ready: readScalar(r, 1, degree), eventCacheStamp: readScalar(r, 4, degree) };
}

// --- C→S 93 Start ---------------------------------------------------------------

export interface Start93 {
  selectedMapIndex: number;
  mapProperty: number;
  zero: number;
  requestedMapIndex: number;
  mapGroupCheck: number;
  mapDataCode: number | null;
  mapDataCrc: number | null;
  eventCacheStamp: number;
}

export function decodeStart93(r: Reader, degree: Degree): Start93 {
  const selectedMapIndex = readScalar(r, 4, degree);
  const mapProperty = readScalar(r, 4, degree);
  const zero = readScalar(r, 1, degree);
  const requestedMapIndex = readScalar(r, 4, degree);
  const mapGroupCheck = readScalar(r, 1, degree);
  let mapDataCode: number | null = null;
  let mapDataCrc: number | null = null;
  if (r.remaining === 9) {
    mapDataCode = readScalar(r, 1, degree);
    mapDataCrc = readScalar(r, 4, degree); // code==0 branch
  } else if (r.remaining === 5) {
    mapDataCode = readScalar(r, 1, degree); // code≠0, no crc
  }
  // remaining 4 → no conditional tail
  return {
    selectedMapIndex, mapProperty, zero, requestedMapIndex, mapGroupCheck,
    mapDataCode, mapDataCrc, eventCacheStamp: readScalar(r, 4, degree),
  };
}

// --- C→S 86 map change ----------------------------------------------------------

export interface MapChange86 {
  mapProperty: number;
  mapIndex: number;
}

export function decodeMapChange86(r: Reader, degree: Degree): MapChange86 {
  return { mapProperty: readScalar(r, 2, degree), mapIndex: readScalar(r, 4, degree) };
}

// --- S→C replies -----------------------------------------------------------------

/** S→C `105`: u8 slot; blob[3] slotBits; u8 slotAttrB. */
export function buildSlotUpdate105(
  degree: Degree, slot: number, slotBits: [number, number, number], slotAttrB: number,
): Uint8Array {
  return concat([
    writeScalar(105, 2, degree),
    writeScalar(slot, 1, degree),
    encodeBlobSlotBits(slotBits, degree),
    writeScalar(slotAttrB, 1, degree),
  ]);
}

/** S→C `114`: u8 result (Start ack; Game transition is 115). */
export function buildStartAck114(degree: Degree, result: number): Uint8Array {
  return concat([writeScalar(114, 2, degree), writeScalar(result, 1, degree)]);
}

/** S→C `111`: u16 mapProperty; u32 mapIndex. */
export function buildMapUpdate111(degree: Degree, mapProperty: number, mapIndex: number): Uint8Array {
  return concat([
    writeScalar(111, 2, degree),
    writeScalar(mapProperty, 2, degree),
    writeScalar(mapIndex, 4, degree),
  ]);
}

export interface MapSyncEntry {
  slot: number;
  attr104: number;
  attr80: number;
  attr92: number;
  ignored: number;
  userValue: number;
}

export interface MapSync115 {
  roundContext: number;
  mapNameIndex: number;
  mapText: string;
  mapSelector: number;
  attrA: number;
  attrB: number;
  entries: MapSyncEntry[];
}

/** S→C `115` normal-mode body (no ladder slot block, no event stream). */
export function buildMapSync115(degree: Degree, m: MapSync115): Uint8Array {
  const parts: Uint8Array[] = [
    writeScalar(115, 2, degree),
    writeScalar(m.roundContext, 4, degree),
    writeScalar(m.mapNameIndex, 2, degree),
    encodeString(m.mapText, degree),
    writeScalar(m.mapSelector, 4, degree),
    writeScalar(m.attrA, 1, degree),
    writeScalar(m.attrB, 1, degree),
    writeScalar(m.entries.length, 1, degree),
  ];
  for (const e of m.entries) {
    parts.push(
      writeScalar(e.slot, 1, degree), writeScalar(e.attr104, 1, degree),
      writeScalar(e.attr80, 1, degree), writeScalar(e.attr92, 1, degree),
      writeScalar(e.ignored, 1, degree), writeScalar(e.userValue, 4, degree),
    );
  }
  parts.push(writeScalar(0, 1, degree)); // hasEventData = 0 (Server decision)
  return concat(parts);
}
