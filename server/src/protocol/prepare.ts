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
import { Reader, concat, decodeString, encodeString, readScalar, writeScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';
import { encodeBlobSlotBits } from './room';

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

// ---------------------------------------------------------------------------
// Host ops & leave — evidence: match-lifecycle §pending table (90/88/87 builders
// 4F975D/4F9697/4F95F2), §104 (4D9BB1 read order), dispatch-matrix 107/108/109.
// ---------------------------------------------------------------------------

/** C→S `78` — leave room. 【證據】62F476: session reset then bodyless 78 (no fields). */
export function decodeLeave78(body: Reader): number {
  return body.remaining; // caller logs; body must be empty on the wire
}

/** C→S `87` — character-select nibble: `u8 (localPlayerIndex<<4 | selectionNibble)`
 *  (builder 4F95F2: `a3 & 0xF | 16*a2`). */
export function decodeCharSel87(body: Reader, degree: Degree): { localIndex: number; nibble: number } {
  const packed = readScalar(body, 1, degree);
  return { localIndex: (packed >> 4) & 0x0f, nibble: packed & 0x0f };
}

/** C→S `88` — selection: `u8 localPlayerIndex, u8 selection` (builder 4F9697). */
export function decodeCharSel88(body: Reader, degree: Degree): { localIndex: number; selection: number } {
  const localIndex = readScalar(body, 1, degree);
  const selection = readScalar(body, 1, degree);
  return { localIndex, selection };
}

/** C→S `90` — host slot open/close: `u8 (roomSlot<<4 | flags)` (builder 4F975D;
 *  local optimistic applies flags bit0 to slotBits[0] bit0). */
export function decodeSlotToggle90(body: Reader, degree: Degree): { roomSlot: number; flags: number } {
  const packed = readScalar(body, 1, degree);
  return { roomSlot: (packed >> 4) & 0x0f, flags: packed & 0x0f };
}

/** S→C `104` — remove player: `u8 slot, u32 playerKey, u8 kicked`
 *  (handler 4D9BB1 read order u8→u32→u8; kicked 0 = LeaveSession, ≠0 = BannedBySuperChief). */
export function buildRemovePlayer104(
  degree: Degree, slot: number, playerKey: number, kicked: number,
): Uint8Array {
  return concat([
    writeScalar(104, 2, degree), writeScalar(slot, 1, degree),
    writeScalar(playerKey >>> 0, 4, degree), writeScalar(kicked, 1, degree),
  ]);
}

/** S→C `107` — nibble update: `u8 (slot<<4|lowNibble), u8 attrB, u8 (otherSlot<<4|attrNibble)`
 *  (handler 4FBE7D: byte2 → 62B617 slot+20 = slotAttrB; otherSlot 15 = documented no-op).
 *  【Server 決定】C→S 87 carries no attr/second-slot → attrB = server slotAttrB (0),
 *  otherSlot = 15 (skip second slot — the documented sentinel). */
export function buildCharSel107(
  degree: Degree, slot: number, nibble: number, attrB: number, otherSlot = 15, otherNibble = 0,
): Uint8Array {
  return concat([
    writeScalar(107, 2, degree),
    writeScalar(((slot & 0x0f) << 4) | (nibble & 0x0f), 1, degree),
    writeScalar(attrB & 0xff, 1, degree),
    writeScalar((((otherSlot & 0x0f) << 4) | (otherNibble & 0x0f)) & 0xff, 1, degree),
  ]);
}

/** S→C `108` — selection update: `u8 slot, u8 selection, u8 trailing`
 *  (handler 4FA757: selection → slotBits[1] low 6 bits; trailing read-unused). */
export function buildCharSel108(degree: Degree, slot: number, selection: number, trailing = 0): Uint8Array {
  return concat([
    writeScalar(108, 2, degree), writeScalar(slot, 1, degree),
    writeScalar(selection, 1, degree), writeScalar(trailing, 1, degree),
  ]);
}

/** S→C `109` — slot open/close: `u8 (slot<<4 | flags)` (handler 4F9108: flags bit0 →
 *  slotBits[0] bit0; host-only pending clear is client-side). */
export function buildSlotToggle109(degree: Degree, roomSlot: number, flags: number): Uint8Array {
  return concat([
    writeScalar(109, 2, degree),
    writeScalar((((roomSlot & 0x0f) << 4) | (flags & 0x0f)) & 0xff, 1, degree),
  ]);
}

// ---------------------------------------------------------------------------
// Ban/kick vote chain — evidence: match-lifecycle §離房、踢人請求與投票:
//   C→S 91 builder 5031B5 (`u32 targetPlayerKey, u8 hasSuperChief`);
//   S→C 112 handler 502AE6 (`u32 targetPlayerKey, str displayText`) → C→S 92
//   (`u32 targetPlayerKey, u8 agree`, 1=yes 0=no);
//   S→C 113 handler 504DBE (`u8 subtype`; 2/3/5 additionally read `str`).
// ---------------------------------------------------------------------------

/** C→S `91` — kick/ban request (target looked up by FULL playerKey, not slot). */
export function decodeKick91(body: Reader, degree: Degree): { targetKey: number; hasSuperChief: number } {
  const targetKey = readScalar(body, 4, degree) >>> 0;
  const hasSuperChief = readScalar(body, 1, degree);
  return { targetKey, hasSuperChief };
}

/** C→S `92` — vote reply to a 112 prompt (1 = agree, 0 = decline). */
export function decodeVote92(body: Reader, degree: Degree): { targetKey: number; agree: number } {
  const targetKey = readScalar(body, 4, degree) >>> 0;
  const agree = readScalar(body, 1, degree);
  return { targetKey, agree };
}

/** S→C `112` — BanAgree dialog prompt. 【Server 決定】displayText = target's account
 *  name (client uses the FULL key for lookup; text is display-only). */
export function buildBanPrompt112(degree: Degree, targetKey: number, displayText: string): Uint8Array {
  return concat([
    writeScalar(112, 2, degree),
    writeScalar(targetKey >>> 0, 4, degree),
    encodeString(displayText, degree),
  ]);
}

/** S→C `113` — ban result message. subtype 2 = BanUser / 3 = CannotBan carry `str`
 *  (504DBE: only 2/3/5 read a tail string); 0/1/7 are tail-less.
 *  【Server 決定】success → 2, failure → 3, text = target's account name. */
export function buildBanResult113(degree: Degree, subtype: number, text?: string): Uint8Array {
  const parts = [writeScalar(113, 2, degree), writeScalar(subtype, 1, degree)];
  if ((subtype === 2 || subtype === 3 || subtype === 5) && text !== undefined) {
    parts.push(encodeString(text, degree));
  }
  return concat(parts);
}

// ---------------------------------------------------------------------------
// Server notifications — evidence: packet-match-lifecycle §踢人請求與投票 (C69/C70):
//   S→C 118 handler 502D04: u8 subtype — 0 BanChiefWarning / 1 BanChiefOddSlotWarning
//     additionally read u16 warningValue (formatted into the warning; unit unevidenced),
//     warning only (no leave); 2 BanChiefNotStart / 3 BanChiefOddSlot / 4 BanChiefNoPlay
//     have no tail and reset + schedule return + 62F476 (client sends 78); other values
//     read no tail and take no leave branch.
//   S→C 119 handler 4FD63F: reset first, then u8 reason — 0 BanCauseNoChief /
//     1 BanCauseNoPlayerInPlayWith / 2 BanCauseLoseTournament; every value schedules
//     the return stage + 62F476 (client leaves).
//   Server decisions (official triggers external, E06): a 91 whose target is the room
//   chief → 118 subtype 2 to the requester only; a 91 arriving while the room has no
//   chief (slot 0 empty) → 119 reason 0 to the requester only.
// ---------------------------------------------------------------------------

/** S→C `118` — chief-ban notice (subtype 0/1 carry a trailing u16 warningValue). */
export function buildBanNotice118(degree: Degree, subtype: number, warningValue = 0): Uint8Array {
  const parts = [writeScalar(118, 2, degree), writeScalar(subtype & 0xff, 1, degree)];
  if (subtype === 0 || subtype === 1) {
    parts.push(writeScalar(warningValue & 0xffff, 2, degree));
  }
  return concat(parts);
}

/** S→C `119` — ban cause (bare u8 reason). */
export function buildBanCause119(degree: Degree, reason: number): Uint8Array {
  return concat([writeScalar(119, 2, degree), writeScalar(reason & 0xff, 1, degree)]);
}

// ---------------------------------------------------------------------------
// r102 (C132/C134) — chat-command slot/title requests:
//   C→S `94` title-only change (chat cmd 27 = "/rt" + "/방제", sub_7E3D12 table):
//     str title; leader gate = sub_62C6C5 (client blocks non-leaders with
//     RoomLeaderOnly before TX); args >22 → truncate to 21 bytes (sub_4189C7,
//     same sanitize the 83 path documents). Reply = S→C 94 field echo (C19).
//   C→S `89` Prepare AI/strategy slot config (4 builders sub_505BD7/506254/
//     507D72/50803B): u8 roomValue(sub_62C6C5), u8 slotOrParam, u8 flag,
//     u8 slotValue(sub_62ADAC). AIBattle cmd map 4004-4007 → (slot,1),
//     4104-4107 → (slot,0); single-flight gate *(this+3724). Record-only —
//     AI-slot semantics = E01 external.
//   C→S `96` Practice slot toggle (CPrepareStagePractice cmds 3600-3607 →
//     (slot,1), 3700-3707 → (slot,0)): u8 slot; u8 flag; gated on slot
//     occupancy sub_62A6DE + slotValue sub_62ADAC range checks. Record-only.
// ---------------------------------------------------------------------------

/** C→S `94` — title-only change payload (str title). */
export function decodeTitleReq94(r: Reader, degree: Degree): { title: string } {
  return { title: decodeString(r, degree) };
}

/** C→S `89` — Prepare slot config (u8×4). */
export function decodeSlotCfg89(
  r: Reader, degree: Degree,
): { roomValue: number; param: number; flag: number; slotValue: number } {
  return {
    roomValue: readScalar(r, 1, degree),
    param: readScalar(r, 1, degree),
    flag: readScalar(r, 1, degree),
    slotValue: readScalar(r, 1, degree),
  };
}

/** C→S `96` — Practice slot toggle (u8 slot, u8 flag). */
export function decodePracticeSlot96(r: Reader, degree: Degree): { slot: number; flag: number } {
  return { slot: readScalar(r, 1, degree), flag: readScalar(r, 1, degree) };
}
