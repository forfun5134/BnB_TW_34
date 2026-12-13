// Lobby/Prepare room codec — evidence:
//   C→S `80` create (gameplay §1 + builder 4F2D3A): u8 localPlayerCount, count×u8 playerChoice
//     (12 if sub_4E3974&&sub_621479 else playerChoice), u32 value (50B00C)
//   C→S `76` join (gameplay §1 + builder 4E6C69/4EA384): u16 roomListKey, u32 roomValue,
//     then ONE of three variants by raw peek at degree 2:
//       invite (4EA384):  raw u8=0  → wire 0x5A; u8 count; count×u8 choice  (no password)
//       type128 (621479): raw u8=1  → wire 0x5B; str password; u8 count; choices
//       plain join:        str password first (u16len^0xA569 high byte = 0xA5.. — never 0x5A/0x5B
//                          for legal len ≤0x7FFF, so the peek is unambiguous); u8 count; choices
//   S→C `82` create result (gameplay §1): u8 result; 0 → u16 roomListKey, u32 roomValue,
//     u8 attrA, u8 attrB, u8 fireIconFlag; errors 1..11 = message keys
//   S→C `83` join result: u8 result; 0 → u8 fireIconFlag, u16 roomListKey, u8 attrB, u8 attrA
//     (roomValue NOT on wire — client resolves it from lobby cache by key);
//     errors 1..8 = WrongPassword(1), CantJoinRoom(2), …
//   C→S `83` Prepare modify (match-lifecycle): short `str title; str password`;
//     long + `u8 roomOption; u8 roomType` (remainder==2 decides — no ambiguity)
//   S→C `94` Prepare room info: category ∈ {43..71, 80, 81} → short; else long.
//     Our channels carry small category values (L13 unknown, none in those sets) → long form
//     【Server 決定】.
//   S→C `103` set player (match-lifecycle C76 schema; Prepare reader = CSetPlayerOnPreparePacket
//     = body + CSlotAccessoryPacket tail):
//     slot:u8, playerKey:u32, joinIndicator:u8, slotAttrA:u8, slotAttrB:u8, unassignedByte:u8,
//     [joinIndicator≠0: extra:u8], slotBits:blob[3], user:UserBody, postUserValue:u32,
//     postUserFlag:u8, [cfg(13): str extraUserText; u32 extraUserValue]
//     UserBody: str name; u8,u8,u32; u16,u32,u32,u32,u32; u8,u32; [cfg(30): str];
//               u16,u16,u16; [6214E5(): u16]  ← 6214E5 = category 120/121 (C100 就緒閘);
//               our channels ≠120/121 → final u16 OMITTED 【Server 決定】
//     Accessory tail: u16 lead; u8 countA; countA×(u8,u16); u8 countB; countB×(u32×3);
//                     u8,u8,u32; u8 countC; countC×(u32×3)
// TW cfg: cfg(13)=1, cfg(30)=1 → both conditional blocks PRESENT.
import { Reader, decodeString, encodeString, readScalar, writeScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

// --- C→S 80 create -------------------------------------------------------------

export interface CreateRoom80 {
  choices: number[];
  value: number;
}

export function decodeCreate80(r: Reader, degree: Degree): CreateRoom80 {
  const count = readScalar(r, 1, degree);
  const choices: number[] = [];
  for (let i = 0; i < count; i++) choices.push(readScalar(r, 1, degree));
  return { choices, value: readScalar(r, 4, degree) };
}

export function buildCreate80(req: CreateRoom80, degree: Degree): Uint8Array {
  const parts = [writeScalar(80, 2, degree), writeScalar(req.choices.length, 1, degree)];
  for (const c of req.choices) parts.push(writeScalar(c, 1, degree));
  parts.push(writeScalar(req.value, 4, degree));
  return concat(parts);
}

// --- C→S 76 join ---------------------------------------------------------------

export type JoinVariant76 =
  | { variant: 'manual'; key: number; value: number; password: string; choices: number[] }
  | { variant: 'type128'; key: number; value: number; password: string; choices: number[] }
  | { variant: 'invite'; key: number; value: number; choices: number[] };

export function decodeJoin76(r: Reader, degree: Degree): JoinVariant76 {
  const key = readScalar(r, 2, degree);
  const value = readScalar(r, 4, degree);
  const raw = r.buf[r.pos] ?? -1;
  const readChoices = (): number[] => {
    const count = readScalar(r, 1, degree);
    const out: number[] = [];
    for (let i = 0; i < count; i++) out.push(readScalar(r, 1, degree));
    return out;
  };
  if (degree === 2 && raw === 0x5a) {
    r.pos += 1; // u8=0
    return { variant: 'invite', key, value, choices: readChoices() };
  }
  if (degree === 2 && raw === 0x5b) {
    r.pos += 1; // u8=1 (type128 flag)
    return { variant: 'type128', key, value, password: decodeString(r, degree), choices: readChoices() };
  }
  return { variant: 'manual', key, value, password: decodeString(r, degree), choices: readChoices() };
}

// --- S→C 82 / 83 results --------------------------------------------------------

export function buildCreateResult82(
  degree: Degree, result: number, key = 0, value = 0, attrA = 0, attrB = 0, fireIcon = 0,
): Uint8Array {
  const parts = [writeScalar(82, 2, degree), writeScalar(result, 1, degree)];
  if (result === 0) {
    parts.push(writeScalar(key, 2, degree), writeScalar(value, 4, degree));
    parts.push(writeScalar(attrA, 1, degree), writeScalar(attrB, 1, degree), writeScalar(fireIcon, 1, degree));
  }
  return concat(parts);
}

export function buildJoinResult83(
  degree: Degree, result: number, fireIcon = 0, key = 0, attrB = 0, attrA = 0,
): Uint8Array {
  const parts = [writeScalar(83, 2, degree), writeScalar(result, 1, degree)];
  if (result === 0) {
    parts.push(writeScalar(fireIcon, 1, degree), writeScalar(key, 2, degree));
    parts.push(writeScalar(attrB, 1, degree), writeScalar(attrA, 1, degree));
  }
  return concat(parts);
}

// --- C→S 83 Prepare modify / S→C 94 --------------------------------------------

export interface PrepareField83 {
  title: string;
  password: string;
  roomOption: number | null; // long form only
  roomType: number | null;
}

export function decodePrepare83(r: Reader, degree: Degree): PrepareField83 {
  const title = decodeString(r, degree);
  const password = decodeString(r, degree);
  if (r.remaining >= 2) {
    return { title, password, roomOption: readScalar(r, 1, degree), roomType: readScalar(r, 1, degree) };
  }
  return { title, password, roomOption: null, roomType: null };
}

export function buildPrepareField94(degree: Degree, f: PrepareField83): Uint8Array {
  const parts = [writeScalar(94, 2, degree), encodeString(f.title, degree), encodeString(f.password, degree)];
  if (f.roomOption !== null && f.roomType !== null) {
    parts.push(writeScalar(f.roomOption, 1, degree), writeScalar(f.roomType, 1, degree));
  }
  return concat(parts);
}

// --- S→C 103 set player (+ Prepare accessory tail) -------------------------------

export interface UserBody {
  name: string;
  // fixed sequence: u8,u8,u32 | u16,u32,u32,u32,u32 | u8,u32 | cfg30 str | u16,u16,u16
  fields: number[]; // [u8, u8, u32, u16, u32, u32, u32, u32, u8, u32] — zeros by default
  extra30: string; // cfg(30)=1 → present
  tail16: [number, number, number]; // u16×3; final conditional u16 omitted (category ≠120/121)
}

export interface SetPlayer103 {
  slot: number;
  playerKey: number;
  joinIndicator: number;
  slotAttrA: number;
  slotAttrB: number;
  unassignedByte: number;
  extra: number | null; // present iff joinIndicator ≠ 0
  slotBits: [number, number, number];
  user: UserBody;
  postUserValue: number;
  postUserFlag: number;
  extraUserText: string; // cfg(13)=1 → present
  extraUserValue: number;
}

export function buildSetPlayer103(degree: Degree, p: SetPlayer103): Uint8Array {
  const parts: Uint8Array[] = [
    writeScalar(103, 2, degree),
    writeScalar(p.slot, 1, degree),
    writeScalar(p.playerKey, 4, degree),
    writeScalar(p.joinIndicator, 1, degree),
    writeScalar(p.slotAttrA, 1, degree),
    writeScalar(p.slotAttrB, 1, degree),
    writeScalar(p.unassignedByte, 1, degree),
  ];
  if (p.joinIndicator !== 0) parts.push(writeScalar(p.extra ?? 0, 1, degree));
  parts.push(encodeBlobSlotBits(p.slotBits, degree)); // slotBits = blob[3] (2+1 chunks at degree>0)
  // UserBody
  const u = p.user;
  const f = u.fields;
  parts.push(
    encodeString(u.name, degree),
    writeScalar(f[0] ?? 0, 1, degree), writeScalar(f[1] ?? 0, 1, degree), writeScalar(f[2] ?? 0, 4, degree),
    writeScalar(f[3] ?? 0, 2, degree), writeScalar(f[4] ?? 0, 4, degree), writeScalar(f[5] ?? 0, 4, degree),
    writeScalar(f[6] ?? 0, 4, degree), writeScalar(f[7] ?? 0, 4, degree),
    writeScalar(f[8] ?? 0, 1, degree), writeScalar(f[9] ?? 0, 4, degree),
    encodeString(u.extra30, degree), // cfg(30)=1
    writeScalar(u.tail16[0], 2, degree), writeScalar(u.tail16[1], 2, degree), writeScalar(u.tail16[2], 2, degree),
    // final [6214E5(): u16] omitted — our category ≠120/121
  );
  parts.push(writeScalar(p.postUserValue, 4, degree), writeScalar(p.postUserFlag, 1, degree));
  parts.push(encodeString(p.extraUserText, degree), writeScalar(p.extraUserValue, 4, degree)); // cfg(13)=1
  // CSlotAccessoryPacket tail: u16 lead, u8 countA + (u8,u16)×, u8 countB + (u32×3)×, u8,u8,u32, u8 countC + (u32×3)×
  parts.push(
    writeScalar(0, 2, degree), // accessoryLead
    writeScalar(0, 1, degree), // countA = 0
    writeScalar(0, 1, degree), // countB = 0
    writeScalar(0, 1, degree), writeScalar(0, 1, degree), writeScalar(0, 4, degree), // fixed u8,u8,u32
    writeScalar(0, 1, degree), // countC = 0
  );
  return concat(parts);
}

/** slotBits is blob[3]: chunked 2+1 with field masks at degree>0 (protocol §2 blob). */
export function encodeBlobSlotBits(bits: [number, number, number], degree: Degree): Uint8Array {
  const raw = Uint8Array.from(bits);
  if (degree === 0) return raw;
  // 3 bytes → one 2-chunk + one 1-chunk: LE read → xor → BE write
  const mask2 = 0xa569;
  const w2 = ((raw[0]! | (raw[1]! << 8)) ^ mask2) >>> 0;
  const out = new Uint8Array(3);
  out[0] = (w2 >>> 8) & 0xff;
  out[1] = w2 & 0xff;
  out[2] = (raw[2]! ^ 0x5a) & 0xff;
  return out;
}

// --- C→S 77 auto-join / S→C 84 find-empty result --------------------------------
// Evidence: packet-gameplay §1 (lobby), C122 (r95):
//   C→S 77 builder 4E86E4: u8 localPlayerCount, count×u8 playerChoice (4E865F —
//     channel-128 special writes 12), u8 joinType (cfg61 registry value else
//     a2-null?8:2; UI cmds 0x7DC→8 / 0x7DF→2 / 0x7DD→CSelectAutoJoinTypeDlg);
//     vtable+252(this,1) sets the lobby wait flag.
//   S→C 84 reader 4E62D9: u8 result — 0: u16 roomListKey, u32 value (read-unused),
//     u8 attrB, u8 attrA → reset + room lookup + strategy+20 (Normal 4F2C2E reads
//     nothing more) → schedule Prepare; 2 CantFindEmptyRoom; 3 InvalidGrade;
//     4 InvalidLucci; 5 InvalidGachapon; 6 DontHaveTMItemJoin; 7 UserRejectJoinSession;
//     8 InvalidLevel; 1 & >8 = bare no-op. vtable+252(this,0) clears the wait flag.

export interface AutoJoin77 {
  count: number;
  choices: number[];
  joinType: number;
}

export function decodeAutoJoin77(r: Reader, degree: Degree): AutoJoin77 {
  const count = readScalar(r, 1, degree);
  const choices: number[] = [];
  for (let i = 0; i < count; i++) choices.push(readScalar(r, 1, degree));
  const joinType = readScalar(r, 1, degree);
  return { count, choices, joinType };
}

/** S→C `84` — find-empty-room result (result 0 carries the room tail). */
export function buildFindEmpty84(
  degree: Degree, result: number,
  room?: { key: number; value: number; attrA: number; attrB: number },
): Uint8Array {
  const parts = [writeScalar(84, 2, degree), writeScalar(result, 1, degree)];
  if (result === 0 && room) {
    parts.push(
      writeScalar(room.key, 2, degree),
      writeScalar(room.value >>> 0, 4, degree),
      writeScalar(room.attrB & 0xff, 1, degree), // read order: attrB first (gameplay §1)
      writeScalar(room.attrA & 0xff, 1, degree),
    );
  }
  return concat(parts);
}

// --- C→S 86 detail request / S→C 86 room detail ---------------------------------
// Evidence: C122 (r95):
//   C→S 86 request builder 4D3BA3: u16 roomListKey, single-flight gate (+2550),
//     4D3523 refreshes the slot buttons while pending.
//   S→C 86 reader 4E51B3: u8 valid (0 → NotValidRoomInfo message); valid≠0 → strategy
//     vtable+28 → Normal CNormalLobbyStrategy 4F319F: 8 × u8 present
//     [≠0: u8 attribute, str playerText, u16 attribute, u8 attribute, u8 attribute],
//     then u32 tail → CRoomDetailInfoDialog.

/** C→S `86` detail request — returns the targeted roomListKey. */
export function decodeDetailRequest86(r: Reader, degree: Degree): number {
  return readScalar(r, 2, degree);
}

export interface RoomDetailSlot {
  present: boolean;
  attr: number;
  playerText: string;
  attr16: number;
  attr2: number;
  attr3: number;
}

/** S→C `86` — room detail (valid=0 → bare error form). */
export function buildRoomDetail86(
  degree: Degree, valid: number, slots: RoomDetailSlot[], tail = 0,
): Uint8Array {
  const parts = [writeScalar(86, 2, degree), writeScalar(valid, 1, degree)];
  if (valid !== 0) {
    for (let i = 0; i < 8; i++) {
      const s = slots[i];
      if (!s || !s.present) {
        parts.push(writeScalar(0, 1, degree));
        continue;
      }
      parts.push(
        writeScalar(1, 1, degree),
        writeScalar(s.attr & 0xff, 1, degree),
        encodeString(s.playerText, degree),
        writeScalar(s.attr16 & 0xffff, 2, degree),
        writeScalar(s.attr2 & 0xff, 1, degree),
        writeScalar(s.attr3 & 0xff, 1, degree),
      );
    }
    parts.push(writeScalar(tail >>> 0, 4, degree));
  }
  return concat(parts);
}
