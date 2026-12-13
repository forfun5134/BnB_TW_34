// Settlement codec — S→C `151` result decode (C110 full schema, r101).
// Evidence: CA.exe.c sub_442C83 (5×u8 prefix → doc[983..987]), sub_444A19
// (per-slot kind dispatch), sub_442C4E (tail: one u8 per kind==1 slot),
// sub_444D0B (8-slot loop + tail + sub_443B75 post-process), called from the
// Game-stage reader at CA.exe.c L257490 (default path: doc[985]≠0 skips the
// component branch — we always send doc[985]=1).
//
// Wire (field-coded at conn degree; all scalars via writeScalar/readScalar):
//   u8×5 prefix (doc983, doc984, doc985, doc986, doc987) — doc985 = 1 (default path)
//   then EXACTLY 8 slot records, then the tail pass:
//     kind 0 (empty):  u8=0                      — no payload (case 0u: break)
//     kind 1 (human):  u8=1, u32 skipped, u8 f68, u8 f72, u8 f76, u8 f80,
//                      u32 v84, u8 v88, u32 v92, u16 s96, u16 s100, u16 v104,
//                      u8 f108, [cfg(8): u8 f112], u16 f116, u16 v120, u32 v124,
//                      [cfg(30): u8 f128], [cfg(58): u16 v132, u32 v136, u32 v140]
//     kind 2 (AI):     u8=2, u32 skipped, u8 v68, u8 v72, u8 v76, u16 v104
//                      (AI name is derived client-side "AIName%d" — NOT on wire)
//   tail pass (after all 8 records): for every slot whose kind==1 → u8 flag
//   (empty and AI slots consume no tail byte — sub_442C4E).
//
// Player names are NOT on the wire for kind 1: the client copies them from its
// own room slot table (sub_62A5F6 at CA.exe.c L68884). TW cfg profile
// (packet-audit §2): cfg(8)=1, cfg(30)=1, cfg(58)=0 → f112 and f128 present,
// the cfg(58) triple absent.
// 【Server 決定】field values below are neutral zeros (no grants: flag120=0
// skips DoubleExp, no stats) — official settlement rules = E07 external.
import { Reader, concat, readScalar, writeScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

/** TW cfg profile for the settlement conditional blocks (packet-audit §2). */
export interface SettleCfg { cfg8: number; cfg30: number; cfg58: number }
export const SETTLE_TW_CFG: SettleCfg = { cfg8: 1, cfg30: 1, cfg58: 0 };

export interface SettleKind1 {
  /** skipped u32 on the wire (reader discards it) */
  skipU32?: number;
  f68?: number; f72?: number; f76?: number; f80?: number;
  v84?: number; v88?: number; v92?: number;
  s96?: number; s100?: number; v104?: number;
  f108?: number; f112?: number; f116?: number; v120?: number; v124?: number;
  f128?: number;
  v132?: number; v136?: number; v140?: number;
  /** tail byte read after all records when kind==1 (sub_442C4E) */
  tail?: number;
}

export interface SettleKind2 {
  skipU32?: number;
  v68?: number; v72?: number; v76?: number; v104?: number;
}

export type SettleSlot =
  | { kind: 0 }
  | { kind: 1; f?: SettleKind1 }
  | { kind: 2; f?: SettleKind2 };

export interface SettleParsed {
  prefix: [number, number, number, number, number];
  slots: Array<
    | { kind: 0 }
    | { kind: 1; f: Required<SettleKind1> }
    | { kind: 2; f: Required<SettleKind2> }
  >;
  /** tail byte per slot; null when the slot is not kind 1 */
  tails: (number | null)[];
  trailing: number;
}

const K1_DEFAULTS: Required<SettleKind1> = {
  skipU32: 0, f68: 0, f72: 0, f76: 0, f80: 0, v84: 0, v88: 0, v92: 0,
  s96: 0, s100: 0, v104: 0, f108: 0, f112: 0, f116: 0, v120: 0, v124: 0,
  f128: 0, v132: 0, v136: 0, v140: 0, tail: 0,
};
const K2_DEFAULTS: Required<SettleKind2> = {
  skipU32: 0, v68: 0, v72: 0, v76: 0, v104: 0,
};

/** S→C `151` — settlement result. `slots` must be exactly 8 entries. */
export function buildSettlement151(
  degree: Degree, slots: SettleSlot[],
  prefix: [number, number, number, number, number] = [0, 0, 1, 0, 0],
  cfg: SettleCfg = SETTLE_TW_CFG,
): Uint8Array {
  if (slots.length !== 8) throw new Error(`settlement151: need 8 slots, got ${slots.length}`);
  const parts: Uint8Array[] = [writeScalar(151, 2, degree)];
  for (const p of prefix) parts.push(writeScalar(p & 0xff, 1, degree));
  for (const slot of slots) {
    if (slot.kind === 0) {
      parts.push(writeScalar(0, 1, degree));
    } else if (slot.kind === 1) {
      const f = { ...K1_DEFAULTS, ...slot.f };
      parts.push(
        writeScalar(1, 1, degree),
        writeScalar(f.skipU32 >>> 0, 4, degree),
        writeScalar(f.f68 & 0xff, 1, degree),
        writeScalar(f.f72 & 0xff, 1, degree),
        writeScalar(f.f76 & 0xff, 1, degree),
        writeScalar(f.f80 & 0xff, 1, degree),
        writeScalar(f.v84 >>> 0, 4, degree),
        writeScalar(f.v88 & 0xff, 1, degree),
        writeScalar(f.v92 >>> 0, 4, degree),
        writeScalar(f.s96 & 0xffff, 2, degree),
        writeScalar(f.s100 & 0xffff, 2, degree),
        writeScalar(f.v104 & 0xffff, 2, degree),
        writeScalar(f.f108 & 0xff, 1, degree),
      );
      if (cfg.cfg8 !== 0) parts.push(writeScalar(f.f112 & 0xff, 1, degree));
      parts.push(
        writeScalar(f.f116 & 0xffff, 2, degree),
        writeScalar(f.v120 & 0xffff, 2, degree),
        writeScalar(f.v124 >>> 0, 4, degree),
      );
      if (cfg.cfg30 !== 0) parts.push(writeScalar(f.f128 & 0xff, 1, degree));
      if (cfg.cfg58 !== 0) {
        parts.push(
          writeScalar(f.v132 & 0xffff, 2, degree),
          writeScalar(f.v136 >>> 0, 4, degree),
          writeScalar(f.v140 >>> 0, 4, degree),
        );
      }
    } else {
      const f = { ...K2_DEFAULTS, ...slot.f };
      parts.push(
        writeScalar(2, 1, degree),
        writeScalar(f.skipU32 >>> 0, 4, degree),
        writeScalar(f.v68 & 0xff, 1, degree),
        writeScalar(f.v72 & 0xff, 1, degree),
        writeScalar(f.v76 & 0xff, 1, degree),
        writeScalar(f.v104 & 0xffff, 2, degree),
      );
    }
  }
  // tail pass — after ALL 8 records (sub_442C4E), one u8 per kind==1 slot
  for (const slot of slots) {
    if (slot.kind === 1) parts.push(writeScalar((slot.f?.tail ?? 0) & 0xff, 1, degree));
  }
  return concat(parts);
}

/** Parse an S→C `151` body (opcode already stripped) — mirrors sub_444D0B. */
export function parseSettlement151(
  r: Reader, degree: Degree, cfg: SettleCfg = SETTLE_TW_CFG,
): SettleParsed {
  const prefix = [
    readScalar(r, 1, degree), readScalar(r, 1, degree), readScalar(r, 1, degree),
    readScalar(r, 1, degree), readScalar(r, 1, degree),
  ] as [number, number, number, number, number];
  const slots: SettleParsed['slots'] = [];
  for (let i = 0; i < 8; i++) {
    const kind = readScalar(r, 1, degree);
    if (kind === 0) {
      slots.push({ kind: 0 });
    } else if (kind === 1) {
      const f: Required<SettleKind1> = { ...K1_DEFAULTS };
      f.skipU32 = readScalar(r, 4, degree);
      f.f68 = readScalar(r, 1, degree);
      f.f72 = readScalar(r, 1, degree);
      f.f76 = readScalar(r, 1, degree);
      f.f80 = readScalar(r, 1, degree);
      f.v84 = readScalar(r, 4, degree);
      f.v88 = readScalar(r, 1, degree);
      f.v92 = readScalar(r, 4, degree);
      f.s96 = readScalar(r, 2, degree);
      f.s100 = readScalar(r, 2, degree);
      f.v104 = readScalar(r, 2, degree);
      f.f108 = readScalar(r, 1, degree);
      if (cfg.cfg8 !== 0) f.f112 = readScalar(r, 1, degree);
      f.f116 = readScalar(r, 2, degree);
      f.v120 = readScalar(r, 2, degree);
      f.v124 = readScalar(r, 4, degree);
      if (cfg.cfg30 !== 0) f.f128 = readScalar(r, 1, degree);
      if (cfg.cfg58 !== 0) {
        f.v132 = readScalar(r, 2, degree);
        f.v136 = readScalar(r, 4, degree);
        f.v140 = readScalar(r, 4, degree);
      }
      slots.push({ kind: 1, f });
    } else if (kind === 2) {
      const f: Required<SettleKind2> = { ...K2_DEFAULTS };
      f.skipU32 = readScalar(r, 4, degree);
      f.v68 = readScalar(r, 1, degree);
      f.v72 = readScalar(r, 1, degree);
      f.v76 = readScalar(r, 1, degree);
      f.v104 = readScalar(r, 2, degree);
      slots.push({ kind: 2, f });
    } else {
      throw new Error(`settlement151: bad slot kind ${kind}`);
    }
  }
  const tails: (number | null)[] = [];
  for (const slot of slots) {
    tails.push(slot.kind === 1 ? readScalar(r, 1, degree) : null);
  }
  return { prefix, slots, tails, trailing: r.remaining };
}
