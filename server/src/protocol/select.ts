// SelectServer 交換 codec（evidence：packet-flows.md §4「選頻道及轉服」L302–397、
// redirect-tx6-builders、select-server-exchange、select-server-wait）。
//   C→S `5`  選頻道請求   = u8 channelSelector + u32 ordinal + [cfg(5): u16 extra]（TW cfg(5)=0 → 無尾）
//   S→C `7`  選擇結果     = 兩型：(a) 錯誤 result-only；(b) default 轉服 = u8 result + u8 selector
//                            + u32 ordinalRaw（Client 只取低 16 位）+ u32 ipv4 + u16 port
//   C→S `6`  轉服後重送    = u8 playerCount + count×(str userId + u32 A [+ u32 B 擴充版])
//                            + 擴充尾 u8 connectionState + u32 contextA + u32 contextB
//                            （三變體：基本／路由 +u8 routeContext／擴充；SelectServer 用擴充 0x66189D）
//   S→C `13` 進場確認      = [cfg(17): u8 packed] + [cfg(23): u8 option] + u8 a + u8 b
//                            （TW cfg(17)=1, cfg(23)=1 → 4 payload bytes、連 opcode 共 6）
//   S→C `12` 頻道欄位更新  = u16 count + count×i16（符號擴展覆寫；Client 非 count-gated）
//   C→S `9`  cache stamp   = u32 stamp（degree 2 內層含 opcode 共 6 bytes；無文件化回覆）
// degree：C→S 為 client TX＝2；S→C 為 client RX＝3。
import type { Degree } from '../net/framing';
import { Reader, decodeString, encodeString, readScalar, writeScalar } from '../net/fieldCodec';

/** C→S `5`：選頻道（builder gate `0x4C1124`；cfg(5) 決定 extra 尾欄，TW 初值 0）。 */
export interface SelectRequest5 {
  selector: number;
  ordinal: number;
  extra: number | null;
}

export function decodeSelect5(r: Reader, degree: Degree, cfg5: boolean): SelectRequest5 {
  const selector = readScalar(r, 1, degree);
  const ordinal = readScalar(r, 4, degree);
  const extra = cfg5 ? readScalar(r, 2, degree) : null;
  return { selector, ordinal, extra };
}

export function buildSelect5(req: SelectRequest5, degree: Degree, cfg5: boolean): Uint8Array {
  const parts: Uint8Array[] = [writeScalar(5, 2, degree)];
  parts.push(writeScalar(req.selector, 1, degree));
  parts.push(writeScalar(req.ordinal, 4, degree));
  if (cfg5) parts.push(writeScalar(req.extra ?? 0, 2, degree));
  return concat(parts);
}

/** S→C `7` 錯誤型（result ∈ {0,2,4,5,11,12,13,15,16,17} → Client 選訊息 key、不讀 endpoint；14 另讀 str）。 */
export function buildResult7(result: number, degree: Degree): Uint8Array {
  return concat([writeScalar(7, 2, degree), writeScalar(result, 1, degree)]);
}

/** S→C `7` 轉服型（default 分支：IP/port 皆非 0 才重連；ordinalRaw Client 只取低 16 位）。 */
export function buildRedirect7(
  result: number, selector: number, ordinalRaw: number, ipv4: number, port: number, degree: Degree,
): Uint8Array {
  return concat([
    writeScalar(7, 2, degree),
    writeScalar(result, 1, degree),
    writeScalar(selector, 1, degree),
    writeScalar(ordinalRaw, 4, degree),
    writeScalar(ipv4, 4, degree),
    writeScalar(port, 2, degree),
  ]);
}

export interface SelectRequest6Player {
  userId: string;
  accountValueA: number;
  accountValueB: number | null; // 擴充版才有
}

export type SelectVariant = 'basic' | 'route' | 'extended';

export interface SelectRequest6 {
  variant: SelectVariant;
  players: SelectRequest6Player[];
  routeContext: number | null; // route 變體
  connectionState: number | null; // 擴充尾
  contextA: number | null;
  contextB: number | null;
}

/** C→S `6`：以「entries 之後的剩餘 byte 數」分辨變體（0=基本、1=路由、9=擴充；TW cfg(50)=0 無再尾）。 */
export function decodeSelect6(r: Reader, degree: Degree): SelectRequest6 {
  // 【實作】依序嘗試擴充（含 B＋9 尾）→ 路由（+1 尾）→ 基本（0 尾）；以 cursor 回溯重放。
  const start = r.pos;
  for (const variant of ['extended', 'route', 'basic'] as const) {
    r.pos = start;
    let ok = true;
    const list: SelectRequest6Player[] = [];
    let count = 0;
    try {
      count = readScalar(r, 1, degree);
      for (let i = 0; i < count; i++) {
        const userId = decodeString(r, degree);
        const a = readScalar(r, 4, degree);
        const b = variant === 'extended' ? readScalar(r, 4, degree) : null;
        list.push({ userId, accountValueA: a, accountValueB: b });
      }
    } catch {
      ok = false;
    }
    if (!ok) continue;
    if (variant === 'extended') {
      if (r.remaining !== 9) continue;
      const connectionState = readScalar(r, 1, degree);
      const contextA = readScalar(r, 4, degree);
      const contextB = readScalar(r, 4, degree);
      return { variant, players: list, routeContext: null, connectionState, contextA, contextB };
    }
    if (variant === 'route') {
      if (r.remaining !== 1) continue;
      return { variant, players: list, routeContext: readScalar(r, 1, degree), connectionState: null, contextA: null, contextB: null };
    }
    if (r.remaining !== 0) continue;
    return { variant, players: list, routeContext: null, connectionState: null, contextA: null, contextB: null };
  }
  r.pos = start;
  throw new Error('C→S 6: no variant matches remaining bytes');
}

/** C→S `6` 擴充版 builder（SelectServer `0x66189D`；測試與轉服用）。 */
export function buildSelect6Extended(req: SelectRequest6, degree: Degree): Uint8Array {
  const parts: Uint8Array[] = [writeScalar(6, 2, degree), writeScalar(req.players.length, 1, degree)];
  for (const p of req.players) {
    parts.push(encodeString(p.userId, degree));
    parts.push(writeScalar(p.accountValueA, 4, degree));
    parts.push(writeScalar(p.accountValueB ?? 0, 4, degree));
  }
  parts.push(writeScalar(req.connectionState ?? 0, 1, degree));
  parts.push(writeScalar(req.contextA ?? 0, 4, degree));
  parts.push(writeScalar(req.contextB ?? 0, 4, degree));
  return concat(parts);
}

/** S→C `13`：進場確認（TW cfg(17)=cfg(23)=1 → 四欄全讀；Client 按 packed/option 寫 session、切 stage 11/20）。 */
export function buildSelect13(packed: number, option: number, a: number, b: number, degree: Degree): Uint8Array {
  return concat([
    writeScalar(13, 2, degree),
    writeScalar(packed, 1, degree),
    writeScalar(option, 1, degree),
    writeScalar(a, 1, degree),
    writeScalar(b, 1, degree),
  ]);
}

/** S→C `12`：u16 count + count×i16（符號擴展；Client 直接覆寫 CChannelInfo 長度欄）。 */
export function buildChannelInfo12(values: readonly number[], degree: Degree): Uint8Array {
  const parts: Uint8Array[] = [writeScalar(12, 2, degree), writeScalar(values.length, 2, degree)];
  for (const v of values) parts.push(writeScalar(v & 0xffff, 2, degree));
  return concat(parts);
}

export function decodeChannelInfo12(r: Reader, degree: Degree): number[] {
  const count = readScalar(r, 2, degree);
  const out: number[] = [];
  for (let i = 0; i < count; i++) {
    const raw = readScalar(r, 2, degree);
    out.push(raw >= 0x8000 ? raw - 0x10000 : raw); // sign-extend per Client movsx
  }
  return out;
}

/** C→S `9`：cache stamp（u32；無文件化回覆——僅記錄）。 */
export function decodeCacheRefresh9(r: Reader, degree: Degree): number {
  return readScalar(r, 4, degree);
}

function concat(parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
