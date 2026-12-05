/**
 * Nation / locale identifiers, recovered from `sub_4DA9B9`.
 *
 *     int sub_4DA9B9() {
 *       if (sub_655057(1))  return 197;   // korea
 *       if (sub_655057(16)) return 1;     // english
 *       if (sub_655057(4))  return 48;    // china
 *       if (sub_655057(8))  return 34;    // taiwan
 *       if (sub_655057(64)) return 31;    // vietnam
 *       return sub_655057(2) ? 4 : 0;     // japan, else 0
 *     }
 *
 * `sub_655057(n)` is `n & *(DWORD*)dword_921760`, i.e. the same bitmask test as
 * `sub_655101(n)` (see docs/02 §3.3).  The bits themselves come from
 * `xml/init` at runtime, so they are NOT hard-coded constants of the protocol -
 * only the mapping from bit to id is fixed, and that mapping is what this file
 * records.
 *
 * This matters because the client sends it back on id 359.  Sending 0 or a
 * made-up number is not "harmless": the value is an identifier the client looks
 * up.
 */
const NATION_BITS: ReadonlyArray<readonly [bit: number, id: number]> = [
  [1, 197], // korea
  [16, 1], // english
  [4, 48], // china
  [8, 34], // taiwan
  [64, 31], // vietnam
  [2, 4], // japan
];

/** Nation bit for TW 3.4, whose client this server speaks to. */
export const TW_NATION_BIT = 8;

/** The value `sub_4DA9B9` returns for Taiwan. */
export const TW_NATION_ID = 34;

/** Reproduce `sub_4DA9B9` for a nation bitmask (same order as the original). */
export function nationId(mask: number): number {
  for (const [bit, id] of NATION_BITS) {
    if (mask & bit) return id;
  }
  return 0;
}
