/**
 * Which `CNewConfig` keys exist on a given locale.
 *
 * Recovered from `sub_6553C1`: after `<nation><name>` selects a bit
 * (`sub_654DBB`), the client inserts a fixed set of keys into the same std::map
 * that `sub_6550AD` looks up.  Every inserted value is the literal 1, so this is
 * a presence set - a key is always there or always absent for a locale.
 *
 * This is NOT tuning data and NOT a version gate.  Reading it as "version >= n"
 * was the mistake corrected in docs/02 §3.3; reading it as "configured value"
 * would be a second one, because the value is always 1.
 *
 * Generated from tools/nation_config.json by tools/nation_config.py.  Do not add
 * keys by hand - re-run the tool.
 */
export const NATION_CONFIG_KEYS: Readonly<Record<number, readonly number[]>> = {
  1: [0,1,2,3,7,9,10,12,13,15,17,18,19,20,21,24,25,27,30,32,33,34,36,37,38,39,40,43,46,47,48,49,51,52,53,54,55,58,59,61,62,63,64],
  2: [1,2,6,9,10,12,13,15,16,22,38],
  4: [0,1,2,6,8,10,12,13,15,16,17,23,24,27,30,35,37,41,46,50,52,55,59,64],
  8: [0,1,2,6,8,9,10,11,12,13,15,16,17,20,21,23,24,26,27,28,29,30,35,36,37,38,39,41,42,46,47,48,49,51,52,55,56,59,60,61,62,64,65,66],
};

/** Nation bit for the TW 3.4 client this server speaks to. */
export const NATION_BIT_TW = 8;

const TW_KEYS = new Set(NATION_CONFIG_KEYS[NATION_BIT_TW]);

/**
 * True when config key `n` exists on TW, i.e. when `sub_6550AD(n) != 0`.
 *
 * A default of `false` is the safe direction: a packet schema that omits a field
 * the client does not read is harmless, whereas one that includes a field the
 * client never consumes desynchronises the whole payload after it.
 */
export function twHasKey(n: number): boolean {
  return TW_KEYS.has(n);
}
