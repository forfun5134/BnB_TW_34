// Server profile — TW deployment constants.
// Runtime values (seeds, endpoints, cache stamps) are NEVER hardcoded here (packet-audit §3).
//
// Region/flag semantics (gameplay L50, flows L62): TW `region = 8`;
// `flag(N)` in packet schemas = (region & N) != 0 — NOT the cfg table.
// So TW: flag(8)=1, flag(2)=0, flag(4)=0, flag(1)=0, flag(16)=0, flag(64)=0.

/** TCP port — CMultiServer default (packet-audit §3 端點類). */
export const PORT = Number(process.env.PORT ?? 3838);

/** Wire version for this deployment — TW profile = 34 (version provider 62EE5B, region bit 8). */
export const VERSION = 34;

/** TW region bitmask — drives every `flag(N)` branch. */
export const REGION = 8;

/** cfg table (TW initial values, packet-audit §2): cfg(5)=0 → login status 0 has no optA/optB. */
export const CFG_5 = 0;
export const CFG_32 = 0;

/** flag test — schema `flag(N)` = region & N. */
export function flag(n: number): boolean {
  return (REGION & n) !== 0;
}

/** SQLite path. */
export const DB_PATH = process.env.DB_PATH ?? 'bnb-tw34.db';

/** S→C `7` 轉服 endpoint 的 IPv4（flows §4：Client 對該值做 htonl 後交 socket →
 *  wire logical u32 為 network-order 值，127.0.0.1 → 0x7F000001）。
 *  【Server 決定】預設 127.0.0.1，BNB_REDIRECT_IP 可覆寫。 */
export const REDIRECT_IPV4: number = parseIpv4(process.env['BNB_REDIRECT_IP'] ?? '127.0.0.1');

/** "a.b.c.d" → network-order u32（0x7F000001 for 127.0.0.1）。 */
export function parseIpv4(s: string): number {
  const parts = s.split('.').map(Number);
  if (parts.length !== 4 || parts.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) {
    throw new Error(`invalid IPv4: ${s}`);
  }
  const [a, b, c, d] = parts as [number, number, number, number];
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

