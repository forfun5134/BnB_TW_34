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
