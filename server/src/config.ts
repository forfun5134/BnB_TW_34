// Server profile — TW deployment constants.
// Runtime values (seeds, endpoints, cache stamps) are NEVER hardcoded here (packet-audit §3).

/** TCP port — CMultiServer default (packet-audit §3 端點類). */
export const PORT = Number(process.env.PORT ?? 3838);

/** Wire version for this deployment — TW profile = 34 (version provider 62EE5B, flag 8). */
export const VERSION = 34;

/** SQLite path. */
export const DB_PATH = process.env.DB_PATH ?? 'bnb-tw34.db';
