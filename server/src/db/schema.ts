// SQLite schema — offline-evidence server state.
// Runtime values (seeds, cache stamps, endpoints) are NEVER hardcoded (packet-audit §3).
import { Database } from 'bun:sqlite';

export function openDb(path = 'bnb-tw34.db'): Database {
  const db = new Database(path, { create: true });
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      username   TEXT NOT NULL UNIQUE,
      password   TEXT NOT NULL,            -- server-side credential storage
      created_at INTEGER NOT NULL,
      banned     INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS characters (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      account_id INTEGER NOT NULL REFERENCES accounts(id),
      slot       INTEGER NOT NULL,          -- room slot / profile slot
      name       TEXT NOT NULL,
      grade      INTEGER NOT NULL DEFAULT 0,
      lucci      INTEGER NOT NULL DEFAULT 0,
      UNIQUE(account_id, slot)
    );
    CREATE TABLE IF NOT EXISTS channels (
      id         INTEGER PRIMARY KEY,
      name       TEXT NOT NULL,
      category   INTEGER NOT NULL DEFAULT 0,
      max_users  INTEGER NOT NULL DEFAULT 100
    );
    CREATE TABLE IF NOT EXISTS rooms (
      id           INTEGER PRIMARY KEY AUTOINCREMENT,
      channel_id   INTEGER NOT NULL,
      name         TEXT NOT NULL,
      password     TEXT NOT NULL DEFAULT '',
      host_char    INTEGER NOT NULL,
      map_id       INTEGER NOT NULL DEFAULT 0,
      state        INTEGER NOT NULL DEFAULT 0, -- 0 lobby,1 prepare,2 in-game
      room_type    INTEGER NOT NULL DEFAULT 0,
      created_at   INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS room_slots (
      room_id    INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
      slot       INTEGER NOT NULL,
      char_id    INTEGER,
      is_ai      INTEGER NOT NULL DEFAULT 0,
      ready      INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (room_id, slot)
    );
    CREATE TABLE IF NOT EXISTS session_cache (
      key        TEXT PRIMARY KEY,
      value      TEXT NOT NULL,
      stamp      INTEGER NOT NULL DEFAULT 0
    );
  `);
  return db;
}
