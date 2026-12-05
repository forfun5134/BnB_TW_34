import { Database } from 'bun:sqlite';

/**
 * Minimal persistence layer.  Everything the retail client asks for (accounts,
 * characters, guilds, items) eventually lives here; right now only the account
 * table is modelled because that is all the login flow needs.
 */
export interface Account {
  id: number;
  username: string;
  password: string;
  nickname: string;
  /** 0 = normal, 1 = banned */
  banned: number;
  created_at: string;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS accounts (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  username   TEXT NOT NULL UNIQUE,
  password   TEXT NOT NULL,
  nickname   TEXT NOT NULL DEFAULT '',
  banned     INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS characters (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  slot       INTEGER NOT NULL DEFAULT 0,
  name       TEXT NOT NULL,
  level      INTEGER NOT NULL DEFAULT 1,
  partner    TEXT NOT NULL DEFAULT '',
  guild      TEXT NOT NULL DEFAULT '',
  title      TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (account_id, name)
);
CREATE TABLE IF NOT EXISTS sessions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id INTEGER NOT NULL,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  ended_at   TEXT,
  remote     TEXT
);
`;

export class Store {
  readonly db: Database;

  constructor(path: string) {
    this.db = new Database(path === '' ? ':memory:' : path, { create: true });
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec(SCHEMA);
  }

  listCharacters(accountId: number): { id: number; level: number; name: string;
    partner: string; guild: string; title: string }[] {
    return this.db
      .query('SELECT id, level, name, partner, guild, title FROM characters WHERE account_id = ? ORDER BY slot')
      .all(accountId) as { id: number; level: number; name: string;
        partner: string; guild: string; title: string }[];
  }

  createCharacter(accountId: number, name: string, level = 1, slot = 0): void {
    this.db
      .query('INSERT INTO characters (account_id, slot, name, level) VALUES (?, ?, ?, ?)')
      .run(accountId, slot, name, level);
  }

  findAccount(username: string): Account | null {
    return (this.db
      .query('SELECT * FROM accounts WHERE username = ?')
      .get(username) as Account | null) ?? null;
  }

  createAccount(username: string, password: string, nickname = ''): Account {
    this.db
      .query('INSERT INTO accounts (username, password, nickname) VALUES (?, ?, ?)')
      .run(username, password, nickname);
    return this.findAccount(username)!;
  }

  openSession(accountId: number, remote: string): number {
    const r = this.db
      .query('INSERT INTO sessions (account_id, remote) VALUES (?, ?)')
      .run(accountId, remote);
    return Number(r.lastInsertRowid);
  }

  /** Replace this connection's persistent login without leaving an orphan row.
   * Failed insertion rolls back closure of the previous row as well.
   */
  replaceSession(previousId: number | null, accountId: number, remote: string): number {
    return this.db.transaction(() => {
      if (previousId !== null) this.closeSession(previousId);
      return this.openSession(accountId, remote);
    })();
  }

  closeSession(sessionId: number): void {
    this.db
      .query("UPDATE sessions SET ended_at = datetime('now') WHERE id = ? AND ended_at IS NULL")
      .run(sessionId);
  }

  countAccounts(): number {
    return (this.db.query('SELECT COUNT(*) AS n FROM accounts').get() as { n: number }).n;
  }

  close(): void {
    this.db.close();
  }
}
