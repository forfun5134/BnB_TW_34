// SQLite 存储层。使用 node:sqlite（Node ≥ 22.5 / Bun 1.x 均内置）。
//
// 注意：协议本身**没有鉴权**（docs/07 §3 阶段 5），账号只是 uid 标识。
// 若对外暴露，请在 TCP 之外再加一层接入控制（VPN / allowlist / 反向代理）。

import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { log } from './log.ts';

export type Account = { id: number; uid: number; name: string; created_at: number };
export type Character = {
  id: number;
  account_id: number;
  name: string;
  level: number;
  created_at: number;
};

const SCHEMA = `
CREATE TABLE IF NOT EXISTS accounts (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  uid         INTEGER NOT NULL UNIQUE,
  name        TEXT    NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS characters (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id  INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  name        TEXT    NOT NULL,
  level       INTEGER NOT NULL DEFAULT 1,
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_characters_account ON characters(account_id);
CREATE TABLE IF NOT EXISTS sessions (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id  INTEGER NOT NULL,
  server_id   INTEGER NOT NULL DEFAULT 1,
  opened_at   INTEGER NOT NULL,
  closed_at   INTEGER
);
`;

export class Store {
  private readonly db: DatabaseSync;

  constructor(path: string) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec(SCHEMA);
    log.info('db', `opened ${path}`);
  }

  close(): void {
    this.db.close();
  }

  /** 按 uid 取账号，不存在则创建（原版客户端只上报 uid，不传密码） */
  ensureAccount(uid: number, name = `player_${uid}`): Account {
    const found = this.db.prepare('SELECT id, uid, name, created_at FROM accounts WHERE uid = ?').get(uid) as
      | Account
      | undefined;
    if (found) return found;
    const now = Date.now();
    this.db.prepare('INSERT INTO accounts (uid, name, created_at) VALUES (?, ?, ?)').run(uid, name, now);
    return this.db.prepare('SELECT id, uid, name, created_at FROM accounts WHERE uid = ?').get(uid) as Account;
  }

  listCharacters(accountId: number): Character[] {
    return this.db
      .prepare('SELECT id, account_id, name, level, created_at FROM characters WHERE account_id = ? ORDER BY id')
      .all(accountId) as Character[];
  }

  /** 取首个角色，没有则建一个默认角色 */
  ensureDefaultCharacter(accountId: number, name: string): Character {
    const list = this.listCharacters(accountId);
    if (list.length > 0) return list[0];
    this.db
      .prepare('INSERT INTO characters (account_id, name, level, created_at) VALUES (?, ?, 1, ?)')
      .run(accountId, name, Date.now());
    return this.listCharacters(accountId)[0];
  }

  openSession(accountId: number, serverId = 1): number {
    const res = this.db
      .prepare('INSERT INTO sessions (account_id, server_id, opened_at) VALUES (?, ?, ?)')
      .run(accountId, serverId, Date.now());
    return Number(res.lastInsertRowid);
  }

  closeSession(sessionId: number): void {
    this.db.prepare('UPDATE sessions SET closed_at = ? WHERE id = ?').run(Date.now(), sessionId);
  }
}
