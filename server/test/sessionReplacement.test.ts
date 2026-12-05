import { expect, test } from 'bun:test';
import { Store } from '../src/db/store.ts';
import { registry } from '../src/handlers/index.ts';
import '../src/handlers/login.ts';
import type { Session } from '../src/session.ts';
import type { DecodedField } from '../src/protocol/decode.ts';

type Row = { id: number; account_id: number; ended_at: string | null };
const rows = (store: Store) => store.db.query('SELECT id, account_id, ended_at FROM sessions ORDER BY id').all() as Row[];
const blockInsert = (store: Store) => store.db.exec(`
  CREATE TRIGGER block_session BEFORE INSERT ON sessions
  BEGIN SELECT RAISE(ABORT, 'session insertion blocked'); END;
`);
const credentials = (name: string, password = 'test-only'): DecodedField[] => [
  { type: 'str16', value: name }, { type: 'str16', value: password },
];
function context(store: Store, oldId: number, oldAccount: number) {
  const sent: number[] = [];
  const ctx = {
    store, sessionRowId: oldId, accountId: oldAccount, accountName: 'first',
    state: 'authed', remote: 'test', obs: { info: () => {} },
    send: (pid: number) => sent.push(pid),
  };
  return { ctx, sent, login: (name: string, password = 'test-only') =>
    registry.get(4)!(credentials(name, password), ctx as unknown as Session) };
}

test('persistent replacement closes only the previous row and opens one new row', () => {
  const store = new Store('');
  try {
    const a = store.createAccount('first', 'test-only');
    const b = store.createAccount('second', 'test-only');
    const first = store.replaceSession(null, a.id, 'test');
    const unrelated = store.openSession(a.id, 'another-connection');
    const second = store.replaceSession(first, b.id, 'test');
    const result = rows(store);
    expect(result).toHaveLength(3);
    expect(result.map((r) => r.id)).toEqual([first, unrelated, second]);
    expect(result.find((r) => r.id === first)?.ended_at).not.toBeNull();
    expect(result.find((r) => r.id === unrelated)?.ended_at).toBeNull();
    expect(result.find((r) => r.id === second)?.account_id).toBe(b.id);
    expect(result.find((r) => r.id === second)?.ended_at).toBeNull();
  } finally { store.close(); }
});

test('failed replacement rolls back the previous row closure in SQLite', () => {
  const store = new Store('');
  try {
    const a = store.createAccount('first', 'test-only');
    const oldId = store.openSession(a.id, 'test');
    blockInsert(store);
    expect(() => store.replaceSession(oldId, a.id, 'test')).toThrow('session insertion blocked');
    expect(rows(store)).toEqual([{ id: oldId, account_id: a.id, ended_at: null }]);
  } finally { store.close(); }
});

test('login persistence failure does not partially switch the in-memory identity', () => {
  const store = new Store('');
  try {
    const a = store.createAccount('first', 'test-only');
    store.createAccount('second', 'test-only');
    const oldId = store.openSession(a.id, 'test');
    const h = context(store, oldId, a.id);
    blockInsert(store);
    expect(() => h.login('second')).toThrow('session insertion blocked');
    expect(h.ctx.accountId).toBe(a.id);
    expect(h.ctx.accountName).toBe('first');
    expect(h.ctx.sessionRowId).toBe(oldId);
    expect(h.ctx.state).toBe('authed');
    expect(h.sent).toEqual([]);
    expect(rows(store)[0].ended_at).toBeNull();
  } finally { store.close(); }
});

test('successful re-login replaces the row; wrong credentials retain the current identity', () => {
  const store = new Store('');
  try {
    const a = store.createAccount('first', 'test-only');
    const b = store.createAccount('second', 'test-only');
    const oldId = store.openSession(a.id, 'test');
    const h = context(store, oldId, a.id);
    h.login('second');
    expect(h.ctx.accountId).toBe(b.id);
    expect(h.ctx.accountName).toBe('second');
    expect(h.ctx.sessionRowId).not.toBe(oldId);
    expect(rows(store).filter((r) => r.ended_at === null)).toHaveLength(1);
    const current = h.ctx.sessionRowId;
    h.login('first', 'wrong');
    expect(h.ctx.accountId).toBe(b.id);
    expect(h.ctx.accountName).toBe('second');
    expect(h.ctx.sessionRowId).toBe(current);
    expect(rows(store)).toHaveLength(2);
    expect(h.sent).toContain(4);
  } finally { store.close(); }
});
