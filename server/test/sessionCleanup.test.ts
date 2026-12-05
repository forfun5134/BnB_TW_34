import { expect, test } from 'bun:test';
import { Session } from '../src/session.ts';

function harness(update: (id: number) => void, report: (message: string) => void = () => {}) {
  let closes = 0;
  let closed = false;
  const context = {
    id: 1, sessionRowId: 42 as number | null,
    store: { closeSession: update }, obs: { error: report },
    socket: { close: () => { if (!closed) { closes++; closed = true; } } },
  };
  return { context, close: () => Session.prototype.close.call(context as never),
    get closes() { return closes; } };
}

test('session close detaches the persistent row before cleanup and tolerates re-entry', () => {
  const updates: number[] = [];
  const h = harness((id) => {
    expect(h.context.sessionRowId).toBeNull();
    updates.push(id);
    h.close(); // transport/store hooks may re-enter cleanup
  });
  h.close();
  h.close();
  expect(updates).toEqual([42]);
  expect(h.closes).toBe(1);
});

test('a database cleanup failure is reported and cannot keep the socket open', () => {
  let attempts = 0;
  const errors: string[] = [];
  const h = harness(() => { attempts++; throw new Error('database unavailable'); },
    (message) => errors.push(message));
  expect(() => h.close()).not.toThrow();
  h.close();
  expect(attempts).toBe(1);
  expect(errors).toHaveLength(1);
  expect(errors[0]).toContain('failed to close persistent session 42');
  expect(h.context.sessionRowId).toBeNull();
  expect(h.closes).toBe(1);
});

test('transport cleanup still runs if the error observer itself throws', () => {
  const h = harness(() => { throw new Error('database unavailable'); },
    () => { throw new Error('observer unavailable'); });
  expect(() => h.close()).toThrow('observer unavailable');
  expect(h.closes).toBe(1);
  expect(h.context.sessionRowId).toBeNull();
  expect(() => h.close()).not.toThrow();
});
