// C2S 0（登录上报）的分派：解析 6×u32 后启动登录序列。

import type { Store } from '../db.ts';
import { log } from '../log.ts';
import { C2S } from '../proto/c2s_ops.ts';
import type { Session } from '../net/session.ts';
import { startLoginSequence } from './login.ts';

export function handleGameLogin(session: Session, store: Store, opcode: number, fields: any): boolean {
  switch (opcode) {
    case C2S.LoginReport: {
      const uid = Number(fields.uid ?? fields.accountId ?? 0);
      const account = store.ensureAccount(uid);
      const character = store.ensureDefaultCharacter(account.id, `player_${uid}`);
      session.data.accountId = account.id;
      session.data.accountUid = uid;
      session.data.charId = character.id;
      session.data.charName = character.name;
      session.data.sessionId = store.openSession(account.id, 1);
      log.info(`sess#${session.id}`, `uid=${uid} char="${character.name}"`);
      startLoginSequence(session, store, fields);
      return true;
    }
    case C2S.SessionId:
      log.debug(`sess#${session.id}`, `session id ${fields.sessionId}`);
      return true;
    default:
      return false;
  }
}
