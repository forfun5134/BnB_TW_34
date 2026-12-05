// 主通道（Game）分派：登录 → 大厅 → 聊天 → 心跳/回声。
// 未实现的 opcode 只记日志，不回复（与客户端 default 分支的宽容行为一致）。

import type { Store } from '../db.ts';
import { log } from '../log.ts';
import { S2C } from '../proto/s2c.ts';
import { C2S } from '../proto/c2s_ops.ts';
import { isKnownC2S } from '../proto/c2s.ts';
import type { Session } from '../net/session.ts';
import { handleGameLogin } from './login_dispatch.ts';
import { handleLobby } from './lobby.ts';
import { handleChat } from './chat.ts';

export function handleGamePacket(
  session: Session,
  store: Store,
  opcode: number,
  fields: any,
  raw: Uint8Array,
): void {
  session.touch();

  if (!isKnownC2S(opcode)) {
    log.warn(`sess#${session.id}`, `unknown C2S opcode ${opcode} (${raw.length}B)`);
    return;
  }

  if (handleGameLogin(session, store, opcode, fields)) return;
  if (handleLobby(session, store, opcode, fields)) return;
  if (handleChat(session, store, opcode, fields)) return;

  switch (opcode) {
    case C2S.Heartbeat:
      session.sendGame(S2C.HeartbeatAck);
      return;
    case C2S.Echo:
      session.sendGame(S2C.Echo, { token: fields.token ?? 0 });
      return;
    default:
      log.debug(`sess#${session.id}`, `unhandled C2S op ${opcode} (${raw.length}B)`);
      return;
  }
}
