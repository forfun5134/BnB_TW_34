// 聊天。C2S 21 → S2C 250（普通）/ 251（私聊）/ 253（公告）。
// 字段顺序见 docs/05 §2（S2C 250：u8,u8,u8,u16,str,str）。

import type { Store } from '../db.ts';
import { log } from '../log.ts';
import { S2C } from '../proto/s2c.ts';
import { C2S } from '../proto/c2s_ops.ts';
import type { Session } from '../net/session.ts';

export function handleChat(session: Session, _store: Store, opcode: number, fields: any): boolean {
  if (opcode !== C2S.Chat) return false;

  const text = String(fields.text ?? '');
  const channel = Number(fields.channel ?? 0);
  if (text.length === 0) return true;
  if (text.length > 512) {
    log.warn(`sess#${session.id}`, `chat text too long (${text.length}), truncated`);
  }
  const clipped = text.slice(0, 512);
  const name = session.data.charName ?? 'GM';

  log.info(`sess#${session.id}`, `chat[ch${channel}] ${name}: ${clipped}`);

  // 普通频道广播（回给自己；多人实现时替换为按频道广播）
  session.sendGame(S2C.ChatNormal, {
    a: channel,
    b: 0,
    c: 0,
    name,
    text: clipped,
  });
  return true;
}

/** 系统公告（供其它模块调用） */
export function broadcastNotice(session: Session, text: string): void {
  session.sendGame(S2C.ChatNotice, { a: 0, b: 0, text });
}
