// 登录引导。对应 CA.exe 的 sub_626F1D（客户端主动上报 + 同步等待）与 sub_66163D（登录响应解析）。
//
// 客户端序列（docs/03 §3.2）：
//   C2S 0 (上报) → S2C 192 → S2C 2 → [S2C 67] → S2C 1 → S2C 51
// Connect 阶段（3 字节头 + u8 opcode）：
//   S2C 0 / 6 等由 sub_66163D 解析。

import type { Store } from '../db.ts';
import { log } from '../log.ts';
import { S2C } from '../proto/s2c.ts';
import { C2S } from '../proto/c2s_ops.ts';
import type { Session } from '../net/session.ts';

/** Connect 通道处理（登录服） */
export function handleConnectPacket(session: Session, store: Store, opcode: number, payload: Uint8Array): void {
  switch (opcode) {
    case 0: {
      // 客户端请求登录：回服务器表，然后引导进入主通道
      log.info(`sess#${session.id}`, 'connect: login request');
      session.sendConnectRaw(S2C.LoginServerInfo, {
        channels: defaultChannels(),
      });
      session.sendConnectRaw(S2C.LoginDone, { code: 0 });
      break;
    }
    case 6: {
      // 服务器表请求
      session.sendConnectRaw(S2C.LoginServerInfo, { channels: defaultChannels() });
      break;
    }
    default:
      log.debug(`sess#${session.id}`, `connect: unhandled op ${opcode} (${payload.length}B)`);
      break;
  }
}

function defaultChannels(): { name: string; id: number; port: number }[] {
  const base = Number(process.env.BNB_PORT ?? 18000);
  return Array.from({ length: 8 }, (_, i) => ({
    name: `Channel ${i + 1}`,
    id: i + 1,
    port: base + i * 256,
  }));
}

/** 主通道（Game）处理：登录与会话类 */
export function handleGameLogin(session: Session, store: Store, opcode: number, fields: any): boolean {
  switch (opcode) {
    case C2S.LoginReport: {
      const uid = Number(fields.uid ?? fields.accountId ?? 0);
      const account = store.ensureAccount(uid);
      const character = store.ensureDefaultCharacter(account.id, `player_${uid}`);
      const sessionId = store.openSession(account.id, 1);
      session.data.accountId = account.id;
      session.data.accountUid = uid;
      session.data.charId = character.id;
      session.data.charName = character.name;
      session.data.sessionId = sessionId;

      log.info(`sess#${session.id}`, `login uid=${uid} char="${character.name}"`);

      // ① 账号/角色概要（sub_4BBE30）
      session.sendGame(S2C.LoginAccount, {
        result: 0,
        accountId: account.id,
        charId: character.id,
        name: character.name,
      });
      // ② 玩家资料 PUserInfoResult（sub_65814A）
      session.sendGame(S2C.LoginUserInfo, {
        result: 0,
        serverId: 1,
        accountUid: uid,
        charUid: character.id,
        charName: character.name,
        guildName: '',
      });
      // ④ 服务器/区块信息（sub_660D5A）
      session.sendGame(S2C.LoginServerInfo, { channels: defaultChannels() });
      // ⑤ 登录完成（sub_64F1EA）
      session.sendGame(S2C.LoginDone, { code: 0 });

      session.enterGamePhase();
      return true;
    }
    case C2S.SessionId: {
      log.debug(`sess#${session.id}`, `session id ${fields.sessionId}`);
      return true;
    }
    default:
      return false;
  }
}
