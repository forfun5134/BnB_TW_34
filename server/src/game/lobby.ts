// 大厅/频道。对应 CA.exe S2C 11/12/79 与 C2S 4/51。

import type { Store } from '../db.ts';
import { log } from '../log.ts';
import { S2C } from '../proto/s2c.ts';
import { C2S } from '../proto/c2s_ops.ts';
import type { Session } from '../net/session.ts';

const CHANNEL_COUNT = 8;

export function handleLobby(session: Session, _store: Store, opcode: number, fields: any): boolean {
  switch (opcode) {
    case C2S.ChannelRequest: {
      // C2S 4：请求频道信息（sub_65D0EF 客户端侧会按 u8 列表覆盖成员）
      const channelId = Number(fields.b ?? fields.a ?? 1);
      session.data.channelId = channelId;
      // S2C 11 是「频道表」（docs/11 §1）：present=0 → 客户端读本地 channel2_??.ssd。
      // 绝不能像早期那样发 u32 channelId，那会让客户端把后面当 blob 长度而抛异常。
      session.sendGame(S2C.ChannelInfo, { present: 0 });
      // 成员列表：最小实现，只报自己。注意：客户端 sub_65D0EF 要求元素个数与本地频道容量**完全相等**，
      // 否则整包丢弃，所以 count 必须等于真实频道槽位数（先用 8 个空槽）。
      session.sendGame(S2C.ChannelUsers, { users: new Array(8).fill(0) });
      return true;
    }
    case C2S.SelectChannel: {
      // C2S 51：选服/选区完成
      const channelId = Number(fields.channelId ?? fields.id ?? 1);
      session.data.channelId = channelId;
      log.info(`sess#${session.id}`, `select channel ${channelId}`);
      session.sendGame(S2C.ChannelRefresh, { channelId });
      session.sendGame(S2C.ChannelInfo, { present: 0 });
      session.sendGame(S2C.ChannelUsers, { users: new Array(8).fill(0) });
      return true;
    }
    default:
      return false;
  }
}

export { CHANNEL_COUNT };
