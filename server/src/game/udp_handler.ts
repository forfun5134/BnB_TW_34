// UDP 包处理（degree 0）。目前仅实现回声，其余记录日志。
// 返回值 = 要回给对端的完整帧（不含则返回 undefined）。

import { log } from '../log.ts';
import { buildGameFrame } from '../codec/frame.ts';
import { S2C } from '../proto/s2c.ts';
import { encodeS2C } from '../proto/s2c.ts';

export function handleUdpPacket(opcode: number, fields: any, payload: Uint8Array): Uint8Array | undefined {
  switch (opcode) {
    case 363: {
      const token = Number(fields.token ?? 0);
      const body = encodeS2C(S2C.Echo, { token });
      return buildGameFrame(S2C.Echo, body, { degree: 0 });
    }
    default:
      log.debug('udp', `unhandled op ${opcode} (${payload.length}B)`);
      return undefined;
  }
}
