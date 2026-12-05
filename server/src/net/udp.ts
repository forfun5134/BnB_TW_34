// UDP 通道（游戏内实时同步）。客户端用 degree 0 帧（4 字节头 + u16 opcode），
// 相关 opcode 见 docs/06 §5：{2,4,7,8,9,10,11}（部分同时存在 TCP 版本）。
//
// 原版无序号/无重传（CUDPPeerMan::sub_5FE581），这里同样只做"收到即记日志 + 回声"，
// 便于先用 Wireshark 对拍，再逐步实现具体 opcode。

import { createSocket, type Socket as UdpSocket } from 'node:dgram';

import type { Config } from '../config.ts';
import { log } from '../log.ts';
import type { Store } from '../db.ts';
import { parseGameFrame } from '../codec/frame.ts';
import { handleUdpPacket } from '../game/udp_handler.ts';
import { parseC2S } from '../proto/c2s_parse.ts';

export type UdpHandle = { close: () => void };

export function startUdp(cfg: Config, _store: Store): UdpHandle {
  const sock: UdpSocket = createSocket('udp4');

  sock.on('error', (err) => log.error('udp', err.message));

  sock.on('message', (msg, rinfo) => {
    const buf = new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength);
    try {
      const { opcode, payload } = parseGameFrame(buf, 0, cfg.key36);
      const fields = parseC2S(opcode, payload);
      log.debug('udp', `<< ${rinfo.address}:${rinfo.port} op=${opcode} ${payload.length}B`, fields.raw ? undefined : fields);
      const reply = handleUdpPacket(opcode, fields, payload);
      if (reply) sock.send(Buffer.from(reply), rinfo.port, rinfo.address);
    } catch (err) {
      const m = err instanceof Error ? err.message : String(err);
      log.debug('udp', `drop ${rinfo.address}:${rinfo.port} (${m})`);
    }
  });

  sock.bind(cfg.udpPort, cfg.host, () => {
    log.info('udp', `bound ${cfg.host}:${cfg.udpPort}`);
  });

  return { close: () => sock.close() };
}
