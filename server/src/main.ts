// 入口：BnB TW 34 私服（最小可登录实现）。
//
//   node --experimental-strip-types --no-warnings server/src/main.ts
//   bun run server/src/main.ts
//
// 环境变量见 src/config.ts。

import { loadConfig } from './config.ts';
import { log, setLevel } from './log.ts';
import { Store } from './db.ts';
import { Listener } from './net/listener.ts';
import { startUdp } from './net/udp.ts';

async function main(): Promise<void> {
  const cfg = loadConfig();
  setLevel(cfg.logLevel);

  log.info('main', `BnB TW 34 server starting (key36=${cfg.key36}, maxPacket=${cfg.maxPacket})`);

  const store = new Store(cfg.dbPath);

  // 登录服（Connect 通道，u8 opcode）监听 port；游戏服（Game 通道，u16 opcode）监听 port+1。
  // 原版用 multisvr.ssd 里的端口列表区分频道；这里用「port / port+1」是最小可用映射。
  const loginListener = new Listener(cfg, store, 'connect');
  await loginListener.start();
  const gameListener = new Listener({ ...cfg, port: cfg.port + 1 }, store, 'game');
  await gameListener.start();

  const udp = startUdp(cfg, store);

  const shutdown = async (sig: string): Promise<void> => {
    log.info('main', `${sig} received, shutting down`);
    udp.close();
    await loginListener.stop();
    await gameListener.stop();
    store.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((err) => {
  log.error('main', err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
