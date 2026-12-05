import { createServer, type Server, type Socket } from 'node:net';

import type { Config } from '../config.ts';
import { log } from '../log.ts';
import type { Store } from '../db.ts';
import { Session, type Phase } from './session.ts';

export class Listener {
  private readonly cfg: Config;
  private readonly store: Store;
  private readonly phase: Phase;
  private server: Server | undefined;
  private readonly sessions = new Set<Session>();
  private sweepTimer: NodeJS.Timeout | undefined;
  private nextSessionId = 1;

  constructor(cfg: Config, store: Store, phase: Phase = 'connect') {
    this.cfg = cfg;
    this.store = store;
    this.phase = phase;
  }

  async start(): Promise<void> {
    const server = createServer((socket: Socket) => this.onConnection(socket));
    server.on('error', (err) => log.error('listen', err.message));
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(this.cfg.port, this.cfg.host, () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
    this.server = server;
    log.info('listen', `TCP ${this.phase} ${this.cfg.host}:${this.cfg.port}`);

    // 空闲会话清扫（原版 30s 无包即断，见 docs/03 §4）
    this.sweepTimer = setInterval(() => {
      for (const s of this.sessions) {
        if (s.idleFor() > this.cfg.idleTimeoutMs) {
          log.info(`sess#${s.id}`, `idle ${Math.round(s.idleFor() / 1000)}s -> closing`);
          s.destroy();
          this.sessions.delete(s);
        }
      }
    }, 5000);
    this.sweepTimer.unref?.();
  }

  private onConnection(socket: Socket): void {
    const session = new Session(socket, this.cfg, this.store, this.phase);
    this.sessions.add(session);
    socket.on('close', () => this.sessions.delete(session));
    void this.nextSessionId++;
  }

  /** 实际监听端口（配置为 0 时由内核分配） */
  get port(): number {
    const addr = this.server?.address();
    return typeof addr === 'object' && addr ? addr.port : this.cfg.port;
  }

  get count(): number {
    return this.sessions.size;
  }

  async stop(): Promise<void> {
    if (this.sweepTimer) clearInterval(this.sweepTimer);
    for (const s of this.sessions) s.destroy();
    this.sessions.clear();
    const server = this.server;
    if (!server) return;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    log.info('listen', 'stopped');
  }
}
