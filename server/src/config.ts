export type Config = {
  host: string;
  port: number;
  udpPort: number;
  dbPath: string;
  /** 服务端握手种子；0 → S2C 首字节 0x69 / C2S 首字节 0x0F，opcode 置换用第 0 行 */
  key36: number;
  /** 单包上限（客户端 0x1FFFE；cDataPacket 内联缓冲 4096，故默认 8192） */
  maxPacket: number;
  /** 心跳超时（毫秒） */
  idleTimeoutMs: number;
  logLevel: 'debug' | 'info' | 'warn' | 'error';
  /** 是否在收到 C2S 首帧时校验 CRC8/CRC32 */
  strictCrc: boolean;
};

function envInt(name: string, fallback: number): number {
  const v = process.env[name];
  if (!v) return fallback;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : fallback;
}

export function loadConfig(): Config {
  return {
    host: process.env.BNB_HOST ?? '0.0.0.0',
    port: envInt('BNB_PORT', 18000),
    udpPort: envInt('BNB_UDP_PORT', envInt('BNB_PORT', 18000)),
    dbPath: process.env.BNB_DB ?? 'data/bnb.db',
    key36: envInt('BNB_KEY36', 0),
    maxPacket: envInt('BNB_MAX_PACKET', 8192),
    idleTimeoutMs: envInt('BNB_IDLE_TIMEOUT', 30_000),
    logLevel: (process.env.BNB_LOG_LEVEL as Config['logLevel']) ?? 'info',
    strictCrc: (process.env.BNB_STRICT_CRC ?? '1') !== '0',
  };
}
