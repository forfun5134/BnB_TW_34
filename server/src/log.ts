const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 } as const;

export type Level = keyof typeof LEVELS;

let current: Level = 'info';

export function setLevel(l: Level): void {
  current = l;
}

function enabled(l: Level): boolean {
  return LEVELS[l] >= LEVELS[current];
}

function emit(l: Level, scope: string, msg: string, extra?: unknown): void {
  if (!enabled(l)) return;
  const line = `${new Date().toISOString()} [${l.toUpperCase()}] ${scope}: ${msg}`;
  if (extra !== undefined) console.log(line, extra);
  else console.log(line);
}

export const log = {
  debug: (scope: string, msg: string, extra?: unknown) => emit('debug', scope, msg, extra),
  info: (scope: string, msg: string, extra?: unknown) => emit('info', scope, msg, extra),
  warn: (scope: string, msg: string, extra?: unknown) => emit('warn', scope, msg, extra),
  error: (scope: string, msg: string, extra?: unknown) => emit('error', scope, msg, extra),
  hex: (b: Uint8Array): string => Buffer.from(b).toString('hex'),
};
