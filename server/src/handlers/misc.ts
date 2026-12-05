import { on } from './index.ts';
import type { Session } from '../session.ts';

/**
 * Unknown-but-harmless ids: the client expects a reply or it will retry
 * forever (or show a timeout dialog).  We answer with the same id and an empty
 * payload; a handler registered later replaces this behaviour.
 */
const SILENT_ACK = [
  8, 11, 12, 13, 16, 48, 58, 65, 66, 67, 68, 72, 74, 79, 81, 91, 100, 124, 125,
  186, 189, 191, 196, 198, 201, 204, 206, 208, 211, 224, 235, 237, 240, 248,
  250, 251, 252, 253, 254, 256, 267, 268, 269, 294, 297, 300, 301, 302, 303,
  309, 314, 316, 317, 320, 322, 326, 362, 363, 365, 366, 367, 374, 381,
];

for (const pid of SILENT_ACK) {
  on(pid, (_f, ctx) => {
    const s = ctx as Session;
    s.send(pid);
  });
}
