import { on, num } from './index.ts';
import { checkIdResult, registerResult } from '../protocol/outgoing.ts';
import type { Session } from '../session.ts';

/**
 * Ids the client sends as a "request" and then waits for the matching reply.
 * Answering with an empty payload of the same id is the least-surprising
 * behaviour: the client's handler reads nothing (or reads zeros and takes the
 * failure branch) instead of hanging.  A dedicated handler in login.ts / lobby.ts
 * replaces this by registering the same id again.
 *
 * NOTE: ids the *server* is supposed to send unprompted (73, 39, 4, 7, 10, 12,
 * 50, 75, 76, 105, 113, …) must NOT be here — an unsolicited reply confuses the
 * client's state machine.
 */
const SILENT_ACK = [
  /*
   * Deliberately absent (server-initiated or crash-report traffic):
   *   7, 8   crash log / minidump upload (sub_62D843, sub_65879D) — echoing
   *          them back would look like "upload again" to the client
   *   9      crash dump offset request (client sends u32 in sub_4DB48D); the
   *          reply is id 8, not id 9
   *   10,12  server list (whole list / incremental chunk) — the client rebuilds
   *          CMultiServer from these, so an empty echo is worse than silence
   *   11     session notice stream, 13 is a per-stage vtable hook
   *   186    server -> client typed packet (PTimebombServer), never inbound
   */
  16, 48, 58, 65, 66, 67, 68, 72, 74, 79, 81, 91, 100, 124, 125,
  189, 191, 196, 198, 201, 204, 206, 208, 211, 224, 235, 237, 240, 248,
  250, 251, 252, 253, 254, 256, 267, 268, 269, 294, 297, 300, 301, 302, 303,
  309, 314, 316, 317, 320, 322, 326, 362, 363, 365, 366, 367, 374, 381,
];

for (const pid of SILENT_ACK) {
  on(pid, (_f, ctx) => {
    const s = ctx as Session;
    s.send(pid);
  });
}


/**
 * Account check / registration (docs/03 §4.1).
 *
 * These are the *client's* ids: 43 is "is this name free?" and 44 is "register
 * it".  We answer 43 with status 1 (ErrAlreadyId) so the client stops at
 * "account exists" instead of walking into a registration flow we have no
 * backend for.  Answering 0 would also make it read a second u8, which the
 * SILENT_ACK echo (empty payload) would not provide.
 */
on(43, (_f, ctx) => ctx.send(43, checkIdResult(1)));
on(44, (_f, ctx) => ctx.send(44, registerResult(num(_f, 0, 1))));
