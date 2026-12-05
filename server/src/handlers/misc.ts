import { on, num } from './index.ts';
import { checkIdResult, registerResult, registrationMessage } from '../protocol/outgoing.ts';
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
   * Only ids the client actually *sends* belong here: an echo tells the client
   * "request accepted, nothing to say".  Two classes were being registered by
   * mistake and are now excluded (test/schema.test.ts enforces both):
   *
   *   - ids that only appear in the server -> client table (`INCOMING`):
   *     16, 125, 196, 198, 201, 204, 206, 208, 211, 224, 235, 237, 240, 248,
   *     267, 268, 269, 294, 297.  Answering them pretends to be a server push
   *     (a channel notice, a timebomb, a session refresh), which is far worse
   *     than staying quiet.
   *   - ids no `CSendPacket` constructor ever uses: 48, 58, 61, 189, 191, 250,
   *     251, 252, 253, 254, 256, 314, 317, 322, 362, 365, 366, 367, 381.
   *
   * Deliberately absent for the same reason (server-initiated or crash traffic):
   *   7, 8   crash log / minidump upload (sub_62D843, sub_65879D) — echoing
   *          them back would look like "upload again" to the client
   *   9      crash dump offset request (client sends u32 in sub_4DB48D); the
   *          reply is id 8, not id 9
   *   10,12  server list (whole list / incremental chunk) — the client rebuilds
   *          CMultiServer from these, so an empty echo is worse than silence
   *   11     session notice stream, 13 is a per-stage vtable hook
   *   186    server -> client typed packet (PTimebombServer), never inbound
   */
  65, 66, 67, 68, 72, 74, 79, 81, 91, 100, 124,
  300, 301, 302, 303, 309, 316, 320, 326, 363, 374,
];

for (const pid of SILENT_ACK) {
  on(pid, (_f, ctx) => {
    const s = ctx as Session;
    s.send(pid);
  });
}


/**
 * Account check (id 43) and account registration (id 44) — docs/03 §4.1.
 *
 * Client -> server senders (`CSendPacketBase` writers at +64/+72, so these are
 * `u8` then `u32`s, *not* strings):
 *
 *   id 43  `CSendPacket::sub_5A3B6A`: u8 (session slot), u32 (account id),
 *          u32 (index)  — the "is this login name free?" query.
 *   id 44  `sub_59F41B`: u8 (slot), u32 (account id), u32 (desired status).
 *
 * So the name the player typed travels as an *account id*, not as the string
 * itself; our store is keyed by name, and an id we have never allocated tells
 * us nothing about the name.  The honest answer is therefore "not available"
 * (id 43 status 1 -> ErrAlreadyId) rather than claiming the name is free and
 * then failing on the first login.  Fixing this properly needs the client's
 * id->name mapping, which only a real capture can provide.
 *
 * id 44 acknowledges with the echoed status: 0 is ErrInRegisteringId (i.e. we
 * did not register), and anything else lands on ErrAlreadyId.  Never send 0 as
 * "success" here — the client's own string table says it is a failure.
 */
on(43, (_f, ctx) => ctx.send(43, checkIdResult(1)));
on(44, (f, ctx) => ctx.send(44, registerResult(num(f, 0, 1))));

/**
 * id 45 — we never start a registration, so the only status we can honestly
 * send is 0 (ErrInRegisteringId): a bare `u8`, no strings, because the client
 * only reads them for status 2.
 */
on(45, (_f, ctx) => ctx.send(45, registrationMessage(0)));
