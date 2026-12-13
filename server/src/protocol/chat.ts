// Chat codec — C→S `97` message send + S→C `20` chat line (C133 evidence):
//   C→S `97` (sub_4CF61D, chat submit): str message. Client-side before TX:
//     "/" prefix → local CChatCommand dispatch (vtable+284, "NotValidCommand"
//     toast on miss); rate limit 18 chars/sec (dword_8D8B88/B94); filter
//     sub_64F450/64F487 both pass → TX. The client self-renders its own line
//     locally after a successful send ("  <channels> -> <sender> : <text>\n",
//     DenyAllChatOn gate) — the server must NOT echo back to the sender.
//   S→C `20` (reader sub_4D1115 = C79 全構): str line; if the line starts
//     with "//" a second str follows (command form, v27=1) plus trailing u8;
//     normal form = ONE str + u8 flag (0 = normal chat: render splits the str
//     at " : " for the sender, then indents and accumulates into +1462;
//     nonzero u8 → system style sub_6F4FD0(0xFF,0xD8,0), no split).
//   Server decision (official channel scoping = E06 external): line =
//     "<sender> : <text>", u8 = 0; broadcast to room members excluding the
//     sender when in a room, else to every other logged-in Base connection.
import { Reader, concat, decodeString, encodeString, readScalar, writeScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

/** C→S `97` — chat message payload (str text). */
export function decodeChatSend97(r: Reader, degree: Degree): { text: string } {
  return { text: decodeString(r, degree) };
}

/** S→C `20` — chat line: str "sender : text" + u8 0 (normal form). */
export function buildChatLine20(degree: Degree, sender: string, text: string): Uint8Array {
  return concat([
    writeScalar(20, 2, degree),
    encodeString(`${sender} : ${text}`, degree),
    writeScalar(0, 1, degree),
  ]);
}

// --- C140/C142: chat-stage submit variants and stage requests ------------------
// Evidence (all record-only — no S→C counterpart is evidenced for these
// C→S directions):
//   C→S 16 = `u8 n, n×str`. Two builders share the shape: the chat submit
//     fallthrough sub_4CF61D (L184831 opcode write, L184834/L184835 u8(1)+str —
//     n=1) and the batch setter sub_4C2765 (L173300 re-opcodes the same packet
//     after its C→S 72 twin, n = string count).
//   C→S 47 = `u32 channel, u8 n, n×str` — same fallthrough when
//     *(this+2540)==1 (L184825): channel = dword_8D1810[0] (current channel
//     id), then the same u8 n + n×str tail as 16.
//   C→S 20 = `str target, str text` — directed submit (L184627): target =
//     the this+2517 string (set by the target selector sub_4C980D, L179774:
//     input == +7408 or +7384 markers → copy, else sub_65AFDE user-id
//     validation with "NotValidUserId" toast), text = the typed message.
//     Sent through send facade sub_66107F (distinct from 97's sub_661042).
//   C→S 22 = `u8 code, str name` — nine TX sites; the chat-side pair is
//     sub_4D45BD (L188684, u8=a2) and CChattingStage::sub_4D55D0 (L189535,
//     u8=channel index, str=member name) behind the per-row chat button
//     "Chatting/Ch_BtAskExchange" ("Button Ask Exchange", L189246).
//   C→S 68 = `str` — CChatStage::sub_4CC4B0 (L182085): one-shot gated by
//     *(this+1917) pending (already pending → "WaitPlease" toast, no TX);
//     sets pending then finalize-sends. Two response handlers clear the same
//     pending: sub_4CDD43 (L183225 — location toasts "UsingGameNow" /
//     "UsingChannelSquare" / "UsingChannelWaitRoom" / "LoggedToLoginServer2" …)
//     and sub_4CE82E (L183756 — "/go N" jump or "NeedJumpChannel" /
//     "CannotWithSquareUser"). Which S→C opcode answers 68 is L13 residual.
//   C→S 71 = `u8` — stdcall helper sub_4C6177 (L176824), single byte; the
//     triggering handler is L13 residual.

/** C→S `16` — `u8 n, n×str` batch/submit string list. */
export function decodeChatBatch16(r: Reader, degree: Degree): { items: string[] } {
  const n = readScalar(r, 1, degree);
  const items: string[] = [];
  for (let i = 0; i < n; i++) items.push(decodeString(r, degree));
  return { items };
}

/** C→S `47` — `u32 channel, u8 n, n×str` channel-mode submit. */
export function decodeChatChannel47(
  r: Reader, degree: Degree,
): { channel: number; items: string[] } {
  const channel = readScalar(r, 4, degree);
  const n = readScalar(r, 1, degree);
  const items: string[] = [];
  for (let i = 0; i < n; i++) items.push(decodeString(r, degree));
  return { channel, items };
}

/** C→S `20` — `str target, str text` directed submit. */
export function decodeDirected20(
  r: Reader, degree: Degree,
): { target: string; text: string } {
  return { target: decodeString(r, degree), text: decodeString(r, degree) };
}

/** C→S `22` — `u8 code, str name` (AskExchange row button family). */
export function decodeAsk22(r: Reader, degree: Degree): { code: number; name: string } {
  return { code: readScalar(r, 1, degree), name: decodeString(r, degree) };
}

/** C→S `68` — `str` one-shot pending request. */
export function decodeStageReq68(r: Reader, degree: Degree): { payload: string } {
  return { payload: decodeString(r, degree) };
}

/** C→S `71` — single `u8`. */
export function decodeStageCode71(r: Reader, degree: Degree): { code: number } {
  return { code: readScalar(r, 1, degree) };
}

/** C→S `325` — CNexonClubDlg modal OK (result==3): `str list0, str input`
 *  where list0 = first dword_8D1810 registry entry, input = dialog field
 *  (sub_4B3046); cfg-bit gate sub_676ED8(dword_8D1AD0,2). */
export function decodeClubModal325(
  r: Reader, degree: Degree,
): { list0: string; input: string } {
  return { list0: decodeString(r, degree), input: decodeString(r, degree) };
}

/** C→S `364` — CChatStage two-str command (sub_4D2F23): `str a, str b`,
 *  sent only when any of cfg-bits {3,2,6,11} on dword_8D1AD0 is set; three
 *  sites (sub_488713 second str = this+7652, sub_585EFA sends the same
 *  str twice). */
export function decodeChatCmd364(
  r: Reader, degree: Degree,
): { a: string; b: string } {
  return { a: decodeString(r, degree), b: decodeString(r, degree) };
}
