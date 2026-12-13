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
import { Reader, concat, decodeString, encodeString, writeScalar } from '../net/fieldCodec';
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
