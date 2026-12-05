/**
 * Guild ids, sent through the CLoginStageChina chain.
 *
 * The invite path is the one piece that is understood end to end:
 *
 *   server -> client  357  u8, str16 guild name, str16 inviter name
 *                          (sub_4E0571; the client shows "ReceiveGuildInvite")
 *   client -> server  357  u8, str16, str16          <- the player's answer
 *   server -> client  353 | 356  `u8, u32, u8`        <- the stage's result
 *
 * Inside sub_4E0571 the dialogue's return value 2 leads to
 * `sub_720A40(v16, 1)` — a **u8 1** — followed by the two names, i.e. the client
 * answers on id 357 itself, and 1 means the player accepted.
 *
 * 353/356 are guild-result packets (`sub_596A60` / `sub_596D8D` read
 * `u8, u32, u8`), but nothing in the invite path asks for them, so answering an
 * invite with 353 would be inventing a conversation.  (An earlier version of
 * this file did exactly that and test/robust.test.ts caught it.)
 *
 * Nothing here implements a real guild.  The only goal is that the UI closes
 * instead of hanging, and that we never claim a membership we did not create.
 */
import { on, num, str } from './index.ts';
import { Writer } from '../protocol/table.ts';

/**
 * `u8 status, u32 id, u8 flag` — the shape read by both 353 and 356.
 *
 * Status 0 is rendered by the client as "NotGuildMember", so it can never be
 * used as a success value.
 */
export function guildResult(status: number, id = 0, flag = 0): Uint8Array {
  return new Writer(true).u8(status).u32(id).u8(flag).finish();
}

/**
 * 353 — guild membership query (`str16, str16` in: two names).
 * 356 — guild action (`u32, str16, u32, u32`).
 *
 * Neither can succeed against an empty guild table.  Status 1 is an explicit
 * failure, which beats a fabricated success: the player sees a message instead
 * of a guild window full of nothing.
 */
on(353, (_f, ctx) => ctx.send(353, guildResult(1)));
on(356, (_f, ctx) => ctx.send(356, guildResult(1)));

/**
 * 357 — the player answered a guild invite.
 *
 * Logged rather than stored: this is the only place the client tells us what it
 * believes the guild and inviter are called.
 */
on(357, (f, ctx) => {
  const answer = num(f, 0);
  ctx.obs.info(
    `#${ctx.id} guild invite answer=${answer} guild='${str(f, 1)}' from='${str(f, 2)}'`,
  );
});
