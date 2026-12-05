/**
 * Guild demo handlers; no guild persistence or operation is implemented.
 * sub_4E0571 constructs the CLIENT's id 357 answer; it does not establish that
 * the server invite is also id 357. Current incoming 357 is sub_5CF2CD (u8,u8).
 * Fixed 353/356 result statuses and same-id reply relations remain policies,
 * not an end-to-end verified guild protocol. See docs/06-runtime-hardcoding-audit.md.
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
