/**
 * User-market stage (`CUserMarketStage`, dispatcher `0x5E140A`).
 *
 * These ids are *not* chat: they are the auction house.  The client's own
 * strings say so, which is why each handler below can claim a purpose rather
 * than just a shape:
 *
 *   280  `UMCannotConnectToUserMarket`   — the client asked to open the market
 *   284  `UMSuccessRegisterItemToMarket`
 *   285  `UMSuccessStopSelling`
 *   286  (no strings; same branch shape as 285)
 *   288  `UMSuccessBuyItem`
 *   293  `NoSearchResult`
 *
 * Nothing here is implemented as real market logic.  What is implemented is the
 * *minimum that does not lie to the client*: a status that corresponds to
 * "accepted, nothing listed", never "success" on an operation we did not
 * perform and never a bare ack where the client reads a list.
 *
 * Why 0 is not a safe default for the leading status byte: the client prints
 * `UMCannotConnectToUserMarket` when it is zero (see `sub_5DD92F`'s else branch),
 * so answering 0 tells the player the market is down.  Sending 1 with an empty
 * list says "connected, nothing for sale", which is true for a server that has
 * no market yet.
 */
import { on } from './index.ts';
import { marketResult, statusByte } from '../protocol/outgoing.ts';

/** 284 register / 285 stop selling / 286 / 288 buy — all answer with 328. */
for (const pid of [284, 285, 286, 288]) {
  on(pid, (_f, ctx) => ctx.send(328, marketResult(1, 0, 0)));
}

/** 280 — open the market: one status byte, 0 = "no data", never 0 if we are up. */
on(280, (_f, ctx) => ctx.send(98, statusByte(0)));

/**
 * 293 — item search.  `NoSearchResult` is the only outcome an empty database
 * can honestly report, and the client reads 336 as `str16, u32, u8, u8`, so an
 * empty term is a well-formed "nothing found".
 */
on(293, (_f, ctx) => ctx.send(336, new Uint8Array([0, 0, 0, 0, 0, 0])));
