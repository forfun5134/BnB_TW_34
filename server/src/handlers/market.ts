/**
 * UNVERIFIED MARKET STUBS — see docs/06-runtime-hardcoding-audit.md.
 * Current reply ids 98/328/336 have recovered CLIENT sender sites, not recovered
 * server->client handlers. Earlier comments incorrectly used those sender
 * shapes as proof of valid server responses. The constants below preserve
 * existing demo behavior only; no market transactions are implemented.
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
