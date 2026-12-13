// UserMarket codec — C→S `98` state announce (C135 evidence):
//   Trigger chain: S→C `263` (u8 + u16 → statusbar +39 and a C→S `280` u16
//   query, sub_618615) → S→C `280` (u8 result; zero clears pending at Prepare
//   4F8A00, CStage sub_4DE88D) → client answers C→S `98` with u8 1 (market
//   available: TX 4DAB2E(1) + statusbar 19) or announces u8 0 on close
//   (call sites L350745/L422662). Record-only — market rules = E05/E07
//   external; no S→C 98 counterpart exists in the receive index.
import { Reader, readScalar } from '../net/fieldCodec';
import type { Degree } from '../net/framing';

/** C→S `98` — market state announce (u8 0/1). */
export function decodeMarketState98(r: Reader, degree: Degree): { state: number } {
  return { state: readScalar(r, 1, degree) };
}
