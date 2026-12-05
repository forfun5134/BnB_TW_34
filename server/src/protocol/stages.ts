/**
 * Ids whose handler depends on the *current stage*, not on the id alone.
 *
 * The client dispatches a received packet like this
 * (`CMainWnd::sub_6341F4`):
 *
 *     stage = this[45];                             // the active CStage
 *     if (stage) stage->vtable[46](stage, packet);  // +184
 *
 * and the slot-46 implementation (`CStage::sub_4E1393` for most stages) forwards
 * a handful of ids through its *own* vtable:
 *
 *     (*(void (__thiscall **)(_DWORD *, int *))(*this + 220))(this, a2);
 *
 * So id 13 is a `ret 8` thunk in CLoginStageChina, a `ret 8` thunk in
 * CSquareStage, and `sub_4EBA5A` in CLobbyStage.

 * id 12 is NOT one of these.  `sub_4E1393` computes `v6 = v3 - 12`; the
 * `if (v6 == 1)` arm is v3 == 13 and the `else` (v6 == 0, v3 == 12) calls the
 * named `sub_65D0EF(dword_8D606C, a2)` - the server-list increment.  This file
 * listed 12 for several rounds, and the same slip had reached docs/02 §2.2a and
 * tools/vtbl_dispatch.py's SLOT_IDS; all three are now 13.  A single flat `id -> handler` answer is wrong for
 * these ids: whatever we send is interpreted against the stage the client is in.
 *
 * Address model, because getting it wrong is easy: a stage is the *second* base
 * subobject, at `this + 180`.  The vtable of that subobject is
 * `address_of_dispatcher - 180` (not -184), and the dispatcher is slot 46 of it.
 * Verified two ways: the constructor stores that address, and eight stages that
 * share CStage's layout all have the same `CNamedObject` entry at +0.
 *
 * The table below is generated from `tools/vtbl_dispatch.json`; run
 * `python3 tools/vtbl_dispatch.py` and compare `STAGE_DEPENDENT` in the tests.
 */
export const STAGE_DEPENDENT: ReadonlySet<number> = new Set([13, 14, 18, 19, 21, 31, 188, 213, 232]);

/**
 * What each stage actually does with a stage-dependent id.
 *
 * Generated from tools/vtbl_dispatch.json.  `base` means the stage does not
 * override the slot, so CStage's implementation runs.
 *
 * The lobby entry is the one that matters for progress: id 21 in CLobbyStage is
 * `sub_4E31A0`, which reads four bytes (`u8, u8` behind config keys 17 and 23 -
 * both present on TW - then two unconditional `u8`).  An earlier round claimed
 * the lobby received no packets at all; that came from a vtable base 4 bytes too
 * early, which made slot 45 (on-enter) look like slot 46 (dispatcher).
 */
export const STAGE_SLOT_HANDLERS: Readonly<Record<string, Readonly<Record<number, string>>>> = {
  CLobbyStage: {
    13: 'CLobbyStage::sub_4EBA5A',
    21: 'CLobbyStage::sub_4E31A0',
    188: 'CLobbyStage::sub_4E70F2',
    213: 'CLobbyStage::sub_4E2BFF',
    232: 'CLobbyStage::sub_4E7C49',
  },
  CSquareStage: {
    13: 'thunk_4D0AF1', // shared `ret 8` thunk (c2 08 00), no symbol in FUNCS
    21: 'CSquareStage::sub_5E8B40',
    188: 'CStage::sub_4DE6C3',
    213: 'CChatStage::sub_4C77FE',
    232: 'CSquareStage::sub_5E973A',
  },
  CLoginStageChina: {
    13: 'thunk_4D0AF1',
    19: 'CStage::sub_4DD50A',
    31: 'CLoginStageChina::sub_5CD778',
    188: 'CStage::sub_4DE6C3',
    232: 'CStage::sub_4DAB72',
  },
};

/**
 * True when answering `id` requires knowing the client's current stage.
 *
 * Nothing in the server tracks the stage yet, so for these ids the only safe
 * behaviour is to stay silent: a reply built for the wrong stage is read with
 * the wrong field walk, which is worse than no reply (the client waits either
 * way, but a mis-parse can put it in a state it cannot leave).
 */
export function needsStage(id: number): boolean {
  return STAGE_DEPENDENT.has(id);
}
