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
 * So id 12 is `sub_4DB6BE` in CLoginStageChina, `sub_5E86F4` in CSquareStage and
 * `sub_4DBF7F` in CLobbyStage.  A single flat `id -> handler` answer is wrong for
 * these ids: whatever we send is interpreted against the stage the client is in.
 *
 * The table below is generated from `tools/vtbl_dispatch.json`; run
 * `python3 tools/vtbl_dispatch.py` and compare `STAGE_DEPENDENT` in the tests.
 */
export const STAGE_DEPENDENT: ReadonlySet<number> = new Set([12, 14, 18, 19, 21, 31, 188, 213, 232]);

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
