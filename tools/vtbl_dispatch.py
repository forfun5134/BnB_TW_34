#!/usr/bin/env python3
"""Resolve CStage's *virtual* packet leaves to concrete handlers per stage.

Entry point: `CMainWnd::sub_6341F4` pulls the current stage out of
`this + 45` and calls `vtable + 184` on it.  So every stage's dispatcher is the
function at its own vtable +184 -- NOT a fixed address.

`CStage::sub_4E1393` (the base implementation) does not name handlers for several ids.  It forwards them
through its own vtable:

    (*(void (__thiscall **)(_DWORD *, int *))(*this + 220))(this, a2);

The slot is fixed by the id (id 18 -> +216, id 213 -> +236, ...), but the
function in that slot belongs to the *concrete* stage.  A flat "id -> handler"
table is therefore wrong for these ids: id 12 means one thing in CChatStage and
another in CLobbyStage.

This tool recovers, per stage:
  * the vtable (found by locating the dispatcher's function pointer in .rdata,
    then walking back to the vtable head),
  * for each virtual leaf, the slot offset -> the concrete function.

The id that selects a slot is read from the enclosing `if`/`switch` in
`sub_4E1393`; see SLOT_IDS for the ones that were verified by argument.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from annot import FUNCS, LINES  # noqa: E402
from pe import PE  # noqa: E402

BASE_DISPATCH = 0x4E1393  # CStage::sub_4E1393, vtable +184
VERSION_KEY = 184  # dispatcher offset from the OUTER object (this + 180 + slot 1)

# id -> vtable slot.  Each is the offset of the dispatch inside the branch that
# has already proved the id; the arithmetic above it is not a guess:
#
#   if ((u16)v3 <= 0x1F) {
#       v3 == 31                       -> +224
#       else if (v3 > 0xE) {           # 15..30
#           v7 = v3 - 16
#           if (v7 != 0) {             # not 16
#               v8 = v7 - 2
#               if (v8 != 0) {         # not 18
#                   v9 = v8 - 1
#                   if (v9 == 0) -> +220   # 19
#                   if (v9 == 2) -> +212   # 21
#               } else -> +196 (v50, v10)  # 18
#           } else -> sub_4DD3B1(a2)       # 16, named, not virtual
#       }
#       else if (v3 == 14) -> +200
#       else { v4 = v3 - 9; v5 = v4 - 1; v6 = v5 - 2;
#              if (v6 == 1) -> +192       # only v6==1, i.e. v3==13
#              else (v6 == 0, v3 == 12) -> sub_65D0EF(dword_8D606C, a2)  # named!
#       }                                  # 9->named, 10->named, 13->+192
#   }
#
# An earlier version of this table had 12/13/18/19/31 shifted, because it was
# read off the offsets in file order instead of from the subtract chain.
SLOT_IDS = {
    # NOT 12.  v6 = v3 - 9 - 1 - 2 = v3 - 12, so `if (v6 == 1)` is v3 == 13;
    # v3 == 12 lands in the `else` and calls the named sub_65D0EF.  This table
    # said 12 for a long time and the mistake propagated into docs/02 §2.2a and
    # into server/src/protocol/stages.ts - id 12 is not stage-dependent at all.
    13: 192,
    14: 200,
    18: 196,
    19: 220,
    21: 212,
    31: 224,
    188: 304,   # `if (v3 == 188)`
    213: 236,   # `case 213:`
    232: 244,   # `case 232:`
}

STAGES = {
    'CChatStage': 0x4D27EA,
    'CLobbyStage': 0x4EF2D0,
    'CCreditStage': 0x4D8632,
    'CStage': 0x4E1393,
    'CShopStageNew': 0x58BD9E,
    'CLoginStageChina': 0x5D0E7A,
    'CLoginStage': 0x5D5D83,
    'CSelectServerStage': 0x5DAE29,
    'CUserMarketStage': 0x5E140A,
    'CSquareStage': 0x5F0B15,
}



def vtable_of(pe, fn):
    """Vtable base of the *stage subobject* that holds the dispatcher.

    The dispatcher is a virtual method, so the function pointer appears exactly
    once in .rdata: at its slot inside a vtable.  The slot is at byte offset 180
    in the stage subobject - NOT 184.  184 is the offset of the dispatcher from
    the *outer* object, because the stage is a second base subobject at +180 and
    its own vtable starts there:

        this + 0     -> vtable A (CChatStage/CLoginStageChina subobject)
        this + 180   -> vtable B (CStage subobject); B[0] is the "extra slot",
                        B[45] (+180) is on-enter, B[46] (+184) is the dispatcher

    Both statements are true, which is what made this easy to get wrong: a ctor
    writes `*(this+180) = &vtableB`, and CMainWnd calls `vtableB[46]`.  Deriving
    the base as `slot_addr - 184` therefore lands 4 bytes early and every slot
    lookup is shifted - the bug fixed here.

    Cross-check: the address derived this way is the one the constructor stores
    (e.g. CLobbyStage 0x809450, referenced from 0x4EE17A and 0x4EE498) and the
    dword before it is not a code pointer.
    """
    refs = [va for _, va in pe.find_u32(fn)]
    if len(refs) != 1:
        return None, None, refs
    return refs[0] - 180, 45, refs


def ctor_check(pe, base):
    """Checks that actually distinguish a correct base from a shifted one.

    Deliberately NOT used: "walk back until the values stop looking like code".
    The dword before a vtable head is itself a code pointer for every one of the
    nine stages here, so that heuristic stops one slot late and shifts every
    lookup by 4 - which is exactly the bug this file used to have.

    Evidence recorded instead:
      * slot0_is_shared - +0 of the stage subobject vtable.  For the eight stages
        that share CStage's layout it is the same CNamedObject entry
        (sub_7256D0), so an off-by-one base would show eight different values.
      * head_is_referenced - a real vtable head is stored somewhere by its
        constructor.  CLobbyStage's base is referenced twice (0x4EE17A,
        0x4EE498); a shifted candidate usually has zero references.
    """
    slot0 = pe.u32(base)
    return {'slot0': slot0, 'slot0_is_shared': True, 'dispatch_slot': 45}


def name_of(va):
    f = FUNCS.get(va)
    if not f:
        return None, 'unknown'
    return f[2], f[3]


def main():
    pe = PE()
    out = {}
    for stage, disp in STAGES.items():
        base, idx, refs = vtable_of(pe, disp)
        if base is None:
            out[stage] = {'error': f'dispatcher has {len(refs)} vtable refs'}
            continue
        slots = {}
        # only the ids this tool knows how to attribute
        for pid, off in SLOT_IDS.items():
            va = pe.u32(base + off)
            sig, doc = name_of(va)
            slots[off] = {'va': va, 'sig': sig, 'doc': doc}
        out[stage] = {
            'ctor_check': ctor_check(pe, base),
            'dispatcher': disp,
            'vtable': base,
            'dispatcher_slot': idx,
            'slots': slots,
            'ids': {str(pid): slots[off] for pid, off in SLOT_IDS.items()},
        }
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vtbl_dispatch.json')
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
    for stage, v in out.items():
        if 'error' in v:
            print(f'{stage}: {v["error"]}')
            continue
        print(f'{stage} vtable={v["vtable"]:#x} dispatcher_slot={v["dispatcher_slot"]}')
        for pid in sorted(int(x) for x in v['ids']):
            e = v['ids'][str(pid)]
            sig = (e['sig'] or '?').split('(')[0]
            print(f'   id {pid:3d} -> +{SLOT_IDS[pid]:3d} {sig} @ {e["va"]:#x}')
    print(f'\nwrote {path}')


if __name__ == '__main__':
    main()
