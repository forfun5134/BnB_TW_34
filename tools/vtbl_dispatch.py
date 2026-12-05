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
VERSION_KEY = 184  # byte offset of the dispatcher inside every stage vtable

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
#              if (v6 == 1) -> +192 }     # 9->named, 10->named, 12->+192, 13->named
#   }
#
# An earlier version of this table had 12/13/18/19/31 shifted, because it was
# read off the offsets in file order instead of from the subtract chain.
SLOT_IDS = {
    12: 192,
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
    """Vtable base, from the one place its address appears.

    Do NOT "walk back until the values stop looking like code pointers": the
    entry before a vtable is often another table's last pointer, so the walk
    silently stops one slot late and every offset ends up shifted by 4.  The
    dispatcher is at a fixed offset, so the base is simply pointer - 184.
    """
    refs = [va for _, va in pe.find_u32(fn)]
    if len(refs) != 1:
        return None, None, refs
    return refs[0] - VERSION_KEY, VERSION_KEY // 4, refs


def ctor_check(pe, base):
    """Record the constructor evidence, without pretending it is a test.

    Every stage ctor writes the vtable twice, at +0 and +180
    (`*(this+180) = &vftable`).  That is consistent with the dispatcher being one
    slot later at +184, but it does NOT locate the vtable head: the dword before
    a head is not reliably non-code (CLobbyStage's is a jump target), so a
    "prev entry is not code" test would reject a correct base.  The base here
    comes from `pointer_to_dispatcher - 184`, and the ctor is only recorded as
    supporting evidence.
    """
    return {'second_vtable_offset': 180, 'dispatch_slot': 46}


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
