#!/usr/bin/env python3
"""Recover `CNewConfig`'s per-nation default key table from the binary.

This settles a question that looked like it needed a live `xml/init` capture:
which config keys exist on a TW client?

`CNewConfig` load path (sub_655CCB reads xml/init):
    <nation><name>   -> sub_654DBB maps the name to a nation bit and stores it
    sub_6553C1(this) -> switch (nationbit) { case 1/2/4/8: insert keys }
    <info name= attr0=> -> overwrite individual entries afterwards

`sub_65539A(this, key)` inserts `key -> 1` into the same std::map that
`sub_654FE8` (= `sub_6550AD`) looks up (both use `this + 7`).  The inserted value
is the literal 1, so the table is a *presence* set, not tuning data: for a given
locale a key is either always there or always absent.

`xml/init` can still add keys, so this is the FLOOR for a locale, not a ceiling.
For TW every gate that matters is already decided by the floor: keys 5 and 18 are
absent, 30 / 41 / 11 / 8 are present.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from annot import FUNCS, LINES  # noqa: E402

LOADER = 0x6553C1   # the switch (nationbit) that fills the defaults
INSERT = r'sub_65539A\(this, (\d+)\)'
NATIONS = {1: 'korea', 2: 'japan', 4: 'china', 8: 'taiwan', 16: 'english',
           32: 'thailand', 64: 'vietnam'}


def keys_by_nation():
    s, e = FUNCS[LOADER][0], FUNCS[LOADER][1]
    body = re.sub(r'//.*', '', '\n'.join(LINES[s - 1:e]))
    parts = re.split(r'case (\d+):', body)
    out = {}
    for i in range(1, len(parts), 2):
        bit = int(parts[i])
        out[bit] = sorted({int(x) for x in re.findall(INSERT, parts[i + 1])})
    return out


def main():
    table = keys_by_nation()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, 'tools/nation_config.json')
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump({str(k): v for k, v in sorted(table.items())}, fh, indent=1)

    for bit, keys in sorted(table.items()):
        print(f'bit {bit:2d} {NATIONS.get(bit, "?"):9s} {len(keys):2d} keys')
    tw = set(table.get(8, []))
    print(f'\ntaiwan (bit 8): {len(tw)} keys')
    print('  present:', sorted(tw))
    print('\ngates that decide a packet schema:')
    for key, who in ((5, 'id 4 (2 reads)'), (18, 'ids 16/23-25/28/29 (1 read)'),
                     (30, 'id 4 per-character (2 reads)'), (11, 'id 59 (3 reads)'),
                     (41, 'id 296'), (8, 'id 199 path')):
        print(f'  key {key:2d} {"PRESENT" if key in tw else "ABSENT ":8s} -> {who}')
    print(f'\nwrote {path}')


if __name__ == '__main__':
    main()
