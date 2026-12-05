#!/usr/bin/env python3
"""Bounded regression checks for manually reviewed payload paths.

NOT a whole-program schema proof. Direct read order alone cannot account for
call-site prefixes, conditional branches, loops or reads from other streams.
These fixtures intentionally bind reviewed source sequences to table metadata.
Add reviewed cases rather than accepting every prefix or skipping stream rows.
"""
import json
import re
from pathlib import Path
import annot

ROOT = Path(__file__).resolve().parent.parent
READ = {'7228C0': 'u8', '722920': 'u16', '722990': 'u32',
        '7229F0': 'u64', '722A50': 'bytes', '722A70': 'stream',
        '7231A0': 'str16', '723680': 'str16', '7236A0': 'str16'}


def text(va):
    a, b, *_ = annot.FUNCS[va]
    return '\n'.join(annot.LINES[a-1:b])


def reads(va):
    return [READ[m] for m in re.findall(
        r'sub_(' + '|'.join(READ) + r')\(', text(va))]


# Source read sites appear once here, even when execution repeats a loop.
CASES = {
    '163': (0x549345, ['u8', 'u8', 'u32'], []),
    '319': (0x4E11B6, ['u16', 'u32', 'u32', 'u32'],
            [{'after': 0, 'of': ['u32'], 'slots': 'count', 'count_from': 0},
             {'after': 1, 'of': ['u32'], 'slots': 'count', 'count_from': 0}]),
    '255': (0x58739C, ['u8', 'u32', 'str16', 'stream', 'u32', 'u32'],
            [{'after': 3, 'of': ['u32', 'u32'], 'slots': 4}]),
    '290': (0x589F59, ['str16', 'u32', 'u32', 'u32'],
            [{'after': 1, 'of': ['u32', 'u32']}]),
    '291': (0x5DEC81, ['u32', 'u32'], [{'after': 0, 'of': ['u32']}]),
    '292': (0x5AC6F9,
            ['u16', 'u32', 'str16', 'str16', 'u8', 'u16', 'u32',
             'str16', 'u32', 'u32', 'u16', 'u32'],
            [{'after': 0, 'of': ['u32', 'str16', 'str16', 'u8', 'u16',
                                 'u32', 'str16', 'u32', 'u32', 'u16']}]),
}


def check(inc):
    errors = []
    for pid, (va, fields, lists) in CASES.items():
        row = inc[pid]
        if (reads(va) != fields or row['fields'] != fields
                or (row.get('lists') or []) != lists
                or row['handler'] != f'sub_{va:X}' or row.get('exact') is not False):
            errors.append(pid)
    for pid in ('163', '319'):
        if inc[pid].get('require') != 1:
            errors.append(pid)
    # Guard the semantic distinction that motivated the 319 list correction:
    # two loops, then a standalone read; don't interpret the char as full u16.
    source319 = text(0x4E11B6)
    if (len(re.findall(r'for \( [ij] = 0; [ij] < sub_438F32', source319)) != 2
            or 'v2 = sub_722920(a1);' not in source319
            or 'char v2;' not in source319
            or 'v7 = sub_722990(v1);' not in source319
            or 'char a2)' not in text(0x442833)):
        errors.append('319')
    if not re.search(r'if \( v4 != nullptr \).*?sub_7228C0\(a2\).*?'
                     r'v6 = a2;.*?sub_722990\(v6\)', text(0x549345), re.S):
        errors.append('163')
    # 266 includes a dispatcher-side prefix; comparing only the callee was wrong.
    row = inc['266']
    caller = text(0x4D27EA)
    prefix = re.search(
        r'else if \( sub_7228C0\(a2\) != 0 \)\s*\{\s*'
        r'v53 = \(_BYTE \*\)sub_722990\(a2\);\s*'
        r'if \( \(int\)v53 > 0 \)\s*\{.*?'
        r'sub_46F88D\(\(int\)v57, \(int\)v53, a2\);', caller, re.S)
    callee = text(0x46F88D)
    clamp = re.search(r'if \( a2 > 1024 \)\s*'
                      r'\*\(_DWORD \*\)\(this \+ 1256\) = 1024;', callee)
    if (not prefix or not clamp or reads(0x46F88D) != ['str16', 'str16']
            or row['fields'] != ['u8', 'u32', 'str16', 'str16']
            or row.get('require') != 1 or row.get('exact') is not False
            or row.get('lists') != [{'after': 2, 'of': ['str16'],
                                     'count_from': 1, 'max_count': 1024}]):
        errors.append('266')
    return errors


def main():
    import copy
    inc = json.loads((ROOT / 'tools/incoming2.json').read_text())
    errors = check(inc)
    # Mutation regressions: each known bad shape must actually trip this gate.
    old = {'255': ['u8', 'u32', 'stream', 'u32', 'u32'],
           '266': ['u8', 'u32'], '290': ['str16', 'u32', 'u32'],
           '291': ['str16', 'u32', 'u32'],
           '292': inc['292']['fields'][:-1]}
    for pid, fields in old.items():
        mutated = copy.deepcopy(inc)
        mutated[pid]['fields'] = fields
        if pid not in check(mutated):
            errors.append(f'mutation not detected: {pid}')
    for pid, key, value in [('163', 'require', 3),
                            ('319', 'lists', inc['319']['lists'] +
                             [{'after': 2, 'of': ['u32'], 'slots': 'count'}])]:
        mutated = copy.deepcopy(inc)
        mutated[pid][key] = value
        if pid not in check(mutated):
            errors.append(f'mutation not detected: {pid}.{key}')
    print(f'reviewed schema regressions: {len(errors)} (7 reviewed paths; not full coverage)')
    for error in errors:
        print(error)
    return bool(errors)


if __name__ == '__main__':
    raise SystemExit(main())
