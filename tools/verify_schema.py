#!/usr/bin/env python3
"""Cross-check every recovered schema against the calls in its handler/sender.

`incoming2.json` says which fields the client *reads*; `outgoing3.json` says
which fields the client *writes*.  Both were produced mechanically, and both
have been wrong before (ids 43/44 were the reply lengths, 40 a counted list
mistaken for a fixed triple, 292/293 missing three str16).  This tool re-derives
the call sequence straight from the address and compares, so a disagreement
between "what the table says" and "what the code does" is visible instead of
silent.

Usage:
  python3 tools/verify_schema.py           # report only
  python3 tools/verify_schema.py --strict  # exit 1 on any mismatch
"""
import json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from annot import FUNCS, LINES  # noqa: E402

# reader: sub_7228C0 u8 / sub_722920 u16 / sub_722990 u32 / sub_722A50 u64
#   str16 has TWO entry points: sub_723680(dst=this-stream) and sub_7236A0(dst=caller
#   string object, 3-arg sub_7231A0 internally).  Missing the second one made every
#   schema that reads into a local look like it had an extra field - see id 296.
#   sub_722A70 = CISmartStream (length-prefixed opaque block).
READ = [('sub_7228C0', 'u8'), ('sub_722920', 'u16'), ('sub_722990', 'u32'),
        ('sub_7229F0', 'u64'), ('sub_722A50', 'bytes'), ('sub_7231A0', 'str16'),
        ('sub_723680', 'str16'), ('sub_7236A0', 'str16'),
        ('sub_722A70', 'stream')]
# writer slots (CSendPacketBase::sub_720A40 + offset 64 = u8, etc.)
WRITE = [('720A40', 'u8'), ('720A60', 'u16'), ('720A80', 'u32'), ('720AA0', 'u64'),
         ('720AD0', 'str16'), ('720AF0', 'str16'), ('720B20', 'bytes'),
         ('720B50', 'bytes')]

READ_RE = re.compile('|'.join('(%s)' % p for p, _ in READ))
WRITE_RE = re.compile(r'sub_720(?:A40|A60|A80|AA0|AD0|AF0|B20|B50)')
SLOT = {p: t for p, t in WRITE}


def body(addr: int) -> str:
    f = FUNCS.get(addr)
    return '\n'.join(LINES[f[0]:f[1]]) if f else ''


def blank_strings(t: str) -> str:
    """Keep length, blank out comments/literals so they cannot look like calls."""
    out = list(t); i = 0; n = len(t)
    while i < n:
        if t.startswith('//', i):
            j = t.find('\n', i); j = n if j < 0 else j
            for k in range(i, j): out[k] = ' '
            i = j
        elif t[i] == '"':
            j = i + 1
            while j < n and t[j] != '"': j += 2 if t[j] == '\\' else 1
            for k in range(i, min(j + 1, n)):
                if out[k] != '\n': out[k] = ' '
            i = j + 1
        else:
            i += 1
    return ''.join(out)


def reads(t: str) -> list[str]:
    kinds = {p: k for p, k in READ}
    return [kinds[m.group(0)] for m in READ_RE.finditer(t)]


def writes(t: str) -> list[str]:
    return [SLOT[m.group(0)[4:]] for m in WRITE_RE.finditer(t)]


def expected_fields(v: dict) -> list[str]:
    """fields[] with each `lists` group collapsed to ONE copy of `of`."""
    fields = list(v.get('fields') or [])
    for l in v.get('lists') or []:
        if l['after'] < 0:
            # no count field: the group is not in fields[] at all
            continue
        fields = fields[:l['after'] + 1] + list(l['of']) + \
            fields[l['after'] + 1 + len(l['of']):]
    return fields


def main():
    inc = json.load(open('tools/incoming2.json'))
    out = json.load(open('tools/outgoing3.json'))
    ovr = json.load(open('tools/overrides.json'))
    for pid, patch in ovr.get('incoming', {}).items():
        if pid.startswith('_') or pid not in inc: continue
        inc[pid] = {**inc[pid], **{k: v for k, v in patch.items() if k != 'why'}}
    for pid, patch in ovr.get('outgoing', {}).items():
        if pid.startswith('_') or pid not in out: continue
        out[pid] = {**out[pid], **{k: v for k, v in patch.items() if k != 'why'}}

    problems = []
    print('=== server -> client: schema vs the reads in the handler ===')
    for pid in sorted(inc, key=int):
        v = inc[pid]
        m = re.match(r'sub_([0-9A-F]+)', v.get('handler') or '')
        if not m:
            continue    # inline / vtbl+N: no body to check
        t = blank_strings(body(int(m.group(1), 16)))
        got = reads(t)
        want = expected_fields(v)
        # a conditional packet legitimately reads fewer than fields[]
        req = v.get('require')
        ok = got == want
        if not ok and req is not None and got == want[:req]:
            continue    # short read is documented as legal
        if not ok and got != want and sorted(got) == sorted(want):
            problems.append((pid, 'order', want, got)); continue
        if not ok and got != want:
            problems.append((pid, 'shape', want, got))
    for pid, kind, want, got in problems:
        print(f'  {kind:5} {pid}: table={want} code={got}')
    print(f'  {len(problems)} disagreement(s)')

    print('\n=== client -> server: schema vs the writes at the sender ===')
    wproblems = []
    for pid in sorted(out, key=int):
        v = out[pid]
        at = v.get('at') or ''
        if not at.startswith('0x'):
            continue
        t = blank_strings(body(int(at, 16)))
        got = writes(t)
        want = list(v.get('writes') or [])
        if got and got != want:
            wproblems.append((pid, want, got))
    for pid, want, got in wproblems:
        print(f'  {pid}: table={want}\n        code={got}')
    print(f'  {len(wproblems)} disagreement(s)')

    if '--strict' in sys.argv and (problems or wproblems):
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
