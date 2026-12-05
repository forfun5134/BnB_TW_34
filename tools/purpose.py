#!/usr/bin/env python3
"""Extract purpose evidence for each packet id, scoped to the right function.

`tools/semantics.json` stores a whole-file string blob per id, which is useless
(it once gave id 384 about 400 unrelated UI strings).  This re-extracts with an
address-range filter, and only from the offsets that can actually explain a
packet: the handler (inbound) or the sender (outbound), plus their direct
callees.

What counts as evidence:
  * a quoted literal in the function            -> dialog text, error key
  * `sub_6550AD(n)` / `sub_655101(n)`           -> CNewConfig key / nation mask
    NOT a data version: sub_6550AD(n) looks key n up in a map<int,int>, and
    sub_655101(m) tests m against the nation bitmask from xml/init.
    (korea 1, japan 2, china 4, taiwan 8, english 16, thailand 32, vietnam 64)
  * `sub_676ED8(..., n)`                        -> server "state" gate
  * a vtable slot call `(*...+N)`               -> which stage callback

Everything is evidence, never a conclusion: a string in a handler may belong to
an unrelated branch, so each id keeps the exact address it came from.

Usage: python3 tools/purpose.py [--json out.json]
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(os.path.dirname(HERE))

from annot import FUNCS, LINES  # noqa: E402
import reach_reads as R  # noqa: E402

GATE_VER = re.compile(r'sub_6550[A-Za-z0-9]*\(\s*(?:[^()]*,\s*)?(\d+)\s*\)')
GATE_VER2 = re.compile(r'sub_655101\(\s*(\d+)\s*\)')
GATE_STATE = re.compile(r'sub_676ED8\([^)]*?,\s*(\d+)\s*\)')
VT = re.compile(r'\(\*[^)]*?\)\s*\(\s*[^;]*?\*\s*\w+\s*\+\s*(\d+)\s*\)')
STR = re.compile(r'"((?:[^"\\]|\\.){3,80})"')
# UI plumbing that is never evidence about a packet's purpose
NOISE = re.compile(r'^(Cannot|Could not|Fail|Error)\b', re.I)


def fn_text(addr: int) -> list[str]:
    f = FUNCS.get(addr)
    if not f:
        return []
    return LINES[f[0]:f[1]]


def callees(addr: int) -> list[int]:
    out = []
    for line in fn_text(addr):
        for m in re.finditer(r'\bsub_([0-9A-F]{6})\b', re.sub(r'//.*', '', line)):
            n = int(m.group(1), 16)
            if n in FUNCS and n != addr:
                out.append(n)
    return out


# How many distinct construction sites call each callee.  Computed once from
# the whole dump: a helper used by hundreds of senders is infrastructure, not
# an explanation of any one of them.
SHARED_LIMIT = 40
_CALLERS = None


def _build_caller_counts():
    from collections import Counter
    c = Counter()
    for addr in FUNCS:
        for callee in callees(addr):
            c[callee] += 1
    return c


def describe(addr: int, depth: int = 0) -> dict:
    """Evidence found in one function, plus its direct callees.

    The callee walk is the difference between "this sender contains a string"
    and "this sender calls the function that contains a string".  Without it,
    most senders come back empty - a packet builder is usually just a list of
    writes, and the meaning lives one frame down.  `depth` is capped: evidence
    from a grandchild is already weak, and two levels is enough to catch the
    `sub_X(Src, "Key")` shape that dominates this codebase.
    """
    global _CALLERS
    if _CALLERS is None:
        _CALLERS = _build_caller_counts()
    txt = fn_text(addr)
    joined = '\n'.join(txt)
    code = '\n'.join(re.sub(r'//.*', '', ln) for ln in txt)
    res = {'at': 'sub_%X' % addr, 'strs': [], 'ver': [], 'state': [], 'slots': []}
    for m in STR.finditer(joined):
        s = m.group(1)
        if NOISE.match(s):
            continue
        res['strs'].append(s)
    res['ver'] = sorted({int(x) for x in GATE_VER.findall(code) if int(x) < 64} |
                        {int(x) for x in GATE_VER2.findall(code) if int(x) < 64})
    res['state'] = sorted({int(x) for x in GATE_STATE.findall(code)})
    res['slots'] = sorted({int(x) for x in VT.findall(code)})
    # keep the strings that look like an identifier the client would look up
    res['strs'] = res['strs'][:12]
    if depth > 0:
        seen = []
        for callee in callees(addr):
            # Skip callees that are wire plumbing rather than meaning.  A
            # writer such as sub_720A40 (u8) is called by 128 different ids, so
            # anything it "says" is true of every packet and therefore says
            # nothing about this one.  Same for the packet ctor/dtor and the
            # byte-level readers.
            if _CALLERS.get(callee, 0) > SHARED_LIMIT:
                continue
            if callee in seen:
                continue
            seen.append(callee)
            sub = describe(callee, depth - 1)
            # Attribute inherited evidence to where it was found, never to the
            # caller: a string in a callee may belong to a different packet
            # built by the same helper.
            found = {k: sub[k] for k in ('strs', 'ver', 'state', 'slots') if sub[k]}
            # An empty entry is worse than no entry: a reader counting "ids with
            # evidence" would score `via: {sub_X: {}}` as a hit when the callee
            # said nothing at all.
            if found:
                res.setdefault('via', {})['sub_%X' % callee] = found
    return res


def main():
    inc = json.load(open('tools/incoming2.json'))
    out = json.load(open('tools/outgoing3.json'))
    res = {}
    for pid, v in sorted(inc.items(), key=lambda kv: int(kv[0])):
        h = v.get('handler') or ''
        if not h.startswith('sub_'):
            res[pid] = {'in': None}
            continue
        res[pid] = {'in': describe(R.resolve(int(h[4:], 16)), depth=2)}
    for pid, v in sorted(out.items(), key=lambda kv: int(kv[0])):
        at = v.get('at') or ''
        if not at.startswith('0x'):
            continue
        res.setdefault(pid, {})['out'] = describe(int(at, 16), depth=2)
    if '--json' in sys.argv:
        dest = sys.argv[sys.argv.index('--json') + 1]
        json.dump(res, open(dest, 'w'), indent=1, sort_keys=True, ensure_ascii=False)
        print(f'wrote {dest} ({len(res)} ids)')
        return 0
    for pid, d in list(res.items())[:20]:
        print(pid, d)
    return 0


if __name__ == '__main__':
    sys.exit(main())
