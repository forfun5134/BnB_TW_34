#!/usr/bin/env python3
"""Find which packet readers are reachable from each handler, through callees.

Both `incoming2.py` and `cond_audit.py` only ever looked at the *body* of the
dispatched handler.  That misses two real cases, both of which broke schemas:

  * the count/flag is read by a CALLEE   - id 16 -> sub_617874
  * the whole payload is read by a CALLEE - id 10 -> sub_65CE39, 266 -> caller

So walk the call graph instead.  Depth 3 is enough for this binary: the deepest
case observed (266 -> sub_46F88D -> sub_7236A0 chain) is 1-2 hops.

Following EVERY callee is too permissive - it walks into unrelated code and
invents reads (id 78 -> sub_62F001, which only stores a byte).  So a step is
only followed when the callee is handed the stream variable itself, and the
recursion re-roots on that callee's parameter of the same index.

Usage:
  python3 tools/reach_reads.py <id> [<id> ...]     # inbound ids
  python3 tools/reach_reads.py --all               # every id with a handler
"""
import json, os, re, sys
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from annot import FUNCS, LINES  # noqa: E402
from pe import PE  # noqa: E402

_PE = PE()
_EXE = None


def _bytes(va: int, n: int = 8) -> bytes:
    global _EXE
    if _EXE is None:
        _EXE = open('CA.exe', 'rb').read()
    off = _PE.va2off(va)
    return _EXE[off:off + n] if off is not None else b''


def resolve(addr: int, depth: int = 0) -> int:
    """Follow a jump thunk to the function it actually enters.

    A dispatch table sometimes names an address that is not a function start
    because the target is a one-instruction thunk: id 20's handler is
    sub_4D91B3 = `E9 5D 7F FF FF` (jmp 0x4D1115), which Hex-Rays never emits as
    a function of its own - the address simply lands inside the neighbouring
    body.  Reading the thunk's bytes recovers the real handler, and for id 20
    that name (sub_4D1115) is independently confirmed by the CChatStage
    dispatcher listing it for the same id.
    """
    seen = set()
    while addr not in FUNCS and depth < 5 and addr not in seen:
        seen.add(addr)
        code = _bytes(addr, 5)
        if len(code) < 5:
            return addr
        if code[0] == 0xE9:                       # jmp rel32
            rel = int.from_bytes(code[1:5], 'little', signed=True)
            addr, depth = (addr + 5 + rel) & 0xFFFFFFFF, depth + 1
        elif code[0] == 0xEB:                     # jmp rel8
            rel = int.from_bytes(code[1:2], 'little', signed=True)
            addr, depth = (addr + 2 + rel) & 0xFFFFFFFF, depth + 1
        else:
            return addr
    return addr

READ = {'7228C0': 'u8', '722920': 'u16', '722990': 'u32', '7229F0': 'u64',
        '722A50': 'bytes', '7231A0': 'str16', '723680': 'str16',
        '7236A0': 'str16', '722A70': 'stream'}
CALL = re.compile(r'\bsub_([0-9A-F]{6})\b')
# CSendPacketBase writer slots: +64 u8, +68 u16, +72 u32, +76 u64, +80/84 str16,
# +88 fixed bytes, +92 CSmartStream.
WRITE_RE = re.compile(r'sub_720(?:A40|A60|A80|AA0|AD0|AF0|B20|B50)')
SLOT = {'720A40': 'u8', '720A60': 'u16', '720A80': 'u32', '720AA0': 'u64',
        '720AD0': 'str16', '720AF0': 'str16', '720B20': 'bytes',
        '720B50': 'stream'}
IDENT = re.compile(r'(?<![\w.>])([A-Za-z_]\w*)')


def call_args(src: str, pos: int) -> str:
    """Text between the parens of the call that starts at/after `pos`."""
    i = src.find('(', pos)
    if i < 0:
        return ''
    depth, j = 0, i
    while j < len(src):
        if src[j] == '(':
            depth += 1
        elif src[j] == ')':
            depth -= 1
            if depth == 0:
                return src[i + 1:j]
        j += 1
    return ''


def split_args(s: str) -> list[str]:
    out, depth, cur = [], 0, ''
    for ch in s:
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        if ch == ',' and depth == 0:
            out.append(cur); cur = ''
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return out
MAXD = 3


def text(addr: int) -> str:
    """Source of the function, with comments and string literals blanked.

    Done LINE BY LINE on purpose.  A whole-function regex for string literals
    is greedy across newlines, so one unbalanced quote swallows the rest of the
    function and every read after it disappears (this made sub_4D146C look
    like it read a single str16 when it reads four fields).
    """
    f = FUNCS.get(addr)
    if not f:
        return ''
    out = []
    for line in LINES[f[0]:f[1]]:
        line = line.split('//')[0]
        out.append(re.sub(r'"(?:[^"\\]|\\.)*"', '""', line))
    return '\n'.join(out)


def params(addr: int) -> list[str]:
    """Parameter names of the function at addr, in order, excluding `this`."""
    f = FUNCS.get(addr)
    if not f:
        return []
    head = f[2]
    inner = re.search(r'\((.*)\)', head)
    if not inner:
        return []
    parts = []
    for part in inner.group(1).split(','):
        name = part.strip().split()[-1].lstrip('*&') if part.strip() else ''
        if name and name != 'void':
            parts.append(name)
    # __thiscall/__fastcall: the first parameter IS `this`, but Hex-Rays often
    # names it a1 instead of this - drop it by convention, not by name.
    if parts and ('__thiscall' in head or '__fastcall' in head) and parts[0] != 'this':
        parts = parts[1:]
    return [x for x in parts if x != 'this']


def walk(start: int):
    """BFS over stream-passing calls.

    Returns [(depth, readerAddr, kind)] plus the list of non-reader callees that
    were *not* followed, so the caller can see what was skipped.
    """
    hits, skipped = [], []
    seen = {start}
    q = deque([(start, 0, params(start))])
    while q:
        a, d, ps = q.popleft()
        src = text(a)
        for m in CALL.finditer(src):
            h = m.group(1)
            n = int(h, 16)
            # the argument list as written at this call site
            argstr = call_args(src, m.end())
            # identifiers inside each argument; a cast like (void *)(a1 + 8) still
            # names the variable, and only names matching our params matter
            args = [set(IDENT.findall(a)) for a in split_args(argstr)]
            if h in READ:
                hits.append((d + 1, n, READ[h]))
                continue
            if not any(x in ps for a in args for x in a):
                skipped.append((h, argstr[:60]))
                continue
            if d + 1 >= MAXD or n in seen:
                continue
            # re-root: the callee's parameter at the same index as the passed stream
            cps = params(n)
            idx = next((i for i, a in enumerate(args) if any(x in ps for x in a)), 0)
            seen.add(n)
            q.append((n, d + 1, cps[idx:idx + 1] if idx < len(cps) else cps))
    return hits, skipped


def walk_ordered(start: int, depth: int = 0, seen=None):
    """Reads in *wire order*, inlining stream-passing callees at the call site.

    walk() only says "these readers are reachable"; this says "in this order",
    which is what a schema needs.  A loop body appears once, so the result is
    the schema with each counted list shown once.
    """
    seen = set() if seen is None else seen
    out = []
    src = text(start)
    for m in CALL.finditer(src):
        h = m.group(1)
        if h in READ:
            out.append(READ[h]); continue
        if depth >= MAXD:
            continue
        args = [set(IDENT.findall(a)) for a in split_args(call_args(src, m.end()))]
        if not any(x in params(start) for a in args for x in a):
            continue
        n = int(h, 16)
        if n in seen:
            continue
        out.extend(walk_ordered(n, depth + 1, seen | {n}))
    return out


def main():
    inc = json.load(open('tools/incoming2.json'))
    ids = [a for a in sys.argv[1:] if a.isdigit()] or (
        [i for i in inc if '--all' in sys.argv] or [])
    if '--all' in sys.argv:
        ids = sorted(inc, key=int)
    bad = 0
    for pid in ids:
        v = inc.get(pid) or {}
        m = re.match(r'sub_([0-9A-F]+)', v.get('handler') or '')
        if not m:
            print(f'{pid:4} (no body: {v.get("handler")})'); continue
        st = int(m.group(1), 16)
        own = [h for h in (READ.get(x.group(1)) for x in CALL.finditer(text(st))) if h]
        hits, skipped = walk(st)
        deep = [(d, a, k) for d, a, k in hits if d > 0]
        if deep and not own:
            bad += 1
            print(f'{pid:4} body reads nothing, but callee does:')
            for d, a, k in sorted(deep)[:6]:
                print(f'       depth {d}  sub_{a:X} -> {k}')
        elif deep:
            print(f'{pid:4} body={own} + callee reads')
            for d, a, k in sorted(deep)[:4]:
                print(f'       depth {d}  sub_{a:X} -> {k}')
    if '--all' in sys.argv:
        print(f'\n{bad} handler(s) whose payload is read only by a callee')
    return 0


if __name__ == '__main__':
    sys.exit(main())
