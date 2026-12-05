#!/usr/bin/env python3
"""Independently re-derive `id -> handler` from a stage dispatcher's C body.

Why this exists
---------------
`tools/stage_dispatch.py` builds the id->handler map by walking a constraint
domain.  When it cannot follow a branch it drops the id, and `incoming2.py`
then re-uses the previous JSON entry with `carried: true`.  That is a sensible
fallback, but it means `incoming2.json` is partly a **memory of earlier runs**
rather than a reading of the binary - and nothing checked the two against each
other.  (45 of the 239 entries are carried.)

This script is the independent second opinion.  It is deliberately dumb and
local: it follows the `vN = vM - k` arithmetic that this codebase's if-chains
compile to, computes the id each branch selects, and looks at what that branch
calls.  It knows nothing about the constraint solver, so agreement between the
two is real evidence rather than a shared assumption.

Limitation, stated plainly: it only sees DIRECT `sub_XXXXXX(...)` calls in the
branch.  A branch that calls through the vtable (`(*this + N)`) or does its work
inline produces no handler here, so this script can confirm an entry but cannot
refute one that says `vtbl+N` or `inline`.

Usage:
  python3 tools/dispatch_audit.py [0x4D27EA ...]     # default: the busiest ones
  python3 tools/dispatch_audit.py --strict
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.chdir(os.path.dirname(HERE))

from annot import FUNCS, LINES  # noqa: E402

# Two spellings of the base id read.  `v3` exists only in the newer subset;
# in _DWORD-function form the code writes `vN = sub_722920(a2)` and the first
# chain starts from that variable instead.
BASE = re.compile(r'^(\w+)\s*=\s*\(unsigned __int16\)v3\s*(.*);')
BASE_READ = re.compile(r'^(\w+)\s*=\s*(?:\(unsigned __int16\))?'
                       r'sub_722920\(a2\)\s*;')
# `int v4;` declares, it does not assign.  Without this the declaration of a
# later chain variable wiped the value of an earlier one (v3 -> v4 -> ... ), which
# made `v7 = v6 - 1` in CPracticeComponent::sub_53BCD5 resolve to id 184 instead
# of the id its own chain says.
DECL = re.compile(r'^(?:unsigned |signed )?\w+\*?\s+(\w+)\s*;')
STEP = re.compile(r'^(\w+)\s*=\s*(?:\(unsigned __int16\))?(\w+)\s*-\s*(\d+);')
EQ = re.compile(r'^if\s*\(\s*(\w+)\s*==\s*(\d+)\s*\)')
EQ_REV = re.compile(r'^if\s*\(\s*(\d+)\s*==\s*(\w+)\s*\)')
CALL = re.compile(r'\b(sub_[0-9A-F]{6})\s*\(')

# The packet readers/writers are not handlers: a leaf that does
# `sub_7228C0(a2)` is reading a byte, and the next call in the same branch is
# the real handler.  Without this the extractor "finds" a reader and blames the
# table for disagreeing with it.
READERS = {
    0x7228C0, 0x722920, 0x722990, 0x7229F0, 0x722A50, 0x722A70,
    0x7231A0, 0x723680, 0x7236A0, 0x7245A0, 0x7256C0,
}


# Functions that STORE a decoded value rather than handle a packet: they are
# always called with a global singleton as their first argument.  Listing them
# explicitly (rather than pattern-matching arguments) keeps the rule honest -
# a new sink has to be added on purpose.
SINKS = {
    0x676B8C,   # store two u8
    0x676ED8,   # read a server "state" gate
    0x62EF15,   # store a u32
    0x618615,
    0x5CAF16,
}


def body(va):
    st, en = FUNCS[va][:2]
    return [re.sub(r'//.*', '', LINES[i - 1]).rstrip() for i in range(st, en)]


def resolve(expr, want):
    """`v3-17-3-2-1-2-1` == 1  ->  27; `id-108-1` == 0 -> 109."""
    parts = expr.split('-')
    if parts[0] not in ('v3', 'id'):
        return None
    return want + sum(int(p) for p in parts[1:])


LABEL = re.compile(r'^(LABEL_\d+):')
GOTO = re.compile(r'^goto\s+(LABEL_\d+);')



def _takes_packet(call_text):
    """A handler is called with the packet (`a2`) or the stage (`this`).

    `sub_630792(dword_8D1AC0, 2)` stores a constant, `sub_402989(Str, v52)`
    formats a string, `sub_47B181(text, 0, ...)` draws it.  None of those is a
    packet handler, yet all of them look like one call to a naive scanner.
    Requiring a2/this in the argument list separates handlers from helpers
    without needing a hand-maintained list.
    """
    inner = call_text[call_text.index('(') + 1:]
    return 'a2' in inner or 'this' in inner or 'a1' in inner


def _stmt_call(line):
    """(handler, is_assigned) - see the body for why the flag matters."""
    """The first call on a line that is a STATEMENT, not part of a condition.

    `if (sub_438F32(...) == 0 && ...) sub_4C81EB(...)` has two calls on one
    line: the first tests a flag, the second is the handler.  Counting the
    first one produced a false "the table disagrees" for id 22.
    """
    body = line.strip()
    if body.startswith('if ') or body.startswith('if('):
        return (None, True)   # a condition is not a handler
    assigned = None
    for c in CALL.finditer(body):
        if int(c.group(1)[4:], 16) in READERS:
            continue
        # A call whose result is assigned may be a value producer rather than
        # the handler: `v10 = sub_584ACA(); sub_60F3F8(a2, ..., v10)` is a
        # handler that takes a prepared value.  Prefer the unassigned call, but
        # keep the assigned one as a fallback - `LOBYTE(v8) = sub_53B50E(...)`
        # is the handler, it just reuses v8 as its return slot.
        if not _takes_packet(body[c.start():]):
            continue
        prefix = body[:c.start()].rstrip()
        if prefix.endswith('=') and not prefix.endswith('=='):
            if assigned is None:
                assigned = c.group(1)
            continue
        return c.group(1), False
    return (assigned, True) if assigned else (None, True)


def _indent(line):
    return len(line) - len(line.lstrip())


def _ok(h):
    return h and int(h[4:], 16) not in SINKS


def _branch_handler(lines, i, label_at):
    """First handler a branch reaches.

    Two things make this non-obvious.

    1. A call that STORES a read value is not a handler.  `sub_676B8C(dword,
       u8, u8)` is the client's "store this byte" sink, called with the output
       of two readers; the real handler comes after it.  Sinks are recognised
       by their first argument being a global, which the handlers in this
       codebase never have (they take `this` or `a2`).
    2. A label inside a branch is a *join* target, so a statement call before
       the label already returned; only an empty branch falls through to it.
    """
    fallback = None
    # Stop at the end of THIS branch.  Without brace tracking the scan ran into
    # the `else` block and attributed its call to the `then` branch: id 13's
    # `if (v6 == 1) { (*this+192)(...) }` picked up the `sub_65D0EF` that
    # belongs to id 12 in the else.  One false leaf, one false accusation.
    indent = _indent(lines[i])
    for j in range(i + 1, min(i + 12, len(lines))):
        s = lines[j].strip()
        if s and j > i + 1 and _indent(lines[j]) <= indent and s.startswith(('if', 'else', '}')):
            return fallback
        if s == '}':
            return fallback
        m = LABEL.match(s)
        if m:
            for k in range(j + 1, min(j + 6, len(lines))):
                h, asg = _stmt_call(lines[k])
                if _ok(h):
                    if not asg:
                        return h
                    fallback = fallback or h
            return fallback
        g = GOTO.match(s)
        if g and g.group(1) in label_at:
            target = label_at[g.group(1)]
            for k in range(target + 1, min(target + 6, len(lines))):
                h, asg = _stmt_call(lines[k])
                if _ok(h):
                    if not asg:
                        return h
                    fallback = fallback or h
            return fallback
        h, asg = _stmt_call(lines[j])
        if _ok(h):
            if not asg:
                return h
            fallback = fallback or h
    return None


def branch_index(va):
    """[(id, line index of the `if (...)` that selects it)] for one dispatcher."""
    lines = body(va)
    val = {}
    out = []
    snaps = []
    depth = 0
    for i, line in enumerate(lines):
        s = line.strip()
        before = depth
        depth += s.count('{') - s.count('}')
        if before > depth:
            while snaps and snaps[-1][0] > depth:
                _, saved = snaps.pop()
                val = dict(saved)
        if line.rstrip().endswith('{'):
            snaps.append((depth, dict(val)))
        m = BASE.match(s)
        if m:
            val[m.group(1)] = 'v3' + m.group(2).replace(' ', '')
            continue
        m = BASE_READ.match(s)
        if m:
            val[m.group(1)] = 'v3'
            continue
        m = DECL.match(s)
        if m:
            val.pop(m.group(1), None)
            continue
        m = STEP.match(s)
        if m and m.group(2) in val:
            val[m.group(1)] = f'{val[m.group(2)]}-{m.group(3)}'
            continue
        m = EQ.match(s)
        if m and m.group(1) in val:
            out.append((resolve(val[m.group(1)], int(m.group(2))), i))
        else:
            m = EQ_REV.match(s)
            if m and m.group(2) in val:
                out.append((resolve(val[m.group(2)], int(m.group(1))), i))
    return out


def branch_calls(lines, i, label_at):
    """Every function the branch at line i calls (not just the first)."""
    out = []
    indent = _indent(lines[i])
    for j in range(i + 1, min(i + 40, len(lines))):
        s = lines[j].strip()
        if s and j > i + 1 and _indent(lines[j]) <= indent and s.startswith(('if', 'else')):
            break
        for c in CALL.finditer(s):
            out.append(int(c.group(1)[4:], 16))
    return out


def leaves(va):
    """[(id, handler)] for every leaf reached by a direct call.

    `if (v23 == 0) { ...; goto LABEL_106; }` puts the handler at the label, not
    in the branch body, so a goto is followed to its target (one level deep -
    deeper chains are honestly skipped rather than guessed).
    """
    lines = body(va)
    label_at = {}
    for i, line in enumerate(lines):
        m = LABEL.match(line.strip())
        if m:
            label_at[m.group(1)] = i
    val = {}
    out = []
    # Chain variables are block-scoped in practice: `v7 = v6 - 1` sits inside
    # `if (v6 == 0)`, so it is the ELSE branch (id 23) that owns it and the
    # fall-through must not see it.  Remember the values on entry to each block
    # and put them back when the block closes; the `else` then starts from the
    # values as they were before the `then`.
    snaps = []          # (depth, copy of val)
    depth = 0
    for i, line in enumerate(lines):
        s = line.strip()
        before = depth
        depth += s.count('{') - s.count('}')
        if before > depth:                      # one or more blocks closed
            while snaps and snaps[-1][0] > depth:
                _, saved = snaps.pop()
                val = dict(saved)
        if line.rstrip().endswith('{'):          # opening a block
            snaps.append((depth, dict(val)))
        m = BASE.match(s)
        if m:
            val[m.group(1)] = 'v3' + m.group(2).replace(' ', '')
            continue
        m = BASE_READ.match(s)
        if m:
            val[m.group(1)] = 'v3'      # the base id has no arithmetic offset at all
            continue
        m = DECL.match(s)
        if m:
            val.pop(m.group(1), None)
            continue
        m = STEP.match(s)
        if m and m.group(2) in val:
            val[m.group(1)] = f'{val[m.group(2)]}-{m.group(3)}'
            continue
        m = EQ.match(s)
        if m and m.group(1) in val:
            expr, want = val[m.group(1)], int(m.group(2))
        else:
            m = EQ_REV.match(s)
            if not (m and m.group(2) in val):
                continue
            expr, want = val[m.group(2)], int(m.group(1))
        handler = _branch_handler(lines, i, label_at)
        if handler:
            out.append((resolve(expr, want), handler))
    return out


def derive_all(inc):
    """{(dispatcher, id): set(handlers)}.

    Keyed by dispatcher, not by id: an id can be handled by several stages, and
    the table keeps only one row.  Unioning across dispatchers made id 118 look
    like a conflict (`sub_58662A` here, `sub_4D639E` there) when both are right.
    """
    out = {}
    for d in {v.get('dispatcher') for v in inc.values() if v.get('dispatcher')}:
        if int(d, 16) not in FUNCS:
            continue
        for pid, h in leaves(int(d, 16)):
            out.setdefault((d, pid), set()).add(h)
    return out


def main():
    inc = json.load(open('tools/incoming2.json'))
    if len(sys.argv) > 1:
        targets = [int(a, 16) for a in sys.argv[1:] if not a.startswith('-')]
    else:
        from collections import Counter
        c = Counter(v.get('dispatcher') for v in inc.values() if v.get('dispatcher'))
        targets = [int(d, 16) for d, _ in c.most_common(4)]

    bad = []
    for va in targets:
        if va not in FUNCS:
            print(f'{va:#x}: not a function start - skipped')
            continue
        found = leaves(va)
        comparable = agree = 0
        for pid, handler in found:
            e = inc.get(str(pid))
            if e is None:
                print(f'  {va:#x} id {pid}: derived {handler}, no entry in the table')
                bad.append(pid)
                continue
            # An id can be handled by more than one dispatcher, but the table
            # keeps only the best entry.  Comparing across dispatchers produces
            # false mismatches (id 366 is sub_4DC046 here and sub_584719 in
            # CShopStageNew), so only compare when both name the same function.
            if e.get('dispatcher') and int(e['dispatcher'], 16) != va:
                continue
            current = e.get('handler')
            if current in ('inline', None) or str(current).startswith('vtbl+'):
                continue          # invisible to this script; not a disagreement
            comparable += 1
            if current == handler:
                agree += 1
            else:
                print(f'  {va:#x} id {pid}: table says {current}, C says {handler}')
                bad.append(pid)
        print(f'{va:#x}: {len(found)} derived leaves, '
              f'{comparable} comparable, {agree} agree')
    print(f'\n{len(bad)} disagreement(s)')
    return 1 if bad and '--strict' in sys.argv else 0


if __name__ == '__main__':
    sys.exit(main())
