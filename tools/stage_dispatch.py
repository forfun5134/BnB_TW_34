#!/usr/bin/env python3
"""Recover each stage's packet-id -> handler map.

`CStage::sub_4E1393` (vtable +184) is only the *base* chain.  Every concrete
stage re-implements slot +184 with its own hand-written id chain and finally
delegates the remaining ids to `CStage::sub_4E1393`.  Two shapes occur:

    subtract:  v3 = (u16)read16(a2) - 4;  if (v3) { v4 = v3 - 1; ... } else h();
    compare:   v3 = (u16)read16(a2);      if (v3 == 30) h(); else if (v3 > 0xC2) ...

This tool parses the Hex-Rays body into a brace tree, then walks it with a
constraint domain (lo, hi, exclusions) over the id variable.  A leaf that calls
exactly one function as `f(this, a2)` / `f(a2)` is the handler for the ids that
survive that path.

Output: tools/incoming_stage.json
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from annot import FUNCS, LINES  # noqa: E402

U16 = '(unsigned __int16)'


# ---------------------------------------------------------------- node types

class Stmt:
    __slots__ = ('line',)

    def __init__(self, line):
        self.line = line


class If:
    __slots__ = ('cond', 'body', 'orelse', 'line')

    def __init__(self, cond, line):
        self.cond = cond
        self.body = []
        self.orelse = None
        self.line = line


# ------------------------------------------------------------------- parser

def balanced(text):
    d = 0
    for ch in text:
        d += ch == '{'
        d -= ch == '}'
    return d


def read_cond(lines, pos):
    """Join a (possibly multi-line) `if (...)` head; return (cond, next_pos)."""
    head = lines[pos].strip()
    while balanced(head) > 0 and pos + 1 < len(lines):
        pos += 1
        head += ' ' + lines[pos].strip()
    if '(' not in head:                      # e.g. `else` on its own line
        return '', pos + 1
    depth = 0
    start = head.index('(')
    for k in range(start, len(head)):
        if head[k] == '(':
            depth += 1
        elif head[k] == ')':
            depth -= 1
            if depth == 0:
                return head[start + 1:k].strip(), pos + 1
    return head[start + 1:].strip(), pos + 1


def parse_block(lines, pos, stop_on_brace=True):
    """Parse statements until the matching `}` (or EOF).  `else` attaches to
    the most recent if-statement in this block."""
    nodes = []
    while pos < len(lines):
        s = lines[pos].strip()
        if not s or s.startswith('//'):
            pos += 1
            continue
        if s == '}':
            return nodes, pos + 1
        if s.startswith('}'):
            lines[pos] = s[1:]
            continue
        if s.startswith('else'):
            rest = s[4:].strip()
            if not nodes or not isinstance(nodes[-1], If):
                pos += 1
                continue
            node = nodes[-1]
            if rest.startswith('if'):
                nodes[pos] = rest                 # re-parse the `if` clause
                sub, pos2 = parse_if_from(lines, pos)
                node.orelse = sub
                pos = pos2
            else:
                pos += 1
                node.orelse, pos = parse_body(lines, pos)
            continue
        if s.startswith('if'):
            node, pos = parse_if_from_chain(lines, pos)
            nodes.append(node)
            continue
        if s.startswith('{'):
            pos += 1
            inner, pos = parse_block(lines, pos)
            nodes.extend(inner)
            continue
        nodes.append(Stmt(s))
        pos += 1
    return nodes, pos


def flatten(nodes, out=None):
    """Lift the leading declaration statements of a Hex-Rays body."""
    out = [] if out is None else out
    for nd in nodes:
        out.append(nd)
        if isinstance(nd, If):
            flatten(nd.body, out)
            if nd.orelse:
                flatten(nd.orelse, out)
    return out


def parse_if_from_chain(lines, pos):
    """Parse `if (...) A else if (...) B else C` as *one* If node whose orelse
    is again a single If node (not a list), so the else-branch of an id test can
    still be recognised as a leaf."""
    cond, pos = read_cond(lines, pos)
    node = If(cond, 'if (' + cond + ')')
    node.body, pos = parse_body(lines, pos)
    while pos < len(lines) and not lines[pos].strip():
        pos += 1
    if pos < len(lines) and lines[pos].strip().startswith('else'):
        rest = lines[pos].strip()[4:].strip()
        if rest.startswith('if'):
            lines[pos] = rest
            inner, pos = parse_if_from_chain(lines, pos)
            node.orelse = [inner]
        else:
            pos += 1
            node.orelse, pos = parse_body(lines, pos)
    return node, pos


def parse_if_from(lines, pos):
    """Parse one `if (...) <body>`, including any `else` clause."""
    cond, pos = read_cond(lines, pos)
    node = If(cond, 'if (' + cond + ')')
    node.body, pos = parse_body(lines, pos)
    while pos < len(lines) and not lines[pos].strip():
        pos += 1
    if pos < len(lines) and lines[pos].strip().startswith('else'):
        rest = lines[pos].strip()[4:].strip()
        if rest.startswith('if'):
            lines[pos] = rest
            inner, pos = parse_if_from(lines, pos)
            node.orelse = [inner]
        else:
            pos += 1
            node.orelse, pos = parse_body(lines, pos)
    return node, pos


def parse_body(lines, pos):
    """Parse `{...}` or a single statement."""
    while pos < len(lines) and not lines[pos].strip():
        pos += 1
    if pos >= len(lines):
        return [], pos
    s = lines[pos].strip()
    if s == '{':
        return parse_block(lines, pos + 1)
    if s.startswith('{'):
        lines[pos] = s[1:]
        return parse_block(lines, pos)
    if s.startswith('if'):
        node, pos = parse_if_from(lines, pos)
        return [node], pos
    body = [Stmt(s)]
    return body, pos + 1


# --------------------------------------------------------------- constraints

CMP = re.compile(r'^\s*' + re.escape(U16) + r'\s*v(\d+)\s*(==|!=|>=|<=|>|<)\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*$')
CMP2 = re.compile(r'^\s*v(\d+)\s*(==|!=|>=|<=|>|<)\s*(0x[0-9A-Fa-f]+|\d+)[uUlL]*\s*$')

# id assignment shapes
ASSIGN_SUB = re.compile(
    r'^v(\d+) = (?:\(unsigned __int16\)|\(__int16\))?\s*sub_722920\(a2\)'
    r'(?:\s*-\s*(0x[0-9A-Fa-f]+|\d+))?;$')
ASSIGN_CHAIN = re.compile(r'^v(\d+) = v(\d+) - (0x[0-9A-Fa-f]+|\d+);$')
# `v17 = (unsigned __int16)v3 - 226;` — the cast form the compiler emits when a
# subtraction chain restarts from the id variable (CChatStage does this twice:
# one chain rooted at 226, another at 264).  Without this the whole 195-249
# branch was unconstrained and every id in it resolved to the same handler.
ASSIGN_CHAIN_CAST = re.compile(
    r'^v(\d+) = \((?:unsigned __int16|__int16)\)\s*v(\d+) - (0x[0-9A-Fa-f]+|\d+);$')


def strip_parens(t):
    t = t.strip()
    while t.startswith('(') and t.endswith(')') and balanced(t[:-1]) == 0:
        t = t[1:-1].strip()
    return t


def split_top(text):
    parts = re.split(r'\s*&&\s*', text)
    if len(parts) > 1:
        return '&&', parts
    parts = re.split(r'\s*\|\|\s*', text)
    if len(parts) > 1:
        return '||', parts
    return None, [text]


def cmp_of(part, idvar, offsets):
    """Translate `vN op K` into `idvar op (K + offset(vN))`."""
    p = strip_parens(part)
    m = CMP.match(p) or CMP2.match(p)
    if not m:
        # bare truthiness: `if (v3)` == `v3 != 0`
        m2 = re.match(r'^\s*v(\d+)\s*$', p)
        if m2 and m2.group(1) in offsets:
            return '!=', offsets[m2.group(1)]
        return None
    v = m.group(1)
    if v == idvar:
        return m.group(2), int(m.group(3), 0) + offsets.get(idvar, 0)
    if v in offsets:
        return m.group(2), int(m.group(3), 0) + offsets[v]
    return None


def apply(cps, domain):
    lo, hi, excl = domain
    excl = set(excl)
    for op, n in cps:
        if op == '==':
            if n < lo or n > hi or n in excl:
                return None
            lo, hi = n, n
        elif op == '!=':
            excl.add(n)
        elif op == '>':
            lo = max(lo, n + 1)
        elif op == '>=':
            lo = max(lo, n)
        elif op == '<':
            hi = min(hi, n - 1)
        elif op == '<=':
            hi = min(hi, n)
    if lo > hi:
        return None
    return lo, hi, excl


INV = {'==': '!=', '!=': '==', '>': '<=', '<': '>=', '>=': '<', '<=': '>'}

CALL = re.compile(r'^(?:([A-Za-z_][\w:]*?)::)?(sub_[0-9A-F]+)\(')
# `(*(void (__thiscall **)(_DWORD *, int *))(*this + 224))(this, a2);`
# The base stage routes several ids through its own vtable instead of naming a
# handler, so these leaves used to disappear from the map entirely.
CALL_VTBL = re.compile(r'^\(\*\(.*\)\(\*this \+ (\d+)\)\)\(this\s*,[^;]*\);$')


# Packet *accessors*, never handlers: treating them as handlers invents entries
# like `322 -> sub_722A50` (that is just "read n bytes").
NOT_A_HANDLER = {
    'sub_7228C0', 'sub_722920', 'sub_722990', 'sub_7229F0', 'sub_722A50',
    'sub_722A70', 'sub_722A90', 'sub_722B00', 'sub_721B80', 'sub_721BE0',
    'sub_723680', 'sub_7231A0', 'sub_7236A0',
}


def leaf_calls(nodes):
    """If the block ends in exactly one handler call, return its name.

    A leaf often has a few statements before the call (extra reads, a counter
    update), e.g. CStage's id 18 branch:

        v50 = (int *)sub_722990(a2);
        sub_62EF15(dword_8D1AC0, v10);
        (*(...)(*this + 196))(this, v50, v10);

    So we accept a straight-line block whose *last* statement is the call and
    whose other statements are plain assignments / reads.  Anything containing a
    nested `if` is not a leaf (the walker recurses instead).
    """
    if not nodes:
        return None
    for nd in nodes:
        if isinstance(nd, If) and nd.cond:
            return None
    # A virtual dispatch through the stage's own vtable wins regardless of its
    # extra arguments: `(... (*this + 196))(this, v50, v10)` still is the handler.
    for nd in nodes:
        mv = CALL_VTBL.match(nd.line.strip())
        if mv:
            return 'vtbl+' + mv.group(1)

    # Otherwise the handler is the *only* sub_ call in the block that consumes
    # the packet.  Blocks that touch the packet twice (id 19: sub_65D2A1 then
    # sub_661200(dword_8D2760)) still have a single such call.
    consuming = []
    for nd in nodes:
        t = nd.line.strip()
        m = CALL.match(t)
        if m and m.group(2) not in NOT_A_HANDLER and 'a2' in t[m.end(2):]:
            consuming.append(m.group(2))
    if len(consuming) == 1:
        return consuming[0]

    # A branch that touches no packet at all is still a *handled id*: the client
    # accepts it and ignores the payload (CChatStage's NexonClub / ToggleItem
    # branches do exactly that).  Reporting it as unhandled would hide the fact
    # that the id is safe to send.  Only accept it for a tightly constrained id.
    if not consuming:
        # The branch handles the id but never touches the packet (a UI action,
        # like the NexonClub button ids 323/324).  The client stops after the
        # u16 opcode, so the payload is empty — that is a real answer, not a
        # gap.  Only trusted for ids pinned down to a single value.
        return 'inline'
    return None


def walk(nodes, domain, idvar, offsets, out):
    for nd in nodes:
        if not isinstance(nd, If):
            continue
        cond = strip_parens(nd.cond)
        op, parts = split_top(cond)
        cps = [cmp_of(p, idvar, offsets) for p in parts]
        if parts and all(c is not None for c in cps) and (op == '&&' or len(cps) == 1):
            then_dom = apply(cps, domain)
        else:
            then_dom = domain

        fn = leaf_calls(nd.body)
        if fn and fn.startswith('inline') and (then_dom is None or then_dom[1] != then_dom[0]):
            fn = None  # only trust `inline` when the branch pins a single id
        if fn:
            lo, hi, ex = then_dom
            # An unconstrained path (the whole 16-bit space) tells us nothing
            # about which id reaches the handler, so recording it would invent
            # a mapping.  incoming2.py applies the same 64-wide rule.
            if hi - lo <= 64 or (fn == 'inline' and lo == hi):
                out.append((lo, hi, sorted(ex), fn, cond))
        else:
            walk(nd.body, then_dom, idvar, offsets, out)

        if nd.orelse is not None:
            neg = None
            if parts and len(cps) == 1 and cps[0] is not None:
                o, n = cps[0]
                neg = apply([(INV[o], n)], domain)
            else_dom = neg or domain
            fn = leaf_calls(nd.orelse)
            if fn and fn.startswith('inline') and (else_dom is None or else_dom[1] != else_dom[0]):
                fn = None
            if fn:
                lo, hi, ex = else_dom
                out.append((lo, hi, sorted(ex), fn, '!' + cond))
            else:
                walk(nd.orelse, else_dom, idvar, offsets, out)


def find_idvar(lines):
    for s in lines:
        m = ASSIGN_SUB.match(s.strip())
        if m:
            return m.group(1)
    return None


def build_offsets(lines, idvar):
    """var -> constant offset from the id variable (all chains subtract)."""
    offsets = {idvar: 0}
    for s in lines:
        t = s.strip()
        m = ASSIGN_SUB.match(t)
        if m:
            offsets[m.group(1)] = int(m.group(2), 0) if m.group(2) else 0
            continue
        m = ASSIGN_CHAIN.match(t) or ASSIGN_CHAIN_CAST.match(t)
        if m and m.group(2) in offsets:
            offsets[m.group(1)] = offsets[m.group(2)] + int(m.group(3), 0)
    return offsets


def scan(addr):
    i, j, sig, pc = FUNCS[addr]
    raw = LINES[i + 1: j]
    lines = [l for l in raw]
    idvar = find_idvar(lines)
    start = next((k for k, l in enumerate(lines) if l.strip() == '{'), 0) + 1
    nodes, _ = parse_block(lines[start:], 0)
    out = []
    if idvar:
        walk(nodes, (0, 0xFFFF, set()), idvar, build_offsets(lines, idvar), out)
    return sig, out


def main():
    result = {}
    for addr, (i, j, sig, pc) in sorted(FUNCS.items()):
        body = '\n'.join(LINES[i:j])
        if 'sub_722920(a2)' not in body:
            continue
        if body.count('sub_722920(a2)') > 2:
            continue
        if 'sub_4E1393' not in body and 'this, a2' not in body:
            continue
        sig_txt, out = scan(addr)
        if not out:
            continue
        cls = re.search(r'(\w+)::(sub_[0-9A-F]+)', sig_txt)
        result[f'0x{addr:x}'] = {
            'class': cls.group(1) if cls else '',
            'sig': sig_txt,
            'leaves': [{'lo': lo, 'hi': hi, 'excl': ex, 'handler': fn, 'cond': c}
                       for lo, hi, ex, fn, c in out],
        }
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        'tools/incoming_stage.json')
    json.dump(result, open(path, 'w'), indent=1)
    for a, v in result.items():
        parts = [f"{l['lo']}-{l['hi']}" + (f"!{l['excl']}" if l['excl'] else '') + f"->{l['handler']}"
                 for l in v['leaves']]
        print(f"{a} {v['class'] or '(free)':24s} " + ' '.join(parts))
    print('wrote', path)


if __name__ == '__main__':
    main()
