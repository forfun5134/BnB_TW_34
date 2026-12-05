"""从 CA.exe.c 机械抽取 S2C 分派表与每个 handler 的读序，生成 docs/_s2c_table.md。

本脚本是**唯一**的 S2C 表来源：docs/05 与 docs/12 里的表都由它生成，避免手写出错。

读序 = 字段顺序（CISmartStream 读游标隐式前进）：
  sub_7228C0 → u8        sub_722920 → u16 BE   sub_722990 → u32 BE
  sub_722A70 → blob      sub_723680/sub_7236A0/sub_724C30 → str(u32 长度前缀)
新式 CISmartStream（登录包）另有：sub_724A30 → u8*、sub_724A50 → u16*、sub_724A70 → u32*
"""
import re
import sys

SRC = 'CA.exe.c'
src = open(SRC, encoding='utf-8', errors='replace').read().split('\n')

READ_OLD = {
    'sub_7228C0': 'u8', 'sub_722920': 'u16', 'sub_722990': 'u32',
    'sub_722A70': 'blob', 'sub_723680': 'str', 'sub_7236A0': 'str',
}
READ_NEW = {'sub_724A30': 'u8*', 'sub_724A50': 'u16*', 'sub_724A70': 'u32*',
            'sub_724C30': 'str*'}

starts = []
for i, l in enumerate(src):
    m = re.match(r'//----- \(([0-9A-F]{8})\) ', l)
    if m:
        starts.append((int(m.group(1), 16), i))
bounds = {}
for k, (va, ln) in enumerate(starts):
    end = starts[k + 1][1] if k + 1 < len(starts) else len(src)
    bounds[va] = (ln, end)

sys.path.insert(0, 'tools')
from dispatch_model import dispatch
import vtable


def reads_of(va, indirect=()):
    """返回 (own_reads, nested_note)。indirect: 额外要展开的被调函数。"""
    seq = []
    notes = []
    targets = [va] + [int(x, 16) for x in indirect]
    for t in targets:
        if t not in bounds:
            continue
        a, b = bounds[t]
        for l in src[a:b]:
            # 跳过注释行
            s = l.split('//')[0]
            for m in re.finditer(r'(sub_72[0-9A-F]{4})\(', s):
                f = m.group(1)
                if f in READ_OLD:
                    seq.append(READ_OLD[f])
                elif f in READ_NEW:
                    seq.append(READ_NEW[f])
    return seq


# 已知的间接展开：handler → 被调用的逐元素解析函数
INDIRECT = {
    69: ('004C4D20',),     # sub_4C50F2 → 每个元素 sub_4C4D20
    72: ('004C4D20',),     # sub_4C5051 → 每个元素 sub_4C4D20
}


SLOT_RE = re.compile(r'^slot(\d+)$')

# 分派器 sub_4E1393 本体里内联读掉的字段（不属于 handler）。行号见 CA.exe.c。
# 显式指定的「按子结构解析」（循环/变长），优先于自动下钻。
EXPLICIT = {
    10: 'u8 [present=0→本地.ssd] | [present=1→blob→CChannelInfo]',
    61: 'blob',        # 内层由 sub_61D6AF 自行解析
    64: 'blob',
}
INLINE = {
    18: ['u32', 'u32'],   # 199980/199981：v10=u32 再 v50=u32，afterwards sub_62EF15 + vt+196
    260: ['u8'],          # 200246：v20=u8 → vt+324
}


def to_va(handler):
    """把 'sub_XXXXXX' 或 'slotNN' 解析成真实函数地址（自动展开 jmp thunk）。"""
    m = SLOT_RE.match(handler)
    if m:
        kind, va = vtable.slot_fn(vtable.CLOBY, int(m.group(1)))
        return va, kind
    m = re.match(r'sub_([0-9A-F]{6})', handler)
    if not m:
        return None, None
    return vtable.resolve(int(m.group(1), 16))[1], vtable.resolve(int(m.group(1), 16))[0]


CALL_RE = re.compile(r'(?:^|[^0-9A-Za-z_])(sub_[0-9A-F]{6})\(')


def callees(va):
    """按源码顺序返回函数体内调用到的 sub_XXXXXX（含 72xx 读原语）。"""
    if va not in bounds:
        return []
    a, b = bounds[va]
    out = []
    for l in src[a:b]:
        for m in CALL_RE.finditer(l.split('//')[0]):
            out.append(int(m.group(1)[4:], 16))
    # 去重保序
    seen, res = set(), []
    for v in out:
        if v not in seen:
            seen.add(v)
            res.append(v)
    return res


MAX_DEPTH = 0   # 只取 handler 自身的读原语；跨元素/循环的下钻会失真
NO_DRILL = {int(k[4:], 16) for k in list(READ_OLD) + list(READ_NEW)}


def reads_all(va, depth=0, seen=()):
    """按源码顺序展开：遇到已知读原语就记下；遇到别的 sub_* 就递归下钻（≤3 层）。

    近似「本 handler 消费的字段序列」——不建模循环/分支，循环类需在 INDIRECT 里声明。
    """
    if va in seen or depth > MAX_DEPTH or va not in bounds:
        return []
    a, b = bounds[va]
    out = []
    for l in src[a:b]:
        s = l.split('//')[0]
        for m in re.finditer(r'(sub_[0-9A-F]{6})\(', s):
            cal = int(m.group(1)[4:], 16)
            if cal in NO_DRILL:
                name = 'sub_%06X' % cal
                out.append(READ_OLD.get(name) or READ_NEW.get(name))
            elif depth < MAX_DEPTH and cal != va:
                out.extend(reads_all(cal, depth + 1, seen + (va,)))
    return [x for x in out]


def describe(op, handler):
    va, kind = to_va(handler)
    if va is None:
        return handler, []
    if kind == 'stub':
        return f'sub_{va:06X}(stub)', []
    if op in EXPLICIT:
        seq = INLINE.get(op, []) + [EXPLICIT[op]]
    elif op in INDIRECT:
        seq = INLINE.get(op, []) + reads_of(va, INDIRECT[op])
    else:
        seq = reads_all(va)
        if not seq:
            # handler 只是转发给另一个解析函数：下钻一层（不继续，避免循环失真）
            for cal in callees(va):
                sub = reads_all(cal)
                if sub:
                    seq = sub
                    break
        seq = INLINE.get(op, []) + seq
    return f'sub_{va:06X}', seq


# 第二条分派路径：CPacketCreatorImpl<Payload, enGameServerPacket, N>
# 这族包不在 sub_4E1393 的 switch 里，但客户端照样认（见 docs/05 §4.2）。
TYPED = {
    73: ('PUserInfoResult', '004374A5'),
    186: ('PTimebombServer', '0043852F'),
}


def typed_reads(va_hex):
    """类型化包用另一套原语：sub_43732D(this,dst,n)=定长，sub_437311(this,dst)=str。"""
    va = int(va_hex, 16)
    if va not in bounds:
        return []
    a, b = bounds[va]
    out = []
    for l in src[a:b]:
        s = l.split('//')[0]
        m = re.search(r'sub_43732D\(\s*[^,]+,\s*[^,]+,\s*(\d+)u?\s*\)', s)
        if m:
            out.append({1: 'u8', 2: 'u16', 4: 'u32', 8: 'u64'}.get(int(m.group(1)),
                                                                    f'{m.group(1)}B'))
            continue
        if 'sub_437311(' in s:
            out.append('str')
    return out


def main():
    rows = []
    for op in range(0, 400):
        acts, lbl = dispatch(op)
        if not acts:
            continue
        first = acts[0]
        handler, seq = describe(op, first)
        rows.append((op, handler, seq, acts, lbl))
    # 输出 markdown
    out = ['| opcode | handler | 读字段序列 | 备注字符串 |', '|---:|---|---|---|']
    for op in sorted(TYPED):
        cls, va_hex = TYPED[op]
        seq = typed_reads(va_hex)
        rows.append((op, f'{cls}::sub_{int(va_hex,16):06X}', seq,
                     ['(CPacketCreatorImpl 类型化工厂)'], False))
    # 必须在**收集完所有来源之后**排序：TYPED 的行是最后追加的，
    # 不排序就会落在表尾（73/186 曾被排到 381 之后）。
    rows.sort(key=lambda r: r[0])
    for op, handler, seq, acts, lbl in rows:
        note = '' if len(acts) == 1 else '；另: ' + ', '.join(acts[1:])
        out.append(f"| {op} | `{handler}` | {' '.join(seq) if seq else '—'} |{note} |")
    print('\n'.join(out))


if __name__ == '__main__':
    main()
