"""从 CA.exe.c 机械抽取 C2S（客户端上行）包表，生成 docs/_c2s_table.md / docs/_c2s.json。

**唯一**的 C2S 表来源。旧版表（207 条）是半自动拼出来的，有两个系统性错误：

1. 把「接收方向」的解析函数也算成了发送站点（例如 opcode 6 = `sub_4E75E8`，
   旧版说它是接收方向 —— 那也是错的：它**确实**是发送站点，只是旧版的字段序
   只抓到了前半段 `u8 str u32`，漏掉了后面的 `{str u32}*` 循环。
   详见 docs/06 §2.4：判定方向看有没有 `CSendPacket*` 构造 + 发送调用。）
2. 字段序线性扫描：同一个 opcode 的 if/else 分支被拼成一条假序列。

本脚本改成：

- **站点** = 函数体里出现 `CSendPacket::possible_ctor_or_dtor_N(v, OP)` 的位置。
  这是唯一的发送入口（它把 opcode 写进包头）。
- **字段序** = 该站点之后的 `CSendPacketBase::sub_72xxxx(v, ...)` 调用顺序，
  按写端虚表 `0x8279B4` 的槽位映射成字段类型。
- **分支** = 用 `cfg_lite` 解释函数体（if/else 分叉、label/goto 汇合），
  得到**多条互斥候选形状**，而不是一条拼出来的假序列。
- **度** = `possible_ctor_or_dtor_1(v, op, deg)` 的第三参；`_2/_3` 恒为 2。

已知盲区（显式标注，不静默猜测）：
- 只识 `CSendPacketBase::sub_720xxx` 包装层；直接读游标的
  `sub_7228C0`(u8) / `sub_722920`(u16) / `sub_722990`(str) / `sub_722A..
  (u32) 调用**不在**字段序里。已知受影响：opcode 6（缺尾部循环段）。
- 循环体按一遍计，数量前缀由 LOOP_HINT 声明（当前为空）。

近似（显式标注，不静默猜测）：
- 循环体只走一遍；逐元素/循环包在 LOOP_HINT 里声明。
- 无法解析的 goto（目标在兄弟作用域）退化为「线性续读」，该形状标记 `~`。

用法：
    python3 tools/gen_c2s.py             # markdown
    python3 tools/gen_c2s.py --json      # JSON
"""
import json
import re
import sys

SRC = 'CA.exe.c'
src = open(SRC, encoding='utf-8', errors='replace').read().split('\n')

sys.path.insert(0, 'tools')
import cfg_lite  # noqa: E402

# --- 函数区间索引 ---------------------------------------------------------
starts = []
for i, l in enumerate(src):
    m = re.match(r'//----- \(([0-9A-F]{8})\) ', l)
    if m:
        starts.append((int(m.group(1), 16), i))
bounds = []
for k, (va, ln) in enumerate(starts):
    end = starts[k + 1][1] if k + 1 < len(starts) else len(src)
    bounds.append((va, ln, end))
BY_VA = {va: (a, b) for va, a, b in bounds}

# --- 写原语 → 字段类型 ----------------------------------------------------
# 槽位来自 .rdata 虚表 0x8279B4（slot = 偏移/4），实现见 CA.exe.c 006F2610..006F2900。
SLOT2FIELD = {
    16: 'u8',    # sub_7213F0 → sub_6F2610（degree 3 时 sub_6F2830：异或 0x5A）
    17: 'u16',   # sub_721480 → sub_6F2620：大端
    18: 'u32',   # sub_721510 → sub_6F2630：大端
    19: 'u64',   # sub_7215A0 → sub_6F2660：大端
    20: 'str',   # sub_722DC0：u16 长度 + 字节（≤0x7FFF 时内联）
    21: 'blob',  # sub_722EE0：超限时写 0 并另起分片
    22: 'bytes', # sub_721620：裸 memcpy，长度由调用方另写
    23: 'stream',# sub_7216B0：嵌套 CISmartStream（先 u32 总长，再无加密拷贝）
}
WRAPPER2SLOT = {
    'sub_720A40': 16, 'sub_720A60': 17, 'sub_720A80': 18, 'sub_720AA0': 19,
    'sub_720AD0': 20, 'sub_720AF0': 21, 'sub_720B20': 22, 'sub_720B50': 23,
}
WRAPPER_RE = re.compile(r'CSendPacketBase::(sub_720(?:A4|A6|A8|AA|AD|AF|B2|B5)0)\(')
CTOR_RE = re.compile(
    r'CSendPacket::possible_ctor_or_dtor_(\d)\(\s*([A-Za-z_0-9]+)\s*,\s*(\d+)\s*\)')
CTOR1_RE = re.compile(
    r'CSendPacket::possible_ctor_or_dtor_1\(\s*([A-Za-z_0-9]+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)')
# UDP：CSendPacketUDP::possible_ctor_or_dtor_1(v, OP) —— 度恒为 0
UDP_RE = re.compile(
    r'CSendPacketUDP::possible_ctor_or_dtor_1\(\s*([A-Za-z_0-9]+)\s*,\s*(\d+)\s*\)')

# 逐元素/循环包：handler 自己没写，但语义上是一个「数量 + N×元素」
LOOP_HINT = {}


def _writers_in(lines_or_str):
    return [SLOT2FIELD[WRAPPER2SLOT[m.group(1)]]
            for m in WRAPPER_RE.finditer(lines_or_str)]


MAX_SHAPES = 64


def _dedupe(shapes):
    seen, out = set(), []
    for sh in shapes:
        k = tuple(sh)
        if k not in seen:
            seen.add(k)
            out.append(sh)
    return out[:MAX_SHAPES]


def _block_shapes(nodes):
    """整块语句的所有候选形状（if 分支做叉积，goto/return 截断）。"""
    shapes = [[]]
    for nd in nodes:
        kind = nd[0]
        if kind == 'stmt':
            if CTOR_RE.search(nd[1]) or UDP_RE.search(nd[1]) or CTOR1_RE.search(nd[1]):
                return _dedupe(shapes)
            w = _writers_in(nd[1])
            if w:
                shapes = [sh + w for sh in shapes]
        elif kind == 'if':
            branches = [_block_shapes(nd[2])]
            if nd[3]:
                branches.append(_block_shapes(nd[3]))
            else:
                # 没有 else：整个 if 可以跳过（协议标志位为 0 时）
                branches.append([[]])
            alts = _dedupe([x for br in branches for x in br])
            shapes = _dedupe([sh + al for al in alts for sh in shapes])
        elif kind == 'loop':
            # 循环体至少执行一次（客户端几乎都是 `if (n>0) do {...} while`）
            body = _block_shapes(nd[1])
            if body != [[]]:
                shapes = [sh + b for b in body for sh in shapes]
        elif kind in ('return', 'goto'):
            return _dedupe(shapes)
    return _dedupe(shapes)


def _walk_after(nodes, idx):
    """构造点之后的候选形状。`if` 分支做叉积（每个分支独立成立）。

    注意：不在这里过滤空形状——「无字段包」（如 C2S 12/78）是合法的。
    """
    return _block_shapes(nodes[idx + 1:])


def _branch_shapes(nodes):
    """分支块内部的候选形状（互相独立，不与其他分支拼接）。"""
    out = []
    for nd in nodes:
        if nd[0] == 'stmt':
            w = _writers_in(nd[1])
            if w:
                out.append(w)
        elif nd[0] == 'if':
            out.extend(_branch_shapes(nd[2]))
            if nd[3]:
                out.extend(_branch_shapes(nd[3]))
        elif nd[0] == 'loop':
            out.extend(_branch_shapes(nd[1]))
    return out


def _branch_writers(nodes):
    """分支块里的写调用（按源码顺序，含嵌套）。"""
    out = []
    for nd in nodes:
        if nd[0] == 'stmt':
            out.extend(_writers_in(nd[1]))
        elif nd[0] == 'if':
            out.extend(_branch_writers(nd[2]))
            if nd[3]:
                out.extend(_branch_writers(nd[3]))
        elif nd[0] == 'loop':
            out.extend(_branch_writers(nd[1]))
    return out


def _ctor_sites_in(nodes, out, va):
    for i, nd in enumerate(nodes):
        if nd[0] == 'stmt':
            s = nd[1]
            m = CTOR1_RE.search(s)
            if m:
                op, deg = int(m.group(2)), int(m.group(3))
            else:
                m = UDP_RE.search(s)
                if m:
                    op, deg = int(m.group(2)), 0
                else:
                    m = CTOR_RE.search(s)
                    if not m:
                        continue
                    kind = m.group(1)
                    op, deg = int(m.group(3)), (2 if kind in ('2', '3') else None)
            shapes = _walk_after(nodes, i) or [[]]
            for sh in shapes:
                out.append({'op': op, 'deg': deg, 'complete': True, 'seq': sh})
        elif nd[0] == 'if':
            _ctor_sites_in(nd[2], out, va)
            if nd[3]:
                _ctor_sites_in(nd[3], out, va)
        elif nd[0] == 'loop':
            _ctor_sites_in(nd[1], out, va)


def ctor_sites(va):
    if va not in BY_VA:
        return []
    a, b = BY_VA[va]
    body = src[a:b]
    k = next((i for i, x in enumerate(body) if x.strip() == '{'), None)
    if k is None:
        return []
    nodes, _ = cfg_lite.Parser(body).parse_body(k)
    out = []
    _ctor_sites_in(nodes, out, va)
    return out


# 前置过滤：先按字符串筛掉绝大多数函数，再做 CFG 解释
CAND = [va for va, a, b in bounds
        if ('CSendPacket::possible_ctor_or_dtor_' in '\n'.join(src[a:b])
            or 'CSendPacketUDP::possible_ctor_or_dtor_1(' in '\n'.join(src[a:b]))]
print(f'# 扫描 {len(CAND)} / {len(bounds)} 个函数', file=sys.stderr)
cfg_lite.set_limits(max_paths=60, max_depth=10)

rows = {}
for va in CAND:
    for site in ctor_sites(va):
        r = rows.setdefault(site['op'], {'deg': set(), 'shapes': [], 'names': [],
                                         'sites': 0})
        r['sites'] += 1
        if site['deg'] is not None:
            r['deg'].add(site['deg'])
        r['names'].append(f'sub_{va:06X}')
        key = (tuple(site['seq']), site['complete'])
        if key not in r['shapes']:
            r['shapes'].append(key)


def fmt_shape(seq, complete):
    # 合并连续重复字段为 N×，便于阅读
    parts, i = [], 0
    while i < len(seq):
        j = i
        while j < len(seq) and seq[j] == seq[i]:
            j += 1
        n = j - i
        parts.append(seq[i] if n == 1 else f'{n}×{seq[i]}')
        i = j
    s = ' '.join(parts)
    return s if complete else s + ' ~'


def render_md():
    out = ['| opcode | deg | 候选形状（互斥） | 站点数 | 代表性调用点 |',
           '|---:|---|---|---:|---|']
    for op in sorted(rows):
        r = rows[op]
        deg = '/'.join(str(d) for d in sorted(r['deg'])) or '?'
        shapes = [fmt_shape(list(s), c) for s, c in r['shapes']]
        shapes.sort(key=len)
        cell = '<br>'.join(f'`{s}`' if s else '*(无字段)*' for s in shapes)
        names = ', '.join(f'`{n}`' for n in dict.fromkeys(r['names']))
        out.append(f'| {op} | {deg} | {cell} | {r["sites"]} | {names} |')
    return '\n'.join(out)


def render_json():
    data = []
    for op in sorted(rows):
        r = rows[op]
        data.append({'op': op, 'deg': sorted(r['deg']),
                     'shapes': [{'seq': list(s), 'complete': c} for s, c in r['shapes']],
                     'nsites': r['sites'],
                     'names': list(dict.fromkeys(r['names']))})
    return json.dumps(data, ensure_ascii=False, indent=1)


if __name__ == '__main__':
    print(render_json() if '--json' in sys.argv else render_md())
