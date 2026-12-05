"""Hex-Rays 输出上的轻量控制流解释器。

目的：C2S 的字段序列**依赖分支**——同一个 opcode 在不同 if/else 分支里写不同字段
（例如 opcode 4 有「2+str+u8+str+u8 / 1+str+u8 / 0+str+u8」三种互斥形状）。
线性扫描会把它们拼成一条假序列，所以这里按花括号把函数体解析成语句树，
再按 if/else 分叉、按 label/goto 汇合，得到该站点的**全部候选形状**。

近似之处（都显式标注，不静默猜测）：
- 循环体只走一遍：字段序通常与迭代次数无关；逐元素包在 gen_c2s 的 LOOP_HINT 声明。
- 解析失败的路径标记 incomplete（表里显示为 `?`），不做脑补。

Hex-Rays 的排版约定（本解析器依赖）：
    if ( cond )        /  {   }  /  else  /  do { } while ( x );  /  LABEL_12:
每条语句独占一行，`{` 与 `}` 独占一行。
"""

MAX_BRANCH_DEPTH = 6
MAX_PATHS = 20


def _s(line):
    return line.split('//')[0].strip()


def _is_block_start(s):
    return s == '{'


class Parser:
    def __init__(self, lines):
        self.lines = lines
        self.n = len(lines)

    def parse_body(self, i):
        """从 lines[i]（应为 '{'）开始解析，返回 (nodes, next_i)。"""
        nodes = []
        i += 1  # 跳过 '{'
        while i < self.n:
            s = _s(self.lines[i])
            if not s:
                i += 1
                continue
            if s == '}':
                return nodes, i + 1
            if s.startswith('if'):
                node, i = self.parse_if(i)
                nodes.append(node)
                continue
            if s.startswith(('while', 'for', 'switch', 'do')):
                node, i = self.parse_loop(i)
                nodes.append(node)
                continue
            if s.startswith('goto'):
                nodes.append(('goto', s[4:].rstrip(';').strip()))
                i += 1
                continue
            if s.startswith('return'):
                nodes.append(('return', None))
                i += 1
                continue
            if s.startswith('else'):
                # 孤立 else：交给 parse_if 的错误恢复
                i += 1
                continue
            if s.endswith(':') and not s.startswith('case'):
                nodes.append(('label', s[:-1].strip()))
                i += 1
                continue
            nodes.append(('stmt', self.lines[i], i))
            i += 1
        return nodes, i

    def skip_to_stmt(self, i):
        # Hex-Rays 会写出 `}` / `else` / `{` 三行；这里跳到真正的语句上
        while i < self.n:
            t = _s(self.lines[i])
            if t and not _is_block_start(t) and t != '}' and not t.startswith('else'):
                return i
            if _is_block_start(t):
                return i
            i += 1
        return i

    def parse_stmt_or_block(self, i):
        i = self.skip_to_stmt(i)
        if i >= self.n:
            return [], i
        if _is_block_start(_s(self.lines[i])):
            return self.parse_body(i)
        # 单语句
        return [('stmt', self.lines[i])], i + 1

    def parse_if(self, i):
        cond = ''
        depth = 0
        j = i
        started = False
        while j < self.n:
            seg = _s(self.lines[j])
            for ch in seg:
                if ch == '(':
                    depth += 1
                    started = True
                if started:
                    cond += ch
                if ch == ')':
                    depth -= 1
            if started and depth == 0:
                break
            j += 1
        then, nxt = self.parse_stmt_or_block(j + 1)
        els = None
        k = nxt
        skipped = 0
        while k < self.n and not _s(self.lines[k]):
            k += 1
        # Hex-Rays 会把单语句 if 的 `}` 单独写一行；只在看到 else 时跳过它
        while k < self.n and _s(self.lines[k]) == '}' and skipped < 2:
            k += 1
            skipped += 1
            while k < self.n and not _s(self.lines[k]):
                k += 1
        if not (k < self.n and _s(self.lines[k]).startswith('else')):
            k = nxt
            while k < self.n and not _s(self.lines[k]):
                k += 1
            while k < self.n and _s(self.lines[k]) == '}':
                k += 1
        if k < self.n and _s(self.lines[k]).startswith('else'):
            rest = _s(self.lines[k])[4:].strip()
            if rest.startswith('if'):
                inner, k2 = self.parse_if(k)
                els, nxt = [inner], k2
            else:
                els, nxt = self.parse_stmt_or_block(k)
        return ('if', cond, then, els), nxt

    def parse_loop(self, i):
        s = _s(self.lines[i])
        if s.startswith('do'):
            body, j = self.parse_stmt_or_block(i + 1)
            # 跳过 `while ( ... );`
            while j < self.n and not _s(self.lines[j]).startswith('while'):
                j += 1
            return ('loop', body), j + 1
        # while/for/switch：跳过头部到 '{'
        j = i
        while j < self.n and '{' not in _s(self.lines[j]):
            j += 1
        if j >= self.n:
            return ('loop', []), self.n
        body, k = self.parse_body(j)
        return ('loop', body), k


def _labmap(nodes):
    return {nd[1]: k for k, nd in enumerate(nodes) if nd[0] == 'label'}


def _resolve_gotos(seq):
    """goto 目标在别的作用域时（Hex-Rays 的 LABEL_xx 常见于兄弟分支），
    退化为「线性续读」：把 goto 目标名本身留作标记，由调用方决定如何处理。"""
    out = []
    for item in seq:
        if isinstance(item, tuple):
            out.append(item[0])
        else:
            out.append(str(item))
    return out


_WRITE_RE = None


def _wkey(seq):
    """按「写调用的名字序列」做去重键——不写包的路径合并成一条。"""
    global _WRITE_RE
    if _WRITE_RE is None:
        import re as _re
        _WRITE_RE = _re.compile(r'CSendPacket(?:Base)?::(\w+)\(')
    return tuple(m.group(1) for s in seq
                 for m in (_WRITE_RE.search(s),) if m)


def paths(nodes):
    """枚举执行路径，返回 [(stmts, complete)]。

    用「返回值递归」而不是 CPS：`expand(ns, i)` 给出从 ns[i] 走到块尾的所有可能，
    调用方再把后续指令接上——比 continuation 栈好推理得多。
    """
    memo = {}

    def expand(ns, i, depth):
        key = (id(ns), i, depth)
        if key in memo:
            return memo[key]
        res = _expand(ns, i, depth)
        memo[key] = res
        return res

    def _expand(ns, i, depth):
        res = []
        seq = []
        lm = _labmap(ns)
        while i < len(ns):
            nd = ns[i]
            if nd[0] == 'stmt':
                seq.append(nd[1])
                i += 1
            elif nd[0] == 'label':
                i += 1
            elif nd[0] == 'return':
                res.append((list(seq), True))
                return res[:MAX_PATHS]
            elif nd[0] == 'goto':
                tgt = nd[1]
                if tgt in lm:
                    i = lm[tgt] + 1
                else:
                    res.append((list(seq) + [f'__goto:{tgt}'], False))
                    return res[:MAX_PATHS]
            elif nd[0] == 'loop':
                body = expand(nd[1], 0, depth + 1) if depth < MAX_BRANCH_DEPTH \
                    else [([], False)]
                rest = expand(ns, i + 1, depth + 1)
                for bs, bc in body[:MAX_PATHS]:
                    for rs, rc in rest:
                        res.append((list(seq) + bs + rs, bc and rc))
                        if len(res) >= MAX_PATHS:
                            return res
                return res
            elif nd[0] == 'if':
                if depth >= MAX_BRANCH_DEPTH:
                    return [(list(seq), False)]
                then, els = expand(nd[2], 0, depth + 1), \
                    expand(nd[3], 0, depth + 1) if nd[3] else [([], True)]
                rest = expand(ns, i + 1, depth + 1)
                for bs, bc in (then + els):
                    for rs, rc in rest:
                        cand = (list(seq) + bs + rs, bc and rc)
                        if _wkey(cand[0]) in {_wkey(x[0]) for x in res}:
                            continue
                        res.append(cand)
                        if len(res) >= MAX_PATHS:
                            return res
                return res
            else:
                i += 1
        res.append((list(seq), True))
        return res

    raw = expand(nodes, 0, 0)
    seen, out = set(), []
    for s, c in raw:
        k = (_wkey(s), c)
        if k in seen:
            continue
        seen.add(k)
        out.append((s, c))
    return out


def set_limits(max_paths=20, max_depth=6):
    global MAX_PATHS, MAX_BRANCH_DEPTH
    MAX_PATHS = max_paths
    MAX_BRANCH_DEPTH = max_depth
