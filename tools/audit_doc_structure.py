#!/usr/bin/env python3
"""Doc structure and citation-integrity audit.

Checks over docs/*.md:

  * ID citations: every review ID token (C/L/E/N rows of
    packet-review-register.md, U/H/M/F rows of packet-udp-review.md) cited
    anywhere must exist in that universe. Historical merge mentions written
    as ``原 Lxx`` are allowed.
  * F-table composition: the discovery-table summary (heading, conclusion and
    count line in packet-udp-review.md) must equal the actual rows - count and
    the 【原生】/【靜態】 tag breakdown (pure native / mixed / pure static).
  * Markdown table shape: every row of a table block must have the same number
    of cell delimiters as the block's first row (``\\|`` escapes excluded), so
    inline code containing ``|`` must be escaped inside tables.
  * Class arithmetic: the register summary and heading counts, and the census
    total, must equal the actual per-class row counts.
  * Five-way verdict vocabulary: every census L/E/N/U/M row's verdict cell
    must contain a marker of the standing distinction (本機效果／無匹配／
    已知 no-op／未知證據／未實作交付, plus 外部／範圍外 qualifiers). H rows
    (hardcode classes) are exempt.
  * Completeness lint: no placeholder markers may remain; review-row IDs may
    not duplicate and each class must be contiguous (only documented merged
    gaps L02/L03, closed into C08/C09, are allowed); every explicit
    ``五類＝**...**`` declaration must use the allowed vocabulary; table rows
    may not contain empty cells.
  * Fragment link integrity: every intra-doc or cross-doc ``#fragment`` link
    must resolve to an explicit ``<a id="fragment">`` anchor in its target
    markdown file - GFM heading auto-slugs are not accepted, so CJK heading
    transliteration quirks cannot silently break links.
  * Anchor and link-syntax hygiene: ``<a id>`` values must be unique per
    file; link targets may not be empty, unclosed or contain spaces; every
    ``.md`` target must name an existing docs file.
  * Whitespace hygiene: no tabs, CR characters or trailing spaces, and every
    file must end with a newline.
  * Row order: review rows must appear in ascending ID order within each
    class (documented merged gaps are simply absent rows).
  * Mirror consistency: the census UDP-mirror sections (2.2/3.2/4.2) must
    equal the udp-review source sections (3/4/5) ID for ID.

Exit code 0 when all checks pass.
Usage: python3 tools/audit_doc_structure.py [--json]
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = sorted((ROOT / "docs").glob("*.md"))

ID_RE = re.compile(r"(?<![0-9A-Za-z_])([CLEN][0-9]{2}|C[0-9]{3}|[UHMF][0-9]{2})(?![0-9])")
ROW_RE = re.compile(r"^\|\s*([CLEN][0-9]{2}|C[0-9]{3}|[UHMF][0-9]{2})\s*\|")
F_HEAD_RE = re.compile(r"發現項（(F\d{2})–(F\d{2})；(\d+) 純原生、(\d+) 混合、(\d+) 純靜態）")
F_CONC_RE = re.compile(r"(F\d{2})–(F\d{2}) 共 (\d+) 項：(\d+) 項純【原生】、(\d+) 項【原生】＋【靜態】混合、(\d+) 項純【靜態】")
REG_SUM_RE = re.compile(r"共 (\d+) 條審核事項：(\d+) 條在所列範圍內結案、(\d+) 條可離線再補、(\d+) 條需外部證據、(\d+) 條未實作")
REG_HEAD_RE = re.compile(r"## 已結案的比對與更正（(\d+)）")
CEN_TOT_RE = re.compile(r"主項總數 \*\*(\d+)\*\*（C=(\d+)、L=(\d+)、E=(\d+)、N=(\d+)）")
VERDICT_MARKERS = ("未知證據", "外部", "需外部證據", "未實作交付", "本機效果", "無匹配", "已知 no-op", "範圍外")
PLACEHOLDER_RE = re.compile(r"TBD|TODO|FIXME|待填|待補|\?\?\?|X{3,}")
FIVE_DECL_RE = re.compile(r"五類＝\*\*([^*]+)\*\*")
EMPTY_CELL_RE = re.compile(r"(?<!\\)\|\s*\|")
# Gaps documented as merged rows (closed into earlier C rows via 原 Lxx notes).
MERGED_GAPS = {"L": {2, 3}}


def build_universe():
    ids = set()
    for name in ("packet-review-register.md", "packet-udp-review.md"):
        for line in open(ROOT / "docs" / name, encoding="utf-8"):
            m = ROW_RE.match(line)
            if m:
                ids.add(m.group(1))
    return ids


def derive_f():
    rows = []
    for line in open(ROOT / "docs" / "packet-udp-review.md", encoding="utf-8"):
        m = ROW_RE.match(line)
        if m and m.group(1).startswith("F"):
            body = line
            rows.append((m.group(1), "【原生】" in body, "【靜態】" in body))
    pure_n = sum(1 for _, n, s in rows if n and not s)
    mixed = sum(1 for _, n, s in rows if n and s)
    pure_s = sum(1 for _, n, s in rows if s and not n)
    return rows, (pure_n, mixed, pure_s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    universe = build_universe()
    rows, comp = derive_f()
    problems = []

    # 1. ID citations
    cited = 0
    for path in DOCS:
        for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in ID_RE.finditer(line):
                tok = m.group(1)
                if tok in universe:
                    cited += 1
                    continue
                pre = line[max(0, m.start() - 3):m.start()]
                if re.search(r"原\s*$", pre):     # historical merge mention, e.g. 原 L02
                    continue
                problems.append(f"{path.name}:{ln} phantom ID {tok}")

    # 2. F composition claims
    claims = []
    for path in DOCS:
        for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in F_HEAD_RE.finditer(line):
                claims.append((f"{path.name}:{ln}", m.groups()))
            for m in F_CONC_RE.finditer(line):
                claims.append((f"{path.name}:{ln}", (m.group(1), m.group(2),
                                                     m.group(3), m.group(4),
                                                     m.group(5), m.group(6))))
    ids = [r[0] for r in rows]
    exp_head = (ids[0], ids[-1], str(comp[0]), str(comp[1]), str(comp[2]))
    exp_conc = (ids[0], ids[-1], str(len(rows)), str(comp[0]), str(comp[1]), str(comp[2]))
    for where, claim in claims:
        want = exp_conc if len(claim) == 6 else exp_head
        if claim != want:
            problems.append(f"{where}: F claim {claim} != derived {want}")

    # 3. table shape
    for path in DOCS:
        lines = path.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            if lines[i].startswith("|"):
                cols = lines[i].count("|") - lines[i].count("\\|")
                j = i
                while j < len(lines) and lines[j].startswith("|"):
                    n = lines[j].count("|") - lines[j].count("\\|")
                    if n != cols:
                        problems.append(f"{path.name}:{j+1} table row has {n} delimiters, block has {cols}")
                    j += 1
                i = j
            else:
                i += 1

    # 4. class arithmetic: register summary/heading and census totals vs rows
    reg = open(ROOT / "docs" / "packet-review-register.md", encoding="utf-8").read()
    counts = {k: 0 for k in "CLEN"}
    for line in reg.splitlines():
        m = ROW_RE.match(line)
        if m and m.group(1)[0] in counts:
            counts[m.group(1)[0]] += 1
    m = REG_SUM_RE.search(reg)
    if not m:
        problems.append("register summary claim not found")
    else:
        got = tuple(int(x) for x in m.groups())
        want = (sum(counts.values()), counts["C"], counts["L"], counts["E"], counts["N"])
        if got != want:
            problems.append(f"register summary {got} != rows {want}")
    m = REG_HEAD_RE.search(reg)
    if not m or int(m.group(1)) != counts["C"]:
        problems.append(f"register heading C-count {m.group(1) if m else '?'} != {counts['C']}")
    cen = open(ROOT / "docs" / "packet-census.md", encoding="utf-8").read()
    m = CEN_TOT_RE.search(cen)
    if not m:
        problems.append("census total claim not found")
    else:
        got = tuple(int(x) for x in m.groups())
        want = (sum(counts.values()), counts["C"], counts["L"], counts["E"], counts["N"])
        if got != want:
            problems.append(f"census total {got} != rows {want}")

    # 5. verdict vocabulary on census L/E/N/U/M rows (H = hardcode classes, exempt)
    for ln, line in enumerate(cen.splitlines(), 1):
        m = ROW_RE.match(line)
        if not m:
            continue
        cls = m.group(1)[0]
        if cls == "H":
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        verdict = cells[-1] if cells else ""
        if not any(tok in verdict for tok in VERDICT_MARKERS):
            problems.append(f"packet-census.md:{ln} {m.group(1)} verdict lacks five-way marker: {verdict[:30]}")

    # 6. placeholders must not remain
    for path in DOCS:
        for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            m = PLACEHOLDER_RE.search(line)
            if m:
                problems.append(f"{path.name}:{ln} placeholder {m.group(0)}")

    # 7. ID duplicates and class contiguity (gaps only where merged rows exist)
    for name in ("packet-review-register.md", "packet-udp-review.md"):
        seen = {}
        bycls = {}
        for ln, line in enumerate(open(ROOT / "docs" / name, encoding="utf-8"), 1):
            m = ROW_RE.match(line)
            if not m:
                continue
            tok = m.group(1)
            if tok in seen:
                problems.append(f"{name}:{ln} duplicate row {tok} (first at line {seen[tok]})")
            seen[tok] = ln
            bycls.setdefault(tok[0], set()).add(int(tok[1:]))
        for cls, nums in bycls.items():
            allowed = MERGED_GAPS.get(cls, set())
            gaps = set(range(min(nums), max(nums) + 1)) - nums
            bad = gaps - allowed
            if bad:
                problems.append(f"{name}: class {cls} unexpected gaps {sorted(bad)}")

    # 8. five-way declarations (where present) must use the allowed vocabulary
    decls = 0
    for path in DOCS:
        for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in FIVE_DECL_RE.finditer(line):
                decls += 1
                if m.group(1) not in VERDICT_MARKERS:
                    problems.append(f"{path.name}:{ln} five-way declaration {m.group(1)} not in vocabulary")

    # 9. table rows must not contain empty cells (``||`` in prose is fine)
    for path in DOCS:
        for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("|") and EMPTY_CELL_RE.search(line):
                problems.append(f"{path.name}:{ln} empty table cell")

    # 10. every fragment link must resolve to an explicit ``<a id>`` anchor in
    #     the target doc (CA.exe.c line links are covered by audit_c_links.py)
    anchors = {}
    for path in DOCS:
        anchors[path.name] = set(re.findall(r'<a id="([^"]+)"',
                                            path.read_text(encoding="utf-8")))
    frag_links = 0
    for path in DOCS:
        for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for m in re.finditer(r"\]\(([^)\s]+)\)", line):
                tgt = m.group(1)
                if tgt.startswith(("http", "mailto")) or "CA.exe.c" in tgt:
                    continue
                if "#" not in tgt:
                    continue
                frag_links += 1
                dest, frag = tgt.split("#", 1)
                key = Path(dest).name if dest else path.name
                if key not in anchors or frag not in anchors[key]:
                    problems.append(f"{path.name}:{ln} fragment {tgt} lacks explicit anchor")

    # 11. anchor uniqueness, link-syntax hygiene and .md target existence
    doc_names = {p.name for p in DOCS}
    for path in DOCS:
        text = path.read_text(encoding="utf-8")
        seen = {}
        for ln, line in enumerate(text.splitlines(), 1):
            for m in re.finditer(r'<a id="([^"]+)"', line):
                seen.setdefault(m.group(1), []).append(ln)
            for m in re.finditer(r"\]\(\s*\)", line):
                problems.append(f"{path.name}:{ln} empty link target")
            for m in re.finditer(r"\]\([^)]*$", line):
                problems.append(f"{path.name}:{ln} unclosed link target")
            for m in re.finditer(r"\]\((?!<)([^)]*)\)", line):
                tgt = m.group(1)
                if " " in tgt:
                    problems.append(f"{path.name}:{ln} space in link target")
                if not tgt.startswith(("http", "mailto")) and "CA.exe.c" not in tgt:
                    fname = tgt.split("#", 1)[0]
                    if fname.endswith(".md"):
                        if Path(fname).name not in doc_names:
                            problems.append(f"{path.name}:{ln} missing link file {fname}")
                    elif fname and not (path.parent / fname).exists():
                        problems.append(f"{path.name}:{ln} missing link file {fname}")
        for k, v in seen.items():
            if len(v) > 1:
                problems.append(f"{path.name}: duplicate anchor {k} at {v}")

    # 12. whitespace hygiene: no tabs/CR/trailing spaces; final newline
    for path in DOCS:
        raw = path.read_text(encoding="utf-8")
        for ln, line in enumerate(raw.splitlines(), 1):
            if "\t" in line:
                problems.append(f"{path.name}:{ln} tab character")
            if line != line.rstrip():
                problems.append(f"{path.name}:{ln} trailing whitespace")
        if "\r" in raw:
            problems.append(f"{path.name}: CR character")
        if raw and not raw.endswith("\n"):
            problems.append(f"{path.name}: missing final newline")

    # 13. review rows must appear in ascending ID order within each class
    #     (documented merged gaps L02/L03 are simply absent rows)
    for name in ("packet-review-register.md", "packet-udp-review.md"):
        prev = {}
        text = (ROOT / "docs" / name).read_text(encoding="utf-8")
        for ln, line in enumerate(text.splitlines(), 1):
            m = ROW_RE.match(line)
            if not m:
                continue
            tok = m.group(1)
            cls, num = tok[0], int(tok[1:])
            if cls in prev and num < prev[cls]:
                problems.append(f"{name}:{ln} row {tok} out of order")
            prev[cls] = num

    # 14. census UDP-mirror sections must equal the udp-review source
    #     sections ID for ID (2.2<->3, 3.2<->4, 4.2<->5)
    def rows_between(text, start_pat):
        ids, on = [], False
        for line in text.splitlines():
            if re.match(start_pat, line):
                on = True
                continue
            if on and re.match(r"^##+ ", line):
                break
            if on:
                m = re.match(r"^\|\s*([UHMF]\d{2})\s*\|", line)
                if m:
                    ids.append(m.group(1))
        return ids

    cen = (ROOT / "docs" / "packet-census.md").read_text(encoding="utf-8")
    udp = (ROOT / "docs" / "packet-udp-review.md").read_text(encoding="utf-8")
    for cs, us in ((r"^### 2\.2 ", r"^## 3\."),
                   (r"^### 3\.2 ", r"^## 4\."),
                   (r"^### 4\.2 ", r"^## 5\.")):
        c_ids = rows_between(cen, cs)
        u_ids = rows_between(udp, us)
        if c_ids != u_ids:
            problems.append(f"census {cs.strip()} mirror != udp-review {us}: "
                            f"{c_ids} vs {u_ids}")

    ok = not problems
    if args.json:
        print(json.dumps({"ok": ok, "ids_cited": cited, "id_universe": len(universe),
                          "f_rows": len(rows), "f_composition": comp,
                          "fragment_links": frag_links,
                          "problems": problems}, ensure_ascii=False, indent=1))
    else:
        print("doc structure audit:")
        print(f"  id universe: {len(universe)}  citations resolved: {cited}")
        print(f"  F rows: {len(rows)}  composition pure_native/mixed/pure_static: {comp}")
        print(f"  fragment links: {frag_links} all explicit-anchor resolved")
        for p in problems:
            print(f"  FLAG {p}")
        print("OK" if ok else f"FAILED ({len(problems)} problems)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
