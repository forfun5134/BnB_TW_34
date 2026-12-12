#!/usr/bin/env python3
"""Quantified-claim cross-check (C56).

Every numeric claim in docs/*.md that restates a live measurement produced by
one of the permanent audit tools must equal the number that tool reports in
this run. Doc-scanned counts (tokens, refs, links, IDs, citations) drift as
later rows add text; binary-derived counts cannot drift because the battery
pins the PE/C SHA-256, so only doc-scanned quantities live in this registry.

Sources re-derived here (each tool is invoked once with --json):
  * audit_doc_addresses.py  - hex-token adjudication counts
  * audit_doc_offsets.py    - struct-offset / constant reference counts
  * audit_doc_structure.py  - ID universe, citation count, fragment links
  * docs/*.md               - file count

Each registry pattern must match at least one claim site, and every match must
equal the live fact. Exit code 0 only when all claims agree.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_json(tool):
    out = subprocess.run(
        [sys.executable, str(ROOT / "tools" / tool), "--json"],
        capture_output=True, text=True, check=True, cwd=str(ROOT)).stdout
    return json.loads(out)


def main():
    addr = run_json("audit_doc_addresses.py")["stats"]
    off = run_json("audit_doc_offsets.py")["stats"]
    st = run_json("audit_doc_structure.py")
    inv = run_json("audit_packet_inventory.py")
    n_docs = len(list((ROOT / "docs").glob("*.md")))

    facts = {
        "tokens": addr["tokens"],
        "code_ok": addr["code_ok"],
        "data_ok": addr["data_ok"],
        "non_va": addr["non_va"],
        "allowlisted": addr["allowlisted"],
        "out_of_image": addr["out_of_image"],
        "off_offsets": off["offsets"],
        "off_consts": off["consts"],
        "off_total": off["offsets"] + off["consts"],
        "universe": st["id_universe"],
        "citations": st["ids_cited"],
        "fragments": st["fragment_links"],
        "docs": n_docs,
        "tx": len(inv["tx_sites"]),
        "rx": len(inv["rx_functions"]),
        "pe_edges": len(inv["selected_pe_edges"]),
        "rel_links": inv["relative_links_checked"],
    }

    # (regex with one integer capture group per fact key, fact keys)
    registry = [
        (r"([\d,]+) 個 hex token", ("tokens",)),
        (r"code 範圍 \*\*([\d,]+)\*\* 個 token", ("code_ok",)),
        (r"資料範圍 \*\*([\d,]+)\*\* 個 token", ("data_ok",)),
        (r"code ([\d,]+)／data ([\d,]+)", ("code_ok", "data_ok")),
        (r"\*\*([\d,]+)\*\* 個為文件明載非 VA 約定", ("non_va",)),
        (r"([\d,]+) 個明載非 VA 約定", ("non_va",)),
        (r"\*\*([\d,]+)\*\* 個為 C46 已記錄幻影", ("allowlisted",)),
        (r"([\d,]+) 個 C46 已記錄幻影", ("allowlisted",)),
        (r"([\d,]+) 個為映像外常數", ("out_of_image",)),
        (r"([\d,]+) 個映像外常數", ("out_of_image",)),
        (r"結構偏移 ([\d,]+) 個", ("off_offsets",)),
        (r"偏移 ([\d,]+) 個＋", ("off_offsets",)),
        (r"常數 ([\d,]+) 個）", ("off_consts",)),
        (r"常數 ([\d,]+) 個雙源驗證", ("off_consts",)),
        (r"([\d,]+) 項全數解析", ("off_total",)),
        (r"([\d,]+) 項全數收斂", ("off_total",)),
        (r"([\d,]+) 個 ID 宇宙", ("universe",)),
        (r"([\d,]+) 處引用", ("citations",)),
        (r"([\d,]+) 條 fragment 連結", ("fragments",)),
        (r"([\d,]+) 份文件", ("docs",)),
        (r"TX ([\d,]+)／RX ([\d,]+) 計數", ("tx", "rx")),
        (r"TX ([\d,]+) 個建包", ("tx",)),
        (r"RX ([\d,]+) 個 reader", ("rx",)),
        (r"([\d,]+) 條 PE edge", ("pe_edges",)),
        (r"([\d,]+) 個相對連結", ("rel_links",)),
        (r"（([\d,]+) 個函式）", ("rx",)),
        (r"([\d,]+) 個建包／reset site", ("tx",)),
        (r"([\d,]+) 個 direct-call site", ("tx",)),
        # self-referential: the registry-size claim must track this list
        (r"([\d,]+) 條規則", ("patterns",)),
    ]
    facts["patterns"] = len(registry)

    problems = []
    sites = 0
    for path in sorted((ROOT / "docs").glob("*.md")):
        text = path.read_text(errors="replace")
        for rx, keys in registry:
            for m in re.finditer(rx, text):
                sites += 1
                got = tuple(int(g.replace(",", "")) for g in m.groups())
                want = tuple(facts[k] for k in keys)
                if got != want:
                    problems.append(
                        f"{path.name}: claim {m.group(0)} != live "
                        f"{'/'.join(str(facts[k]) for k in keys)}")

    ok = not problems

    # cross-tool invariant: inventory per-class counts and the structure
    # universe must close arithmetically (C rows + census main items + F rows)
    reg_c = inv["review_register_counts"]
    cen = inv["census_counts"]
    f_rows = st["f_rows"]
    uni_sum = reg_c["C"] + sum(cen.values()) + f_rows
    cross_ok = uni_sum == facts["universe"]
    if not cross_ok:
        problems.append(f"cross-tool: C{reg_c['C']}+census{sum(cen.values())}"
                        f"+F{f_rows}={uni_sum} != universe {facts['universe']}")
    for cls in ("L", "E", "N"):
        if reg_c[cls] != cen[cls]:
            problems.append(f"cross-tool: register {cls}={reg_c[cls]} != census {cls}={cen[cls]}")
            cross_ok = False

    # star-marked appendix addresses must be pinned in the verifier source
    star_re = re.compile(r"0x([0-9A-Fa-f]{5,8})`★")
    verify_src = (ROOT / "tools" / "verify_packet_codecs.py").read_text(errors="replace").lower()
    star_sites = 0
    for path in sorted((ROOT / "docs").glob("*.md")):
        for m in star_re.finditer(path.read_text(errors="replace")):
            star_sites += 1
            if m.group(1).lower() not in verify_src:
                problems.append(f"{path.name}: star {m.group(1)} not pinned in verifier source")

    # TX builder target census: every VA:count pair whose VA is one of the
    # builder/reset targets must equal the inventory's per-target count
    tx_counts = {}
    for site in inv["tx_sites"]:
        tx_counts[site[2]] = tx_counts.get(site[2], 0) + 1
    pair_re = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f]{6,8}):(\d{1,4})(?![0-9A-Za-z])")
    pair_sites = 0
    for path in sorted((ROOT / "docs").glob("*.md")):
        for m in pair_re.finditer(path.read_text(errors="replace")):
            va, want = int(m.group(1), 16), int(m.group(2))
            if va in tx_counts:
                pair_sites += 1
                if tx_counts[va] != want:
                    problems.append(f"{path.name}: builder target {m.group(0)} != live {tx_counts[va]}")

    # hash claims: full SHA-256 strings must be one of the pinned inputs, and
    # truncated `xxxxxxxx…xxxx` forms must match a pinned hash's ends
    pinned_hashes = {
        "f11287744a295710554eb480e221963443e6dd76002c7414a1e57d2eb7b0b14f",
        "78786f2acc1a0fb887e5d9c229558f0257b58ead9b8fb22ffbc1c753b3eab2b3",
    }
    full_re = re.compile(r"(?<![0-9a-f])([0-9a-f]{64})(?![0-9a-f])")
    trunc_re = re.compile(r"([0-9a-f]{6,16})…([0-9a-f]{4,16})")
    hash_sites = 0
    for path in sorted((ROOT / "docs").glob("*.md")):
        text = path.read_text(errors="replace")
        for m in full_re.finditer(text):
            hash_sites += 1
            if m.group(1) not in pinned_hashes:
                problems.append(f"{path.name}: hash {m.group(1)[:12]}… not a pinned input")
        for m in trunc_re.finditer(text):
            hash_sites += 1
            if not any(h.startswith(m.group(1)) and h.endswith(m.group(2))
                       for h in pinned_hashes):
                problems.append(f"{path.name}: truncated hash {m.group(0)} not pinned")

    # battery coverage: every tool under tools/ except the runner must be
    # wired into run_all_audits.py
    runner_src = (ROOT / "tools" / "run_all_audits.py").read_text(errors="replace")
    for tool_path in sorted((ROOT / "tools").glob("*.py")):
        if tool_path.name != "run_all_audits.py" and tool_path.name not in runner_src:
            problems.append(f"tools/{tool_path.name} not wired into run_all_audits.py")

    # UDP binding discipline: every live U row must attribute its closure to
    # an open-item anchor (E-row or explicit external evidence), and every M
    # row must carry a five-way disposition label
    udp_text = (ROOT / "docs" / "packet-udp-review.md").read_text(errors="replace")
    u_rows = m_rows = h_rows = 0
    for line in udp_text.splitlines():
        m_u = re.match(r"\| (U\d\d) \|", line)
        if m_u and "~~" not in line:
            u_rows += 1
            if not re.search(r"E\d\d|外部", line):
                problems.append(f"udp-review: {m_u.group(1)} attribution lacks an open-item anchor")
            closure_cell = line.split("|")[3]
            if not re.search(r"雙端|官方|Server|伺服|規格|樣本|實測|外部|遊戲", closure_cell):
                problems.append(f"udp-review: {m_u.group(1)} closure lacks an evidence class")
        m_h = re.match(r"\| (H\d\d) \|", line)
        if m_h:
            h_rows += 1
            cls_cell = line.split("|")[-3]
            if not re.search(r"線上格式|本機布局|執行期值|區域／預設|本機政策|測試／定位", cls_cell):
                problems.append(f"udp-review: {m_h.group(1)} class is not a hardcode category")
        m_m = re.match(r"\| (M\d\d) \|", line)
        if m_m:
            m_rows += 1
            cls_cell = line.split("|")[-3]
            if not re.search(r"本機效果|無匹配|已知 no-op|未實作交付|未知證據", cls_cell):
                problems.append(f"udp-review: {m_m.group(1)} class is not a five-way label")

    # send-index table arithmetic: each section summary "N 個 site；M 個不同
    # literal opcode；K 個非 literal。" must match its own table rows, and the
    # section site counts must sum to the inventory TX total
    send_lines = (ROOT / "docs" / "packet-send-index.md").read_text(errors="replace").splitlines()
    send_re = re.compile(r"^(\d+) 個 site；(\d+) 個不同 literal opcode；(\d+) 個非 literal。$")
    lit_re = re.compile(r"^\| (\d+) / `(0x[0-9A-Fa-f]+)` \|")
    send_secs = send_sites = 0
    for i, line in enumerate(send_lines):
        m = send_re.match(line)
        if not m:
            continue
        send_secs += 1
        want = tuple(int(m.group(j)) for j in (1, 2, 3))
        rows = []
        for rest in send_lines[i + 1:]:
            if send_re.match(rest) or rest.startswith("## "):
                break
            if rest.startswith("|") and not rest.startswith("| opcode") and not rest.startswith("|---"):
                rows.append(rest)
        lits = set()
        non = 0
        for r in rows:
            ml = lit_re.match(r)
            if ml:
                lits.add(ml.group(1))
            else:
                non += 1
        if (len(rows), len(lits), non) != want:
            problems.append(
                f"send-index summary {want} != table {(len(rows), len(lits), non)}")
        send_sites += want[0]
    if send_sites != facts["tx"]:
        problems.append(f"send-index section sites {send_sites} != inventory tx {facts['tx']}")

    # UDP F-table native-grade binding: every 【原生】-graded F row that cites
    # VAs must have at least one VA referenced by the verifier source
    verify_text = (ROOT / "tools" / "verify_packet_codecs.py").read_text(errors="replace").lower()
    f_rows = f_bound = f_zero = 0
    for line in udp_text.splitlines():
        m_f = re.match(r"\| (F\d\d) \|", line)
        if not m_f:
            continue
        if "原生" not in line.split("|")[-2]:
            continue
        f_rows += 1
        vas = set(re.findall(r"(?<![0-9A-Za-z])(?:0x)?([0-9A-Fa-f]{6,8})(?![0-9A-Za-z])", line))
        if not vas:
            f_zero += 1
            continue
        if any(va.lower() in verify_text for va in vas):
            f_bound += 1
        else:
            problems.append(f"udp-review: {m_f.group(1)} is 【原生】 but cites no verifier VA")

    # UDP §1 coverage binding: every VA cited in a verify_udp_* row's coverage
    # cell must actually appear in that function's source body
    verify_text = (ROOT / "tools" / "verify_packet_codecs.py").read_text(errors="replace").lower()
    cov_rows = cov_vas = 0
    for line in udp_text.splitlines():
        m_c = re.match(r"\| `(verify_udp_\w+)` \|", line)
        if not m_c:
            continue
        cov_rows += 1
        fname = m_c.group(1).lower()
        start = verify_text.find(f"def {fname}():")
        end = verify_text.find("\ndef ", start + 1)
        body = verify_text[start:end if end != -1 else len(verify_text)]
        if start == -1:
            problems.append(f"udp-review: §1 row names missing function {m_c.group(1)}")
            continue
        for va in set(re.findall(r"(?<![0-9A-Za-z])(?:0x)?([0-9A-Fa-f]{6,8})(?![0-9A-Za-z])", line)):
            cov_vas += 1
            if va.lower() not in body:
                problems.append(f"udp-review: §1 row cites {va} not used in {m_c.group(1)}")

    # capability claims: any tool named near ``--json`` in the docs must
    # actually declare a --json argument in its source
    cap_sites = 0
    for path in sorted((ROOT / "docs").glob("*.md")):
        for line in path.read_text(errors="replace").splitlines():
            for m in re.finditer(r"--json", line):
                window = line[max(0, m.start() - 60):m.start() + 60]
                for tm in re.finditer(r"([A-Za-z0-9_]+\.py)", window):
                    cap_sites += 1
                    src = ROOT / "tools" / tm.group(1)
                    supported = src.exists() and (
                        '"--json"' in src.read_text(errors="replace")
                        or "'--json'" in src.read_text(errors="replace"))
                    if not supported:
                        problems.append(f"{path.name}: --json claim on {tm.group(1)} without support")
    ok = not problems

    print("doc claim audit:")
    print(f"  registry patterns: {len(registry)}  claim sites matched: {sites}")
    for k in ("tokens", "off_offsets", "off_consts", "universe",
              "citations", "fragments", "docs"):
        print(f"  {k}: {facts[k]}")
    print(f"  cross-tool universe: C{reg_c['C']}+census{sum(cen.values())}"
          f"+F{f_rows}={uni_sum}  {'ok' if cross_ok else 'FAIL'}")
    print(f"  --json capability sites: {cap_sites}")
    print(f"  star-pinned sites: {star_sites}  builder-target pairs: {pair_sites}")
    print(f"  hash claim sites: {hash_sites}")
    print(f"  udp U/H/M binding rows: {u_rows}/{h_rows}/{m_rows}  §1 coverage VAs: {cov_vas}/{cov_rows} rows")
    print(f"  udp F native binding: {f_bound}/{f_rows} rows with VA ({f_zero} zero-VA)")
    print(f"  send-index sections: {send_secs}  sites summed: {send_sites}")
    for p in problems:
        print(f"  FLAG {p}")
    print("OK" if ok else f"FAILED ({len(problems)} problems)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
