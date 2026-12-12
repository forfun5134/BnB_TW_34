#!/usr/bin/env python3
"""Rebuild the selected direct-call inventory and cross-check checked-in notes.

This is a locator, not a C parser, CFG builder, or protocol schema generator.
The optional JSON is deterministic and contains locations, not packet samples.
Requires Python 3.9+ and GNU objdump (PE-i386 support); no third-party packages.
"""
import argparse
from bisect import bisect_right
from collections import Counter
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
PE = ROOT / 'CA.exe'
SOURCE = ROOT / 'CA.exe.c'
DIGEST = {
    PE: 'f11287744a295710554eb480e221963443e6dd76002c7414a1e57d2eb7b0b14f',
    SOURCE: '78786f2acc1a0fb887e5d9c229558f0257b58ead9b8fb22ffbc1c753b3eab2b3',
}
TX = {
    'CSendPacket::possible_ctor_or_dtor_1': 0x5FDB40,
    'CSendPacket::possible_ctor_or_dtor_2': 0x5FDB74,
    'CSendPacket::possible_ctor_or_dtor_3': 0x5FDBA7,
    'sub_5FDBDA': 0x5FDBDA, 'sub_5FDBE8': 0x5FDBE8,
    'CSendPacketBase::possible_ctor_or_dtor_2': 0x721180,
    'CSendPacketBase::sub_721200': 0x721200,
    'CSendPacketUDP::possible_ctor_or_dtor_1': 0x5FDC46,
    'sub_5FDC79': 0x5FDC79,
    'CSendPacketConnect::possible_ctor_or_dtor_0': 0x721CD0,
    'CSendPacketConnect::possible_ctor_or_dtor_1': 0x721D50,
}
RX = dict(zip(
    ('721A80', '721AC0', '721B00', '721B80', '7228C0', '722920', '722990', '7229F0',
     '722A50', '722A70', '722BF0', '722C50', '722CC0', '722D20', '723300', '723570',
     '723680', '7236A0', '723740', '723760', '437311', '43732D'),
    ('@u8', '@u16', '@u32', '@blob', 'u8', 'u16', 'u32', 'u64', 'blob', 'smart', 'conn.u8',
     'conn.u16', 'conn.u32', 'conn.u64', '@keyStr', 'conn.@keyStr', 'str', 'str', 'conn.str',
     'conn.str', 'typed.str', 'typed.blob'),
))
# Bounded path assertions, not a CFG. The Markdown explains the branch
# conditions and the Unicorn fixtures exercise them independently.
SELECTED_EDGES = (
    (0x634210, 'call', '0x6341c2'), (0x634223, 'call', '0x634190'),
    (0x63423E, 'call', 'DWORD PTR [eax+0xb8]'),
    (0x63419B, 'call', '0x633cd2'), (0x6341A9, 'call', '0x6340d2'),
    (0x633CF0, 'call', 'DWORD PTR [eax+0xc]'), (0x633CFF, 'call', '0x633718'),
    (0x63372B, 'call', 'DWORD PTR [eax+0xc]'),
    (0x4DC173, 'call', '0x437959'), (0x4E0CE9, 'call', '0x4e0c46'),
    (0x4DECA9, 'call', '0x4dd184'), (0x4DB0C6, 'call', 'DWORD PTR [eax+0xc]'),
    (0x43731D, 'jmp', '0x723680'), (0x437327, 'jmp', 'DWORD PTR [eax+0x30]'),
    (0x437339, 'jmp', '0x722a50'), (0x437343, 'jmp', 'DWORD PTR [eax+0x38]'),
    (0x655101, 'jmp', '0x655057'),
    (0x4DDF25, 'call', '0x5986a0'), (0x4DE081, 'call', '0x598df5'),
    (0x723733, 'call', '0x723300'), (0x7237F3, 'call', '0x723570'),
    (0x542AB1, 'call', '0x4e0c46'), (0x542986, 'call', '0x4dd184'),
    (0x542879, 'call', '0x43862f'), (0x438539, 'call', '0x43732d'),
    (0x438550, 'call', '0x43732d'), (0x54276C, 'call', 'DWORD PTR [eax+0xc]'),
    (0x54266B, 'call', 'DWORD PTR [edx+0x14]'),
    (0x542685, 'call', '0x5fdba7'), (0x542728, 'call', '0x5fdba7'),
    (0x5A37BE, 'call', '0x6631bc'), (0x5A38CF, 'call', '0x59fd6b'),
    (0x5A3FCE, 'call', '0x6631bc'), (0x5A4089, 'call', '0x59fd6b'),
    (0x59FE10, 'call', '0x6fc6f0'), (0x59FF4C, 'call', '0x6fc6f0'),
    # Bootstrap dispatcher -> cache consumers -> parsing / persistence.
    (0x627046, 'call', '0x65814a'), (0x627092, 'call', '0x657ddc'),
    (0x6270DD, 'call', '0x660d5a'),
    (0x660C76, 'call', '0x724870'), (0x660C87, 'call', '0x6606f1'),
    (0x660CE7, 'call', '0x724870'), (0x660CF8, 'call', '0x660873'),
    (0x660DBB, 'call', '0x6606f1'), (0x660DD9, 'call', '0x723dd0'),
    (0x660E17, 'call', '0x725940'), (0x660E28, 'call', '0x6b0041'),
    (0x660E64, 'call', '0x660873'), (0x660E82, 'call', '0x723dd0'),
    (0x660EE0, 'call', '0x6606f1'), (0x660F17, 'call', '0x723dd0'),
    (0x657E43, 'call', '0x657c89'), (0x657E4F, 'call', '0x64ed48'),
    (0x6581B1, 'call', '0x657fb5'), (0x6581BD, 'call', '0x64ed48'),
    (0x64ED76, 'call', '0x64ebdf'), (0x64EC0F, 'call', '0x723dd0'),
    # Image/filter cache, cursor-copy and resource-routing edges.
    (0x627006, 'call', '0x4bbe30'), (0x627162, 'call', '0x64f1ea'),
    (0x4BBF69, 'call', '0x4bbf04'), (0x4BBF27, 'call', '0x724870'),
    (0x4BBF38, 'call', '0x4bbd2a'), (0x4BBD3B, 'call', '0x4bb99c'),
    (0x4BBD42, 'call', '0x7238c0'), (0x4BBDF8, 'call', '0x63d4e2'),
    (0x4BBE0B, 'call', '0x4bce0c'), (0x4BBE6F, 'call', '0x4bbd2a'),
    (0x4BBE9F, 'call', '0x723dd0'), (0x4BBEDA, 'call', '0x725940'),
    (0x4BBEE8, 'call', '0x6b0041'), (0x63D508, 'call', '0x6fc6f0'),
    (0x63D57A, 'call', '0x66581e'), (0x64F20B, 'call', '0x723b40'),
    (0x64F21A, 'call', '0x64efde'), (0x64F24D, 'call', '0x64efde'),
    (0x64F259, 'call', '0x64ed48'), (0x64ED65, 'call', '0x723820'),
    (0x723B5C, 'call', '0x723820'), (0x64F353, 'call', '0x642568'),
    # Local filter normalization, wrapper polarity and selected consumers.
    (0x64F307, 'call', '0x64f0d8'), (0x64F38B, 'call', '0x642568'),
    (0x64F397, 'call', '0x6b61d2'), (0x64F3B4, 'call', '0x6f1700'),
    (0x64F43C, 'call', '0x64f2b5'), (0x64F47C, 'call', '0x64f2b5'),
    (0x64F4B3, 'call', '0x64f2b5'), (0x4A7778, 'call', '0x64f450'),
    (0x4A77A9, 'call', 'DWORD PTR [eax+0xc]'), (0x4D718E, 'call', '0x64f450'),
    (0x4D7257, 'call', '0x64f487'),
    # Category-6 path construction, lookup and local image selection.
    (0x6FC6F9, 'call', '0x6fc2b0'), (0x6FC36A, 'call', '0x6b5e0d'),
    (0x63D51A, 'call', '0x45895a'), (0x63D52A, 'call', '0x429bd3'),
    (0x63D55F, 'call', '0x402236'), (0x665870, 'call', '0x429bd3'),
    (0x6658C3, 'call', '0x402467'), (0x6658DC, 'call', '0x665567'),
    (0x665581, 'call', '0x44cec8'),
    (0x7EE00B, 'call', '0x40274f'), (0x7EEA6A, 'call', '0x40274f'),
    (0x4BBBB3, 'call', '0x4bc5a8'), (0x4BC644, 'call', '0x4bc170'),
    (0x4BC91B, 'call', '0x62132b'), (0x4BC928, 'call', '0x4bc780'),
    (0x4BC938, 'call', '0x4bc780'), (0x4BC7CB, 'call', '0x4bc70d'),
    (0x5D912D, 'call', '0x4bbb89'), (0x5D914C, 'call', '0x5d703b'),
    # Local package lookup/registration, extraction and image loading.
    (0x6655E4, 'call', '0x664661'), (0x66560D, 'call', '0x664334'),
    (0x665631, 'call', '0x665246'), (0x665355, 'call', '0x664334'),
    (0x665365, 'call', '0x664334'), (0x665380, 'call', '0x663f4e'),
    (0x6653B1, 'call', '0x6fb960'), (0x6653D8, 'call', '0x6fd940'),
    (0x665447, 'call', '0x6fc6f0'), (0x665465, 'call', '0x46bf2f'),
    (0x6640BA, 'call', '0x6de570'), (0x66410B, 'call', 'DWORD PTR ds:0x7f4280'),
    (0x664EE6, 'call', 'DWORD PTR ds:0x7f4280'), (0x664F1A, 'call', '0x664e87'),
    (0x4BC75B, 'call', '0x4bc49d'), (0x4BC4CA, 'call', '0x6fc6f0'),
    (0x4BC766, 'call', '0x4bc1bd'), (0x4BC1E4, 'call', '0x6f3f60'),
    # Bundled pack startup order, native index mounting and resource byte reads.
    (0x62833D, 'call', '0x6fd940'), (0x628389, 'call', '0x6fd940'),
    (0x62839E, 'call', '0x6fd940'), (0x6FDA24, 'call', '0x6fcdd0'),
    (0x6FDAB5, 'call', 'DWORD PTR ds:0x7f4204'), (0x6FDAD8, 'call', '0x6fbe50'),
    (0x6FDBD5, 'call', '0x6fd740'), (0x6FC502, 'call', '0x6fc2b0'),
    (0x6FCF7B, 'call', 'DWORD PTR ds:0x7f4154'), (0x6FD064, 'call', '0x6fc980'),
    # Prepare room edits: TX83 builders / filters, and RX94 class dispatch / stores.
    (0x502983, 'jmp', '0x4ff97b'), (0x502994, 'jmp', '0x4ffc8d'),
    (0x5029AE, 'jmp', '0x4ff6d0'), (0x4FFC48, 'call', '0x4fdeba'),
    (0x4FF936, 'call', '0x4fdddb'), (0x4FFEF7, 'call', '0x4fdddb'),
    (0x4FDDF3, 'call', '0x62c6c5'), (0x4FDED2, 'call', '0x62c6c5'),
    (0x4FDE11, 'call', '0x64f450'), (0x4FDE1A, 'call', '0x64f487'),
    (0x4FDEF0, 'call', '0x64f450'), (0x4FDEF9, 'call', '0x64f487'),
    (0x4FDE51, 'call', '0x4189c7'), (0x4FDF30, 'call', '0x4189c7'),
    (0x505444, 'call', '0x501dba'), (0x501DDE, 'call', '0x4fe0fe'),
    (0x501DEB, 'call', '0x4fdf83'), (0x4FE0B6, 'call', '0x62c8e2'),
    (0x4FE0D9, 'call', '0x62c843'), (0x4FE2CF, 'call', '0x62b5ca'),
    (0x4FE2DD, 'call', '0x62a785'),
    # Tournament-related local state consumers and Prepare shop notification.
    (0x4DDC90, 'call', '0x6550ad'), (0x4DDCAF, 'call', '0x6214c9'),
    (0x4DE741, 'call', '0x6550ad'), (0x4F99E9, 'call', '0x6214d7'),
)


def selected_edges(disassembly):
    expected = dict((va, (mnemonic, target)) for va, mnemonic, target in SELECTED_EDGES)
    require(len(expected) == len(SELECTED_EDGES), 'duplicate selected PE instruction address')
    pattern = r'^[ \t]*([\da-f]+):[ \t]+(?:[\da-f]{2}[ \t]+)+(call|jmp)[ \t]+([^\n]+)$'
    found = {}
    for match in re.finditer(pattern, disassembly, re.M):
        address = int(match[1], 16)
        if address in expected:
            found[address] = (match[2], match[3].strip())
    for address, instruction in expected.items():
        require(found.get(address) == instruction,
                f'PE edge {address:x}: {found.get(address)} != {instruction}')
    return sorted(SELECTED_EDGES)


ROW = re.compile(r'\[`0x([\dA-F]+)`\]\(\.\./CA\.exe\.c#L(\d+)\)')


def require(condition, message):
    if not condition:
        raise SystemExit(str(message))


def reader_rows(text):
    _, readers = text.split('## 顯式 reader 清冊', 1)
    for line in readers.splitlines():
        match = ROW.search(line)
        if line.startswith('| [`') and match:
            va, first = int(match[1], 16), int(match[2])
            fields = line.split(' | ')
            labels = Counter()
            for name, count in re.findall(r'`([@\w.]+)(?:×(\d+))?`', fields[2].split('（', 1)[0]):
                labels[name] += int(count or 1)
            yield va, first, labels, tuple(map(int, fields[3].strip(' |').split('/')))


def md_links():
    @lru_cache(maxsize=None)
    def anchors(path):
        text = path.read_text()
        explicit = set(re.findall(r'\bid="([^\"]+)"', text))
        headings = re.findall(r'^#+ +(.+)$', text, flags=re.M)
        return explicit | {re.sub(r'[^\w -]', '', heading.lower()).replace(' ', '-') for heading in headings}

    total = 0
    with SOURCE.open('rb') as src:
        source_lines = sum(1 for _ in src)
    for page in sorted((ROOT / 'docs').glob('*.md')):
        for link in re.findall(r'\]\(([^\s()]+)\)', page.read_text()):
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            path = (page.parent / unquote(url.path)).resolve() if url.path else page
            target = unquote(url.fragment)
            require(path.is_file(), f'{page.name}: missing target {link}')
            if target and path == SOURCE:
                require(re.fullmatch(r'L[1-9]\d*', target) and int(target[1:]) <= source_lines,
                        f'{page.name}: out of bounds {link}')
            elif target:
                require(target in anchors(path), f'{page.name}: missing anchor {link}')
            total += 1
    return total


def review_register():
    text = (ROOT / 'docs/packet-review-register.md').read_text()
    sections = re.split(r'^## +', text, flags=re.M)[1:]
    summary = {}
    seen = set()
    for section in sections:
        heading = section.splitlines()[0]
        ids = re.findall(r'^\| ((?:C\d{3}|[CLEN]\d{2})) \|', section, re.M)
        if not ids:
            continue
        kinds = {i[0] for i in ids}
        require(len(kinds) == 1, f'mixed review categories: {heading}')
        kind = kinds.pop()
        require(kind not in summary and heading.endswith(f'（{len(ids)}）'),
                f'review category or heading count differs: {heading}')
        for identifier in ids:
            require(identifier not in seen, f'duplicate review ID: {identifier}')
            seen.add(identifier)
        summary[kind] = len(ids)
    require(set(summary) == set('CLEN'), 'missing review category')
    declared = re.search(r'共 (\d+) 條審核事項：[^。]+', text)
    expected = [len(seen), *(summary[kind] for kind in 'CLEN')]
    require(declared and list(map(int, re.findall(r'\d+', declared[0]))) == expected,
            f'review total or category counts differ: expected {expected}')
    return summary


def census_check():
    """The census ID sets must equal the register L/E/N sets and the UDP U/H/M sets."""
    def first_column_ids(path, kinds):
        found = re.findall(r'^\| ((?:C\d{3}|[' + kinds + r']\d{2})) \|', path.read_text(), re.M)
        require(len(set(found)) == len(found), f'{path.name}: duplicate ID rows')
        return {kind: {i for i in found if i[0] == kind} for kind in kinds}

    register = first_column_ids(ROOT / 'docs/packet-review-register.md', 'CLEN')
    udp = first_column_ids(ROOT / 'docs/packet-udp-review.md', 'UHMF')
    census = first_column_ids(ROOT / 'docs/packet-census.md', 'ULENHM')
    for kind in 'LEN':
        require(census[kind] == register[kind],
                f'census {kind} set differs from register: missing '
                f'{sorted(register[kind] - census[kind])}, extra {sorted(census[kind] - register[kind])}')
    for kind in 'UHM':
        require(census[kind] == udp[kind],
                f'census {kind} set differs from udp-review: missing '
                f'{sorted(udp[kind] - census[kind])}, extra {sorted(census[kind] - udp[kind])}')
    declared = re.search(r'主項總數 \*\*(\d+)\*\*（C=(\d+)、L=(\d+)、E=(\d+)、N=(\d+)）',
                         (ROOT / 'docs/packet-census.md').read_text())
    expected = [len(register[kind]) for kind in 'CLEN']
    expected = [sum(expected), *expected]
    require(declared and list(map(int, declared.groups())) == expected,
            f'census total declaration differs: expected {expected}')
    return {kind: len(census[kind]) for kind in 'ULENHM'}


def build_inventory(objdump):
    for file, expected in DIGEST.items():
        require(hashlib.sha256(file.read_bytes()).hexdigest() == expected, f'{file.name}: wrong build')
    lines = SOURCE.read_text(encoding='utf-8', errors='replace').splitlines()
    functions = []
    tx_source, rx_source, cfg_source = [], {}, []
    tx_re = re.compile(r'\b(' + '|'.join(map(re.escape, TX)) + r')\(')
    rx_re = re.compile(r'\bsub_(' + '|'.join(RX) + r')\(')
    cfg_re = re.compile(r'\bsub_(6550AD|655101|655057|655106)\(\s*(\d+)[uU]?\s*[,)]')
    va = 0
    for lineno, line in enumerate(lines, 1):
        if line.startswith('//----- ('):
            match = re.match(r'//----- \(([0-9A-F]{8})\)', line)
            if match:
                va = int(match[1], 16)
                functions.append(va)
        elif line.startswith(' ') and not line.lstrip().startswith('//'):
            tx_source.extend((va, lineno, TX[hit[1]]) for hit in tx_re.finditer(line))
            for hit in rx_re.finditer(line):
                rx_source.setdefault(va, []).append((lineno, int(hit[1], 16), RX[hit[1]]))
            cfg_source.extend((va, lineno, int(hit[1], 16), int(hit[2])) for hit in cfg_re.finditer(line))

    boundaries = sorted(set(functions))
    tx_pe, rx_pe = Counter(), {}
    tx_targets, rx_targets = set(TX.values()), set(int(x, 16) for x in RX)
    disassembly = subprocess.run([objdump, '-d', '-Mintel', str(PE)], check=True,
                                 text=True, stdout=subprocess.PIPE).stdout
    for hit in re.finditer(r'^[ \t]*([\da-f]+):[^\n]*?\bcall[ \t]+(?:0x)?([\da-f]+)[ \t]*$', disassembly, re.M):
        address, dest = (int(x, 16) for x in hit.groups())
        if dest in tx_targets or dest in rx_targets:
            i = bisect_right(boundaries, address) - 1
            require(i >= 0, f'no C range for PE call {address:x}')
            caller = boundaries[i]
            if dest in tx_targets:
                tx_pe[caller, dest] += 1
            if dest in rx_targets:
                rx_pe.setdefault(caller, set()).add(dest)
    tx_docs = [tuple((int(m[1], 16), int(m[2]))) for m in ROW.finditer((ROOT / 'docs/packet-send-index.md').read_text())]
    require(Counter(tx_docs) == Counter((va, line) for va, line, _ in tx_source), 'TX markdown/source sites differ')
    require(tx_pe == Counter((va, target) for va, _, target in tx_source), 'TX PE/source caller-target counts differ')
    rx_docs = list(reader_rows((ROOT / 'docs/packet-receive-index.md').read_text()))
    require(len(rx_docs) == len(rx_source) and {r[0] for r in rx_docs} == set(rx_source),
            f'RX markdown/source function sets differ ({len(rx_docs)} vs {len(rx_source)}), '
            f'only in markdown: {sorted(set(r[0] for r in rx_docs) - set(rx_source))}, '
            f'only in scan: {sorted(set(rx_source) - set(r[0] for r in rx_docs))}')
    for va, first, labels, kinds in rx_docs:
        hits = rx_source[va]
        c_targets = {target for _, target, _ in hits}
        actual = (hits[0][0], Counter(label for _, _, label in hits),
                  (len(rx_pe.get(va, set()) & c_targets), len(c_targets)))
        require((first, labels, kinds) == actual, f'RX mismatch at {va:x}: markdown {(first, labels, kinds)} vs {actual}')
    cfg_groups = {}
    for _, _, helper, value in cfg_source:
        cfg_groups.setdefault(helper, Counter())[value] += 1
    cfg_summary = [(helper, sum(counts.values()), len(counts)) for helper, counts in sorted(cfg_groups.items())]
    return {
        'tx_sites': sorted(tx_source), 'rx_functions': sorted(rx_source.items()),
        'config_literal_calls': sorted(cfg_source), 'config_literals_by_helper': cfg_summary,
        'config_call_census': validate_config_call_census(disassembly, lines, boundaries, cfg_source),
        'typed_registry': validate_typed_registry(disassembly),
        'selected_pe_edges': selected_edges(disassembly),
        'prepare_routes': validate_prepare_routes(disassembly),
        'session_chat_routes': validate_session_chat_routes(disassembly),
        'cstage_routes': validate_cstage_routes(disassembly),
        'game_raw_routes': validate_game_raw_routes(disassembly),
        'relative_links_checked': md_links(), 'review_register_counts': review_register(),
        'census_counts': census_check(),
    }


PREPARE_VTABLE = 0x80A354
PRACTICE_VTABLE = 0x809C5C


def prepare_routes():
    """Parse the hand-audited C/PE table; the verifier tests its opcode mapping."""
    page = (ROOT / 'docs/packet-dispatch-matrix.md').read_text().split('id="session-chat-raw-dispatch"')[0]
    sections = re.split(r'^### (?:Prepare 基底|Practice )[^\n]+\n', page, flags=re.M)[1:]
    require(len(sections) == 2, 'missing Prepare/Practice dispatch table')
    tables = []
    for section, (base, end, expected_count, exits) in zip(sections, (
        (0x5053AF, 0x5055B4, 26, {'續': 21, '返': 5}),
        (0x4F79F4, 0x4F7A5C, 5, {'終止': 4, '後置': 1}),
    )):
        rows = re.findall(r'^\| (\d+) \| `([0-9A-F]{6})` \| `(?:\+([0-9A-F]+):)?([0-9A-F]{6})` \| (\S+) \|', section, re.M)
        table = {}
        sites = set()
        for op, site, offset, target, exit_ in rows:
            op, site, target = int(op), int(site, 16), int(target, 16)
            require(0 <= op <= 0xFFFF and base <= site < end and op not in table and site not in sites,
                    f'invalid Prepare route row {op} at {site:x}')
            sites.add(site)
            table[op] = (site, int(offset, 16) if offset else None, target, exit_)
        require(len(table) == expected_count and Counter(r[-1] for r in table.values()) == exits,
                f'invalid Prepare route counts for {base:x}')
        tables.append(table)
    return tables


def pe_word_reader():
    image_bytes = PE.read_bytes()
    pe, = struct.unpack_from('<I', image_bytes, 0x3C)
    nsec, = struct.unpack_from('<H', image_bytes, pe + 6)
    opt_size, = struct.unpack_from('<H', image_bytes, pe + 20)
    image_base, = struct.unpack_from('<I', image_bytes, pe + 52)
    sections = [struct.unpack_from('<4I', image_bytes, pe + 24 + opt_size + 8 + i * 40) for i in range(nsec)]

    def word(va):
        rva = va - image_base
        for _, base, count, file_at in sections:
            if base <= rva and rva + 4 <= base + count:
                return struct.unpack_from('<I', image_bytes, file_at + rva - base)[0]
        raise SystemExit(f'PE vtable word outside file: {va:x}')

    return word


def validate_prepare_routes(disassembly):
    """Check instructions and actual vtable entries, without assuming a CFG."""
    word = pe_word_reader()
    require(word(PREPARE_VTABLE + 184) == 0x5053AF and word(PRACTICE_VTABLE + 184) == 0x4F79F4,
            'wrong primary Prepare/Practice stage dispatcher')
    instructions = {int(a, 16): target.strip() for a, target in re.findall(
        r'^[ \t]*([\da-f]+):[ \t]+(?:[\da-f]{2}[ \t]+)+call[ \t]+([^\n]+)$', disassembly, re.M)
        if 0x4F79F4 <= int(a, 16) < 0x4F7A5C or 0x5053AF <= int(a, 16) < 0x5055B4}
    tables = prepare_routes()
    ranges = ((0x5053AF, 0x5055B4), (0x4F79F4, 0x4F7A5C))
    for tag, table, vtable, (begin, end), fixed in zip(
        ('Prepare', 'Practice'), tables, (PREPARE_VTABLE, PRACTICE_VTABLE), ranges, (
            {0x5053B9: '0x722920', 0x505591: '0x4d9538', 0x5055AC: 'DWORD PTR [edx+0x10]'},
            {0x4F79FF: '0x722920', 0x4F7A20: '0x5053af'},
    )):
        written = dict(fixed)
        for op, (site, offset, target, _) in table.items():
            written[site] = hex(target) if offset is None else f'DWORD PTR [eax+0x{offset:x}]'
            if offset is not None:
                require(word(vtable + offset) == target, f'{tag} opcode {op}: vtable target differs')
        got = {a: t for a, t in instructions.items() if begin <= a < end}
        require(got == written, f'{tag} calls mismatch: {sorted(got.items() ^ written.items())}')
    return {tag: [(op, *row) for op, row in sorted(table.items())]
            for tag, table in zip(('Prepare', 'Practice'), tables)}


def session_chat_routes():
    page = (ROOT / 'docs/packet-dispatch-matrix.md').read_text()
    session, chat = page.split('id="session-chat-raw-dispatch"')[1].split('id="cstage-raw-dispatch"')[0].split('### Chat 共用')

    def rows(section, base, end, exits):
        table = {}
        sites = set()
        for op, site, target, mode in re.findall(
            r'^\| (\d+) \| `([0-9A-F]+)` \| `([^`]+)` \| (續|返|條件) \|', section, re.M
        ):
            op, site = int(op), int(site, 16)
            require(0 <= op <= 0xFFFF and base <= site < end and op not in table and site not in sites,
                    f'invalid dispatch row {op} at {site:x}')
            sites.add(site)
            table[op] = (site, target, mode)
        require(Counter(r[2] for r in table.values()) == exits, f'wrong exit counts in {base:x}')
        return table

    virtual = re.findall(
        r'^\| [^|]+ \| `([0-9A-F]+)` \| (`[0-9A-F]+`|—) \| (`[0-9A-F]+`|—) \| `([0-9A-F]+)` \|',
        session, re.M,
    )
    tables = {int(va, 16): tuple(None if a == '—' else int(a.strip('`'), 16) for a in targets)
              for va, *targets in virtual}
    require(len(virtual) == len(tables) == 6, 'wrong Session/Chat vtable rows')
    return (rows(session, 0x4D9538, 0x4D95D2, {'續': 1, '返': 6}),
            rows(chat, 0x4D27EA, 0x4D2F23, {'續': 24, '返': 4, '條件': 2}), tables)


def validate_session_chat_routes(disassembly):
    """Check call sites, inline branch-entry instructions and the vtable slots."""
    session, chat, tables = session_chat_routes()
    word = pe_word_reader()
    for table, targets in tables.items():
        for offset, target in zip((364, 372, 344), targets):
            if target is not None:
                require(word(table + offset) == target, f'wrong vtable slot {table:x}+{offset}')
    edges = {0x4D91B3: ('jmp', '0x4d1115'), 0x4D9542: ('call', '0x722920'),
             0x4D95C8: ('call', '0x4d27ea'), 0x4D283F: ('call', '0x722920'),
             0x4D2EF9: ('call', '0x4e1393'),
             0x4D2991: ('call', '0x4ce82e'), 0x4D29BE: ('call', '0x4cdd43'),
             0x4D2D15: ('call', '0x7228c0'), 0x4D2DD5: ('call', '0x722990'),
             0x4D2EA5: ('call', '0x46f88d'), 0x4D2EE1: ('call', '0x676b8c'),
             0x4D2BFC: ('call', '0x732b0a'), 0x4D2C38: ('call', '0x5fdba7')}
    inline = {74: ('mov', 'ecx,ebx'), 264: ('mov', 'ecx,esi'), 266: ('mov', 'ecx,esi'),
              323: ('lea', 'eax,[ebp-0x11]'), 324: ('mov', 'ecx,DWORD PTR ds:0x8d1ad0'),
              325: ('mov', 'ecx,DWORD PTR ds:0x8d1814')}
    for table in (session, chat):
        for op, (site, target, _) in table.items():
            if target == '分支':
                edges[site] = inline[op]
            else:
                edges[site] = ('call', f'DWORD PTR [eax+0x{target[1:].lower()}]' if target.startswith('+')
                               else hex(int(target, 16)))
    pattern = r'^[ \t]*([\da-f]+):[ \t]+(?:[\da-f]{2}[ \t]+)+([a-z]+)[ \t]+([^\n]+)$'
    got = {int(a, 16): (m, args.strip()) for a, m, args in re.findall(pattern, disassembly, re.M)
           if int(a, 16) in edges}
    require(got == edges, f'Session/Chat PE sites differ: {sorted(got.items() ^ edges.items())}')
    return {**{tag: [(op, *row) for op, row in sorted(table.items())]
               for tag, table in (('Session', session), ('Chat', chat))},
            'vtables': sorted(tables.items()), 'validated_instruction_sites': len(edges)}


CSTAGE_BASE_VTABLE = 0x8089D4
CSTAGE_VIRTUAL = {0xC0: 0x4DB6BE, 0xC4: 0x4D0AF1, 0xC8: 0x4DAAC6,
                  0xD4: 0x4E01B6, 0xD8: 0x4DAAC3, 0xDC: 0x4DC534, 0xE0: 0x4DD50A,
                  0xEC: 0x4DE4F2, 0xF4: 0x4DB40D, 0x130: 0x4E0405,
                  0x138: 0x4DAC65, 0x13C: 0x4DAC66, 0x144: 0x4DAC30}
CSTAGE_PROFILES = {
    CSTAGE_BASE_VTABLE: (0x4E1393, {}), 0x807AD4: (0x4D27EA, {}),
    PREPARE_VTABLE: (0x5053AF, {0x144: 0x4F9971}), PRACTICE_VTABLE: (0x4F79F4, {0x144: 0x4F9971}),
    0x80AE94: (0x524A9A, {0xC4: 0x51688D}),
}
CSTAGE_FANOUT = (
    (0x8D2768, 0x4E1BF5, 0x66CD65), (0x8D89E8, 0x4E1C0C, 0x59A573),
    (0x8D89EC, 0x4E1C23, 0x59407A), (0x8D29F8, 0x4E1C3A, 0x47816F),
    (0x8D8EB0, 0x4E1C5D, 0x646DB8),
)


def cstage_routes():
    section = (ROOT / 'docs/packet-dispatch-matrix.md').read_text().split('id="cstage-raw-dispatch"')[1].split('id="game-raw-dispatch"')[0]
    table = {}
    for op, site, dest, mode in re.findall(r'^\| (\d+) \| `([0-9A-F]+)` \| `([^`]+)` \| (續|返) \|$', section, re.M):
        op, site = int(op), int(site, 16)
        require(op not in table and 0 <= op <= 0xFFFF and 0x4E1393 <= site < 0x4E1C87,
                f'invalid CStage dispatch row {op} at {site:x}')
        table[op] = (site, dest, mode)
    require(Counter(row[2] for row in table.values()) == {'續': 39, '返': 36}, 'wrong CStage exit counts')
    fanout = tuple(tuple(int(a, 16) for a in row) for row in re.findall(
        r'^\| \d+ \| (?:`cfg\(17\)` 非零且 )?`([0-9A-F]+)` 非空 \| `([0-9A-F]+)` \| `([0-9A-F]+)`', section, re.M))
    require(fanout == CSTAGE_FANOUT, 'wrong CStage fanout rows')
    return table


def validate_cstage_routes(disassembly):
    table = cstage_routes()
    word = pe_word_reader()
    for va, (raw, override) in CSTAGE_PROFILES.items():
        require(word(va + 184) == raw, f'wrong primary dispatcher at {va:x}')
        for offset, address in (CSTAGE_VIRTUAL | override).items():
            require(word(va + offset) == address, f'wrong CStage virtual at {va:x}+{offset:x}')
    sites = {site: ('call', hex(target)) for _, site, target in CSTAGE_FANOUT}
    sites.update({0x4E13C6: ('call', '0x722920'), 0x4E142A: ('call', '0x661200'),
                  0x4E149F: ('call', '0x62ef15'), 0x4E17E1: ('call', 'DWORD PTR [eax+0x138]'),
                  0x4E17FC: ('call', 'DWORD PTR [eax+0x13c]'), 0x4E19D9: ('call', '0x5caf16'),
                  0x4E1C41: ('call', '0x6550ad'), 0x4E164A: ('jmp', 'DWORD PTR [eax*4+0x4e1c87]'),
                  0x4E176C: ('jmp', 'DWORD PTR [eax*4+0x4e1cf7]'),
                  0x646DFD: ('call', '0x642aaa'), 0x646DF3: ('call', '0x6469f7'),
                  0x646DE9: ('call', '0x646c3a'), 0x646DDF: ('call', '0x64436d')})
    for op, (site, dest, mode) in table.items():
        if dest == '返回':
            sites[site] = ('je', '0x4e1c62')
        elif dest.startswith('+'):
            reg = 'ebx' if op == 260 else 'eax'
            sites[site] = ('call', f'DWORD PTR [{reg}+0x{dest[1:].lower()}]')
        else:
            sites[site] = ('call', hex(int(dest, 16)))
    pattern = r'^[ \t]*([\da-f]+):[ \t]+(?:[\da-f]{2}[ \t]+)+([a-z]+)[ \t]+([^\n]+)$'
    got = {int(a, 16): (m, args.strip()) for a, m, args in re.findall(pattern, disassembly, re.M)
           if int(a, 16) in sites}
    require(got == sites, f'CStage PE sites differ: {sorted(got.items() ^ sites.items())}')
    return {'routes': [(op, *row) for op, row in sorted(table.items())], 'fanout': CSTAGE_FANOUT,
            'validated_instruction_sites': len(sites), 'vtable_profiles': sorted(CSTAGE_PROFILES)}


GAME_RAW_VTABLE = 0x80AE94
GAME_RAW_VIRTUAL = {0x180: 0x5167EE, 0x184: 0x523C29}


def game_raw_routes():
    section = (ROOT / 'docs/packet-dispatch-matrix.md').read_text().split('id="game-raw-dispatch"')[1]
    main, objects = section.split('### `5FD97C`')
    table = {}
    for op, site, dest, mode in re.findall(r'^\| (\d+) \| `([0-9A-F]+)` \| `([^`]+)` \| (續|返) \|$', main, re.M):
        op, site = int(op), int(site, 16)
        require(op not in table and 0 <= op <= 0xFFFF and 0x524A9A <= site < 0x524E96,
                f'invalid Game dispatch row {op} at {site:x}')
        table[op] = (site, dest, mode)
    require(Counter(row[2] for row in table.values()) == {'續': 14, '返': 36}, 'wrong Game raw exit counts')
    sync = {}
    for op, site, dest in re.findall(r'^\| (\d+) \| `([0-9A-F]+)` \| `([0-9A-F]+)` \|', objects, re.M):
        op, site, dest = int(op), int(site, 16), int(dest, 16)
        require(op not in sync and 0x5FD97C <= site <= 0x5FDAED, 'invalid sync route')
        sync[op] = (site, dest)
    require(len(sync) == 3, 'wrong sync route count')
    return table, sync


def validate_game_raw_routes(disassembly):
    table, sync = game_raw_routes()
    word = pe_word_reader()
    require(word(GAME_RAW_VTABLE + 184) == 0x524A9A, 'wrong Game raw entry')
    for offset, dest in GAME_RAW_VIRTUAL.items():
        require(word(GAME_RAW_VTABLE + offset) == dest, f'wrong Game virtual slot {offset:x}')
    sites = {0x524AA4: ('call', '0x722920'), 0x524B33: ('call', '0x438f32'), 0x524B62: ('call', '0x7228c0'),
             0x524C4A: ('call', '0x518501'), 0x524C55: ('call', '0x51f7ae'), 0x524E1F: ('call', '0x5fd97c'),
             0x524E3C: ('call', 'DWORD PTR [eax+0x24]'), 0x524E57: ('call', '0x4d9538'),
             0x524BEA: ('jmp', 'DWORD PTR [eax*4+0x524e96]'), 0x524CD8: ('jmp', 'DWORD PTR [eax*4+0x524eda]'),
             0x5FD98C: ('call', '0x722920'), 0x5FDA12: ('call', '0x722a50'), 0x5FDA1A: ('call', '0x5fbd5f')}
    for site, dest, mode in table.values():
        if dest == '返回':
            sites[site] = ('je', '0x524e8f')
        elif dest.startswith('+'):
            sites[site] = ('call', f'DWORD PTR [eax+0x{dest[1:].lower()}]')
        else:
            sites[site] = ('call', hex(int(dest, 16)))
    sites.update({site: ('call', hex(dest)) for site, dest in sync.values()})
    pattern = r'^[ \t]*([\da-f]+):[ \t]+(?:[\da-f]{2}[ \t]+)+([a-z]+)[ \t]+([^\n]+)$'
    got = {int(a, 16): (m, args.strip()) for a, m, args in re.findall(pattern, disassembly, re.M)
           if int(a, 16) in sites}
    require(got == sites, f'Game raw PE sites differ: {sorted(got.items() ^ sites.items())}')
    actual_calls = {int(a, 16) for a in re.findall(
        r'^[ \t]*([\da-f]+):[ \t]+(?:[\da-f]{2}[ \t]+)+call\b', disassembly, re.M)
        if 0x524A9A <= int(a, 16) < 0x524E96}
    require(actual_calls == {a for a, (m, _) in sites.items() if m == 'call' and 0x524A9A <= a < 0x524E96},
            'unaccounted Game main call site')
    return {'routes': [(op, *row) for op, row in sorted(table.items())],
            'sync_routes': [(op, *row) for op, row in sorted(sync.items())],
            'validated_instruction_sites': len(sites)}


# Supplemental audit of the four selected config/mask APIs. "Inferred" refers
# only to the C spelling; instruction and operand sites below are PE checks.
CONFIG_HELPERS = {0x6550AD, 0x655057, 0x655101, 0x655106}
CONFIG_C_ALIASES = {
    # C line: (caller, call VA, helper, value, value-source instruction VA)
    211910: (0x4EF2D0, 0x4EF77C, 0x6550AD, 61, 0x4EF774),
    368163: (0x59A573, 0x59A69F, 0x6550AD, 30, 0x59A69A),
    411037: (0x5CFA34, 0x5D0668, 0x6550AD, 8, 0x5D0660),
    413556: (0x5D346B, 0x5D39EC, 0x655101, 1, 0x5D39E5),
    413574: (0x5D346B, 0x5D3A82, 0x6550AD, 8, 0x5D3A7A),
    541555: (0x66163D, 0x661781, 0x6550AD, 4, 0x66177D),
}


def validate_config_call_census(disassembly, lines, boundaries, literal_sites):
    """Keep C expressions, PE instruction sites and counts by nearby C range separate."""
    ref = re.compile(r'\bsub_(6550AD|655057|655101|655106)\(')
    literal = re.compile(r'\s*\d+[uU]?\s*[,)]')
    symbolic = []
    c_counts = Counter()
    start = 0
    for lineno, line in enumerate(lines, 1):
        if match := re.match(r'//----- \(([0-9A-F]{8})\)', line):
            start = int(match[1], 16)
        if line.startswith(' ') and not line.lstrip().startswith('//'):
            for m in ref.finditer(line):
                helper = int(m[1], 16)
                c_counts[start, helper] += 1
                if not literal.match(line, m.end()):
                    expr = line[m.end():].split(')', 1)[0]
                    symbolic.append((start, lineno, helper, expr))
    require(len(symbolic) == 7 and len(literal_sites) + len(symbolic) == sum(c_counts.values()),
            'selected config C call census mismatch')
    expected_symbolic = {lineno: (v[0], v[2]) for lineno, v in CONFIG_C_ALIASES.items()}
    expected_symbolic[530909] = (0x655106, 0x655057)
    require({lineno: (start, helper) for start, lineno, helper, _ in symbolic} == expected_symbolic,
            'selected config nonliteral spelling changed')
    chains = (0x4C23B5, 0x4DA972, 0x62D754, 0x62EE14, 0x6581C7, 0x664282)
    extra_sites = [(a + i*12, 0x655057, mask) for a in chains for i, mask in enumerate((1, 16, 4, 8, 64, 2))]
    extra_sites += [(0x4DAACA, 0x655101, 4), (0x62EDD5, 0x6550AD, 15), (0x62EDF6, 0x6550AD, 15)]
    needed = {0x655106, 0x65510A, 0x5D394D, 0x5D394F, 0x623275, 0x623277, 0x623219, 0x623232, 0x62324D}
    needed.update(a for _, call, _, _, source in CONFIG_C_ALIASES.values() for a in (call, source))
    needed.update(site for a, _, _ in extra_sites for site in (a, a + (4 if a == 0x4DAACA else 2)))
    hex_helpers = {hex(h): h for h in CONFIG_HELPERS}
    instructions = {}
    pe_counts = Counter()
    pe_calls, tails = [], []
    pattern = r'^[ \t]*([\da-f]+):[ \t]+(?:[\da-f]{2}[ \t]+)+([a-z]+)[ \t]+([^\n]+)$'
    for match in re.finditer(pattern, disassembly, re.M):
        a, m, args = match.groups()
        a, args = int(a, 16), args.strip()
        if a in needed:
            instructions[a] = (m, args)
        if args in hex_helpers and m in ('call', 'jmp'):
            dest = hex_helpers[args]
            if m == 'jmp':
                tails.append((a, dest))
                continue
            owner = boundaries[bisect_right(boundaries, a) - 1]
            pe_counts[owner, dest] += 1
            pe_calls.append((a, dest))
    require(tails == [(0x655101, 0x655057)], 'selected config tail branch changed')
    require(instructions.get(0x655106) == ('push', 'DWORD PTR [esp+0x4]') and
            instructions.get(0x65510A) == ('call', '0x655057'), 'config negation wrapper changed')
    for caller, call, helper, value, source in CONFIG_C_ALIASES.values():
        require(caller == boundaries[bisect_right(boundaries, call) - 1], 'wrong config alias C range')
        require(instructions.get(call) == ('call', hex(helper)), f'wrong config alias target {call:x}')
        require(instructions.get(source) == ('push', 'ebx' if call == 0x5D39EC else hex(value)),
                f'wrong config alias argument {call:x}')
    require(instructions.get(0x5D394D) == ('xor', 'ebx,ebx') and instructions.get(0x5D394F) == ('inc', 'ebx'),
            'wrong register constant for 5D39EC')
    # Unrepresented PE blocks are grouped by the nearby C range, not assigned to a C symbol.
    pe_excess = Counter()
    for a, helper, value in extra_sites:
        site = a + (4 if a == 0x4DAACA else 2)
        require(instructions.get(a) == ('push', hex(value)) and instructions.get(site) == ('call', hex(helper)),
                f'config extra site disagrees at {a:x}')
        pe_excess[boundaries[bisect_right(boundaries, site) - 1], helper] += 1
    require(pe_counts - c_counts == pe_excess, 'unexpected PE config excess by nearby C range')
    require(c_counts - pe_counts == Counter({(0x6231ED, 0x6550AD): 3}), 'unexpected C config excess')
    require(instructions.get(0x623275) == ('push', '0x16') and instructions.get(0x623277) == ('call', '0x6550ad') and
            all(instructions.get(a, ('', ''))[1] == '0x623275' for a in (0x623219, 0x623232, 0x62324D)),
            'shared cfg(22) block no longer matches')
    return {'c_symbolic': symbolic, 'c_alias_constants': sorted(CONFIG_C_ALIASES.items()), 'pe_calls': sorted(pe_calls),
            'pe_tail_jumps': tails, 'pe_extra_argument_sites': sorted(extra_sites),
            'c_shared_block_excess': [(0x6231ED, 0x623277, 3)]}


def validate_typed_registry(disassembly):
    """Census of explicit PE operands in the two zero-extended lookup spans.

    Not a heap analysis or a proof about computed stores. The span is based on
    the lookup's u16 index, not a declaration of an array size.
    """
    spans = (('Game', 0x8D8EC8), ('General', 0x9222A8))
    slots = {'Game': [], 'General': []}
    dispatcher = {0x8D8EC4: [], 0x92177C: []}
    fixed = {
        0x628C5D: 'call 0x62896c', 0x628C7D: 'call 0x6287d2',
        0x627590: 'call DWORD PTR [eax]', 0x62759F: 'call DWORD PTR [eax]',
        0x4E0F23: 'call 0x4e0cbb', 0x542B2C: 'call 0x542ac2', 0x542AD3: 'call 0x542a80',
        0x4E0CD5: 'push 0x4db0bc', 0x4E0CDA: 'push 0x49', 0x4E0CE9: 'call 0x4e0c46',
        0x542A9A: 'push 0x542762', 0x542A9F: 'push 0xba', 0x542AB1: 'call 0x4e0c46',
        0x4DECA1: 'push 0x4db0bc', 0x4DECA6: 'push 0x49', 0x4DECA9: 'call 0x4dd184',
        0x54297B: 'push 0x542762', 0x542980: 'push 0xba', 0x542986: 'call 0x4dd184',
        0x4E0C5C: 'call 0x4dd184', 0x4E0C78: 'call 0x4dea87',
        0x633CDC: 'movzx eax,ax', 0x633CF0: 'call DWORD PTR [eax+0xc]', 0x633CFF: 'call 0x633718',
        0x633D18: 'movzx eax,ax', 0x633D2C: 'call DWORD PTR [eax+0xc]', 0x633D3B: 'call 0x63373a',
        0x63372B: 'call DWORD PTR [eax+0xc]', 0x63374D: 'call DWORD PTR [eax+0xc]',
        0x63372E: 'and DWORD PTR [esi+0x14],0x0', 0x633750: 'and DWORD PTR [esi+0x14],0x0',
        0x6341A9: 'call 0x6340d2', 0x6341DB: 'call 0x634131',
        0x63411B: 'call ecx', 0x63411E: 'call 0x67d650', 0x63417A: 'call ecx', 0x63417D: 'call 0x67d650',
        0x6341B4: 'call DWORD PTR [eax]', 0x6341E6: 'call DWORD PTR [eax]',
        0x634206: 'mov DWORD PTR [esi+0x1c],ebx', 0x634210: 'call 0x6341c2',
        0x634219: 'mov DWORD PTR [esi+0x1c],ebx', 0x634223: 'call 0x634190',
        0x634236: 'mov DWORD PTR [esi+0x1c],ebx', 0x63423E: 'call DWORD PTR [eax+0xb8]',
        0x634245: 'mov DWORD PTR [esi+0x1c],ebx',
    }
    checked = {}
    ref = re.compile(r'0x[\da-f]{6,8}\b')
    # Restrict matching to decoded instruction operands, not the raw bytes,
    # instruction address, or words that happen to look like pointers in data.
    for line in disassembly.splitlines():
        parts = line.split('\t', 2)
        if len(parts) != 3 or not parts[0].endswith(':'):
            continue
        addr, asm = int(parts[0][:-1], 16), parts[2].split('#', 1)[0].strip()
        if addr in fixed:
            checked[addr] = ' '.join(asm.split(maxsplit=1))
        for value in {int(s, 16) for s in ref.findall(asm)}:
            if value in dispatcher:
                dispatcher[value].append((addr, asm))
            for kind, base in spans:
                if base <= value < base + 0x40000:
                    slots[kind].append((addr, value - base, ' '.join(asm.split(maxsplit=1))))
    require(checked == fixed, f'typed route evidence differs at {sorted(k for k in fixed if fixed[k] != checked.get(k))}')
    require(slots == {
        'Game': [(0x4DC13C, 73*4, 'mov DWORD PTR ds:0x8d8fec,esi'),
                 (0x542914, 186*4, 'mov DWORD PTR ds:0x8d91b0,esi'),
                 (0x633CE3, 0, 'mov ecx,DWORD PTR [eax*4+0x8d8ec8]')],
        'General': [(0x633D1F, 0, 'mov ecx,DWORD PTR [eax*4+0x9222a8]')],
    }, 'unexpected explicit typed creator slot reference')
    require({va: [a for a, _ in refs] for va, refs in dispatcher.items()} == {
        0x8D8EC4: [0x4DB0CA, 0x4DEC9B, 0x4E0CE2, 0x542975, 0x542AAA, 0x626AA4, 0x626AAE,
                   0x626D78, 0x627592, 0x6287FA, 0x628938, 0x63421C],
        0x92177C: [0x626CE5, 0x626CED, 0x626DAD, 0x626DB4, 0x627583, 0x628994, 0x6289F6, 0x634209],
    }, 'typed dispatcher singleton references changed')
    word = pe_word_reader()
    vtables = [(0x81B084, 160, 0x6341F4), (0x8088A8, 12, 0x4DC14E), (0x80D378, 12, 0x542857),
               (0x81A768, 0, 0x628950), (0x81A778, 0, 0x628A3A), (0x7F98E4, 12, 0x43852F)]
    for table, off, dest in vtables:
        require(word(table + off) == dest, f'typed vtable mismatch at {table:x}+{off:x}')
    return {'u16_index_spans': spans, 'slot_operands': slots, 'dispatcher_refs': dispatcher,
            'selected_instructions': sorted(fixed.items()), 'vtables': vtables}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--objdump', default='objdump')
    cli.add_argument('--json', action='store_true', help='emit the selected scan inventory instead of a summary')
    args = cli.parse_args()
    report = build_inventory(args.objdump)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"TX {len(report['tx_sites'])} sites: Markdown / C / PE caller-target counts match")
        print(f"RX {len(report['rx_functions'])} functions: Markdown / C reader counts / PE direct-call kinds match")
        print(f"Config/mask {len(report['config_literal_calls'])} literal call sites (selected helpers)")
        for helper, sites, distinct in report['config_literals_by_helper']:
            print(f'  0x{helper:X}: {sites} sites, {distinct} distinct literals')
        cfg = report['config_call_census']
        print(f"Selected config APIs: {len(cfg['c_symbolic'])} C nonliteral spellings; {len(cfg['pe_calls'])} PE direct calls plus {len(cfg['pe_tail_jumps'])} tail jump")
        print(f"{len(report['selected_pe_edges'])} selected direct/tail/virtual PE edges verified")
        print(f"{report['relative_links_checked']} relative Markdown links verified")
        print('Prepare/Practice dispatch: 26 baseline and 5 override/post rows checked against PE')
        print(f"Game raw dispatch: 50 + 3 sync rows; {report['game_raw_routes']['validated_instruction_sites']} PE instruction sites")
        print(f"CStage dispatch: 75 rows; {report['cstage_routes']['validated_instruction_sites']} PE instruction sites")
        print(f"Session/Chat dispatch: 7 and 30 rows; {report['session_chat_routes']['validated_instruction_sites']} PE instruction sites")
        typed = report['typed_registry']
        print(f"TCP typed registry: 2 Game creator writes, no explicit General creator write; "
              f"{len(typed['selected_instructions'])} selected PE instructions")
        review = report['review_register_counts']
        print(f"{sum(review.values())} unique review IDs ({', '.join(f'{k}={n}' for k, n in review.items())})")
        census = report['census_counts']
        print(f"Census cross-check: L/E/N/U/H/M sets equal the review sources "
              f"({', '.join(f'{k}={n}' for k, n in census.items())})")


if __name__ == '__main__':
    main()
