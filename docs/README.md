# BnB TW 34 文件總圖

從一份 `CA.exe`（PE32、base `00400000`）與其 IDA 匯出 `CA.exe.c`（796,228 行）建立的離線協定文件集。
**證據邊界**：只採離線可得證據（PE 指令、C 反組譯、native fixture）；不對活體服務探測。
**語言**：全程繁體中文。

## 1. 建議閱讀順序

| 順序 | 文件 | 一句話 |
|---:|---|---|
| 1 | [主規格 packet-protocol.md](packet-protocol.md) | 幀格式、prefix state、欄位 codec、CRC、分派外框——**一切的根** |
| 2 | [覆核總表 packet-review-register.md](packet-review-register.md) | 172 項逐項狀態（C/L/E/N 四類）＋驗收三關 |
| 3 | [全域盤點 packet-census.md](packet-census.md) | 未知／疑慮／硬編碼／缺失的總帳 |
| 4 | [流程 packet-flows.md](packet-flows.md) | 啟動、登入、轉服、組態、頻道快取的生命週期 |
| 5 | [分派矩陣 packet-dispatch-matrix.md](packet-dispatch-matrix.md) | 各 stage dispatcher 的 selector 表與語意 |
| 6 | [對戰生命週期 packet-match-lifecycle.md](packet-match-lifecycle.md) | 進房→Prepare→Game→結算→回房 |
| 7 | [玩法 packet-gameplay.md](packet-gameplay.md) | 大廳、聊天、房間、對戰、UDP 子包 |
| 8 | [UDP 專項 packet-udp-review.md](packet-udp-review.md) | F/U/H/M 四類 UDP 事項 |
| 9 | [發送索引 packet-send-index.md](packet-send-index.md) | C→S 建包／reset site 靜態清冊（454 sites） |
| 10 | [接收索引 packet-receive-index.md](packet-receive-index.md) | S→C reader 與分派定位清冊 |
| 11 | [技術稽核 packet-audit.md](packet-audit.md) | 硬編碼分類、cfg helper census、疑點澄清 |
| 12 | [Server 實作規格 server-packet-spec.md](server-packet-spec.md) | 線上行為面彙整→Server 需求 |
| — | [分派帳 packet-dispatch-ledger.md](packet-dispatch-ledger.md) | **機器生成**（452 列），勿手改 |

## 2. ID 系統

| 前綴 | 意義 | 現況 |
|---|---|---|
| **C###** | 已結案的比對與更正 | C01–C146（146 項） |
| **L##** | 離線可補證但未結的開放項 | 14 項（多數已收斂至外部殘餘） |
| **E##** | 無獨立外部來源不得宣稱完成 | E01–E09（全外部：遊戲規則/對端權威） |
| **U##** | UDP 專項 | U01–U12 |
| **H##** | UDP handshake | H01–H12 |
| **F##** | UDP framing | F01–F24 |
| **M##** | UDP 其他 | M01–M06 |
| **N##** | 未實作／缺失 | N01–N03 |

主項總數 **172**（C=146、L=14、E=9、N=3）；UDP 專項另計 U/H/F/M。

## 3. 稽核工具（`tools/`）

| 工具 | 職責 |
|---|---|
| `run_all_audits.py` | **電池**：11 項×2 逐 byte＋verify-groups＋PINNED |
| `audit_doc_claims.py` | 29 式斷言（hex token/偏移/計數/★）＋citations |
| `audit_doc_addresses.py` | VA/行號可解析性（幽靈地址防護） |
| `audit_doc_offsets.py` | 結構偏移常數 |
| `audit_doc_structure.py` | ID universe、F 列、fragment anchors |
| `audit_c_links.py` | `sub_<addr>` 連結與 C 範圍（"131"/157） |
| `audit_packet_inventory.py` | opcode inventory 與 census 交叉 |
| `audit_config_helpers.py` | cfg/mask helper literal census |
| `audit_vtable_manifest.py` | vtable manifest |
| `verify_packet_codecs.py` | Unicorn 原生行為驗證（codec／分派／字串／房間等）66 組 |
| `build_dispatch_ledger.py` | 生成 dispatch-ledger.md（勿手改） |

## 4. Server 實作（`server/`）

需求方指定棧：**TypeScript 7.1（7.1.0-beta）＋ Bun 1.4.5＋ SQLite**（`bun:sqlite`）。

```
server/src/
├── index.ts            # 薄入口：config + db + listen + 斷線離房
├── config.ts           # TW profile（port 3838、version 34）
├── net/                # 純 codec：crc / frameXor / fieldCodec / framing / prefix / udpFraming
├── assets/edtables.ts  # E/D 替換表（PE VA 0x8CE480/0x8CF480，16×256）
├── protocol/           # 每封包族 codec：connect/login/channel/select/udp/room/prepare/game/settlement＋opcodes 對照表
├── server/             # connection 管線、registry 分派、router 入口、handlers（session/lobby/prepare/room/game）、rooms、udp
└── db/schema.ts        # SQLite DDL
```

驗證：`cd server && bunx tsc --noEmit`（0 錯）＋`bun test`（126 tests／10 檔）＋四連線冒煙（登入→房間→Prepare→Start/137→host ops→投票→明細/自動加入→離房→密碼231/ladder120-121/清單32→結算151+回房156→record-only368→房名94/聊天97+20/槽位89+96/市場98→頁/道具/exchange/對話框→r104 聊天16/47/20/22/68/71＋註冊4/34/35/36/45/39＋低頻12/13/74→r105 崩潰7/8/11、profile29/37/43/44/65/292/293/295/296/320/321、大廳67/81/264/306、重建108/135、頁面325/364 全靜默）＋`python3 tools/run_all_audits.py` 電池×2。
