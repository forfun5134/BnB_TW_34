# BnB TW 3.4 — 從二進位到伺服器：完整逆向筆記

這份文件是唯一的入口。閱讀順序：

| 文件 | 內容 |
|---|---|
| **本檔** | 全域地圖：程式架構、封包流程、實作決策、進度 |
| [`01-wire-protocol.md`](01-wire-protocol.md) | 位元組級線路格式（**已驗證**，可直接實作） |
| [`02-packet-structures.md`](02-packet-structures.md) | 類別階層、**各 stage 的派發鏈**、opcode 全表（206 送出 / 204 收到） |
| [`03-server.md`](03-server.md) | **伺服器實作**：怎麼跑、目錄結構、已驗證行為、登入流程 |
| [`04-verification.md`](04-verification.md) | **實機驗證**：抓包、`tools/decode-pcap.ts`、判讀檢查表、覆蓋率與分派表交叉驗證 |
| [`04-shared-ids.md`](04-shared-ids.md) | **同 id 雙向**：103 個共享 id 中 68 個兩個方向欄位不同（機器產生的清單）|
| [`05-protocol-atlas.md`](05-protocol-atlas.md) | **逐 id 總表**（產生檔）：307 個 id × 兩個方向 × 可信度狀態 |

可執行的驗證物：

* `ref/protocol.py` — 線路格式參考實作。四種 cipher degree 全部 round-trip 通過。
* `ref/tbl_8CE480.bin` / `ref/tbl_8CF480.bin` — 16×256 封包 id 代換表（A = S⁻¹，4096/4096 驗證）。
* `tools/pe.py` — PE 解析（`va2off` / `u32` / `vtable` …）。
* `tools/annot.py` — 反編譯索引：`FUNCS`（位址 → 行範圍 + 簽名）、`show(addr)`。
* `tools/outgoing3.py` / `tools/outgoing3.json` — 206 個送出封包的欄位序列。每筆記錄以單一建構點為準，另記 `sites`／`variants`：一個 id 在多個函式建構時，只記錄其中一處，`variants > 1` 代表各處形狀不同（見 docs/02 §4-B1）。
* `tools/stage_dispatch.py` / `tools/incoming_stage.json` — 解析每個 stage 的 id 鏈。
* `tools/vtbl_dispatch.py` / `tools/vtbl_dispatch.json` — 解析 **vtable 分派**的 9 個 id
  （13/14/18/19/21/31/188/213/232）：同一個 id 在不同 stage 指向不同函式，
  所以這些 id 沒有單一 handler。見 `docs/02` §2.2a、`docs/04` §9.4。
  它以前**不在 `regen.sh`** 裡，`SLOT_IDS` 把 `+192` 記成 id 12（應為 13）好幾輪
  都沒人發現，而 `stages.test.ts` 讀的就是那份手動產生的 JSON。
* `tools/incoming2.py` / `tools/incoming2.json` — 204 個收到封包的 stage + handler + 欄位。
* `tools/gen_docs_4a.py` — 從上一行重新產生 `02` §4-A 表格（別手改表格）。
* `tools/overrides.json` — **人工校正**的欄位，`gen_opcode_ts.py` 會合併進去；
  直接改 `opcodes.ts` 會在下次重新產生時被覆蓋。
* `tools/regen.sh` — 一鍵重跑整條產生鏈（`stage_dispatch` → `incoming2` →
  `opcodes.ts` → `docs/02 §4-A`）。跑兩次必須沒有 diff。
* `tools/nation_config.py` / `tools/nation_config.json` — 從 `sub_6553C1` 還原
  `CNewConfig` 的 **per-nation 預設鍵表**（TW = 44 個鍵）。這是「哪些 config key 存在」
  的答案來源，決定 id 4 等封包的實際欄位。見 `docs/02` §3.3b。
* `tools/schema_audit.py` / `tools/schema_audit.json` — 交叉稽核扁平 schema 的三個缺陷：
  條件讀取（config key / 國別 bitmask，7 個 id）、多變數文字讀取（5 個 id）、
  以及「case 內讀取卻被無條件串接」。見 `docs/02` §2.4。
* `tools/cond_audit.py` — 掃出「在分支裡／在迴圈裡讀欄位」的 handler
  （docs/02 §3.2b、§3.2c 兩類 bug 的偵測器），新的例子會讓 `bun test` 失敗。
  基準線在 `tools/cond_baseline.json`。
* `ref/obfusc_cell.py` — `sub_438C73` 12-byte 混淆格的參考實作 + 往返測試。
* `tools/semantics.py` / `tools/semantics.json` — 每個送出封包的**呼叫引數**（語意線索）。
* `tools/apply_overrides.py` — 把 `tools/overrides.json` 寫回 `incoming2.json` /
  `outgoing3.json`，並處理 `_removed`（撤回的 id 是真的從表裡刪掉，不是留一列孤兒）。
  **這一步不能省**：`cond_audit.py` 與 `verify_schema.py` 讀的是原始表，不是
  `opcodes.ts`，少了它兩邊會各說各話（id 24/25 就這樣被稽核過好幾輪舊值）。
  `--check` 模式在 `bun test` 裡跑。
* `tools/gen_opcode_ts.py` — 由上述 JSON 產生 `server/src/protocol/opcodes.ts`。
* `tools/purpose.py` / `tools/purpose.json` — 每個 id 的**用途證據**（字串常數、
  版本閘門 `sub_6550AD`、狀態閘門 `sub_676ED8`、vtable slot），**按函式位址範圍**
  過濾——舊版是全檔字串大放送，等於沒有資訊。
* `tools/replies.py` / `tools/replies.json` — 收到 X 之後客戶端送 Y 的**反應圖**。
* `tools/reach_reads.py` — 沿「有把 stream 傳下去」的呼叫邊界往下找讀取。
  **只看 handler 本體是不夠的**：10/78/81/261/262/266/283/286 的 payload 是
  被呼叫的函式（或呼叫者）讀的，本體看起來什麼都沒讀。
* `tools/verify_schema.py` — 把 `incoming2/outgoing3` 的 schema 與程式碼實際的
  讀／寫序列逐 id 對照，印出不一致的地方。
* `tools/dispatch_audit.py` / `tools/fix_carried.py` — 獨立於求解器的第二意見：
  沿 `vN = vM - k` 算術鏈重推 `id -> handler`，並修掉 `incoming2.json` 裡
  `carried` 的舊值（240 筆裡曾有 45 筆是這種「記憶」）。見 docs/04 §9。
* `tools/direction_diff.py` — 找出「同 id、兩方向、欄位不同」的封包，產生
  `docs/04-shared-ids.md`。
* `tools/inline_payload.py` — 查某個分派分支到底讀了哪些欄位，用來檢查
  「`inline` 就等於沒有 payload」這個推論。
* `tools/protocol_atlas.py` — 產生 `docs/05-protocol-atlas.md`。人工判讀的
  結果（讀了哪個函式、為什麼）記在 `tools/atlas_review.json`，總表會標成
  `reviewed`，與工具算出來的列分開。
* `server/` — Bun + TypeScript 伺服器（`bun test` 162 個測試全綠）。
* `server/tools/decode-pcap.ts` — 把 tcpdump 抓到的封包解成可讀的封包軌跡。

---

## 1. 客戶端程式架構（只列與封包有關的部分）

```
WinMain
 └ CData / CNewConfig（init.xml, xml/init）
 └ CNetworkFacade          dword_8D2760   vftable 0x81D9A4
     +12 mode / +16 伺服器編號 / +20 解析後編號
     +28 port / +52 send socket / +56 recv socket
     └ CMultiServer       dword_8D606C
         └ CClientSocket  vftable 0x818DBC    (每條連線一個)
             +128 → CPacketStat   vftable 0x81D054   (統計 / 校驗)

CMainWnd (視窗訊息)
 └ sub_6341F4  ← 封包派發入口
     ├ sub_6341C2(dword_92177C)  CPacketDispatcher<enGeneralServerPacket>
     ├ sub_634190(dword_8D8EC4)  CPacketDispatcher<enGameServerPacket>
     └ *(this+45) → vtable+184   目前 stage
         └ CStage::sub_4E1393    ← 90 個 id 的手工派發
```

* `dword_8D8EC4` / `dword_92177C` 兩個 dispatcher 裡各只有 **1 筆** 註冊
  （id 73 / 186），其餘全部走 `sub_4E1393`。
* 送出封包全部由各 UI/邏輯直接 `CSendPacket` 組裝 → 丟進
  `CNetworkFacade::wrappers`（`sub_6612A9/2BD/2CC/2E0/2F4`）→ `CClientSocket`。

---

## 2. 封包生命週期（伺服器視角）

### 2.1 收到客戶端封包

```
recv() → CClientSocket 環形緩衝 (+72/+80)
  → CPacketSocket::sub_7251E0   (vtable slot 14)
      1. this[7]==0 → 未連線（回 1）
      2. this[28]==0 → 沒資料（回 2）
      3. this[31] = buf[0]                        ← 記錄 header byte
      4. sub_724F30(buf) 驗證 header byte         → 失敗回 6
      5. sub_722560(buf, n) 算總長                → -1 不足 / 0 空
      6. 總長 > 0x1FFFE → 回 5
      7. sub_722370(...) 解出 id + payload       → 失敗回 7
      8. 從緩衝移除已消費位元組；this[13] += this[15]
  → CClientSocket::sub_5FB141
      → 成功時 sub_6571F7(stat, pkt) 記錄統計
  → CMainWnd::sub_6341F4 → CStage::sub_4E1393
```

### 2.2 送出封包給客戶端

```
各 stage / UI
  → CSendPacket ctor (degree = 2)
  → sub_720A40/60/80/… 依序寫欄位（大端序）
  → CNetworkFacade wrapper → CClientSocket::sub_5FB18D → sub_7253C0
      → sub_721E00 組裝（標頭 4、body、CRC8）
      → this[14] += this[16]     ← sendKeyState 每包 +3
```

---

## 3. 實作決策（寫伺服器時直接採用）

1. **只實作 cipher degree 2 與 connect framing degree 2**。
   客戶端實際只用這兩種；其餘保留為選項。
2. **所有整數大端序**，統一用 `DataView` 的 `getUint16(off, false)` 之類的 API。
3. **封包 id 是 u16，寫在 body 前 2 bytes**。
4. **keyState 從 40 起、每送/收一包 +3（mod 256）**；header byte 0 依
   `01-wire-protocol.md` §3 的公式產生。
5. **CRC 對密文計算**（不是明文）。
6. 若客戶端版本未知，**73 號封包先送 `count = 0`**，避免版本閘門讀錯長度斷線。

---

## 4. 風險與未完成項

| 項目 | 狀態 | 說明 |
|---|---|---|
| 線路格式 | ✅ 完成並驗證 | `ref/protocol.py` + `server/src/protocol/wire.ts`（200 組向量比對） |
| 封包 id 清單（206 送出 / 204 收到） | ✅ 完成 | `02-packet-structures.md` §4 |
| 伺服器骨架（連線／登入） | ✅ 完成 | `03-server.md`，端對端測試通過 |
| 每個 id 的欄位型別 | 🟡 送出：型別序列 + 呼叫引數已齊；收到：204 id 有 handler 與讀取序列 | 剩下的是「欄位語意」（哪個是房號/道具）與少量未定的讀取順序 |
| id 73 `PUserInfoResult` 完整欄位 | 🟡 部分 | 有版本閘門，需先確定目標客戶端版本 |
| 遊戲邏輯（房間、對戰、道具） | ⛔ 未開始 | 骨架已就緒（`server/src/handlers`），缺各封包的欄位語意 |
| 加密握手 salt 交換的完整時序 | 🟡 公式已還原，缺少實機封包對照 | 建議用 loopback 攔截驗證 |

> 下一步：用真正的客戶端連線驗證登入流程，再逐一補上角色／大廳／房間的封包語意。


硬編碼／stub 風險盤點：見 [06-runtime-hardcoding-audit.md](06-runtime-hardcoding-audit.md)。
測試通過不表示空 ACK、市集回覆方向或固定狀態碼已獲協定證實。
