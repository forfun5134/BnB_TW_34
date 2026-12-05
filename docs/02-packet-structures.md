# BnB TW 3.4 — 封包結構：類別階層、派發架構、Opcode 全表

> 來源：`CA.exe`（VC++ 32-bit，imagebase `0x400000`）+ IDA/Hex-Rays 9.5 產出的
> `CA.exe.c`（796,228 行）。**本文件所有位址皆為 VA**，可用 `tools/pe.py` 直接讀原始位元組。
>
> 附帶產物
> * `docs/01-wire-protocol.md` — 位元組級線路格式（已用 `ref/protocol.py` round-trip 驗證）
> * `docs/00-README.md` — 全域地圖與實作決策
> * `ref/protocol.py` + `ref/tbl_8CE480.bin` / `ref/tbl_8CF480.bin` — 可執行的參考實作
> * `tools/annot.py`、`tools/pe.py` — 反編譯索引工具
> * `tools/outgoing2.json` — 205 個送出封包的欄位序列（本文件 §4 表格的機器可讀版）

---

## 0. 結論摘要

1. 遊戲協定是**自訂 TCP + 大端序 + 4/8/5/7 位元組標頭 + 自訂鏈式 XOR + CRC8/CRC32**。
2. **客戶端只使用 cipher degree 2**（標頭 5 bytes、CRC8 尾、body 從 +4 起）。
3. 封包 id 是 **u16**，在 body 的最前面；標頭內的長度欄位**不含標頭自身**。
4. Opcode 空間：**客戶端送出 205 個 id、伺服器送回 90 個 id**，全部列於 §4。
5. 客戶端→伺服器的封包**沒有型別物件**（直接 `CSendPacket` 寫欄位）；
   伺服器→客戶端才有 `CPacket<T,enGameServerPacket,Id>` 型別物件與 handler 派發。

---

## 1. 類別階層（已用 vtable + 建構子驗證）

```
CObject                        vftable 0x7FDCCC   dtor, toString
 └ CNamedObject                vftable 0x7FDCDC   + std::string name (+8)
    └ CMemBlock                vftable 0x827F10   +8 size, +12 data, +16 bufferType
       ├ CSendPacketBase       vftable 0x8279B4   +20 id, +24 cursor, +28 degree
       │  ├ CSendPacket        vftable 0x818EB4   (TCP)
       │  └ CSendPacketUDP     vftable 0x818F24   (UDP)
       └ CReceivedPacketBase   vftable 0x827A18   +20 id, +24 len, +28 cursor, +32 degree
          └ CReceivedPacketConnect  (connect framing, 少 1 byte 標頭)

CPacketSocket : CSocket, CObject            vftable 0x827BF4   (byte-level socket + framing)
 └ CClientSocket                            vftable 0x818DBC   +128 owner(CPacketStat)

CPacketCipherDegreeSelectorBase             vftable 0x7F97AC   +8 degree
 └ CPacketCipherDegreeSelector<enGameServerPacket..>  0x7F97BC  (degree = 3)
    └ CTypedPacket<enGameServerPacket>       vftable 0x7F97CC   +12 typeId, +16 payload …
       └ CPacket<T,enGameServerPacket,Id>   e.g. 0x7F97E0 (Id 73), 0x7F98BC (Id 186)

CPacketHandler<T,enum>                      vftable 0x8088BC
 └ CServerPacketHandler<T,enum>             vftable 0x8089AC
    └ CGameServerPacketHandler<T>           vftable 0x8089C0

CPacketDispatcher<enum enGameServerPacket>  vftable 0x81A768  → global `dword_8D8EC4`
CPacketFactory<enum enGameServerPacket>     vftable 0x81A630
CPacketFactory<enum enGeneralServerPacket>  vftable 0x81A620
```

### 1.1 `CMemBlock` 佈局（`this` = `DWORD*`）

| 位移 | 欄位 | 說明 |
|---|---|---|
| +0 | vptr | |
| +8 | size | 已配置容量 |
| +12 | data | 資料指標 |
| +16 | bufferType | 0 = `free/malloc`，1 = 記憶體池 `sub_72AAC0` |

`Alloc`(`sub_7270F0`) / `Free`(`sub_727060`) / `ReAlloc`(`sub_727200`)；
錯誤 bufferType 會印 `"Wrong BufferType. …"`。

### 1.2 `CSendPacketBase` 的寫入介面（vtable slot = 位移/4）

⚠ **注意**：slot 8–15 是「間接轉發器」，它們本身不寫入，而是再呼叫
**更高位移**的實際寫入函式。判讀封包欄位時必須看最終目標：

| slot | 位移 | 間接轉發器 | → 最終寫入 | 實際欄位型別 |
|---|---|---|---|---|
| 7 | +28 | `sub_7209C0` | — | 設定 id（清 cursor） |
| 8 | +32 | `sub_720A40` | slot 16 | **u8** |
| 9 | +36 | `sub_720A60` | slot 17 | **u16** |
| 10 | +40 | `sub_720A80` | slot 18 | **u32** |
| 11 | +44 | `sub_720AA0` | slot 19 | **u64** |
| 12 | +48 | `sub_720AD0` | slot 20 | **str16** |
| 13 | +52 | `sub_720AF0` | slot 21 | **str16c**（見下） |
| 14 | +56 | `sub_720B20` | slot 22 | **bytes** |
| 15 | +60 | `sub_720B50` | slot 23 | **blob32** |
| 16 | +64 | `sub_7213F0` | — | u8（含緩衝區擴張） |
| 17 | +68 | `sub_721480` | — | u16 |
| 18 | +72 | `sub_721510` | — | u32 |
| 19 | +76 | `sub_7215A0` | — | u64 |
| 20 | +80 | `sub_722DC0` | — | **str16**：`u16 len` + bytes（`len > 0x7FFF` 視為空字串） |
| 21 | +84 | `sub_722EE0` | — | **str16c**：同上，但內容再過 `sub_720F10`（逐段加密） |
| 22 | +88 | `sub_721620` | — | bytes（呼叫端給長度） |
| 23 | +92 | `sub_7216B0` | — | **blob32**：`u32 len` + bytes（`len` 來自 `sub_723D90`） |

**為什麼會看錯**：`sub_720AD0` 的簽名是 `(this, int a2)`，乍看像 4/8-byte 整數，
但它其實是 `(*(*this + 80))(this, cursor, a2)` —— 轉發到 slot 20，
而 slot 20 `sub_722DC0` 的第 3 個參數是 `void** Src`（一個 `std::string`），
所以 a2 是**字串指標**，寫入的是 `u16 長度 + 內容`。
同理 `sub_720AA0`（slot 11）轉發到 slot 19 = `sub_7215A0` = `u64`。

> 全專案 180 個送出封包中，實際出現的欄位型別只有 5 種：
> `u8`（443 次）、`str16`（219）、`u16`（197）、`u32`（167）、`bytes`（3）。
> 沒有任何 u64、也沒有 u32x2 —— 這與上面的推導一致。

### 1.3 `CReceivedPacketBase` 的讀取介面（所有 handler 共用）

| 函式 | 讀取 | 說明 |
|---|---|---|
| `sub_7228C0` | u8 | |
| `sub_722920` | u16 | **也是 opcode 讀取器** |
| `sub_722990` | u32 | |
| `sub_7229F0` | u64 | |
| `sub_722A50(pkt, dst, n)` | n bytes | |
| `sub_722A70` | CISmartStream | 見 `01-wire-protocol.md` §6（`0x18` magic） |
| `sub_722A90` | 8×u16 | |
| `sub_722B00` | 6×u16 + u32 | |
| `sub_721B80` | raw copy | |
| `sub_721BE0` | blob（4-byte 長度前綴） | |

**每個 handler 內「讀取呼叫的出現順序」就是線路上的欄位順序** —— 這是本文件
§4-A 欄位表格的推導方法（`tools/incoming2.py` 自動化）。

注意兩個容易踩的坑：

* **連續重複要保留**：`sub_722920` 連呼三次是三個 `u16`，不是一個。
  舊版腳本把連續同型別壓成一個，造成 §4-A 有 97 個 id 的長度被低估；
  現版已修正（`tools/incoming2.py` 的 `handler_info`）。
* **同一函式會被多個 id 共用**（例如 `sub_65D0EF` 之於 id 1–3、8–10、13），
  它們的欄位序列相同是正常的，差別在 id 本身。

---

## 2. 封包派發架構（伺服器 → 客戶端）

```
CClientSocket::sub_5FB141  (vtable slot 14)
  └ CPacketSocket::sub_7251E0   → 取出一個完整封包
      └ CReceivedPacketConnect / CReceivedPacketBase::sub_7217C0  → 解出 id + payload
          └ CMainWnd::sub_6341F4 (dispatch entry, vtable slot …)
              ├ sub_6341C2(dword_92177C)   → general-server dispatcher
              ├ sub_634190(dword_8D8EC4)   → game-server dispatcher
              └ *(this+45) → vtable+184    → 目前 stage 的 handler
```

### 2.1 兩個 dispatcher 與 73 / 186 兩個型別封包

`CPacketDispatcher`（`dword_8D8EC4`，ctor `0x6287D2`，28 B）內含
`CPacketFactory`（+32/+40，vftable `0x81A630` 遊戲 / `0x81A620` 一般）。

只有**兩個** id 有「型別化封包」：

| id | 型別 | 讀取函式 | 註冊點 |
|---|---|---|---|
| **73** | `CPacket<PUserInfoResult,enGameServerPacket,73>` | `sub_4374A5`（vtable slot +52） | `sub_4E0C46(dword_8D8EC4, this, 73, sub_4DB0BC)` @`0x4E0CBB` |
| **186** | `CPacket<PTimebombServer,enGameServerPacket,186>` | `sub_43852F` | `sub_4E0C46(…, 186, sub_542762)` @`0x542A80` |

兩者的 handler 都是 `(*(vtable+12))(this, packet)`（`sub_4DB0BC` / `sub_542762`），
即 `CServerPacketHandler` 的 slot 3。**其餘 88 個 id 全走 `CStage::sub_4E1393` 的
手工 if/switch 派發**（§2.2）。

> 換句話說：不要去找「opcode 註冊表」——客戶端只有 2 筆註冊，
> 真正的 dispatch table 是 `CStage::sub_4E1393` 這支 605 行的函式。

### 2.2 每個 stage 各有一條自己的 id 鏈（重要修正）

`CStage::sub_4E1393` 只是**基底類別**的鏈。真正在跑的 stage（`CLoginStageChina`、
`CSelectServerStage`、`CChattingStage`、`CSquareStage`…）都在**同一個 vtable slot
`+184`** 換上自己的函式，各自處理自己關心的 id，最後再呼叫
`CStage::sub_4E1393(this, a2)` 把剩下的交給基底。

例：`CLoginStageChina` 的槽位在 vtable `0x815D14` 的 `+184` = `sub_5D0E7A`。

還原結果（`tools/stage_dispatch.py` → `tools/incoming_stage.json`，
再由 `tools/incoming2.py` 合成 `tools/incoming2.json`）：

| stage | 派發函式 | 擁有的 id |
|---|---|---|
| `CLoginStageChina` | `0x5D0E7A` | 4, 5, 6, 11, 12, 39, 43, 44, 45, 357, 358, 359 |
| `CLoginStage` | `0x5D5D83` | 4, 5, 6, 11, 12, 57, 59 |
| `CSelectServerStage` | `0x5DAE29` | 7, 12, 15, 48, 50 |
| `CSessionStage` | `0x4D9538` | 7 |
| `CChattingStage` | `0x4D846F` | 107, 113, 123 |
| `CChatStage` | `0x4D27EA` | 30 |
| `CSquareStage` | `0x5F0B15` | 332, 342 |
| `CUserMarketStage` | `0x5E140A` | 287–291 |
| `CTutorialComponent` | `0x5748A7` | 139, 140, 142–145, 174 |
| `CAIBattleComponent` | `0x562BF4` | 106, 139, 140, 142–145, 174, 272, 279 |
| `CPrepareStrategyAIBattle` | `0x507817` | 106, 272, 273, 274 |
| `CBulaComponent` | `0x531A9F` | 181, 182 |
| `CStageClearComponent` | `0x5494BF` | 153, 163, 164 |
| 未命名（`0x5CCEAC`） | `0x5CCEAC` | 40, 41, 42 |
| 未命名（`0x49CFD2`） | `0x49CFD2` | 242, 243, 244, 245 |
| 未命名（`0x5C28D0`） | `0x5C28D0` | 296, 306, 310 |
| 未命名（`0x5ACB65`） | `0x5ACB65` | 292, 293 |
| 未命名（`0x5AF294`） | `0x5AF294` | 296, 304 |
| 未命名（`0x646DB8`） | `0x646DB8` | 200, 257, 258, 259 |
| 未命名（`0x58FABA`） | `0x58FABA` | 74, 221, 222 |

> 解析方式：把 Hex-Rays 輸出解析成括號樹，用「條件域」（`[lo, hi]` + 排除集合）
> 追蹤 id 變數；每個只呼叫一個 `f(this, a2)` 的葉節點就是該路徑存活 id 的
> handler。`tools/incoming.py` 舊版只看基底鏈，因此把 90 個 id 中的一大半
> 誤標成「inline」。

### 2.3 伺服器實際會碰到的 id：誰印文字、誰只是數值

派發表只告訴我們「哪個函式處理」，沒有告訴我們「那個函式做什麼」。
下表是逐行讀出來的語意，直接決定伺服器該送哪個 id：

| id | 處理函式 | 讀取 | 效果 |
|---|---|---|---|
| **30** | `CChatStage::sub_4CBCAD` | `u16 n` + n×`str16` | **印在聊天視窗**（每行前加 `    `，結尾自動補 `--- end of events ---`） |
| 264 | `sub_4CB8F4`（先 `sub_676B8C`） | `str16`, `u8` | `u8`: 0 → 印字串；2 → 另一張表查到的字串；其他 → 錯誤碼查表 |
| **12** | `sub_65D0EF(dword_8D606C)` | `u16 n` + n×`u16` | 伺服器清單的**增量更新**：先比對本地表長度，再逐項寫入 `CMultiServer` |
| **10** | `sub_65D2A1(dword_8D606C)` | `stream` | 伺服器清單的**整份替換**：讀 `channel2_??.ssd` 串流，重建整張表後 `sub_661200` 重建連線 |
| 9 | `sub_4DAA8D` → `sub_65879D` | `u32 offset` | 要求客戶端上傳 `Crash_CA.dmp` 的某個位移，客戶端回 **id 8**（`u8 1, u32 len, bytes`） |
| 10 | `sub_65D2A1` → `sub_65CE39` | `u8 有無, [CISmartStream]` | 整份伺服器清單；有資料時會**寫成 `channel2_??.ssd`**。伺服器送 `u8 0` 讓客戶端改讀本機檔案，是唯一安全解 |
| 13 | vtable `+192` | 各 stage 覆寫 | 語意未定（預設空實作） |
| 8 | 不在 `sub_4E1393` | — | 崩潰 dump 分片上傳（`sub_65879D`），伺服器收到記錄即可 |
| 195–249 | `sub_4C811E` / 各 `sub_4C78xx`–`sub_4CC866` | 多為 `str16`+`u8` | 聊天室功能（名單、房間、檢舉、禁言），需要房間狀態 |
| 263–286 | `CStage::sub_4E1393` 的 `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u8 str16`… | 道具／裝備資訊視窗 |

> 教訓：**id 10 / 12 都不是聊天封包，而是伺服器清單。** 早期版本送 id 10
> 顯示訊息，客戶端只會把它當成「整份伺服器清單」去重建 `CMultiServer`，
> 畫面上什麼都不會出現（而且可能直接把連線換掉）。
> 要顯示文字請送 id 30（或多行的 264）。

`CStage::sub_4E1393` 本身剩下的 id 見 §4-A。實作要點：

* 進入點讀 `id = (u16)sub_722920(pkt)`（消耗 2 bytes）。
* 分支是**手工的二分 if 鏈 + switch**，id 對應的處理函式是**靜態綁定**。
* 未命中的 id 會落到 `LABEL_152`：依序把封包交給
  `dword_8D2768+8`、`dword_8D89E8`、`dword_8D89EC`、`dword_8D29F8`、`dword_8D8EB0`
  這 5 個「旁聽者」（component/子視窗）繼續嘗試處理。
* 有 6 個 id 走 **vtable 虛擬呼叫**（給各 stage 覆寫）：
  `13→+192`、`14→+200`、`19→+220`、`21→+212`、`31→+224`、`188→+304`、
  `213→+236`、`232→+244`、`260→+324`。

---

### 2.2a 部分 id 走 **vtable** 分派：同一個 id 在不同 stage 意義不同（重要）

上一節的「每條 id 鏈」只描述**直接呼叫具名函式**的情況。`CStage::sub_4E1393`
對另一批 id 改用**自己的 vtable** 轉呼叫：

```c
if ( v9 == 0 )
{
  (*(void (__thiscall **)(_DWORD *, int *))(*this + 220))(this, a2);   // +220
  return;
}
```

slot 由 id 決定，但 slot 裡的**函式屬於具體 stage**。所以「id → handler」的攤平
表在這些 id 上是錯的。

**位址模型（這裡我錯了兩次，最後用建構子對照才定案）**

stage 是**多重繼承的第二個 base subobject，位於外層物件的 `+180`**：

```
this + 0     -> vtable A（例：CLoginStageChina 0x815CFC）
this + 180   -> vtable B（例：CLoginStageChina 0x815D14；B[0] 是額外槽）
CMainWnd::sub_6341F4：stage = this[45]; stage->vtable[?]...
```

建構子同時寫 `*(this+0)` 與 `*(this+180)` 兩個 vftable。收包入口用哪一個，
決定了 slot 編號，而**兩者都對、只是不同的表**：

| 表 | 基準 | 分派器位置 | 對應 slot |
|---|---|---|---|
| A（+0） | `0x815CFC` | `+184` → `sub_5D0E7A` | 46 |
| B（+180） | `0x815D14` | `+184` → `sub_5D0E7A` | 46 |
| B（一般化） | `slot位址 − 180` | — | 45 |

> **錯誤一**：把 `slot位址 − 184` 當成 vtable 基準 → 每個查表都偏移 4 bytes。
> **錯誤二**：用「往回走到非程式碼」找 head → 這 9 個 stage 的 head 前一格**全部是
> 程式碼指標**，所以該啟發法一律多走一格，錯誤一因此一直沒被發現。
>
> **正確判準**：`slot位址 − 180`，再用兩個獨立證據確認：
> (a) 建構子把這個位址存進去（`CLobbyStage` 的 `0x809450` 被 `0x4EE17A`、`0x4EE498` 引用）；
> (b) 八個共用 `CStage` 佈局的 stage，其 `+0` 都是同一個 `CNamedObject` 進入點
> `sub_7256D0`——基準若偏移，這八個值不可能一致。

**由 `sub_4E1393` 還原的 slot 對應**（每個都經由該分支上的減法鏈驗證）：

| id | slot | 分支如何證明 |
|---|---|---|
| 31 | `+224` | `if ((u16)v3 == 31)` |
| 19 | `+220` | `v7=v3-16`→`v8=v7-2`→`v9=v8-1`；`if (v9==0)` |
| 21 | `+212` | 同上，`if (v9==2)` |
| 18 | `+196` | `v8==0` 分支（**帶兩個參數**） |
| 16 | — | 具名：`sub_4DD3B1(a2)` |
| 14 | `+200` | `else if ((u16)v3 == 14)` |
| 13 | `+192` | `v4=v3-9`→`v5=v4-1`→`v6=v5-2`；`if (v6==1)` ⇒ `v3 == 13` |
| 12 | — | **不是 `+192`**：同一條鏈 `v6==0` 那一支是 `sub_65D0EF(dword_8D606C, a2)`，也就是伺服器清單增量更新（§3.1 前的 `u16 n` + n×`u16`） |
| 188 | `+304` | `if (v3 == 188)` |
| 213 | `+236` | `case 213:` |
| 232 | `+244` | `case 232:` |

**修正後的重要結果——大廳確實有收包槽**：

| id | `CSquareStage` | `CLobbyStage` | `CLoginStageChina` |
|---|---|---|---|
| 13 | `thunk_4D0AF1`（共用 `ret 8`） | `sub_4EBA5A` | `thunk_4D0AF1` |
| 21 | `sub_5E8B40` | `sub_4E31A0` | `thunk_4DAAC3` |
| 188 | `sub_4DE6C3` | `sub_4E70F2` | `sub_4DE6C3` |
| 232 | `sub_5E973A` | `sub_4E7C49` | `sub_4DAB72` |

> **這張表原本寫 id 12，是錯的**：slot `+192` 屬於 **id 13**，不是 12。我早期把
> `if (v6 == 1)` 讀成「13 只是 12 的鄰居」，於是兩處都寫成 12；正確的讀法是
> `v6 = v3 - 9 - 1 - 2 = v3 - 12`，所以 `v6 == 1` ⇔ `v3 == 13`，而 `v6 == 0` ⇔
> `v3 == 12` 走的是具名函式 `sub_65D0EF`（伺服器清單增量），根本不經過 vtable。
> 連帶影響：上面 slot 表的 `+192` 一列、下面這張 stage 表的 `12` 一列，都已改成 13。
> **id 12 因此從來不是 stage-dependent**——`incoming2.json` 給它
> `sub_5CDCEE` / `u16,u16`（`lists[after 0 of u16]`）是對的。

`CLobbyStage::sub_4E31A0(this, a2)` 就是**大廳處理 id 21 的函式**——它讀封包：
`if (sub_6550AD(17))` 讀 `u8`、`if (sub_6550AD(23))` 讀 `u8`，之後再讀兩個無條件 `u8`。
TW 上這三個鍵（17、23、52）都存在，所以 TW 的大廳 id 21 走完整路徑。

> 補充：部分 slot 指向**共用 thunk 區**（`0x4D0AF1` 是 `c2 08 00` = `ret 8`，
> `0x4D0AF4` 是 `c2 08 00` + `ret`）。這些是合法的獨立進入點，但沒有函式符號、
> 也不在 `FUNCS` 裡，所以 `tools/vtbl_dispatch.json` 的 `sig` 是 `null` 而 `va` 仍有效。
> 判斷 slot 是否被覆寫**不能**用「有沒有符號」。
上一版我寫「大廳不讀封包、不收包」，那是**基於錯誤基準的錯誤結論**。
`sub_4EF2D0` 是 slot 45（on-enter / UI 更新），本來就不該讀封包；
我把 slot 45 誤當成 slot 46，才得出「大廳沒有收包槽」。

**14 個 id 曾被記成「0 欄位、exact」——那是錯的（其中 13 個是 vtable 分派）**

`tools/incoming2.py` 原本對 `vtbl+N` 的 id 一律寫 `fields: []`、`exact: true`，
理由是「客戶端讀完 opcode 就停」。這個理由對 `inline` 成立，對 `vtbl` 不成立：

| id | slot | CChatStage | CLobbyStage | CSquareStage | CLoginStageChina |
|---|---|---|---|---|---|
| 21 | `+212` | `ret 4` stub | **讀 4** | **讀 2** | `ret 4` stub |
| 31 | `+224` | 讀 1 | `ret 4` stub | 讀 1 | 讀 1 |
| 19 | `+220` | 讀 1 | `ret 4` stub | 讀 1 | 讀 1 |
| 13 | `+192` | `ret 8` stub | 讀 0 | `ret 8` stub | `ret 8` stub |
| 232 | `+244` | 讀 0 | **讀 2** | 讀 0 | 讀 0 |

（`ret 4` / `ret 8` 是共用 thunk `0x4DAAC3` / `0x4D0AF1` 的機器碼，代表「什麼都不做」。）

所以「這個 id 有沒有 payload」**必須按 stage 回答**，而 `incoming2.json` 只有一條
攤平記錄。修正方式：`vtbl+N` 的項目現在標 `per_stage: true`、`exact: false`，
並保留 `vtbl_slot`；真正的 per-stage 答案在 `tools/vtbl_dispatch.json`。

**例外：id 260 的 `per_stage` 是錯的標法。** `sub_4E1393` 在那一支自己讀了 `u8`
（`v20 = sub_7228C0(a2)`）**才**呼叫 `(*this + 324)`，所以長度是已知的，變的只是
被呼叫者。`per_stage` 的意思是「分派器什麼都沒讀，payload 交給 slot 決定」，那才是
「長度未知」。把 260 標成 `per_stage` 會讓伺服器以為它不能送——實際上它必須讀掉那
一個 byte。

> 同一類判準也適用於 id 13 這張表：**`+192` 是 id 13，不是 id 12**（見上一段）。

> 這是**資料正確性**問題，不只是標註：這些 id 的 `fields: []` 會讓任何依賴它的人
> 以為「送空 payload 就對」。實際上送給 `CLobbyStage` 的 id 21 少 4 個 byte 就會錯位。

**對伺服器的意義**：這 13 個 id 目前**沒有、也不該有**單一 handler。伺服器不知道
客戶端在哪個 stage，送錯 stage 的解讀方式比不回更糟。`server/src/protocol/stages.ts`
的 `STAGE_DEPENDENT` 把這件事明文化，`unknown()` 的日誌也會標成
「stage-dependent」而不是「缺 handler」。要真正支援，伺服器必須先追蹤
`Session.state` 的 stage 轉移（`lobby` / `room` 欄位已經存在，但還沒驅動它）。

**CLobbyStage 的現況（誠實版）**：它的 vtable `0x80944C` 已確認（建構子
`sub_4EE15D` 對 `this+0` 與 `this+180` 都寫入 `&CLobbyStage::vftable`），
分派器 `sub_4EF2D0` 也確認，但**該函式完全不讀封包、也不做 vtable 轉呼叫**
（`reads: []`、`dispatch calls: []`）。它是大廳 UI 的建構/更新，不是收包槽。
因此「客戶端進大廳後在等哪個封包」這個問題**還沒有答案**——本節只否證了
「大廳收包一定走 slot 46」這個假設，沒有取而代之的結論。

### 2.4 結構化 schema 的三個已知缺陷（`tools/schema_audit.py`）

`tools/incoming2.json` 的 `fields[]` 是**扁平陣列**，而真實的讀取順序有三種它表達不了的情況。
這不是風格問題：照扁平 schema 送包會讓客戶端用錯的長度去讀，直接斷線或亂碼。
`tools/schema_audit.py` 直接重讀 C 來找這三類，**不信任**抽取器自己的輸出。

#### 2.4a 條件讀取（config key / 國別 bitmask）— 10 個 id

讀取被包在 `if (sub_6550AD(n))` 或 `if (sub_655101(n))` 裡時，欄位**是否存在取決於 locale**。
但「取決於 locale」不等於「未知」——`CNewConfig` 有**程式內建的 per-nation 預設鍵表**，
所以 TW 的答案可以直接從 binary 算出來（`tools/nation_config.py`，§3.3b）。

| id | handler | 閘門 | 受該閘門保護的讀取 | TW 是否存在 |
|---|---|---|---|---|
| 4 | `sub_5CFA34` | `sub_6550AD(5)` | **2**（`u8,u8`） | **不存在** → 跳過 |
| 4 | `sub_5CFA34` | `sub_6550AD(30)` | **2**（`u16,u16`） | 存在 |
| 16/23/24/25/28/29 | `sub_4DD3B1` | `sub_6550AD(18)` | 1 | **不存在** → 跳過 |
| 59 | `sub_5D59B3` | `sub_6550AD(11)` | 3 | 存在 |
| 199 | `sub_586535` | `sub_655101(4)` | 3 | 不存在（bit 4 是中國，TW 是 bit 8） |
| 205 | `sub_58A45C` | `sub_655101(8)` | 1 | 存在（bit 8 = TW） |

> **我先前寫錯過**：上一版寫「id 4 有 19 個讀取受 key 5/30 影響」。那是「閘門**之後**的讀取總數」，
> 不是「被閘門**保護**的讀取數」。用括號追蹤重算後，key 5 只保護第 7–8 個讀取（2 個），
> key 30 保護迴圈內 2 個。差別很大：前者會讓人以為 TW 的 id 4 少 19 欄，實際是少 2 欄。

**id 4（登入後第一個封包）在 TW 上的實際形狀**：

```
u8, u8, u8, u8, u16, u16                  // 6 個無條件
u8, u16, str16, u8, u32, u32, str16, str16, str16, u8, str16, u32, u8, u16, u8
                                          // ↑ key 5 的 u8,u8 在 TW 不存在
do { u32, u32, str16, str16, str16, u8, str16, u32, u8, u16, u8, u16, u16, u32 }
   while (i < charCount)                  // 每個角色一次；key 30 → u16,u16 存在
```

所以 TW 單一角色的 id 4 是 **27 個欄位**，不是 schema 裡的 29。
`tools/incoming2.json` 的 `fields[]` 仍然記 29，因為它假設兩個閘門都成立
（等於「非 TW 的某個 locale」）。這個落差已由 `schema_audit` 基準線記錄，未自動修正。

第 2 個讀取迴圈（L158）另有一個 `u8` × `u8 count` 的變長段，見 §2.4c。

#### 2.4b 別名讀取 — 3 個 id

抽取器只跟 `a2`。handler 若把封包指標複製到區域變數再續讀，欄位會**靜默遺失**：

| id | handler | 主要變數 | 也透過 |
|---|---|---|---|
| 164 | `sub_549174` | `v3` | `a2` |
| 205 | `sub_58A45C` | `v79` | `a2` |
| 359 | `sub_5D0728` | `a2` | `v42` |

目前三個都只是同一指標的不同名字（不是新的讀取來源），但這是抽取器的**結構性盲點**：
一旦某個 handler 真的只透過別名讀，`fields[]` 就會少欄且不會有任何警告。

#### 2.4c 條件讀取不等於「無條件串接」

一個我已驗證的**反例**，用來避免過度反應：id 203 `sub_595DA6` 的
`case 1`/`case 3` 會把 `a2` 指向區域緩衝 `v15` 再呼叫 UI，**沒有讀取封包**；
`case 2` 才讀 `u32,u32`。所以 `sub_722990(a2)` 在 `case 1/3` 不存在，
但扁平 schema 仍給 `u8,u32,u32`——對 `case 2` 是對的，對 `case 1/3` 多了 8 bytes。
這與 §2.4a 不同：那是 locale 差異，這是 **status 差異**。

> 判準：讀取在**迴圈**內 → 次數由計數欄位決定（`lists[]` 可表達）；
> 讀取在 **`switch` 的 case** 內 → 互斥，扁平 schema 一定錯；
> 讀取在 **`if (sub_6550AD/655101)`** 內 → 依 locale，扁平 schema 對其他 locale 錯。

## 3. 應用層封包內容（特殊 id）

### 3.1 id 73 — `PUserInfoResult`（size `0x25C` = 604 bytes）

讀取函式 = vtable slot `+52` → `sub_4374A5`；物件由 `sub_4DC14E` `malloc(0x25C)` 產生。
讀取單位：`sub_43732D` = 定長整數、`sub_437311` = 字串（`str16`），
兩者都依 `*(this+24)`（degree）決定走 `CPacket` 或 `CISmartStream`。

#### 3.1.1 最重要的結論：`count == 0` 就是完整封包

```c
v3 = a1 + 9;                        // = byte offset 36
sub_43732D(a1, v3, 4);              // u32 count
if ( *v3 != 0 ) { ...一整串... }     // 只有 count != 0 才繼續讀
```

第一個 `u32` 是筆數；**等於 0 時函式立刻返回**，後面的條件欄位、旗標全部不影響長度。
所以伺服器只送 `u32 0`（4 bytes）就是合法且完整的 73 號封包，
`outgoing.ts` 的 `userInfoEmpty()` 正是如此，不需要猜任何版本號。

#### 3.1.2 `count != 0` 的完整欄位順序

依 `sub_4374A5` 的呼叫順序（offset 為 `a1` 位元組位移，方便對照 struct）：

| # | 型別 | offset | 條件 |
|---|---|---|---|
| 1 | `u32 count` | 36 | 必讀；`0` → 結束 |
| 2 | `u32` | 28 | |
| 3 | `u8` | 32 | 僅當 #2 == 1 |
| 4 | `str16` | 68 | |
| 5 | `u8` | 140 | |
| 6 | `str16` | 436 | |
| 7 | `str16` | 412 | |
| 8 | `u8` | 408 | |
| 9 | `str16` | 312 | 僅當 `sub_655101(4)` 旗標成立 |
| 10 | `u32`×6 | 144,148,152,164,168,172 | |
| 11 | `u8` | 345 | |
| 12 | `u32` | 348 | |
| 13 | `str16` | 352 | |
| 14 | `u16` | 376 | |
| 15 | `str16` | 380 | |
| 16 | `u32` | 404 | |
| 17 | `u32` | 184 | |
| 18 | `u8` | 188 | |
| 19 | `u32`×7 | 192,196,200,204,208,212,216 | |
| 20 | ×10 次：`u32`,`u8`,`u32` | 220+4i, 260+i, 272+4i | 僅當 `sub_6550AD(8)` 非 0 |
| 21 | `u32` | 156 | |
| 22 | `u32` | 160 | |
| 23 | `str16` | 460 | |
| 24 | `u16` | 484 | |
| 25 | `str16`×3 | 44, 92, 116 | |
| 26 | `u32`,`u32` | 176, 180 | |
| 27 | `u32`,`u32`,`u8` | 336, 340, 344 | |
| 28 | `u32` | 488 | 若非 0 → 再讀 `u32`×4（492,496,500,504） |
| 29 | `u32` | 40 | |
| 30 | `u32` | 508 | |
| 31 | `u8` | 512 | |
| 32 | `str16` | 516 | |
| 33 | `u32` | 540 | |
| 34 | `str16`×2 | 544, 568 | |
| 35 | `u32`×2 | 596, 600 | 僅當 `sub_6550AD(30)` 非 0 |

（#35 結束在 604，正好等於 `malloc(0x25C)` 的大小，可作為欄位表沒漏讀的驗證。）

**伺服器實作**：`outgoing.ts` 的 `userInfoSingle()` 就照這張表送，但把三個條件欄位
全部關起來（#9 不送、#20 不送、#35 不送），所以單筆記錄是 **153 bytes** 而不是 604。
（#9 的條件 `sub_655101(4)` 在台版不成立 —— 台版 nation bit 是 8，見 §3.1.3。）
讀取端在 payload 用完時就停，所以「短而合法」是安全的；反過來多送欄位才會讓客戶端
讀過頭。等級放在 #27 中間那個 `u32`（`a1+85`），**不是**尾巴——曾經在結尾多加一個
`u32` 當等級，那是多一個欄位。

#### 3.1.3 這些「閘門」到底是什麼（**更正**）

先前這裡寫「`sub_6550AD(n)` = 資料版本 ≥ n」，**這是錯的**。實際讀碼：

| 函式 | 真正的行為 |
|---|---|
| `sub_6550AD(n)` | `sub_654FE8(CNewConfig, n)` → 在 `map<int,int>` 裡找 key `n`，**回傳該 key 的值**（找不到回 0） |
| `sub_655101(m)` | `sub_655057(m)` → `m & *(DWORD*)CNewConfig`，**bitmask 測試** |
| `sub_655057(m)` | 同上；`sub_655106` 是它的否定 |

所以 `sub_6550AD(n)` 不是「版本 ≥ n」，而是「**設定表的第 n 項等於多少**」——
呼叫點幾乎都寫成 `if (sub_6550AD(n) != 0)`，等价於「第 n 項有值／被啟用」。
把它當成單調遞增的版本號去推論 field 存不存在，是**沒有依據**的。

#### 設定表從哪來

`CNewConfig`（`dword_921760`，ctor `sub_655B05`）由 `sub_655CCB` 載入 `xml/init`：

* `sub_655B40` 解析 `<init>`：先讀 `<nation><name>`，再逐筆讀 `<info name=... attr0=...>`。
* `<nation><name>` 由 `sub_654DBB` 映射成 **bitmask**（實測值，非推測）：

| nation | bit | nation | bit |
|---|---:|---|---:|
| `korea` | 1 | `english` | 16 |
| `japan` | 2 | `thiland`（原字串拼錯） | 32 |
| `china` | 4 | `vietnam` | 64 |
| `taiwan` | 8 | 其他 | 16 |

這解釋了為什麼 `sub_655101(4)` 在台版客戶端**不成立**（台版是 bit 8）——
這正是 id 73 的 #9 在台版被跳過、單筆記錄只有 153 bytes 的原因。
**閘門數值是資料驅動的**，不同語系的 `init.xml` 會給出不同答案，
所以伺服器不該把任何一個閘門值寫死，而應該照客戶端實際回報的行為走。

`sig 73` 的 `count == 0` 路徑完全不受這些閘門影響，這也是它仍然是最安全的
實作起點的理由。

### 3.2 id 186 — `PTimebombServer`（size `0x24`）

讀取 = vtable slot `+52` → `sub_43852F`，**只有兩個欄位**：

```c
sub_43732D(this, this+28, 4);                 // u32 kind
if ((u32)(kind - 2) <= 1)                     // kind == 2 或 3
  sub_43732D(this, this+32, 4);               // u32 參數
```

即 `u32 kind`（kind ∈ {2,3} 時再讀 `u32`）。handler `sub_542762` 只是轉呼叫
`CStage` 的 vtable slot 3。

`PTimebombServer::possible_ctor_or_dtor`（`malloc(0x24)`）+ `sub_43852F` 讀取。

### 3.2a `SIGNAL_ONLY`：讀取器「什麼都不讀」的 id

`incoming2.json` 裡欄位清單為空的 id 有**三**種可能，不能混為一談：

1. handler 真的不讀 payload（純狀態切換／本機對話框）→ 空 payload 就是**完整**封包
2. 讀取藏在**被呼叫的函式**裡（`sub_4DB48D → sub_6631B1 → sub_649EB8`）
3. 擷取失敗（`inline`、`vtbl+N`、或反編譯根本沒有本體）→ 空的意思是「不知道」

只有第 1 種可以放進 `outgoing.ts` 的 `SIGNAL_ONLY`。**第 1 種必須連 handler
呼叫到的函式一起看過**——只看本體是不夠的，這一點踩過一次大坑（見下）。

目前確認的只有 **7** 個：

| id | handler | 為什麼安全 |
|---|---|---|
| 15 | `sub_5D81AD` | 只彈 "GuildUserOnly" 對話框 |
| 153 | `sub_548D82` | 反向送出 id 114，不讀 |
| 320 | `sub_4DC9E8` | 反向送出 id 359，不讀 |
| 363 | `sub_4DBFD2` | 只重設計時器 |
| 365 | `sub_4DC058` | 只寫 `+1516 = 2` |
| 366 | `sub_584719` | 只呼叫 vtable slot 296 |
| 367 | `sub_4DC06A` | 只寫 `+1516` |

#### 原本 12 個，其中 6 個是錯的

這份名單曾經有 12 個，靠「handler 本體沒有讀取呼叫」認定。但 `sub_7228C0` 系列
可以被**轉手**：本體把 stream 當參數傳給別的函式，真正的讀取在那一層。實測結果：

| id | 本體 | 真正讀取的地方 | 實際形狀 |
|---|---|---|---|
| 10 | `sub_65D2A1` | `sub_65CE39` | `u8` + `CISmartStream` |
| 78 | `sub_4DB48D` | `sub_6631B1 → sub_649EB8` | `u32 n` + n×`{u32, str16}` |
| 81 | `sub_4DB987` | `sub_617874` | `u32 n` + n×user row |
| 261 | `sub_5DEC5A` | `sub_4DBF05 → sub_577CA3` | `u8`（連線結果） |
| 262 | `sub_593DF2` | `sub_617874` | `u32 n` + n×user row |
| 283 | `sub_5DEC76` | `sub_5DD7C6` | `u8,u8,u16 n` + n×user row |
| 286 | `sub_5DE1D7` | `sub_5DD92F` | `u16 n` + n×user row |

還有一個特例：**266** 的 `u32` 計數是由**呼叫者** `CChatStage::sub_4D27EA`
讀的，再傳進 `sub_46F88D(dlg, n, stream)`；所以 `sub_46F88D` 本體只看得到
`str16`，看起來像「只讀一個欄位」。

> 教訓：**「本體沒有讀取呼叫」不是證據**。`tools/reach_reads.py` 會沿著
> 「有把 stream 傳下去」的呼叫邊界往下走（只跟這種邊，才不會走進無關程式碼
> 而捏造讀取），`tools/verify_schema.py` 再拿結果對照 schema。兩個工具都
> 進了 `bun test`。

`sig 20` 與 `64` 看起來是空的，其實不是——它們的讀取函式是 `sub_4D91B3` 與 `inline`
（擷取失敗）。曾經把她們的**送出**形狀（`sub_4CF61D` 的兩個 str16、`sub_4C4798` 的
u16）貼進接收表，`test/schema.test.ts` 的「inline handler 不讀欄位」立刻抓到。

`20` 曾經是「位址查不到本體」的例子：dispatch 指名 `sub_4D91B3`，但 dump 裡沒有
這個函式。原因不是擷取失敗，而是**它是 thunk**——`4D91B3: E9 5D 7F FF FF` 就是
`jmp 0x4D1115`，Hex-Rays 不會為單一指令的跳板產生函式，所以位址「落在」隔壁的
`sub_4D9185` 裡面。用 PE 讀出 thunk 的位元組、解開相對位移就能還原真正的本體。

這個還原**兩次獨立驗證**：`CChatStage` 的派發表本身就把 id 20 指到 `sub_4D1115`。
所以 `tools/reach_reads.resolve()` 現在會自動跟隨 `E9`/`EB` 跳板，
`incoming2.py` 也改用它——id 20 的欄位因此自動變成 `str16, str16, u8`。

另外 27 個（`13, 14, 18, 19, 21, 31, 76, 103, 105, 108, 136, 147, 149, 155, 162,
188, 257, 260, 263, 299, 313, 317, 322, 323, 324, 362, 381`）在 dump 裡欄位清單
也是空的，但 handler 記成 `inline` 或 `vtbl+N`——**沒有取回本體**，所以
「不讀欄位」是**未知**而不是確認。這一類刻意不送。

> 判斷準則：**看 handler 本體「以及它呼叫到的函式」有沒有呼叫 `sub_7228C0` 系列**。
> 有 → 不是 signal-only；本體不存在（`inline`/`vtbl+N`/位址無定義）→ 不知道，不要送；
> 兩者都不是才成立。`signal()` 會對不在名單上的 id 直接丟錯，讓「沒確認」的
> id 不可能不小心被送出去。

### 3.2b 通則：**前綴無條件、尾巴看 status**

上面 186 號（`u32 kind`，只有 kind ∈ {2,3} 才多讀一個 `u32`）不是特例。同一個
形狀至少出現三次，而且全都是「先讀一個判別值，再決定要不要讀後面」：

| id | 無條件前綴 | 條件尾巴 | 條件 |
|---|---|---|---|
| 4（伺服器→客戶端） | `u8 status` | 依 status 不同 | 0→`str16,u8`；5→`u8 n`+n×`u8`；6→`u8,u16,u16`；9→`u8,u16,u16` |
| 186 | `u32 kind` | `u32` | kind ∈ {2,3} |
| 45 | `u8 status` | `str16 ×3` | status == 2 |
| 7 | `u8 status` | `str16` | status == 14（成功） |

**實作規則**：送這種封包時，尾巴要跟著判別值走——不是「多送比較安全」。
多送的位元組不會被讀，但**少送**會讓客戶端讀過 payload 邊界。
`opcodes.ts` 的 `INCOMING[id].require = N` 記錄「前 N 個欄位一定在」，
`outgoing.ts` 的 `registrationMessage()` 就是照這個規則寫的。

> 這條通則是被三次獨立的 bug 逼出來的（id 7、id 4、id 45），
> 每次的形狀都一樣：**欄位清單對、但只在某個 status 分支才成立**。
> 所以看到 `u8`／`u32` 當第一個欄位時，一定要去讀那個 `if`。

### 3.2c 通則二：**重複次數由前面的計數欄位決定**

同樣的錯誤還有第二種形狀：欄位清單只列了**一份**，但客戶端其實是用前面的
`n` 迴圈跑 `n` 次。只列一份的 schema 在 `n == 1` 時完全正確，`n > 1` 時整包
除了第一筆以外全部變成 `trailing` 垃圾。

已確認的例子（`opcodes.ts` 的 `INCOMING[id].lists`）：

| id | 計數欄位 | 每筆 | handler |
|---|---|---|---|
| 40 | `u8 n` | `u8, u32` | `sub_5CB203` |
| 125 | `u8 n` | `u8, u8` | `sub_4DB54F` |
| 181 | `u8 n` | `u8, u8, u8` | `sub_5310DF` |
| 237 | `u16 n` | `u16 ×4` | `sub_4DC567` |
| 289/290/291 | `str16, u32 n` | `u32` | `sub_589C86` / `sub_589F59` / `sub_5DEC81` |
| 332 | `u16 n` | 8 bytes | `sub_5E9763` |
| 135 | **固定 8**（無計數） | `u8, u8` | `sub_4D921F` |

`lists: [{ after, of }]` 的意思是「`fields[after]` 是計數，後面接
`count` 份 `of`」。`after: -1` 代表固定次數（沒有計數欄位）。

> 注意 289/290/291 原本連開頭的 `str16` 都沒有——三個 handler 都是
> `sub_7236A0` 先讀一個字串。**只看「有幾個 u32」是抓不到這種錯的。**

`lists` 的完整欄位：

| 鍵 | 意思 |
|---|---|
| `after` | 計數欄位在 `fields` 的索引；`-1` 代表**沒有計數欄位** |
| `of` | 每一筆重複的欄位 |
| `slots` | 固定次數（數字），或 `'count'` 代表「有幾個讀幾個」 |
| `optional` + `then` | 每筆開頭是 presence byte，只有非 0 才接 `then` |
| `inner` | 這一層重複位在外層重複裡面 |

已判讀的幾種變體：

* **讀到 payload 結束**（`after: -1`）：id 48 `sub_4BF108` 是
  `do { u32; u8; } while (a2[7] < a2[6])`——迴圈條件是「讀取器還沒到底」，
  不是計數欄位。每筆還夾一個固定 16 個 `u8`。
* **固定次數**：id 135 固定 8 筆、id 48 每筆固定 16 個 `u8`。
* **一個計數、多個迴圈**：id 319 `sub_4E11B6` 用一個 `u16 n` 配三個各自跑
  `n` 次的迴圈，所以是 `3n` 個 `u32`，不是 3 個。
* **每筆都有 presence byte**：id 359 `sub_5D0728` 是固定 2 個 slot，每個 slot
  先讀 `u8`，非 0 才接 `str16,u32,u8`。這是最容易寫錯的一種——它既不是
  「固定 2 筆」也不是「計數 n 筆」，而是「2 個可有可無的區塊」。

**迴圈可能在別的函式裡**：id 16（以及共用 `sub_4DD3B1` 的 23–29）本體看得到的
最後一個 `u8` 並不是結尾，而是 `sub_617874` 裡面那個迴圈的計數：

```c
v3 = sub_722990(a2);              // 筆數 m
for ( i = v3; i != 0; --i ) {     // sub_617874
  v5 = sub_7228C0(a2);            // u8  index
  *(v7 + v6)      = sub_722990(a2);  // u32
  sub_7236A0(a2, v10);               // str16
}
```

`tools/cond_audit.py` 只看 handler 本體，所以這種「尾巴被呼叫者吃掉」的情形
會以「多出一個巢狀讀取」的形式出現。判讀時要沿著呼叫鏈往下看，不能只看本體。

### 3.2d 判讀完成的清單（51/51）

`tools/cond_audit.py` 掃出的 **51** 個「在分支／迴圈裡讀欄位」的 handler **全部已經
逐一看過**，基準線在 `tools/cond_baseline.json`（每筆都有 `status: verified` 與
一行結論）。幾種最常見的形狀：

| 形狀 | 例子 | 判讀重點 |
|---|---|---|
| `u8 status` + switch | 353/356/203/212 | 後面的欄位屬於**某個 case**，不是全都要讀 |
| 前綴 + 條件尾巴 | 74/118/122/17/279/268 | 條件通常是「第一個位元組非 0」或「字串以 `//` 開頭」 |
| 版本旗標 | 199 | `sub_655101(4)` 決定走哪一種形狀，兩邊欄位不同 |
| 巢狀計數 | 16/23–29 | `n1 × {u32,u32,u32,str16}` 之後才是 `n2 × {u8,u32,str16}` |
| 固定次數 | 135/255 | 迴圈界線是常數（8 或 4），沒有計數欄位 |

> 23–29 原本只記了內層的 `{u8,u32,str16}`，外層那個 `n1 × {u32,×3,str16}` 整組
> 沒被記下來——**看到 `inner: true` 就要記得外面還有一層**。

> id 292/293 是修掉自動擷取的實例：`incoming2.json` 給的列一個 `str16` 都沒有，
> 但 `sub_5AC6F9` / `sub_5AC8D6` 每一筆都呼叫三次 `sub_7236A0`。實際欄位是
> `u32, str16, str16, u8, u16, u32, str16, u32, u32, u16`。**迴圈體的讀取順序
> 只能人工看，不能用正規表達式猜。**

計數迴圈共掃出 **32** 個，其中 **31** 個已經在 schema 裡記成 `lists[]`；剩下
只有 **id 4**（`sub_5CFA34`）一個刻意**不**記成清單：它是登入狀態機，每個 status
各自一組欄位，沒有單一的「迴圈體」。它唯一的迴圈在 status 15，是
`u8 n` 然後 `do { sub_7228C0(a2) } while (...)`——`n` 就是那個被讀掉的 `u8`，
所以「計數欄位本身就是欄位清單的一員」，`{after: 0, of: [u8]}` 這種寫法會讓
解碼器重複讀那個 `u8` 當資料。這是目前唯一允許的例外，`tools/cond_audit.py`
會持續列出它（輸出寫的是 `id`，不是筆數）。

### 3.2e 逐 id 總表與「兩個方向各自獨立」

上面各節講的是**形狀類型**；每一個 id 的完整欄位請看
**[`docs/05-protocol-atlas.md`](05-protocol-atlas.md)**。那張表是
`tools/protocol_atlas.py` 產生的（**不要手改**），339 個 id 每個一列，
同時列出伺服器→客戶端與客戶端→伺服器兩個方向的形狀，並附一個
**可信度狀態**：

| 狀態 | 意義 | 目前 |
|---|---|---|
| `ok` | 表上的欄位序列與 handler 本體的讀取**完全一致** | 136 |
| `list` | 把計數迴圈收成 `n*{...}` 之後一致 | 30 |
| `cond` | 前 `require` 個欄位一致，其餘在分支裡 | 22 |
| `reviewed` | 本體看不到，**人工**從被呼叫的函式讀出來（理由記在 `tools/atlas_review.json`） | 12 |
| `signal` | 連被呼叫的函式都不讀 → 空 payload 安全 | 7 |
| `n/a` | 沒有本體（`inline`／`vtbl+N`），或本體不讀 payload | 31 |
| `BAD-ADDR` | 派發位址既不是函式開頭、也不是跳板 thunk | 0 |
| — | 只出現在另一個方向，這個方向不存在 | 90 |

#### 兩個方向不能互相推導

90 個 id 兩個方向都有，但**只有 `145` 與 `310` 的欄位清單恰好相同**。其餘 88 個
兩邊形狀不同，而且這不是擷取誤差——兩邊來自**不同的函式**。最極端的例子是
**id 65**：

* 接收：`sub_4DB594` 只讀一個 `CISmartStream`（`sub_722A70` + `sub_6182B2`）
* 送出：`sub_598BB3` 寫 11 個欄位，而且還要先過 `sub_676ED8(…, 3)` 與字串
  `"IsModifyInfo"`

所以**任何「把送出形狀補進接收表」或反過來的做法都是錯的**。歷史上這個錯發生過
四次（見 §3.2a 的 20/64）。`tools/verify_schema.py` 現在會把兩個方向分開比對。

> 判讀方向的小抄：`incoming2.json` 描述的是**客戶端會去讀**的欄位（伺服器要送），
> `outgoing3.json` 描述的是**客戶端自己寫**的欄位（伺服器要收）。同一個 id 兩邊
> 都存在是正常的。

#### 為什麼會有 `reviewed` 這一欄

自動擷取只看得到 handler **本體**。當本體只是轉手（`sub_4DB987` → `sub_617874`）
或根本沒有本體時，工具只能說「不知道」。這種列由人工讀出來後寫進
`tools/atlas_review.json`（含讀的是哪個函式），總表才會標成 `reviewed`。這樣
「已人工確認」與「工具算出來」在文件上分得開，不會把猜測講成事實。

#### 派發位址的三種「查不到」要分清楚

派發表給的位址有時候不是函式開頭，原因有三種，處理方式完全不同：

| 情況 | 例子 | 判讀 |
|---|---|---|
| **跳板 thunk** | id 20 → `sub_4D91B3` = `jmp 0x4D1115` | 解開位移就得到本體，照常分析 |
| 位址落在別的函式**中間**，該處不是跳板 | — | 派發表解讀錯了，要回頭看 dispatcher |
| 根本沒有本體（`inline`／`vtbl+N`） | 13/76/103/136 等 27 個 | 未知，不送 |

`tools/protocol_atlas.py` 的 `BAD-ADDR` 狀態只有在前兩者都排除後才會出現；
目前 **0 個**。

### 3.2f 型別化封包：73 與 186 為什麼不在 id 表裡

`incoming2.json` 的 240 筆來自 `CStage::sub_4E1393` 這條手工 if/switch 派發鏈，
但客戶端其實有**兩個**派發器：

| 派發器 | 用於 | 覆蓋 |
|---|---|---|
| `CStage::sub_4E1393` | 其餘全部 | 240 個 id |
| `CPacketDispatcher`（`dword_8D8EC4`） | 型別化 `CPacket<T>` | **只有 2 個：73、186** |

型別化封包用 `sub_4E0C46(8D8EC4, this, <id>, <handler>)` 註冊。全文只找到兩處：

| 行 | id | handler | 讀取本體 |
|---|---|---|---|
| `0x4E0CBB` | 73 | `sub_4DB0BC` | `PUserInfoResult::sub_4374A5`（vtable +52） |
| `0x542A80` | 186 | `sub_542762` | `sub_43852F` |

**所以「240 個 id」不是全部。** 73 是整個登入流程最重要的一個（角色資訊），
只因為它走另一個派發器，就不會出現在任何「id → handler」表裡。任何從
`incoming2.json` 自動產生的東西都不會包含它——`docs/05` 因此把它們獨立列一節。

> 教訓：不要用「表裡沒有」推論「封包不存在」。反過來要問：**這張表是從哪一個
> 派發器抽出來的？** 換一個派發器就是另一張表。

### 3.2g 客戶端收到之後會送什麼（反應圖）

判斷一個封包「用途」最直接的證據，是**客戶端收到它之後做了什麼**。若是送出另一個
封包，那就是一組 request/response；若只更新 UI、什麼都不送，伺服器就不必回覆。

`tools/replies.py` 沿呼叫圖往外找送包點，但**只跟「有把同一個 stage 傳下去」的
callee**，避免把碰巧在同一個函式裡建的封包算進來。結果（完整表在 `docs/05`）：

| 收到 | 客戶端送出 | 判讀 |
|---|---|---|
| 9 | 1, 8 | 要求檔案 → 分塊傳送（`sub_65879D`，`u8 1` + `u32` 長度 + bytes） |
| 7 | 6 | 錯誤訊息 → 回報一次角色列表（`sub_66189D`，`u8,u32,u32,u16,n×{str16,u16}`） |
| 16/23–29 | 258, 280, 282 | 好友資訊 → 三個後續請求（共用 handler，**無法歸給單一 id**） |
| 78 | 9, 82, 365 | 進場景 → 要檔案、送空封包、版本檢查 |
| 153 / 320 | 114 / 359 | 兩個幾乎純轉送的例子 |

有 37 個 handler 會送東西回去，111 個不會。**「不會」不代表沒有反應**，只代表反應
不經過網路（換 stage、開對話框）。

> 誠實標註一個限制：當**一個函式服務多個 id**時，裡面建的封包不能歸給其中任何
> 一個。表裡用 `+` 串起來的列（例如 `1+2+3+8`）就是這種，`tools/replies.py` 會
> 標成 `shared`。id 12 更極端——它的送包點在一個聊天指令派發器的某個分支裡，
> 所以它的「用途證據」會是 `/go %s`，**真的程式碼，錯的封包**。

### 3.3 設定表 `sub_6550AD(n)` / bitmask `sub_655101(m)`

完整說明在 §3.1.3，這裡只留結論：**它們不是版本號**。

* `sub_6550AD(n)` → 查 `CNewConfig` 的 `map<int,int>`，回傳第 `n` 項的值（0 = 未啟用）。
* `sub_655101(m)` → `m & nation_bit`，是語系 bitmask（台版 = 8）。

呼叫點幾乎都是 `if (sub_6550AD(n) != 0)`，意思是「這一項有沒有開」，不是
「版本夠不夠新」。伺服器**不該把任何閘門值寫死**：這些值是 `xml/init`
資料驅動的，換語系就變。實作起點仍然是 73 號的 `count = 0` 路徑，它完全
不經過閘門。

### 3.3b `CNewConfig` 的 per-nation 預設鍵表（`sub_6553C1`）

載入路徑（`sub_655CCB` 讀 `xml/init`）：

```
<nation><name>              -> sub_654DBB 把名字映射成國別 bit，存進 *this
sub_6553C1(this)            -> switch (國別 bit) { case 1 / 2 / 4 / 8 } 插入預設鍵
<info name= attr0=>         -> 之後逐鍵覆寫
```

`sub_65539A(this, key)` 插入 `key -> 1` 到 **`sub_654FE8`（= `sub_6550AD`）查的同一張 map**
（兩者都用 `this + 7`）。插入值是字面 `1`，所以這張表是「鍵是否存在」的**布林集合**，
不是可調參數：對某個 locale，一個鍵要嘛永遠在、要嘛永遠不在。

| 國別 | bit | 預設鍵數 |
|---|---|---|
| korea | 1 | 43 |
| japan | 2 | 11 |
| china | 4 | 24 |
| **taiwan** | **8** | **44** |

TW 的 44 個鍵：`0 1 2 6 8 9 10 11 12 13 15 16 17 20 21 23 24 26 27 28 29 30 35 36 37
38 39 41 42 46 47 48 49 51 52 55 56 59 60 61 62 64 65 66`。

**決定封包 schema 的幾個鍵**：

| 鍵 | TW | 影響 |
|---|---|---|
| 5 | **不在** | id 4 少了 2 個 `u8` |
| 18 | **不在** | ids 16/23/24/25/28/29 少了 1 個讀取 |
| 30 | 在 | id 4 的 per-character 段有 `u16,u16` |
| 11 | 在 | id 59 的 3 個讀取成立 |
| 41 | 在 | id 296 的長分支成立 |
| 8 | 在 | id 199 走完整路徑（`v65=8` 是硬寫的，前提即 key 8） |

> **這是下限，不是上限**：`xml/init` 仍可追加鍵。但對 TW 而言，
> 所有會改變封包 schema 的閘門都已被這個下限決定，所以不需要實機擷取就能定案。
> 換 locale 時必須重跑 `tools/nation_config.py`，不能沿用 TW 的結論。

### 3.3a 國別 id 對照表（`sub_4DA9B9`）

```c
int sub_4DA9B9() {
  if (sub_655057(1))  return 197;   // korea
  if (sub_655057(16)) return 1;     // english
  if (sub_655057(4))  return 48;    // china
  if (sub_655057(8))  return 34;    // taiwan
  if (sub_655057(64)) return 31;    // vietnam
  return sub_655057(2) ? 4 : 0;     // japan，其餘 0
}
```

`sub_655057(n)` 就是 `n & *(DWORD*)dword_921760`，與 `sub_655101(n)` 同一個測試
（§3.3）。**順序有意義**：位元同時成立時取先命中者（`1|8` → 197 韓國，不是台灣）。

這個值會出現在 **id 359**（客戶端回送的 `u32`），因此伺服器不能亂填 0：
它是一個被查表的識別碼。`server/src/protocol/nation.ts` 照原順序實作，
`TW_NATION_ID = 34`。實作前這條只寫了「sender 寫一個 u32」，語意是空的。

> 注意：bit 本身來自 `xml/init`，不是協定常數；固定的是「bit → id」的對應。
> 所以 `sub_655057(n)` 的 n **不能**在伺服器裡硬編成「台灣就是 8」——
> 這裡的 8 是本 locale 的觀察值（與 §3.3 一致），不是規格。

### 3.4 12-byte「混淆格」`sub_438C73`（客戶端 UI 狀態，**不上線路**）

`sub_438C73(this, value)` 把一個 `u32` 寫進 12 bytes 的格；`sub_438BAA` 是它的
雙胞胎（多了自我修復）。讀回是 `sub_438E1C` / `sub_438F32`。

| 位移 | 內容 |
|---|---|
| 0..3 | `value`（就地加密，存的是密文） |
| 4 | seed（每次寫入重新 `rand()`） |
| 5..7 | 未使用（ctor 留下殘值） |
| 8..9 | `u16` 累積摘要，初值 `0x9A65`（= −26011） |
| 10..11 | 未使用 |

每個 byte：`c = p ^ v`，`v = v + c + 42`（`v == 0` 時先令 `v = 42`），
摘要 `d = (d << 3) | (v + (d >> 13))`（16-bit）。參考實作：
`ref/obfusc_cell.py`（含 2000 組隨機往返測試）。

**這是客戶端自己的存檔／UI 狀態**（`CBombOwner` 用它存 8 個計數器），
伺服器不需要產生或驗證它。它與 195–212 / 223–249 的關係是：那些 id 會把
`u32` 傳給 `sub_4C408E`，而該函式再把值寫進 `player+54` 的格。

> 反組譯裡的 `memcpy(v4, v3, 0xCu)` + `j__free(v3)` 每 111 次寫入才發生一次，
> 是 Hex-Rays 把引用計數（`operator new` + memcpy + free）還原成「換緩衝區」的
> 假象，不是真的換頁；逐次覆寫的語意才正確。

---

## 4. Opcode 完整清單

### 4-A. 伺服器 → 客戶端（incoming，共 240 個 id）

由各 stage 的 `+184` 派發（見 §2.2）。`讀取欄位` 是 handler 內
`CReceivedPacketBase` 讀取呼叫的順序（= 線路順序）；`stage` 是處理它的類別。
標記：

* `✱` — 只由「減法鏈」的範圍推定，非精確命中。
* `◦` — 本次解析沒能定位（走的是非 id 條件的分支），沿用上一版的條目。
* `vtbl+N` — base stage 用**自己的 vtable**（`*this + N`）轉呼叫，
  真正的 handler 由實際 stage 物件決定，因此欄位未知。
* `inline` — 該分支**完全不讀 payload**。客戶端讀完 `u16` opcode 就停，
  所以 payload 是**確定為空**，不是「未知」——這是可以安全送出的 id。

> 本表由 `tools/gen_docs_4a.py` 從 `tools/incoming2.json` 產生，**請勿手改**；
> 改讀取規則請改 `tools/incoming2.py` 的 `READ`，再跑兩個腳本。

| id | stage | 處理函式 | 讀取欄位 |
|---|---|---|---|
| 1 ◦ | `CStage` | `sub_65D0EF` | `u16 u16` |
| 2 ◦ | `CStage` | `sub_65D0EF` | `u16 u16` |
| 3 ◦ | `CStage` | `sub_65D0EF` | `u16 u16` |
| 4 ✱ | `CLoginStageChina` | `sub_5CFA34` | `u8 str16 u8` |
| 5 | `CLoginStageChina` | `sub_5CE20D` | `u8 u8` |
| 6 | `CLoginStageChina` | `sub_5CE457` | `u8` |
| 7 | `CSelectServerStage` | `sub_5D7652` | `u8 str16 u8 u32 u32 u16` |
| 8 ◦ | `CStage` | `sub_65D0EF` | `u16 u16` |
| 9 | `CStage` | `sub_4DAA8D` | `u32` |
| 10 | `CStage` | `sub_65D2A1` | `u8 stream` |
| 11 | `CLoginStageChina` | `sub_5CF0D6` | `stream` |
| 12 | `CLoginStageChina` | `sub_5CDCEE` | `u16 u16` |
| 13 ✱ | `CStage` | `vtbl+192` | `（空）` |
| 14 ✱ | `CStage` | `vtbl+200` | `（空）` |
| 15 | `CSelectServerStage` | `sub_5D81AD` | `（空）` |
| 16 | `CStage` | `sub_4DD3B1` | `u8 u8 u32 u32 u32 u32 u32 str16 u8` |
| 17 | `CChatStage` | `sub_4D146C` | `str16 str16 u32 u8` |
| 18 ✱ | `CStage` | `vtbl+196` | `（空）` |
| 19 ✱ | `CStage` | `vtbl+220` | `（空）` |
| 20 | `CSessionStage` | `sub_4D91B3` | `str16 str16 u8` |
| 21 ✱ | `CStage` | `vtbl+212` | `（空）` |
| 22 | `CChatStage` | `sub_4C81EB` | `str16` |
| 23 | `CStage` | `sub_4CFFF6` | `u8 str16` |
| 24 | `CStage` | `sub_4CB8F4` | `str16 u8` |
| 25 | `CStage` | `sub_4C819D` | `str16` |
| 26 | `CChatStage` | `sub_4CD76B` | `u8 str16` |
| 27 | `CChatStage` | `sub_4C819D` | `str16` |
| 28 ◦ | `CStage` | `sub_4DD3B1` | `u8 u8 u32 u32 u32 u32 u32 str16 u8` |
| 29 ◦ | `CStage` | `sub_4DD3B1` | `u8 u8 u32 u32 u32 u32 u32 str16 u8` |
| 30 | `CChatStage` | `sub_4CBCAD` | `u16 str16` |
| 31 ✱ | `CStage` | `vtbl+224` | `（空）` |
| 39 | `CLoginStageChina` | `sub_5CF04C` | `stream` |
| 40 | （未命名） | `sub_5CB203` | `u8 u8 u32` |
| 41 | （未命名） | `sub_5CCB9B` | `u8 u16 u8` |
| 42 | （未命名） | `sub_5CCE90` | `u8` |
| 43 | `CLoginStageChina` | `sub_5CE66D` | `u8 u8` |
| 44 | `CLoginStageChina` | `sub_5CE8B9` | `u8` |
| 45 | `CLoginStageChina` | `sub_5CEC84` | `u8 str16 str16 str16` |
| 47 | `CChatStage` | `sub_4CC803` | `str16` |
| 48 | `CSelectServerStage` | `sub_4BF108` | `u32 u8` |
| 50 | `CSelectServerStage` | `sub_4DBDE4` | `u32 u32` |
| 55 | `CChatStage` | `sub_4C89B0` | `u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32 u32` |
| 56 | `CChatStage` | `sub_4CD513` | `u32 u32 str16 str16` |
| 57 | `CLoginStage` | `sub_5D2565` | `u8 str16` |
| 59 | `CLoginStage` | `sub_5D59B3` | `u8 str16 str16` |
| 61 ◦ | （未命名） | `sub_4DB638` | `stream` |
| 64 | `CStage` | `sub_4DB638` | `stream` |
| 65 | `CStage` | `sub_4DB594` | `stream` |
| 66 | `CStage` | `sub_4DB677` | `stream` |
| 67 ◦ | `CStage` | `sub_4C50F2` | `u16 u8` |
| 68 ◦ | `CStage` | `sub_4C50F2` | `u16 u8` |
| 69 | `CStage` | `sub_4C50F2` | `u16 u8` |
| 70 ◦ | `CStage` | `sub_4C50F2` | `u16 u8` |
| 71 ◦ | `CStage` | `sub_4C50F2` | `u16 u8` |
| 72 | `CStage` | `sub_4C5051` | `u16 u8` |
| 74 | `CChatStage` | `sub_4CE82E` | `u8 str16 u8 u32 str16 u16 str16 u8` |
| 76 ✱ | `CChatStage` | `vtbl+344` | `（空）` |
| 78 | `CStage` | `sub_4DB48D` | `u32` |
| 79 | `CStage` | `sub_4DB449` | `u32` |
| 80 | `CChatStage` | `sub_4CAE54` | `u8 u8 str16` |
| 81 | `CStage` | `sub_4DB987` | `u32` |
| 91 | `CStage` | `sub_4DB9A9` | `u8 u32` |
| 100 | `CUserMarketStage` | `sub_5DEEF0` | `u16` |
| 103 ✱ | `CSessionStage` | `vtbl+364` | `（空）` |
| 104 | `CShopStageNew` | `sub_5845A7` | `u8 u32` |
| 105 ✱ | `CChattingStage` | `vtbl+388` | `（空）` |
| 106 | `CAIBattleComponent` | `sub_5618D3` | `u16 u8 u16 u16` |
| 107 | `CChattingStage` | `sub_4D37FF` | `u8` |
| 108 ✱ | `CChattingStage` | `vtbl+376` | `（空）` |
| 109 | `CChattingStage` | `sub_4D3975` | `u8` |
| 110 ◦ | `CChattingStage` | `sub_4D6180` | `u32 str16` |
| 111 | `CChattingStage` | `sub_4D37C3` | `u16` |
| 112 | `CChattingStage` | `sub_4D6180` | `u32 str16` |
| 113 | `CChattingStage` | `sub_4D7F50` | `u8 str16 str16 str16` |
| 116 | `CChattingStage` | `sub_4D4757` | `str16` |
| 117 | `CChattingStage` | `sub_4D39F9` | `u8 u8 u8 u8 u16` |
| 118 | `CChattingStage` | `sub_4D639E` | `u8 u16 u16` |
| 119 | `CChattingStage` | `sub_4D496D` | `u8` |
| 122 | `CChatStage` | `sub_4CD97D` | `u8 str16 u16 u16 u8` |
| 123 | `CChattingStage` | `sub_4D533A` | `u8` |
| 124 | `CStage` | `sub_4DCE4B` | `u8 u32 str16` |
| 125 | `CStage` | `sub_4DB54F` | `u8 u8 u8` |
| 135 | `CSessionStage` | `sub_4D921F` | `u8 u8` |
| 136 | `CSessionStage` | `inline` | `（空）` |
| 139 | `CTutorialComponent` | `sub_5746EC` | `u8 u16 u8 u32` |
| 140 | `CTutorialComponent` | `sub_5745FF` | `u16 u8 u32 u32 u32 u8 u8 u8 u8 u8 u8 u8 u16` |
| 142 | `CTutorialComponent` | `sub_573E6C` | `u8 u16 u8 u8 u8 u8` |
| 143 | `CTutorialComponent` | `sub_573E09` | `u8 u8 u8 u8 u8 u8` |
| 144 | `CTutorialComponent` | `sub_573DC5` | `u8 u8 u8 u8 u8` |
| 145 | `CTutorialComponent` | `sub_573EDE` | `u8 u8 u8` |
| 147 | `CPracticeComponent` | `inline` | `（空）` |
| 149 | `CPracticeComponent` | `inline` | `（空）` |
| 153 | `CStageClearComponent` | `sub_548D82` | `（空）` |
| 155 | `CSurvivalComponent` | `inline` | `（空）` |
| 162 | `CPracticeComponent` | `inline` | `（空）` |
| 163 | `CStageClearComponent` | `sub_549345` | `u8 u8 u32` |
| 164 | `CStageClearComponent` | `sub_549174` | `u8 u8 u16 u16 u32` |
| 174 | `CTutorialComponent` | `sub_5741C3` | `u8 u8 u8 u8 u8 u8` |
| 181 | `CBulaComponent` | `sub_5310DF` | `u8 u8 u8 u8` |
| 182 | `CBulaComponent` | `sub_531842` | `u8 u8 u8 u8 u8 u8 u8 u8 u8 u8` |
| 187 | `CChattingStage` | `sub_4D4679` | `u8` |
| 188 ✱ | `CChattingStage` | `vtbl+304` | `（空）` |
| 190 | `CSessionStage` | `sub_4D9264` | `u8` |
| 194 | `CChatStage` | `sub_4CED17` | `u16 u8` |
| 195 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 196 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 197 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 198 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 199 | `CShopStageNew` | `sub_586535` | `u32 u8 str16 u8` |
| 200 | （未命名） | `sub_59998F` | `u16 u16 u8` |
| 201 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 202 | `CShopStageNew` | `sub_60F3F8` | `u8 u32 u32` |
| 203 | （未命名） | `sub_595DA6` | `u8 u32 u32` |
| 204 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 205 | `CShopStageNew` | `sub_58A45C` | `u8 u32 bytes u32 u32 u32 u32 u16` |
| 206 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 207 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 208 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 209 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 210 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 211 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 212 | （未命名） | `sub_59967C` | `u8 str16 u32 u32 u32` |
| 213 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 214 | `CShopStageNew` | `sub_58991E` | `u32 u32 u32 u32 u32 u32` |
| 215 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 216 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 217 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 218 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 219 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 220 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 221 | （未命名） | `sub_58D3EB` | `u32 u32` |
| 222 | （未命名） | `sub_58DBB5` | `str16` |
| 223 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 224 | （未命名） | `sub_598B49` | `u8` |
| 225 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 226 | `CChatStage` | `sub_4C801D` | `u8 str16 u32` |
| 227 | `CChatStage` | `sub_4C7909` | `u8` |
| 228 | `CChatStage` | `sub_4C7A0A` | `u8 str16` |
| 229 | `CChatStage` | `sub_4C7BDC` | `u8 str16` |
| 230 | `CChatStage` | `sub_4C7DAE` | `u8 str16` |
| 231 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 232 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 233 | `CChatStage` | `sub_4CA8CA` | `str16 u8 u8` |
| 234 | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 235 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 236 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 237 | `CStage` | `sub_4DC567` | `u16 u16 u16 u16 u16` |
| 238 | `CShopStageNew` | `sub_58599C` | `str16 u32 bytes` |
| 239 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 240 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 241 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 242 | （未命名） | `sub_49C1ED` | `u8` |
| 243 | （未命名） | `sub_49CDCF` | `u8 u8 u32 str16 str16 u16 u16 u16 u16 u8` |
| 244 | （未命名） | `sub_497DFC` | `u8` |
| 245 | （未命名） | `sub_497E13` | `u8` |
| 246 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 247 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 248 ◦ | `CChatStage` | `sub_4C811E` | `str16 u32` |
| 249 | `CChatStage` | `sub_4CC866` | `str16 u32 u32 u8` |
| 255 | `CShopStageNew` | `sub_58739C` | `u8 u32 stream u32 u32` |
| 257 | （未命名） | `inline` | `（空）` |
| 258 | （未命名） | `sub_646C3A` | `u32 u32 u32 u32 str16` |
| 259 | （未命名） | `sub_64436D` | `u32 u32 u32` |
| 260 | `CStage` | `vtbl+324` | `u8` |
| 261 | `CUserMarketStage` | `sub_5DEC5A` | `u8` |
| 262 | （未命名） | `sub_593DF2` | `u32` |
| 263 | `CStage` | `sub_618615` | `u8 u32` |
| 264 | `CChatStage` | `sub_4CB8F4` | `str16 u8` |
| 265 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 266 | `CChatStage` | `sub_46F88D` | `u8 u32` |
| 267 | `CStage` | `sub_4DBF1D` | `u8` |
| 268 | `CStage` | `sub_4DD5B0` | `str16 u8 u32 u8 u8` |
| 269 | `CStage` | `sub_4DAAA7` | `u16` |
| 270 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 271 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 272 | `CAIBattleComponent` | `sub_56299E` | `u16 u16 u16` |
| 273 | `CPrepareStrategyAIBattle` | `sub_505C72` | `u8 u8` |
| 274 | `CPrepareStrategyAIBattle` | `sub_5074C2` | `str16 u8 u8` |
| 275 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 276 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 277 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 278 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 279 | `CAIBattleComponent` | `sub_562191` | `u8 u8 u16 u16 u32 u32 u32 str16` |
| 280 | `CStage` | `sub_4DE88D` | `u8` |
| 281 | `CUserMarketStage` | `sub_5DF121` | `u32` |
| 282 | `CUserMarketStage` | `sub_5DF105` | `u32` |
| 283 | `CUserMarketStage` | `sub_5DEC76` | `u8 u8 u16` |
| 284 | `CUserMarketStage` | `sub_5E08D6` | `u16 u32` |
| 285 | `CUserMarketStage` | `sub_5E0AFE` | `u16 u32` |
| 286 | `CUserMarketStage` | `sub_5DE1D7` | `u16` |
| 287 | `CUserMarketStage` | `sub_5E0CBA` | `u16 u32 u32` |
| 288 | `CUserMarketStage` | `sub_5E0DBC` | `u16 u32 u32 bytes` |
| 289 | `CUserMarketStage` | `sub_589C86` | `str16 u32 u32` |
| 290 | `CUserMarketStage` | `sub_589F59` | `str16 u32 u32` |
| 291 | `CUserMarketStage` | `sub_5DEC81` | `str16 u32 u32` |
| 292 | （未命名） | `sub_5AC6F9` | `u16 u32 str16 str16 u8 u16 u32 str16 u32 u32 u16` |
| 293 | （未命名） | `sub_5AC8D6` | `u16 u32 str16 str16 u8 u16 u32 str16 u32 u32 u16` |
| 294 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 295 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 296 | （未命名） | `sub_5AEFAE` | `u8 str16 u32` |
| 297 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 298 | `CStage` | `sub_4DFC86` | `u8 u8 str16 u32 u32` |
| 299 | （未命名） | `inline` | `（空）` |
| 300 | （未命名） | `inline` | `（空）` |
| 301 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 302 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 303 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 304 | （未命名） | `sub_5AE71D` | `u8` |
| 305 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 306 | （未命名） | `sub_5C0586` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 307 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 308 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 309 ✱ | `CStage` | `sub_5B78E7` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 310 | （未命名） | `sub_5BFE59` | `str16 str16 u32` |
| 313 | （未命名） | `inline` | `（空）` |
| 316 ✱ | （未命名） | `vtbl+152` | `（空）` |
| 317 | `CStage` | `inline` | `（空）` |
| 318 | `CStage` | `sub_4DC913` | `u16 u32 u32` |
| 319 | `CStage` | `sub_4E11B6` | `u16 u32 u32 u32` |
| 320 | `CStage` | `sub_4DC9E8` | `（空）` |
| 322 | `CStage` | `inline` | `（空）` |
| 323 | `CChatStage` | `inline` | `（空）` |
| 324 | `CChatStage` | `inline` | `（空）` |
| 332 | `CSquareStage` | `sub_5E9763` | `u16 bytes` |
| 342 | `CSquareStage` | `sub_5F09D7` | `u8 u32 u8 u8 u8 u8 u8` |
| 353 | （未命名） | `sub_596A60` | `u8 u32 u8` |
| 356 | （未命名） | `sub_596D8D` | `u8 u32 u8` |
| 357 | `CLoginStageChina` | `sub_5CF2CD` | `u8 u8` |
| 358 | `CLoginStageChina` | `sub_5CF44A` | `u8` |
| 359 | `CLoginStageChina` | `sub_5D0728` | `u8 u8 str16 u32 u8` |
| 361 | `CChatStage` | `sub_4D025E` | `u8 u8 str16` |
| 362 | `CStage` | `sub_47B181` | `str16` |
| 363 | `CStage` | `sub_4DBFD2` | `（空）` |
| 364 | `CStage` | `sub_4DF80E` | `u8 u8 u8 u32 u16 u32 u32` |
| 365 | `CStage` | `sub_4DC058` | `（空）` |
| 366 | `CShopStageNew` | `sub_584719` | `（空）` |
| 367 | `CStage` | `sub_4DC06A` | `（空）` |
| 372 | `CShopStageNew` | `sub_618B11` | `u8` |
| 374 ✱ | `CStage` | `vtbl+216` | `（空）` |
| 381 | `CStage` | `inline` | `（空）` |

> 完整機器可讀版本：`tools/incoming2.json`。

### 4-B0. 送出封包的寫入函式對照（誰寫什麼型別）

`CSendPacketBase` 的 vtable（`0x818EE0` 之後）在 `+64` 起是一整排寫入器，
每個封包都只是依序呼叫它們。欄位表的「型別」就是這樣定出來的：

| vtable slot | 函式 | 寫入 | 備註 |
|---|---|---|---|
| `+64` | `sub_720A40` → `sub_7213F0` | `u8` | |
| `+68` | `sub_720A60` → `sub_721480` | `u16` | 大端序 |
| `+72` | `sub_720A80` → `sub_721510` | `u32` | 大端序 |
| `+76` / `+84` | `sub_720AA0` / `sub_720AF0` | `u64` / 其他 | |
| `+80` | `sub_720AD0` → `sub_722DC0` | `str16` | u16 長度（`> 0x7FFF` 時寫 0）+ 內容 |
| `+88` | `sub_720B20` → `sub_721620` | `bytes` | 固定長度區塊 |
| `+92` | `sub_720B50` | `CSmartStream` | 見 `01-wire-protocol.md` §6 |
| `+36`(slot 9) | `sub_722DC0` | `str16` | 直接呼叫版本 |

補充兩點：

* `sub_7213F0` 依封包的 degree 選 `sub_6F2610`（原樣）或 `sub_6F2830`（遮罩），
  和 `table.ts` 的 `Writer(masked)` 一一對應。
* 長度為 0 的 `str16` 仍然佔 2 bytes（寫入 0），不是「省略」。

### 4-B1 出向 schema 曾被跨函式串接（已修正，影響 63/206 個 id）

`tools/outgoing3.py` 原本把**每個 id 的寫入直接 append 到全域的一筆記錄**。但 208 個 id 中
有 **69 個在多個函式裡各自建構一次**（id 117 有 21 處、id 113 有 13 處），於是所有建構點的
寫入被串接成一個超長 schema。

實測（`sub_44D5A7`，id 113 的其中一處）：

```c
CSendPacket::possible_ctor_or_dtor_3(v6, 113);
v3 = sub_438F32((int)this + 1196);
CSendPacketBase::sub_720A40(v6, v3 & 0xFFFFFF0F | 0x70);   // u8
v4 = (*(...)(*this + 104))(this);
CSendPacketBase::sub_720A60(v6, v4);                        // u16
v5 = (*(...)(*this + 108))(this);
CSendPacketBase::sub_720A60(v6, v5);                        // u16
CSendPacket::sub_5FDCA3(v6);
```

3 個欄位。舊表記 **67 個**。

**寫入順序等於封包順序**，因為 `sub_720A40` 會推進位置：

```c
result = (*(...)(*this + 64))(this, *(this + 6), a2);
*(this + 6) += result;     // 位置前進
```

所以「同一個封包變數、從 ctor 到 flush 之間」的寫入才屬於該封包；跨越 flush 或
跨函式都會污染。

修正後 63 個 id 的 schema 全部**變短**（沒有任何一個變長——這符合「只可能高估」的預期），
最嚴重者：

| id | 舊 | 新 | 建構點數 |
|---|---|---|---|
| 113 | 67 | 3 | 13 |
| 117 | 64 | 3 | 21 |
| 75 | 48 | 7 | 6 |
| 118 | 30 | 6 | 5 |
| 95 | 24 | 4 | — |
| 66 | 20 | 2 | — |
| 22 | 18 | 2 | 9 |

### 4-B2 多形狀 id：23 個，全部已可解析

一個 id 若真的有多種形狀（不同建構點寫不同欄位），一筆 `writes` 無法表達。
`tools/outgoing3.json` 因此多了三個欄位：`sites`（建構點數）、`variants`（不同形狀數）、
`shapes`（每種形狀及其建構點數）。**206 個 id 中有 23 個 `variants > 1`。**

另一個容易誤讀的數字：**68 個 id 有 2 個以上建構點，但只有 23 個有多種形狀**。
剩下 45 個（`7 9 10 12 22 34 67 ...`）雖然在多處建構，寫的欄位完全一樣——
這是好消息，代表「同一 id、同一格式」是真的，不是抽取時剛好只看到一處。

以 id 21 為例，4 個建構點、2 種形狀：

| 建構點 | 函式 | 形狀 |
|---|---|---|
| `0x4d6f47` | `sub_4D6F47` | `u16 u32 str16 u8` |
| `0x5034d7` | `sub_5034D7` | `u16 u32 str16` |
| `0x5c779e` | `sub_5C779E` | `u16 u32 str16 u8` |
| `0x6747ff` | `sub_6747FF` | `u16 u32 str16` |

兩種形狀都是真的封包，不是抽取雜訊：`sub_4D6F47`/`sub_5034D7` 寫完 `u16,u32,str16`
後，只有前者（與 `sub_5C779E`）多寫一個 `u8`（`sub_720A40`，即邀請旗標），
`sub_6747FF` 沒有。

**依「最長共同前綴」分成三級**，這決定伺服器要多小心：

| 級別 | 個數 | id | 意義 |
|---|---|---|---|
| A | 17 | `3 8 21 66 70 83 85 86 109 113 117 118 147 149 157 277 343` | 共同前綴 == 最短形狀，前綴可無條件讀，只有尾巴要判斷 |
| B | 4 | `76 283 338 339` | 有前綴但比最短形狀還短，前綴可讀，之後就要選邊 |
| C | 2 | `4 75` | **完全沒有共同前綴**，只能整段比對候選 |

> ⚠️ 這裡修訂了先前的敘述。先前寫「6 個 id（`4 75 76 118 338 339`）沒有共同前綴」是**錯的**：
> `118` 的共同前綴 `u16,u8,u8,u8,u8` 正好等於它最短的形狀（屬於 A 級），
> `76`/`283`/`338`/`339` 則只是前綴比最短形狀短（B 級）。真正無前綴的只有 `4` 和 `75`。
> 這個分級現在由 `tools/gen_shapes_ts.py` **每次執行時重新計算**，不再手寫，避免再出現同樣的錯。

**程式面**：`tools/gen_shapes_ts.py` 把 `shapes` 產生成 `server/src/protocol/shapes.ts`
（`OUTGOING_SHAPES`），已納入 `tools/regen.sh`。`decode.ts` 的 `decodeVariant()` 會逐一
試過所有形狀，優先採用「完全用完」的候選，並回報 `quality: 'variant'` 與 `shape` 索引，
所以 23 個 id 現在**每一種形狀都解得開**，而不是只認得其中一種
（`server/test/schema.test.ts` 對全部 23 個 id 的每一個形狀都做往返測試）。

### 4-B3 其中 7 個 id 其實是「帶標籤的聯合」，不需要猜

23 個多形狀 id 裡，有 **7 個**（`8 70 147 157 277 338 339`）的每個建構點都在
**第一個欄位寫入不同的整數常數**，而且「常數 → 形狀」是一對一。這代表封包本身就
告訴你後面是什麼，不是靠嘗試。

以 id 338 為例，4 個建構點（都是 `sub_720A40` 寫 `u8` 開頭）：

| 建構點 | 函式 | 標籤 | 之後的欄位 |
|---|---|---|---|
| `0x5b62e8` | `sub_5F5CA` | `0` | `u32 str16` |
| `0x5b64ea` | `sub_5F633` | `1` | `u32 u32` |
| `0x5b8e87` | `sub_5FD9F` | `3` | `u32 u32` |
| `0x5b8c89` | `sub_5FD4F` | `4` | `u32 u32 u8 u32 str16 str16` |

注意標籤 `1` 和 `3` 送出**相同**的形狀（`u8 u32 u32`）——所以標籤不是長度的函式，
而是「哪一個 UI 動作」。只憑長度檢查永遠無法分辨 1 和 3，讀標籤可以。

id 147 更明顯：7 個建構點、標籤 `1 2 3 4 5 6`，其中 4 個標籤都送單一 `u8`。

**程式面**：`OUTGOING_TAGS` 由 `tools/gen_shapes_ts.py` 產生，`decode.ts` 的
`decodeTagged()` 直接讀標籤再取對應 schema，不進入逐一嘗試的路徑。
判定條件寫在產生器裡，且是保守的：**所有**建構點都必須有字面常數標籤，否則
整個 id 不算帶標籤（id 4 就是這樣被排除的——它 2 個建構點只有 1 個是字面常數）。

> 這裡要標明一個自己先前的錯誤：一開始我把這個偵測用「每個 site 的第一個寫入呼叫」
> 去比對，卻用 `s['line']`（建構點行號）之後的 `LINES[k-1]` 索引，導致每一個 site
> 都讀到同一個函式，於是結論是「0 個 id 帶標籤」。修正索引方式後才是 7 個。
> 稽核腳本算錯時**不會報錯，只會給出安靜的錯誤答案**。

仍有未完成的部分：**伺服器還不知道該在什麼情境送哪一種形狀**——形狀本身已完整，
「選擇哪一個」屬於語意層，見 §4-B1 結尾與 `tools/semantics.json` 的待辦。

### 4-B. 客戶端 → 伺服器（outgoing）

`payload 欄位序列` = **只計入同一封包物件**的寫入呼叫（依原始碼順序）。
型別定義見 §1.2：`u8`、`u16`、`u32`、`str16`（u16 長度 + bytes）、`bytes`（固定長度）。
`引數` 是呼叫點的實際運算式，可用來推測語意（變數名、`this+位移`、字串）。

> ⚠️ 這張表是**原始抽取結果**，未經人工校正；`server/src/protocol/opcodes.ts`
> 才是校正後的版本。已確認的兩類問題：
>
> * **建構點可能藏在大型函式裡**：例如 id 43 的建構點 `0x5a3b6a` 是
>   `CQuestWnd` 的點擊派發函式（同一個函式用 `a2` 當控制項 id 又當封包欄位），
>   但它確實在那裡送包，不能因為「這函式看起來不像 sender」就刪掉。
> * **設定閘門造成的可選欄位**：id 5 的尾端 `u16` 只在 `sub_6550AD(5)` 非 0 時
>   才寫，id 45 的 `str16` 在 `sub_655101(64)` 成立時後面會多 16 bytes MD5。
>   表格列的是「兩者都成立」那條路徑。
>
> 校正後的 schema 有一致性測試（`server/test/schema.test.ts`）：用 schema 自己
> 產生 payload 再用同一個 schema 解回來，必須全部 `exact` 或 `variant`（見 §4-B2）。
> 206 個 id 各自用自己記錄的 schema 往返，0 個失敗。

共 206 個 id（全部都有 sender 建構點，見 `server/src/protocol/opcodes.ts`）。
其中 23 個有多種形狀，表格只列出最常見的那一種，完整清單見 §4-B2。

| id | 建構點 | 擁有者 | payload 欄位序列 | 引數 |
|---|---|---|---|---|
| 3 | `0x4b1a3f` | — | `str16 u8 str16` | `(int)Str v16 v13` |
| 4 | `0x4b1cae` | — | `u8 str16 str16 u8 str16 str16 u8 u8 str16 u8 str16 str16 u8 str16 u8 str16 u8 str16 str16 str16 str16 str16 str16 u8` | `2 v11 (int)v28 v13 v14 (int)v28 v16 1 v18 0 v20 (int)v28 2 v22 v23 v24 *(_DWORD *)(this + 5248) != 0 v25 v15 v16 v17 v18 (int)(this + 1179) v19` |
| 5 | `0x4c1124` | — | `u8 u32 u16 u16` | `v2 v3 v4 0` |
| 6 | `0x4e75e8` | — | `u8 str16 u32` | `v10 (int)v18 v12` |
| 7 | `0x62d843` | — | `str16 str16` | `(int)v2 (int)v1` |
| 8 | `0x65879d` | — | `u8 u32 bytes u8 u32` | `1 NumberOfBytesRead (int)v9, NumberOfBytesRead 0 v6` |
| 9 | `0x4db48d` | — | `u32 u32` | `v1 v53` |
| 10 | `0x5cfa34` | — | `str16 u32` | `(int)v74 v61` |
| 11 | `0x4e7e6a` | — | `u8 str16 str16 str16 str16 str16 u32 u32 u8` | `1 (int)v14 (int)v19 (int)v20 (int)v18 (int)v17 v5 v2 0` |
| 13 | `0x62f4f7` | — | `u32 u32 u32 u32` | `Time v2 v3 *(this + 58)` |
| 20 | `0x4cf61d` | — | `str16 str16` | `(int)(v14 + 2517) (int)&Src` |
| 21 | `0x4d6f47` | CChattingStage | `u16 u32 str16 u8 u16 u32 str16 u16 u32 str16 u8 u16 u32 str16` | `v31 v32 (int)Str1 1 v27 v28 (int)Str1 v17 v18 (int)Str1 0 v10 v11 (int)v50` |
| 22 | `0x453f3b` | — | `u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16` | `v22 (int)v26 a2 (int)v13 v7 (int)Buf1 a2 (int)v13 v8 (int)Buf1 a2 (int)v23 v24 (int)v23 a1 (int)v18 a2 (int)v15` |
| 29 | `0x4778c7` | — | `str16 str16 str16` | `v2 (int)v8 v4` |
| 32 | `0x5cb203` | — | `u8 str16 str16 u8 u32` | `v3 v8 (int)v9 (unsigned __int8)v14[v5] v12[v5++]` |
| 34 | `0x4b7eb9` | — | `u8 str16 u8 str16` | `0 (int)Str 1 (int)Str` |
| 35 | `0x4b83f6` | — | `str16 str16 str16 str16 str16 u8 str16 str16` | `v14 v15 v16 (int)&a2 (int)&a8 v17 (int)v20 (int)v21` |
| 36 | `0x4b8fd3` | — | `str16 str16 u8` | `v19 v20 v21` |
| 37 | `0x577b7d` | — | `u8 u8 str16 u32 u8 u32` | `*(this + 8) v2 (int)v9 v5 *(this + 28) *(_DWORD *)(dword_8D2A24 + 8)` |
| 43 | `0x5a3b6a` | CQuestWnd | `u8 u32 u32` | `*((unsigned __int8 *)this + 304) (int)a2 v8` |
| 44 | `0x59f41b` | — | `u8 u32 u32` | `*((unsigned __int8 *)this + 304) a2 a3` |
| 45 | `0x4b0bcb` | — | `str16 str16 str16 str16` | `v3 (int)v10 v5 v6` |
| 64 | `0x4c4798` | — | `u16` | `v3` |
| 65 | `0x598bb3` | — | `u8 str16 str16 u8 str16 u8 str16 str16 u8 u8 str16` | `*(unsigned __int8 *)(this + 123968) (int)v16 v7 v8 v9 *(unsigned __int8 *)(this + 4144) v10 v11 v12 *(unsigned __int8 *)(this + 123968) v13` |
| 66 | `0x46f6df` | CGameIdListDlg | `str16 u8 str16 u8 str16 u8 str16 u8 u8 str16 u8 u8 str16 u8 str16 u8 str16 u8 str16 u8` | `(int)v7 0 (int)v7 0 (int)a1 a2 (int)v3 1 v0 (int)v8 1 v4 v8 0 v8 0 v10 0 *(_DWORD *)(this + 2860) + 8 0` |
| 67 | `0x4e3eeb` | — | `u16 u32 u16 u32` | `v5 *(_DWORD *)(v4 + 68) v9 *(_DWORD *)(v8 + 68)` |
| 68 | `0x4cc4b0` | CChatStage | `str16 str16 str16 str16` | `a2 (int)&a2 (int)(this + 3069) (int)(this + 1561)` |
| 70 | `0x4d036a` | CChatStage | `u8 str16 u8 str16 u8 str16 u8 str16 u8 str16` | `0 (int)a2 2 (int)v67 1 (int)v61 2 (int)v71 2 (int)v53` |
| 71 | `0x4c6177` | — | `u8` | `a1` |
| 72 | `0x4c2765` | — | `u8 u8 u8 str16 u8 str16` | `a1 a3 v5 v17 v5 v19` |
| 73 | `0x4dbd68` | — | `u8 u8 u8 u8` | `v0 v2 v4 v6` |
| 74 | `0x67698a` | — | `u8 u8` | `a1 a2` |
| 75 | `0x4f0d01` | — | `u8 str16 str16 u8 u8 u8 u8 u8 str16 u8 u8 u8 str16 str16 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u32` | `a4 (int)v13 (int)a3 v6 12 v10 *(unsigned __int8 *)(this + 12) 0 (int)v13 v8 12 v11 (int)v12 (int)a3 a4 v6 12 v9 v8 (int)v10 (int)a3 a4 v6 12 v7 0 0 (int)v14 (int)a3 a4 v7 *(unsigned __int8 *)(v12 + i) a5 v9 (int)v11 (int` |
| 76 | `0x4e6c69` | — | `u16 u32 u8 str16 u8 u8 u16 u32 u8 u8 u8 u16 u32 u8 str16 u8 u8 u8` | `v12 *(_DWORD *)(v6 + 68) 1 (int)v16 v11 v15 v26 v27 0 v25 v32 v1 v2 1 (int)v7 v3 12 v5` |
| 77 | `0x4e86e4` | — | `u8 u8 u8` | `v13 *(unsigned __int8 *)(v11 + v3++) v7` |
| 79 | `0x4c4815` | — | `u16` | `v3` |
| 80 | `0x4f2d3a` | CNormalLobbyStrategy | `u8 u8 u8 u32` | `v3 12 v6 v5` |
| 81 | `0x584602` | — | `u16 u32 u16 u32` | `v2 v3 v2 v3` |
| 83 | `0x4fdddb` | — | `str16 str16 u8 u8 str16 str16` | `(int)v8 a2 a3 a4 (int)v6 a2` |
| 85 | `0x4d3a76` | — | `u8 u8 u32` | `v9 v14 *(_DWORD *)(dword_9192AC + 136)` |
| 86 | `0x4d3ba3` | — | `u16 u16 u32` | `a2 a2 v3` |
| 87 | `0x4d9fbe` | — | `u8 u8` | `a3 & 0xF \| (unsigned __int8)(16 * a2) a3 & 0xF \| (unsigned __int8)(16 * a2)` |
| 88 | `0x4da048` | — | `u8 u8 u8 u8 u8 u8` | `a2 a3 a2 a3 v4 a3` |
| 89 | `0x505bd7` | — | `u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8` | `v4 a2 a3 v5 v5 a2 v6 v8 v10 a2 v11 v7 v8 v3 v5 v7` |
| 90 | `0x4da0c5` | — | `u8 u8` | `a3 & 0xF \| (unsigned __int8)(16 * a2) a3 & 0xF \| (unsigned __int8)(16 * a2)` |
| 91 | `0x4d69c8` | — | `u32 u8 u32 u8` | `v15 v16 v15 v16` |
| 92 | `0x4d6180` | — | `u32 u8 u32 u8` | `v1 v6 v1 v6` |
| 93 | `0x4fd1c5` | — | `u32` | `*(_DWORD *)(dword_9192AC + 136)` |
| 94 | `0x4d6f47` | CChattingStage | `str16 str16 str16` | `(int)Str1 (int)Str1 (int)Str1` |
| 95 | `0x4d36ee` | — | `u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16` | `v7 a3 a4 a5 v7 a3 a4 a5 v25 v16 v17 v18 a3 v12 v13 v14 a2 v16 v17 v18 v21 v12 v13 v14` |
| 96 | `0x4f7858` | — | `u8 u8` | `a2 a3` |
| 97 | `0x4cf61d` | — | `str16 u32 u8 str16` | `(int)&Src v20 1 (int)v53` |
| 98 | `0x4dab2e` | — | `u8` | `a1` |
| 99 | `0x4d4213` | — | `u8 u16 u32 u32 u32` | `v15 (int)(v14 - (_DWORD)v13) / 12 *i i[1] i[2]` |
| 100 | `0x5c37ad` | — | `u8` | `a2` |
| 101 | `0x5c42f1` | — | `str16` | `(int)v2` |
| 103 | `0x593dfd` | CMyPageDialog | `u8 u8` | `*((unsigned __int8 *)this + 123968) v4` |
| 104 | `0x4e1d7c` | — | `u16 u32 u8` | `*(unsigned __int16 *)(this + 528) *(_DWORD *)(this + 532) a2` |
| 105 | `0x488713` | — | `str16 u16 u8 str16 u8` | `this + 7652 v25 v24 v18 v19` |
| 109 | `0x44bdb6` | — | `u16 u8 u8 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u16 u32 u16 u8 u8 u16 u16 u8 u8 u16` | `v6 v7 v8 v5 v12 v5 v4 v11 v2 v3 v4 0 v5 1 v6 v18 v19 v20 0 v10 a4 a5 300` |
| 113 | `0x44d5a7` | — | `u8 u16 u16 u8 u16 u16 u8 u8 u8 u32 u8 u16 u16 u8 u8 u8 u16 u16 u8 u8 u8 u8 u16 u16 u8 u32 u8 u16 u16 u8 u8 u8 u32 u8 str16 u8 u8 u16 u16 u8 u16 u16 u8 u16 u16 u32 u32 u8 u16 u16 u32 u32 u8 u16 u16 u8 u8 u8 u16 u16 u8 u8 u8 u16 u16 u32 u32` | `v3 & 0xFFFFFF0F \| 0x70 v4 v5 v19 & 0xFFFFFF0F v20 v21 v29 a2 v16 v22 v4 & 0xFFFFFF0F \| 0xD0 v5 v6 v7 1 v11 & 0xFFFFFF0F \| 0x80 v12 v13 v6 v7 v14 v13 & 0xFFFFFF0F \| 0xB0 v14 v15 i v17 v12 & 0xFFFFFF0F \| 0xE0 v13 v14 ` |
| 114 | `0x548d82` | — | `u16 u16 u16 u8 u8` | `*(this + 186) *(this + 188) ((char *)v7 - (char *)v6) >> 3 *v3 v4` |
| 115 | `0x552f46` | CGONpcAttackMon | `u16 u16 u16 u16 u16 u16 u16 u16 u16 u16` | `v3 a2 v3 a2 v3 a2 v3 a2 v3 a2` |
| 116 | `0x55217b` | CGONpcAttackMon | `u16 u16` | `v3 a2` |
| 117 | `0x462dcb` | CScriptObject | `u16 u16 str16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u32 u16 u16 u16 u16 u16 u8 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u16 u16 u16 u16 u16 u8 u16 u16 u16 u16 u8 u16 u16 u16 u16 u16 u16 str16` | `v5 0 (int)v7 a1 v1 v3 v4 v2 v3 v2 v3 v20 2 dword_91B538 *(unsigned __int16 *)(this + 16) *(unsigned __int16 *)(this + 60) *(unsigned __int16 *)(this + 76) v4 1 *(unsigned __int8 *)(this + 20) v10 9 *(unsigned __int16 *)(` |
| 118 | `0x5169b1` | — | `u16 u8 u8 u8 u8 u8 u16 u8 u8 u8 u8 u16 u8 u8 u8 u8 u16 u8 u8 u8 u8 u8 u16 u8 u8 u16 u8 u8 u8 u8` | `a2 1 a3 a6 a5 a4 a2 4 a5 a4 a3 a2 2 a5 a4 a3 a2 3 v9 \| 0x20 a6 a7 a8 a9 a4 a3 v6 6 1 v3 v5` |
| 122 | `0x518caa` | — | `u8 u8 u8 u8` | `a2 a3 a4 a5` |
| 123 | `0x452b11` | CGOBomber | `u8 str16` | `v3 (int)v6` |
| 124 | `0x452fc9` | — | `u8 u8 u8` | `v9[0] v8 v4` |
| 126 | `0x51a70f` | — | `u8 u8 u8 u8` | `a2 a3 v4 a4` |
| 127 | `0x548bf5` | CStageClearComponent | `u8` | `v2` |
| 128 | `0x516906` | — | `u8` | `a1` |
| 129 | `0x450204` | — | `u8 u8 u8 u8 u8 u8 u8 u8 u8` | `v16 *((unsigned __int8 *)this + 9016) (unsigned __int8)(*((_BYTE *)this + 9020) + 1) v12 *((unsigned __int8 *)this + 9016) (unsigned __int8)(*((_BYTE *)this + 9020) + 1) v12 *((unsigned __int8 *)this + 9016) (unsigned __` |
| 130 | `0x51a93e` | — | `u8` | `1` |
| 131 | `0x51a83a` | — | `u8` | `1` |
| 132 | `0x520b4f` | — | `u16 u16 u8 u8 u8 u8 u16 u16 u8 u8 u8 u8` | `v8 v9 v7 (unsigned __int8)v13[0][4 * i] *(unsigned __int8 *)(v14[0] + 8 * i + 4) *(unsigned __int8 *)(v14[0] + 8 * i) v8 v9 v7 (unsigned __int8)v13[0][4 * i] *(unsigned __int8 *)(v14[0] + 8 * i + 4) *(unsigned __int8 *)(` |
| 133 | `0x51d530` | — | `u8 u16 u16 u8 u16 u8 u8` | `v10 a5 a4 a2 a9 *(unsigned __int8 *)(v14[0] + 8 * i + 4) *(unsigned __int8 *)(v14[0] + 8 * i)` |
| 134 | `0x546dff` | CGOTileStaticLucci | `u8 u32 u32 u8 u8` | `v12 v6 v7 *(unsigned __int8 *)(v11[0] + 8 * i + 4) *(unsigned __int8 *)(v11[0] + 8 * i)` |
| 136 | `0x5176ea` | — | `u32 u32 u32 u32 u32` | `(unsigned __int64)(*(double *)(dword_8D1814 + 288) * 10000.0) (unsigned __int64)(*(double *)(dword_8D1814 + 296) * 10000.0) (unsigned __int64)(*(double *)(dword_8D1814 + 304) * 10000.0) (unsigned __int64)(*(double *)(dwo` |
| 137 | `0x5fb44c` | — | `u16 bytes` | `a1 a2, 24` |
| 138 | `0x5fc494` | — | `u16 u32` | `ArgList a3` |
| 139 | `0x514bc6` | — | `u8 u8 u8 u8` | `a2 v6 *(unsigned __int8 *)(v4 + *(_DWORD *)(v3 + *(this + 40)) + 4) *(unsigned __int8 *)(v4 + *(_DWORD *)(v3 + *(this + 40)) + 8)` |
| 140 | `0x533807` | — | `u8 u8 u8 u8 u8 u8 u8 u8` | `a6 v20 *(unsigned __int8 *)(v24 + 8 * v7 + 4) *(unsigned __int8 *)(v24 + 8 * v7++) (v27[0] - (int)v26) >> 4 j[8] *j j[4]` |
| 141 | `0x53401d` | — | `u8` | `0` |
| 142 | `0x608911` | — | `u8 u8 u8` | `a1 a2 a3` |
| 144 | `0x60a86f` | — | `str16 u8 u8` | `(int)v3 a1 a2` |
| 145 | `0x53b635` | — | `u8 u8 u8` | `a2 a2 a2` |
| 146 | `0x5167ab` | — | `u8` | `1` |
| 147 | `0x542671` | — | `u8 u8 u8 str16 u8 u8 u8 u32 u8 u8` | `3 a1 6 a1 4 4 5 *(this + 5) 2 1` |
| 148 | `0x5fe581` | CUDPPeerMan | `u8 u32 u8` | `a3 Time - *(_DWORD *)(this + 1956) *(unsigned __int8 *)(this + 1948)` |
| 149 | `0x439531` | CBombOwner | `u8 u8 u32 u8 u32 u8 u32 u8 u32` | `v7 v7 v8 0 -1 a1 v3 a2 a3` |
| 150 | `0x5fe581` | CUDPPeerMan | `u8` | `a3` |
| 154 | `0x45a05e` | CGOGameBomber | `u16 u16 u16 u16` | `v2 2 v2 3` |
| 155 | `0x55868c` | — | `u16 u8 u8 u8 u8 u8 u8 u8 u8 u32` | `v17 v18 / 40 v19 / 40 9 *(unsigned __int8 *)(this + 128) *(unsigned __int8 *)(this + 132) *(unsigned __int8 *)(this + 136) *(unsigned __int8 *)(this + 140) *(unsigned __int8 *)(this + 144) *(_DWORD *)(this + 148)` |
| 156 | `0x507a86` | CPrepareStrategyAIBattle | `u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16` | `v6 8 v7 a2 0 v11 v14 1 v9 v8 v6 v14` |
| 157 | `0x50d681` | — | `u16 u16 u16 u16 u16 u16 u16 u16 u16` | `0 v8 v13 1 v12 v26 v11[4] *((unsigned __int16 *)i + 8) *((unsigned __int16 *)i + 10)` |
| 159 | `0x561b10` | — | `u8 u16 u16` | `v4 v13 v11` |
| 272 | `0x5844f1` | CShopStageNew | `u8 u8 u8` | `1 1 0` |
| 274 | `0x602373` | — | `u32 str16 u32` | `v19 (int)v31 a2` |
| 275 | `0x619d29` | — | `u8 u16 u32 u32` | `v184 v111 *((_DWORD *)i + 4) *((_DWORD *)i + 5)` |
| 277 | `0x474790` | — | `u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8` | `0 v1 0 *(unsigned __int8 *)(a1 + 69484) 0 *(unsigned __int8 *)(this + 69484) 1 *(this + 69484) v2 1 2 *(unsigned __int8 *)(this + 69484) 3 *((unsigned __int8 *)this + 123968) v5 0` |
| 278 | `0x590677` | — | `u8 u8 u32 str16 u8 u8 u32 str16 u8 u8 u32 str16 u8 u8 u32 str16` | `(unsigned __int8)*(this + 3316) (unsigned __int8)*(this + 3312) *((_DWORD *)this + 831) (int)v13 a2 v3 0 (int)(v4 + 6) a2 7 0 (int)v12 a2 7 0 (int)v12` |
| 279 | `0x4a77dc` | CShopTextDlg | `u8 u8 u32 str16` | `v2 (int)v18 v9 v10` |
| 283 | `0x57a0bb` | — | `u32 str16 str16 str16 str16 u8 u32 str16 str16 str16 u8` | `v21 (int)v22 (int)v23 (int)v24 (int)v45 0 v20 (int)Src (int)Src (int)Src 1` |
| 284 | `0x4aa48d` | — | `str16 str16 str16 str16` | `(int)v7 (int)v10 (int)v10 (int)v11` |
| 286 | `0x610886` | — | `u32 u32` | `v16 a2` |
| 287 | `0x4df000` | — | `u8 str16 str16 u8 str16 str16 u8 str16 str16` | `a3 (int)v64 (int)v64 a3 (int)v61 (int)v61 a3 (int)v64 (int)v64` |
| 289 | `0x639d3a` | — | `u32` | `v18` |
| 291 | `0x585efa` | — | `u32 u32 u32 u32 u32` | `*(this + 17371) (v11 - v10) >> 2 v4 v5 v6` |
| 292 | `0x598df5` | — | `str16` | `(int)v28` |
| 293 | `0x58d1eb` | — | `str16 str16 str16` | `(int)(this + 3069) (int)(this + 3069) (int)(this + 3069)` |
| 300 | `0x499935` | — | `str16 str16 str16` | `this + 9524 (int)Buf2 (int)Src` |
| 301 | `0x497d38` | — | `str16 u8 str16 u8 str16 u8` | `(int)this + 9524 0 (int)v5 1 (int)v5 1` |
| 302 | `0x498569` | — | `str16 u32` | `(int)(this + 2381) *(_DWORD *)(80 * v5 + *(this + 2378))` |
| 303 | `0x497da0` | — | `str16` | `(int)(this + 2381)` |
| 306 | `0x4dcd28` | CStage | `u8 u8 u8` | `0 0 0` |
| 307 | `0x63dcd3` | — | `u8 str16 str16` | `a2 (int)Src a4` |
| 308 | `0x63da1c` | — | `u8 u8` | `a2 a3` |
| 309 | `0x63e8ac` | — | `u8` | `a2` |
| 310 | `0x647dc8` | CGachaponDlg | `u32` | `v10` |
| 313 | `0x612c03` | — | `u8` | `a4` |
| 315 | `0x646201` | — | `u8 u32 u32 u32 u32` | `*(unsigned __int8 *)(this + 180) *(_DWORD *)(v14 + 8) *(_DWORD *)(v15 + 4) *v16 5 - v17` |
| 316 | `0x6451e1` | CBasketDlg | `u8` | `*(unsigned __int8 *)(this + 180)` |
| 318 | `0x643138` | — | `u32 u8` | `*v2 *(unsigned __int8 *)(this + 180)` |
| 320 | `0x57780c` | — | `u8` | `a1` |
| 324 | `0x5dee00` | CUserMarketStage | `u8 u8` | `v2 *((unsigned __int8 *)this + 69484)` |
| 325 | `0x4d27ea` | CChatStage | `str16 str16` | `(int)v48 (int)Str` |
| 326 | `0x4de6c3` | CStage | `u8 u8` | `v9 *(_DWORD *)(dword_8D1930 + 8)` |
| 327 | `0x5decbd` | CUserMarketStage | `u8` | `*((unsigned __int8 *)this + 69484)` |
| 328 | `0x5dd664` | — | `u8 u8 u16 u8` | `v3 a2 *(unsigned __int16 *)(this + 23292) *(unsigned __int8 *)(this + 23296)` |
| 329 | `0x5e2669` | — | `u32 u32` | `v8 (int)v24` |
| 330 | `0x5db948` | — | `u32` | `(int)v13[0]` |
| 331 | `0x5dba7a` | — | `str16 u16 u8` | `(int)v3 *(unsigned __int16 *)(this + 23292) *(unsigned __int8 *)(this + 23296)` |
| 332 | `0x5df3ea` | — | `u8 u32` | `*((unsigned __int8 *)this + 69484) v6` |
| 333 | `0x5e491f` | — | `u32` | `*(this + 555)` |
| 335 | `0x5bccd0` | — | `u8 u32` | `a2 *(this + 11337)` |
| 336 | `0x5aa269` | — | `str16 u32 u8 u8` | `(int)v16 *(_DWORD *)(this + 12916) *(unsigned __int8 *)(this + 12932) 0` |
| 337 | `0x5b5b42` | — | `u32 u16` | `v2 *(unsigned __int16 *)(this + 12628)` |
| 338 | `0x5b62e8` | — | `u8 u32 str16 u8 u32 u32 u8 u32 u32 u8 u32 str16 str16 u8 u32 u32` | `0 *(_DWORD *)(this + 12620) (int)Src 1 v10[3155] *(_DWORD *)(100 * a2 + v6[4]) 4 *(this + 46) *(this + 1086) 2 *(this + 46) v2 v3 3 v10[46] v5[1086]` |
| 339 | `0x5b24d4` | — | `u8 u32 u16 str16 u8 u32 u16 str16 u8 u32 str16 u8 u32 str16 u16` | `0 v3 (v7 - v6) >> 2 *(this + 3146) + 76 * *(_DWORD *)j 1 v3 (v7 - v6) >> 2 *(this + 3146) + 76 * *(_DWORD *)j 3 v29[1007] v32 2 v29[1007] v13 LOWORD(dword_8C59D8[v30])` |
| 340 | `0x5b882f` | — | `str16 u32 str16 u32` | `(int)v19 *(this + 561) (int)v19 *(this + 2155)` |
| 341 | `0x5ba0e0` | — | `str16 u32` | `(int)v15 v8[1611]` |
| 342 | `0x5adb8b` | — | `str16 str16 str16 str16 str16 u32` | `(int)v48 (int)v57 (int)v55 (int)v54 (int)v56 (int)String` |
| 343 | `0x5aa412` | — | `str16 str16 str16` | `(int)v9 v6 v5` |
| 344 | `0x5b9fce` | — | `u32 str16` | `*(_DWORD *)(this + 6444) v6` |
| 345 | `0x5b9dd6` | — | `u32 u32 u32 u32 u32 u32` | `*(this + 1611) *(this + 1609) 10 a3 *(_DWORD *)(this + 6436) 10` |
| 346 | `0x5af6c2` | — | `u32 u32 u32 u32 u32 u32` | `*(this + 1007) *(this + 1009) 12 *(_DWORD *)(this + 4028) *(_DWORD *)(this + 4036) 12` |
| 347 | `0x5b0e34` | — | `str16 u32 u32` | `(int)v11 v9 *(this + 3143)` |
| 348 | `0x5bc7c1` | — | `str16 u32 str16 u32` | `(int)v7 v5 (int)v9 a3` |
| 349 | `0x5acdc9` | — | `str16 str16` | `(int)v20 v17` |
| 350 | `0x5b7637` | — | `str16 u32 str16 u32 str16 u32` | `(int)v9 v5 (int)v32 *(this + 2153) (int)v12 *(this + 2153)` |
| 352 | `0x5b0968` | — | `u32 u8 str16 u32 str16` | `v22 v33 v23 v25 v26` |
| 353 | `0x5c1ae2` | — | `str16 str16` | `(int)v30 (int)(this + 2133)` |
| 354 | `0x5c173b` | — | `str16 str16 u32 u32` | `(int)v20 (int)(this + 2133) v10 v11` |
| 355 | `0x5bfed0` | — | `str16` | `(int)v9` |
| 356 | `0x5b1fcb` | — | `u32 str16 u32 u32` | `v10 (int)v13 v12 *(this + 3143)` |
| 357 | `0x4e0571` | — | `u8 str16 str16 u8 str16 str16 u8 str16 str16 u8 str16 str16` | `2 (int)Str1 (int)v28 1 (int)Str1 (int)v28 1 (int)Str1 (int)v28 0 (int)Str1 (int)v28` |
| 358 | `0x4dbf28` | — | `u32` | `v0` |
| 359 | `0x4dc9e8` | — | `u32` | `v1` |
| 363 | `0x4e1393` | CStage | `u32 bytes` | `v55 (int)v56, v55` |
| 364 | `0x488713` | — | `str16 str16 str16 str16 str16 str16` | `(int)v23 this + 7652 (int)Src (int)Str (int)v9 (int)v9` |
| 371 | `0x5e6595` | CGOSquareBomber | `u8 str16` | `v3 (int)v6` |
| 373 | `0x5ea44f` | CItemBoxOwner | `u16 u8 u16 u16 u8 u16` | `v19 v11 v12 v16 v7 v8` |
| 374 | `0x5e9547` | — | `u16 u8` | `v5 v3` |
| 375 | `0x5ebb42` | — | `u16 u8 u8` | `v13 v15 v5` |
| 376 | `0x5e632c` | CGOSquareBomber | `u16 u32 u8 u8` | `v22 v21 v19 v20` |
| 377 | `0x60278f` | CInventoryWndStrategyMyInfo | `u32 u32` | `v21 v15` |
| 378 | `0x5ee11e` | — | `u16` | `a1` |
| 379 | `0x5eba2c` | — | `u16 u16` | `v2 (int)a2` |
| 380 | `0x5ef20b` | — | `u16 u16 u8` | `v7 v16 v6` |
| 382 | `0x5eb200` | — | `u8 u8 u16 u8 u8` | `v6 v7 v4 *(unsigned __int8 *)(v11[0] + 8 * i + 4) *(unsigned __int8 *)(v11[0] + 8 * i)` |
| 383 | `0x60278f` | CInventoryWndStrategyMyInfo | `u32 u32` | `v20 v14` |
| 384 | `0x436d08` | — | `u8 u32 u32 str16 str16 u8 u32 u32 str16 str16 u8 u32 u32 str16 str16` | `0 a2 (v4 - 1) / 30 + 1 (int)v10 (int)v10 1 a2 (v4 - 1) / 30 + 1 (int)v10 (int)v10 2 a2 (v4 - 1) / 3 + 1 (int)v11 (int)v11` |
| 385 | `0x5cf2cd` | — | `u8` | `*v5` |
| 386 | `0x5cf44a` | — | `u8 u8 u8` | `0 1 *v5` |
| 387 | `0x5d0728` | — | `u8 u8 str16` | `0 1 v16` |
| 389 | `0x630792` | — | `u32` | `v3` |
| 391 | `0x5e9a2e` | — | `u8` | `v1` |
| 392 | `0x5fa01b` | — | `u16 u8` | `v21 *(_DWORD *)(v38 + 212)` |
| 394 | `0x473b9d` | — | `u16 u16` | `0xFFFF *(this + 90)` |

> 完整機器可讀版本：`tools/semantics.json`。


### 4-B4 id 4 與 id 75：判別靠「長度模型的差異」，不是靠猜

§4-B2 說這兩個 id「只能整段比對候選」。讀完原始碼後可以更精確：它們是
**可判別的**，只是判別依據不是固定前綴，而是長度模型的差異。

**id 75**（`sub_4F0D01`，同一個函式內兩個分支）：

```c
if ( a4 != 0 ) { ... u8 a4; str16; str16; u8 n; <n 個 u8>; u8; }          // 7 + n 欄
else           { ... u8 0;  str16;       u8 n; <n 個 u8>; }               // 5 + n 欄
```

結構是「`u8` 旗標 + `str16` + `str16`（僅旗標非 0）+ `u8 n` + n 個 byte + `[u8]`」。
`a4 != 0` 正好對應第一欄是否等於 `a4`，兩條路徑的分支條件互相排斥且可觀測。
解碼策略：先讀 `u8`，若為 0 走 else 路徑；若非 0 則讀兩個 `str16`，再讀 `u8 n`
跳過 n bytes，最後看是否還剩 1 byte 決定有沒有尾巴——每一種情況都能判別，
不需要「試到哪個沒炸為止」。

**id 4**（`sub_4B1CAE` vs `sub_4B35B1`）兩個建構點差別很大（18 欄 vs 6 欄），
且只有前者以字面常數 `2` 開頭。由於一方以 `str16` 開頭、另一方以 `u8` 開頭，
**第一個 u16（`str16` 的長度上界）不可能等於 2**（`str16` 長度 2 的封包在剩餘
長度上就和另一種衝突），實務上可以用「第一個 u8 == 2 且全長符合」判別。
這條推論**尚未用真實封包驗證**，因此 §4-B2 仍把 id 4 歸在 C 級（最保守）。

> 這一節的價值在於把「不知道」縮小：id 75 的判別是**已由原始碼證明**的，
> id 4 的判別是**合理但未驗證**的。兩者都還缺「哪個情境送哪個」的語意。
