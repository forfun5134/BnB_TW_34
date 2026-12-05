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
| `sub_722A70` | CISmartStream | |
| `sub_722A90` | 8×u16 | |
| `sub_722B00` | 6×u16 + u32 | |
| `sub_721B80` | raw copy | |
| `sub_721BE0` | blob（4-byte 長度前綴） | |

**每個 handler 內「讀取呼叫的出現順序」就是線路上的欄位順序** —— 這是本文件
§4-B 欄位表格的推導方法（腳本 `tools/outgoing2.py` 自動化）。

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

## 3. 應用層封包內容（特殊 id）

### 3.1 id 73 — `PUserInfoResult`（size `0x25C` = 604 bytes）

最複雜的封包：讀 `u32 count`，`count != 0` 時讀一長串固定欄位，
並受到版本閘門（`sub_6550AD(ver)`）控制：

| 讀取 | 型別 |
|---|---|
| `sub_43732D` ×N | 依 `*(this+24)`（degree）決定來源；u32/u16/u8/str 混用 |
| `sub_6550AD(8)` | 版本 ≥ 8 → 10 次 × 3 欄位 |
| `sub_655101(4, …)` | 版本旗標 |
| `sub_6550AD(30)` | 版本 ≥ 30 → 尾端 2×u32 |

`PUserInfoResult` ctor = `sub_4DC14E` 的 `malloc(0x25C)`。

### 3.2 id 186 — `PTimebombServer`（size `0x24`）

`PTimebombServer::possible_ctor_or_dtor`（`malloc(0x24)`）+ `sub_43852F` 讀取。

### 3.3 版本閘門 `sub_6550AD(n)`

回傳「目前資料版本 ≥ n」。伺服器必須知道客戶端版本，否則 73 號封包會讀錯長度
→ 直接斷線。**這是實作時最容易出錯的一點**，建議先只實作 73 號的
「count = 0」路徑（即只送空的使用者資訊）以確保連線。

---

## 4. Opcode 完整清單

### 4-A. 伺服器 → 客戶端（incoming，共 181 個 id）

由各 stage 的 `+184` 派發（見 §2.2）。`讀取欄位` 是 handler 內
`CReceivedPacketBase` 讀取呼叫的順序（= 線路順序）；`stage` 是處理它的類別。
`✱` 表示該 id 只由「減法鏈」的範圍推定，非精確命中。

| id | stage | 處理函式 | 讀取欄位 | 用途線索 |
|---|---|---|---|---|
| 1 ✱ | `CStage` | `sub_65D0EF` | `u16` |  |
| 2 ✱ | `CStage` | `sub_65D0EF` | `u16` |  |
| 3 ✱ | `CStage` | `sub_65D0EF` | `u16` |  |
| 4 | `CLoginStageChina` | `sub_5CFA34` | `u8 u16 u8 u16 u8 u32 u8 u32 u8 u16 u8 u16 u32 u8 u16` | ErrWrongReservedPwd, ErrLoginConnectionForbiddenUntil, ErrLoginConnectionForbidden |
| 5 | `CLoginStageChina` | `sub_5CE20D` | `u8` | ErrInCheckingId, ErrAlreadyId, ErrIdOk |
| 6 | `CLoginStageChina` | `sub_5CE457` | `u8` | ErrInRegisteringId, ErrAlreadyId |
| 7 | `CSelectServerStage` | `sub_5D7652` | `u8 u32 u16` | ErrDisconnect, ErrCannotConnect, PremiumRecommend |
| 8 ✱ | `CStage` | `sub_65D0EF` | `u16` |  |
| 9 ✱ | `CStage` | `sub_65D0EF` | `u16` |  |
| 10 ✱ | `CStage` | `sub_65D0EF` | `u16` |  |
| 11 | `CLoginStageChina` | `sub_5CF0D6` | `stream` |  |
| 12 | `CLoginStageChina` | `sub_5CDCEE` | `u16` |  |
| 13 ✱ | `CStage` | `sub_65D0EF` | `u16` |  |
| 15 | `CSelectServerStage` | `sub_5D81AD` | `—` | GuildUserOnly |
| 16 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 17 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 18 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 19 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 20 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 21 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 22 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 23 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 24 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 25 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 26 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 27 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 28 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 29 ✱ | `CStage` | `sub_4DD3B1` | `u8 u32 u8` |  |
| 30 | `CChatStage` | `sub_4CBCAD` | `u16` |      |
| 39 | `CLoginStageChina` | `sub_5CF04C` | `stream` | Client_NoticeMsg |
| 40 | `（未命名）` | `sub_5CB203` | `u8 u32` | 000000 |
| 41 | `（未命名）` | `sub_5CCB9B` | `u8 u16 u8` | 000000 |
| 42 | `（未命名）` | `sub_5CCE90` | `u8` |  |
| 43 | `CLoginStageChina` | `sub_5CE66D` | `u8` | ErrInCheckingId, ErrAlreadyId, ErrIdOk |
| 44 | `CLoginStageChina` | `sub_5CE8B9` | `u8` | ErrorAddSSN, ErrInRegisteringId, ErrAlreadyId |
| 45 | `CLoginStageChina` | `sub_5CEC84` | `u8` | ErrAlreadyId, ErrInRegisteringId |
| 50 | `CSelectServerStage` | `sub_4DBDE4` | `u32` |  |
| 57 | `CLoginStage` | `sub_5D2565` | `u8` |  |
| 59 | `CLoginStage` | `sub_5D59B3` | `u8` | NCFailed, NCPWNotMatch, NCNotExistUser |
| 65 ✱ | `CStage` | `sub_4C50F2` | `u16 u8` |  |
| 66 ✱ | `CStage` | `sub_4C50F2` | `u16 u8` |  |
| 67 ✱ | `CStage` | `sub_4C50F2` | `u16 u8` |  |
| 68 ✱ | `CStage` | `sub_4C50F2` | `u16 u8` |  |
| 69 ✱ | `CStage` | `sub_4C50F2` | `u16 u8` |  |
| 70 ✱ | `CStage` | `sub_4C50F2` | `u16 u8` |  |
| 71 ✱ | `CStage` | `sub_4C50F2` | `u16 u8` |  |
| 72 | `CStage` | `sub_4C5051` | `u16 u8` |  |
| 74 | `（未命名）` | `sub_58F8E6` | `u8 u32 u16 u8` | NotRegisteredId |
| 106 | `CAIBattleComponent` | `sub_5618D3` | `u16 u8 u16` |  |
| 107 | `CChattingStage` | `sub_4D37FF` | `u8` |  |
| 108 ✱ | `CChattingStage` | `sub_4D6180` | `u32` | BanAgree |
| 109 ✱ | `CChattingStage` | `sub_4D6180` | `u32` | BanAgree |
| 110 ✱ | `CChattingStage` | `sub_4D6180` | `u32` | BanAgree |
| 111 ✱ | `CChattingStage` | `sub_4D6180` | `u32` | BanAgree |
| 112 ✱ | `CChattingStage` | `sub_4D6180` | `u32` | BanAgree |
| 113 | `CChattingStage` | `sub_4D7F50` | `u8` | SendBanMsg, ProcessBanMsg, BanUser |
| 123 | `CChattingStage` | `sub_4D533A` | `u8` |  |
| 139 | `CTutorialComponent` | `sub_5746EC` | `u8 u16 u8 u32` |  |
| 140 | `CTutorialComponent` | `sub_5745FF` | `u16 u8 u32 u8 u16` |  |
| 142 | `CTutorialComponent` | `sub_573E6C` | `u8 u16 u8` |  |
| 143 | `CTutorialComponent` | `sub_573E09` | `u8` |  |
| 144 | `CTutorialComponent` | `sub_573DC5` | `u8` |  |
| 145 | `CTutorialComponent` | `sub_573EDE` | `u8` |  |
| 153 | `CStageClearComponent` | `sub_548D82` | `—` |  |
| 163 | `CStageClearComponent` | `sub_549345` | `u8 u32` | SomeoneResurecction |
| 164 | `CStageClearComponent` | `sub_549174` | `u8 u16 u32` | SomeoneRescuedAnother |
| 174 | `CTutorialComponent` | `sub_5741C3` | `u8` |  |
| 181 | `CBulaComponent` | `sub_5310DF` | `u8` |  |
| 182 | `CBulaComponent` | `sub_531842` | `u8` |  |
| 195 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 196 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 197 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 198 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 199 | `CShopStageNew` | `sub_586535` | `u32 u8` |  |
| 200 | `（未命名）` | `sub_59998F` | `u16 u8` | BuyItem |
| 201 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 202 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 203 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 204 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 205 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 206 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 207 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 208 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 209 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 210 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 211 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 212 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 213 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 214 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 215 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 216 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 217 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 218 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 219 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 220 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 221 | `（未命名）` | `sub_58D3EB` | `u32` |  |
| 222 | `（未命名）` | `sub_58DBB5` | `—` |  |
| 223 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 224 | `（未命名）` | `sub_598B49` | `u8` |  |
| 225 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 226 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 227 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 228 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 229 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 230 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 231 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 232 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 233 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 234 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 235 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 236 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 237 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 238 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 239 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 240 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 241 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 242 | `（未命名）` | `sub_49C1ED` | `u8` | NotEnoughLucci, ReceiverMsgBoxFull, WrongLengthSMS |
| 243 | `（未命名）` | `sub_49CDCF` | `u8 u32 u16 u8` | %02d/%02d %02d:%02d, MsgBoxIsFull |
| 244 | `（未命名）` | `sub_497DFC` | `u8` |  |
| 245 | `（未命名）` | `sub_497E13` | `u8` |  |
| 246 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 247 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 248 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 249 ✱ | `CChatStage` | `sub_4C811E` | `u32` |  |
| 258 | `（未命名）` | `sub_646C3A` | `u32` | ErrorBasketInfoEmpty |
| 259 | `（未命名）` | `sub_64436D` | `u32` |  |
| 261 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 262 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 263 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 264 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 265 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 266 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 267 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 268 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 269 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 270 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 271 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 272 | `CAIBattleComponent` | `sub_56299E` | `u16` | AIBattleNpcName%02d |
| 273 | `CPrepareStrategyAIBattle` | `sub_505C72` | `u8` |  |
| 274 | `CPrepareStrategyAIBattle` | `sub_5074C2` | `u8` | AIBattleNpcName%02d, OpenHiddenMonster, , 0); ; i = sub_45895A(v26,  |
| 275 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 276 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 277 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 278 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 279 | `CAIBattleComponent` | `sub_562191` | `u8 u16 u32` | AIBattleEventNpcRewardForDate, AIBattleEventNpcReward |
| 280 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 281 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 282 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 283 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 284 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 285 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 286 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 287 | `CUserMarketStage` | `sub_5E0CBA` | `u16 u32` | UMSuccessChageLucci |
| 288 | `CUserMarketStage` | `sub_5E0DBC` | `u16 u32 bytes` | UMSuccessBuyItem |
| 289 | `CUserMarketStage` | `sub_589C86` | `u32` | %s[%s] , UMItemExpired1, UMItemExpired2 |
| 290 | `CUserMarketStage` | `sub_589F59` | `u32` | [%s] , UMItemSold1 |
| 291 | `CUserMarketStage` | `sub_5DEC81` | `u32` |  |
| 292 | `（未命名）` | `sub_5AC6F9` | `u16 u32 u8 u16 u32 u16 u32` |  |
| 293 | `（未命名）` | `sub_5AC8D6` | `u16 u32 u8 u16 u32 u16` | NoSearchResult |
| 294 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 295 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 296 | `（未命名）` | `sub_5AEFAE` | `u8 u32` | MakeGuildSuccess, GuildCreatFail |
| 297 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 298 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 299 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 300 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 301 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 302 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 303 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 304 | `（未命名）` | `sub_5AE71D` | `u8` | IsExistGuild, GuildNameEnable |
| 305 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 306 | `（未命名）` | `sub_5C0586` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 307 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 308 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 309 ✱ | `CStage` | `sub_5B78E7` | `u32 u8 u32 u16 u32 u16 u32` |  |
| 310 | `（未命名）` | `sub_5BFE59` | `u32` |  |
| 332 | `CSquareStage` | `sub_5E9763` | `u16 bytes` |  |
| 342 | `CSquareStage` | `sub_5F09D7` | `u8 u32 u8` |  |
| 357 | `CLoginStageChina` | `sub_5CF2CD` | `u8` |  |
| 358 | `CLoginStageChina` | `sub_5CF44A` | `u8` |  |
| 359 | `CLoginStageChina` | `sub_5D0728` | `u8 u32 u8` | ECardPWAuthFail, ECardLockedWait, ECardPWLengthShort |

> 完整機器可讀版本：`tools/incoming2.json`。

### 4-B. 客戶端 → 伺服器（outgoing）

`payload 欄位序列` = **只計入同一封包物件**的寫入呼叫（依原始碼順序）。
型別定義見 §1.2：`u8`、`u16`、`u32`、`str16`（u16 長度 + bytes）、`bytes`（固定長度）。
共 180 個 id。

| id | 建構點 | payload 欄位序列 |
|---|---|---|
| 3 | `0x4b1a3f` | `str16 u8 str16` |
| 4 | `0x4b1cae` | `u8 str16 str16 u8 str16 str16 u8 u8 str16 u8 str16 str16 u8 str16 u8 str16 u8 str16 str16 str16 str16 str16 str16 u8` |
| 5 | `0x4c1124` | `u8 u32 u16 u16` |
| 6 | `0x4e75e8` | `u8 str16 u32` |
| 7 | `0x62d843` | `str16 str16` |
| 8 | `0x65879d` | `u8 u32 bytes u8 u32` |
| 9 | `0x4db48d` | `u32 u32` |
| 10 | `0x5cfa34` | `str16 u32` |
| 11 | `0x4e7e6a` | `u8 str16 str16 str16 str16 str16 u32 u32 u8` |
| 13 | `0x62f4f7` | `u32 u32 u32 u32` |
| 20 | `0x4cf61d` | `str16 str16` |
| 21 | `0x4d6f47` | `u16 u32 str16 u8 u16 u32 str16 u16 u32 str16 u8 u16 u32 str16` |
| 22 | `0x453f3b` | `u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16 u8 str16` |
| 29 | `0x4778c7` | `str16 str16 str16` |
| 32 | `0x5cb203` | `u8 str16 str16 u8 u32` |
| 34 | `0x4b7eb9` | `u8 str16 u8 str16` |
| 35 | `0x4b83f6` | `str16 str16 str16 str16 str16 u8 str16 str16` |
| 36 | `0x4b8fd3` | `str16 str16 u8` |
| 37 | `0x577b7d` | `u8 u8 str16 u32 u8 u32` |
| 43 | `0x5a3b6a` | `u8 u32 u32` |
| 44 | `0x59f41b` | `u8 u32 u32` |
| 45 | `0x4b0bcb` | `str16 str16 str16 str16` |
| 64 | `0x4c4798` | `u16` |
| 65 | `0x598bb3` | `u8 str16 str16 u8 str16 u8 str16 str16 u8 u8 str16` |
| 66 | `0x46f6df` | `str16 u8 str16 u8 str16 u8 str16 u8 u8 str16 u8 u8 str16 u8 str16 u8 str16 u8 str16 u8` |
| 67 | `0x4e3eeb` | `u16 u32 u16 u32` |
| 68 | `0x4cc4b0` | `str16 str16 str16 str16` |
| 70 | `0x4d036a` | `u8 str16 u8 str16 u8 str16 u8 str16 u8 str16` |
| 71 | `0x4c6177` | `u8` |
| 72 | `0x4c2765` | `u8 u8 u8 str16 u8 str16` |
| 73 | `0x4dbd68` | `u8 u8 u8 u8` |
| 74 | `0x67698a` | `u8 u8` |
| 75 | `0x4f0d01` | `u8 str16 str16 u8 u8 u8 u8 u8 str16 u8 u8 u8 str16 str16 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u32 str16 str16 u8 u8 u8 u8 u32` |
| 76 | `0x4e6c69` | `u16 u32 u8 str16 u8 u8 u16 u32 u8 u8 u8 u16 u32 u8 str16 u8 u8 u8` |
| 77 | `0x4e86e4` | `u8 u8 u8` |
| 79 | `0x4c4815` | `u16` |
| 80 | `0x4f2d3a` | `u8 u8 u8 u32` |
| 81 | `0x584602` | `u16 u32 u16 u32` |
| 83 | `0x4fdddb` | `str16 str16 u8 u8 str16 str16` |
| 85 | `0x4d3a76` | `u8 u8 u32` |
| 86 | `0x4d3ba3` | `u16 u16 u32` |
| 87 | `0x4d9fbe` | `u8 u8` |
| 88 | `0x4da048` | `u8 u8 u8 u8 u8 u8` |
| 89 | `0x505bd7` | `u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8` |
| 90 | `0x4da0c5` | `u8 u8` |
| 91 | `0x4d69c8` | `u32 u8 u32 u8` |
| 92 | `0x4d6180` | `u32 u8 u32 u8` |
| 93 | `0x4fd1c5` | `u32` |
| 94 | `0x4d6f47` | `str16 str16 str16` |
| 95 | `0x4d36ee` | `u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16 u8 u8 u8 u16` |
| 96 | `0x4f7858` | `u8 u8` |
| 97 | `0x4cf61d` | `str16 u32 u8 str16` |
| 98 | `0x4dab2e` | `u8` |
| 99 | `0x4d4213` | `u8 u16 u32 u32 u32` |
| 100 | `0x5c37ad` | `u8` |
| 101 | `0x5c42f1` | `str16` |
| 103 | `0x593dfd` | `u8 u8` |
| 104 | `0x4e1d7c` | `u16 u32 u8` |
| 105 | `0x488713` | `str16 u16 u8 str16 u8` |
| 109 | `0x44bdb6` | `u16 u8 u8 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u16 u32 u16 u8 u8 u16 u16 u8 u8 u16` |
| 113 | `0x44d5a7` | `u8 u16 u16 u8 u16 u16 u8 u8 u8 u32 u8 u16 u16 u8 u8 u8 u16 u16 u8 u8 u8 u8 u16 u16 u8 u32 u8 u16 u16 u8 u8 u8 u32 u8 str16 u8 u8 u16 u16 u8 u16 u16 u8 u16 u16 u32 u32 u8 u16 u16 u32 u32 u8 u16 u16 u8 u8 u8 u16 u16 u8 u8 u8 u16 u16 u32 u32` |
| 114 | `0x548d82` | `u16 u16 u16 u8 u8` |
| 115 | `0x552f46` | `u16 u16 u16 u16 u16 u16 u16 u16 u16 u16` |
| 116 | `0x55217b` | `u16 u16` |
| 117 | `0x462dcb` | `u16 u16 str16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u32 u16 u16 u16 u16 u16 u8 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u16 u16 u16 u16 u16 u8 u16 u16 u16 u16 u8 u16 u16 u16 u16 u16 u16 str16` |
| 118 | `0x5169b1` | `u16 u8 u8 u8 u8 u8 u16 u8 u8 u8 u8 u16 u8 u8 u8 u8 u16 u8 u8 u8 u8 u8 u16 u8 u8 u16 u8 u8 u8 u8` |
| 122 | `0x518caa` | `u8 u8 u8 u8` |
| 123 | `0x452b11` | `u8 str16` |
| 124 | `0x452fc9` | `u8 u8 u8` |
| 126 | `0x51a70f` | `u8 u8 u8 u8` |
| 127 | `0x548bf5` | `u8` |
| 128 | `0x516906` | `u8` |
| 129 | `0x450204` | `u8 u8 u8 u8 u8 u8 u8 u8 u8` |
| 130 | `0x51a93e` | `u8` |
| 131 | `0x51a83a` | `u8` |
| 132 | `0x520b4f` | `u16 u16 u8 u8 u8 u8 u16 u16 u8 u8 u8 u8` |
| 133 | `0x51d530` | `u8 u16 u16 u8 u16 u8 u8` |
| 134 | `0x546dff` | `u8 u32 u32 u8 u8` |
| 136 | `0x5176ea` | `u32 u32 u32 u32 u32` |
| 137 | `0x5fb44c` | `u16 bytes` |
| 138 | `0x5fc494` | `u16 u32` |
| 139 | `0x514bc6` | `u8 u8 u8 u8` |
| 140 | `0x533807` | `u8 u8 u8 u8 u8 u8 u8 u8` |
| 141 | `0x53401d` | `u8` |
| 142 | `0x608911` | `u8 u8 u8` |
| 144 | `0x60a86f` | `str16 u8 u8` |
| 145 | `0x53b635` | `u8 u8 u8` |
| 146 | `0x5167ab` | `u8` |
| 147 | `0x542671` | `u8 u8 u8 str16 u8 u8 u8 u32 u8 u8` |
| 148 | `0x5fe581` | `u8 u32 u8` |
| 149 | `0x439531` | `u8 u8 u32 u8 u32 u8 u32 u8 u32` |
| 150 | `0x5fe581` | `u8` |
| 154 | `0x45a05e` | `u16 u16 u16 u16` |
| 155 | `0x55868c` | `u16 u8 u8 u8 u8 u8 u8 u8 u8 u32` |
| 156 | `0x507a86` | `u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16` |
| 157 | `0x50d681` | `u16 u16 u16 u16 u16 u16 u16 u16 u16` |
| 159 | `0x561b10` | `u8 u16 u16` |
| 272 | `0x5844f1` | `u8 u8 u8` |
| 274 | `0x602373` | `u32 str16 u32` |
| 275 | `0x619d29` | `u8 u16 u32 u32` |
| 277 | `0x474790` | `u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8 u8` |
| 278 | `0x590677` | `u8 u8 u32 str16 u8 u8 u32 str16 u8 u8 u32 str16 u8 u8 u32 str16` |
| 279 | `0x4a77dc` | `u8 u8 u32 str16` |
| 283 | `0x57a0bb` | `u32 str16 str16 str16 str16 u8 u32 str16 str16 str16 u8` |
| 284 | `0x4aa48d` | `str16 str16 str16 str16` |
| 286 | `0x610886` | `u32 u32` |
| 287 | `0x4df000` | `u8 str16 str16 u8 str16 str16 u8 str16 str16` |
| 289 | `0x639d3a` | `u32` |
| 291 | `0x585efa` | `u32 u32 u32 u32 u32` |
| 292 | `0x598df5` | `str16` |
| 293 | `0x58d1eb` | `str16 str16 str16` |
| 300 | `0x499935` | `str16 str16 str16` |
| 301 | `0x497d38` | `str16 u8 str16 u8 str16 u8` |
| 302 | `0x498569` | `str16 u32` |
| 303 | `0x497da0` | `str16` |
| 306 | `0x4dcd28` | `u8 u8 u8` |
| 307 | `0x63dcd3` | `u8 str16 str16` |
| 308 | `0x63da1c` | `u8 u8` |
| 309 | `0x63e8ac` | `u8` |
| 310 | `0x647dc8` | `u32` |
| 313 | `0x612c03` | `u8` |
| 315 | `0x646201` | `u8 u32 u32 u32 u32` |
| 316 | `0x6451e1` | `u8` |
| 318 | `0x643138` | `u32 u8` |
| 320 | `0x57780c` | `u8` |
| 324 | `0x5dee00` | `u8 u8` |
| 325 | `0x4d27ea` | `str16 str16` |
| 326 | `0x4de6c3` | `u8 u8` |
| 327 | `0x5decbd` | `u8` |
| 328 | `0x5dd664` | `u8 u8 u16 u8` |
| 329 | `0x5e2669` | `u32 u32` |
| 330 | `0x5db948` | `u32` |
| 331 | `0x5dba7a` | `str16 u16 u8` |
| 332 | `0x5df3ea` | `u8 u32` |
| 333 | `0x5e491f` | `u32` |
| 335 | `0x5bccd0` | `u8 u32` |
| 336 | `0x5aa269` | `str16 u32 u8 u8` |
| 337 | `0x5b5b42` | `u32 u16` |
| 338 | `0x5b62e8` | `u8 u32 str16 u8 u32 u32 u8 u32 u32 u8 u32 str16 str16 u8 u32 u32` |
| 339 | `0x5b24d4` | `u8 u32 u16 str16 u8 u32 u16 str16 u8 u32 str16 u8 u32 str16 u16` |
| 340 | `0x5b882f` | `str16 u32 str16 u32` |
| 341 | `0x5ba0e0` | `str16 u32` |
| 342 | `0x5adb8b` | `str16 str16 str16 str16 str16 u32` |
| 343 | `0x5aa412` | `str16 str16 str16` |
| 344 | `0x5b9fce` | `u32 str16` |
| 345 | `0x5b9dd6` | `u32 u32 u32 u32 u32 u32` |
| 346 | `0x5af6c2` | `u32 u32 u32 u32 u32 u32` |
| 347 | `0x5b0e34` | `str16 u32 u32` |
| 348 | `0x5bc7c1` | `str16 u32 str16 u32` |
| 349 | `0x5acdc9` | `str16 str16` |
| 350 | `0x5b7637` | `str16 u32 str16 u32 str16 u32` |
| 352 | `0x5b0968` | `u32 u8 str16 u32 str16` |
| 353 | `0x5c1ae2` | `str16 str16` |
| 354 | `0x5c173b` | `str16 str16 u32 u32` |
| 355 | `0x5bfed0` | `str16` |
| 356 | `0x5b1fcb` | `u32 str16 u32 u32` |
| 357 | `0x4e0571` | `u8 str16 str16 u8 str16 str16 u8 str16 str16 u8 str16 str16` |
| 358 | `0x4dbf28` | `u32` |
| 359 | `0x4dc9e8` | `u32` |
| 363 | `0x4e1393` | `u32 bytes` |
| 364 | `0x488713` | `str16 str16 str16 str16 str16 str16` |
| 371 | `0x5e6595` | `u8 str16` |
| 373 | `0x5ea44f` | `u16 u8 u16 u16 u8 u16` |
| 374 | `0x5e9547` | `u16 u8` |
| 375 | `0x5ebb42` | `u16 u8 u8` |
| 376 | `0x5e632c` | `u16 u32 u8 u8` |
| 377 | `0x60278f` | `u32 u32` |
| 378 | `0x5ee11e` | `u16` |
| 379 | `0x5eba2c` | `u16 u16` |
| 380 | `0x5ef20b` | `u16 u16 u8` |
| 382 | `0x5eb200` | `u8 u8 u16 u8 u8` |
| 383 | `0x60278f` | `u32 u32` |
| 384 | `0x436d08` | `u8 u32 u32 str16 str16 u8 u32 u32 str16 str16 u8 u32 u32 str16 str16` |
| 385 | `0x5cf2cd` | `u8` |
| 386 | `0x5cf44a` | `u8 u8 u8` |
| 387 | `0x5d0728` | `u8 u8 str16` |
| 389 | `0x630792` | `u32` |
| 391 | `0x5e9a2e` | `u8` |
| 392 | `0x5fa01b` | `u16 u8` |
| 394 | `0x473b9d` | `u16 u16` |
