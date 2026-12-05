# BnB TW 3.4 — 伺服器實作（Bun + TypeScript）

> 這是第二階段的成果：以 [`01-wire-protocol.md`](01-wire-protocol.md) 的線路格式，
> 用 Bun 寫出一個**可連線、可登入**的伺服器骨架，並附上完整的自動化測試。

---

## 1. 跑起來

```bash
cd server
bun install          # 只有型別定義，執行期無依賴
bun run start        # 監聽 0.0.0.0:7000
bun test             # 139 個測試
```

環境變數：

| 變數 | 預設 | 說明 |
|---|---|---|
| `BNB_PORT` | `7000` | 遊戲 TCP 埠 |
| `BNB_HOST` | `0.0.0.0` | 綁定位址 |
| `BNB_DB` | `bnb.sqlite` | SQLite 檔；設成空字串 = 記憶體 |
| `BNB_TRACE` | `1` | 是否逐包印出解碼結果 |
| `BNB_STRICT_HEADER` | `1` | 是否檢查滾動 header byte |
| `BNB_AUTOCREATE` | `1` | 未知帳號是否自動建立（開發用） |

狀態頁在 `BNB_PORT + 1`（預設 <http://localhost:7001/>）：線上人數、封包統計、
最近 500 筆封包事件。

---

## 2. 目錄結構

```
server/
  src/
    protocol/wire.ts      CRC32/CRC8、chain XOR、代換表、buildPacket/parsePacket
    protocol/table.ts     Writer / Reader（u8 u16 u32 str16 bytes，全大端）
    protocol/opcodes.ts   由 tools/ 自動產生的 180 送出 / 239 收到 opcode 表
    protocol/decode.ts    依 opcode 表把 payload 解成欄位陣列（供 log 與 handler）
    protocol/outgoing.ts  伺服器→客戶端的封包編碼器
    net/packetSocket.ts   CPacketSocket 的替身：環形緩衝、握手、滾動 keyState
    session.ts            一條連線 = 一個 Session（狀態機 + 送包）
    handlers/             client→server 的 handler 註冊表
    db/store.ts           SQLite：accounts / sessions
    obs/log.ts            日誌 + 事件環形緩衝（狀態頁用）
    main.ts               Bun.listen + 狀態頁
  test/                   單元測試 + 端對端測試（模擬客戶端連 TCP）
```

---

## 3. 已驗證的行為

| 項目 | 測試 | 狀態 |
|---|---|---|
| CRC32（多項式 `0x04C11DB7`，MSB-first） | `wire.test.ts` | ✅ |
| CRC8（多項式 `0x107`） | `wire.test.ts` | ✅ |
| chain XOR 四個 degree 的加解密互逆 | `wire.test.ts` | ✅ |
| 代換表 `A = S⁻¹`（4096 組合） | `wire.test.ts` | ✅ |
| 四種 degree × 兩種 framing 的封包 round-trip | `wire.test.ts` | ✅ |
| 與 `ref/protocol.py` 的 200 組隨機向量逐位元組相同 | `vectors.test.ts` | ✅ |
| 滾動 header byte / keyState +3 / 握手推導 keyIdx | `packetSocket.test.ts` | ✅ |
| TCP 分片重組、壞 CRC、壞 header 的拒收 | `packetSocket.test.ts` | ✅ |
| 欄位遮罩（degree > 0 的 u8/u16/u32 與字串 run） | `wire.test.ts` §5 | ✅ |
| 模擬客戶端完成登入並收到 id 4 / 73 / 39 | `e2e.test.ts` | ✅ |
| id 4 登入成功封包帶著角色清單 | `e2e.test.ts` | ✅ |
| 錯誤密碼被拒但不斷線 | `e2e.test.ts` | ✅ |
| pcap 重組 + 線上封包解碼 | `pcap.test.ts` | ✅ |
| 重要送出封包的長度（id 4/30/12/50/7/73/186） | `outgoing.test.ts` | ✅ |
| `CISmartStream` 容器（原樣 / zlib / 壞 magic） | `outgoing.test.ts` | ✅ |
| 原樣容器的 byte 佈局與 `sub_7238D0` 一致 | `outgoing.test.ts` | ✅ |
| 每個已還原的送出 schema 都能自我往返解碼（206/206 exact 或 variant） | `schema.test.ts` | ✅ |
| 23 個多形狀 id 的**每一個**形狀都解得開 | `schema.test.ts` | ✅ |
| 每個 variant 形狀都能追回真實建構函式 | `schema_audit.test.ts`（跑 `verify_schema.py`） | ✅ |
| 未還原 sender 的 id 會標記而非亂猜 | `schema.test.ts` | ✅ |
| incoming 每個 id 都有 handler | `schema.test.ts` | ✅ |
| id 43/44 帳號檢查與註冊回應 | `outgoing.test.ts` | ✅ |
| 每個 handler 對截斷/垃圾 payload 都不拋例外 | `robust.test.ts` | ✅ |
| handler 只回自己的 id 或已知的主動推送 | `robust.test.ts` | ✅ |
| header byte 的交叉 salt（檢查 192 / 送出 102） | `packetSocket.test.ts` | ✅ |

```bash
$ bun test
 108 pass
 0 fail
```

---

## 4. 登入流程（目前實作）

```
client                          server
  │  id 4  u8 mode, str16 id, str16 pw
  ├──────────────────────────────►│  找帳號（可自動建立）→ 開 session 列
  │                               │
  │◄──────────────────────────────┤  id 4   u8 status（0 = ok）+ 角色清單
  │◄──────────────────────────────┤  id 73  u32 count = 0（PUserInfoResult 空包）
  │◄──────────────────────────────┤  id 39  CISmartStream（公告文字）
```

**id 4 成功封包的實際讀取順序**（`sub_5CFA34`，status = 0 分支）：

| 順序 | 型別 | 去向／條件 |
|---|---|---|
| 1 | `u8 status` | 0 = 成功 |
| 2 | `u8 a`, `u8 b` | **僅當客戶端版本 ≥ 5**（`sub_6550AD(5)`） |
| 3 | `u8 c` | `dword_8D1AC0 + 88` |
| 4 | `u16 serverIndex` | `dword_8D1790` |
| 5 | `str16 accountName` | |
| 6 | `u8 n` | 角色數量 |
| 7 | n × 角色 | `u32 id, u32 skin, str16 name, str16 guild, str16 title, u8, str16 partner, u32 level, u8, u16, u8, [u16 u16 當版本 ≥ 30], u32` |
| 8 | `u8 d` | `dword_8D1790 + 292` |
| 9 | 版本 ≥ 8 區塊 | `u32 n2 + n2×(u32,u16,u8,str16,u8)`；本專案送 `u8 0` 關閉 |
| 10 | `u8 e` | `+ 368` |
| 11 | `u16 f` | `+ 512` |

**status 對照表**（`sub_5CFA34` 的減法鏈）：

| status | 意義 | 後面讀什麼 | 客戶端行為 |
|---|---|---|---|
| 0 | 成功 | 見上表 | 進入角色選擇 |
| 1 | `ErrLoginNotRegistered` | — | 回首頁 |
| 2 | `ErrLoginAlready` | `str16` × n（n = 已登入角色數） | 顯示「已在線上」後斷線 |
| 3 | `ErrLoginUnknown` | — | 一般失敗訊息 |
| 4 | `ErrLoginConnectionForbidden` | `u8, u16, u16` | 顯示封鎖期限（`u16,u16` 皆 0 → 永久） |
| 5 | 新帳號 | `u8 n` + n×`u8` | 開新用戶對話框（選項清單） |
| 6 | — | — | 靜默忽略 |
| 7 | `ErrWrongReservedPwd` | — | 密碼錯誤 |

`outgoing.ts` 的 `LOGIN_STATUS`、`loginForbidden()`、`loginNewUser()` 就是這張表。

版本閘門由 `init.xml` 決定，所以伺服器採「全部關閉」的最低變體
（`loginSuccess()`）；若目標客戶端宣告版本 ≥ 5，改用 `loginSuccessV5()`
（多兩個 `u8`，其餘相同）。

選伺服器階段：

```
  │  id 7  （客戶端問「這個伺服器可以進嗎」）
  ├──────────────────────────────►│
  │◄──────────────────────────────┤  id 7  u8 status（14 = 可以進入）
```

status 對照表（`CSelectServerStage::sub_5D7652` 的 switch）：
`0` ErrCannotConnect、`2` PremiumRecommend、`4` ErrVersionMisMatch、
`5` ErrServerNotActive、`11` ErrCheckingServer、`12` AdultOnlyCh、
`13` NexClubRegNotice、**`14` = 通過**、`15` TournamentAlreadyStarted、
`16` 2PCannotEnterTournament。只有 `14` 會讓客戶端繼續往下走。

⚠️ 但 `case 14` 在顯示訊息**之前**會 `sub_7236A0(a2, Str)` 讀一個 `str16`。
所以 id 7 的成功回應是 `u8 14, str16 ""`，**不是**只有一個 byte；只送 status
會讓客戶端在 payload 邊界外讀字串。其他 status 只讀那一個 `u8`。
`serverStatus(14, '')` 已經照這個規則產生。

同樣的「條件式多讀」也出現在 **id 5（登出）**：`sub_5CE20D` 讀 `u8 status`，
status 0 時再讀一個 `u8`（`sub_5CD8C8` 用它選 `player+3*slot+1304` 的混淆格），
所以伺服器回 `u8 0, u8 slot` 才關閉連線。

聊天（客戶端 → 伺服器 id 20，伺服器 → 客戶端 id 30）：

```
  │  id 20  str16 text [, str16 arg] , u8 flag      ← 以 "//" 開頭才有第二個字串
  ├──────────────────────────────►│
  │◄──────────────────────────────┤  id 30  u16 count + count×(str16 line)
```

`CChatStage::sub_4CBCAD` 逐行讀 `str16` 並附加到聊天視窗，最後自己補上
`--- end of events ---`。所以**要讓文字出現在聊天框，送的是 id 30，不是 id 10**
（id 10 / 11 在 `CStage::sub_4E1393` 裡只被當成數值列表）。

`id 73` 現在有兩條路徑：帳號有角色時送**完整單筆記錄**（`userInfoSingle()`，153 bytes，
三個版本閘門全關），沒有角色時仍送 `u32 0`。兩者都是完整合法的封包——讀取器在 payload
用完時就停，所以短是安全的、長才會讀過頭。欄位順序見 `02-packet-structures.md` §3.1.2。

### 4.1 登入期的 id 42–46 子協定（新增帳號／檢查帳號）

`CLoginStageChina` 在「登入」之外還有一條**註冊**路線，這幾個 id 是配對的：

| id | 方向 | 欄位 | 說明 |
|---|---|---|---|
| 42 | S→C | `u8` | 建立帳號對話框的回應（`sub_5CCE90`，只讀一個 `u8`） |
| 43 | C→S | `u8, u32, u32` | **檢查帳號是否可用**（`sub_5A3B6A`；三個寫入器是 `+64`、`+72`、`+72`，所以是 `u8` 加兩個 `u32`，**不是字串**） |
| 44 | C→S | `u8, u32, u32` | **註冊帳號**（`sub_59F41B`；同樣 `u8` + 兩個 `u32`） |
| 45 | C→S | `u8` 或 `u8, str16 ×3` | 註冊訊息（`sub_5CEC84`）：**只有 status 2 才讀三個 str16**，其他分支一個都不讀 |

> ⚠ 早期這張表把 43/44 的「送出」欄位寫成 `u8 u8` 與裸 `u8`——那是**伺服器回覆**
> 的長度，不是客戶端送來的內容。兩者方向相反，長度也不同：客戶端送 9 bytes
> （`u8` + `u32` + `u32`），伺服器回 1~2 bytes。照舊表實作會讓解碼器把 9 bytes 的
> 封包標成 `[schema ran-out]`，看起來像客戶端亂送，其實是表錯了。
>
> 也因為名稱是以 **account id**（`u32`）傳過來、不是字串，開發伺服器無法把
> id 對到名字，所以 id 43 一律回 status 1（`ErrAlreadyId`）才是誠實的答案：
> 回 0（可用）會讓玩家填完資料後在登入時才失敗。

status 語意（`sub_5CE66D` 的字串表直接給出）：

| id 43 status | 字串 | 客戶端行為 |
|---|---|---|
| 0 | `ErrIdOk` | `sub_4B7B44(可用旗標)` → 繼續填寫資料 |
| 1 | `ErrAlreadyId` | 顯示「帳號已存在」 |
| 2 | `ErrInCheckingId` | 顯示「檢查中／檢查失敗」 |

| id 44 status | 字串 |
|---|---|
| 0 | `ErrInRegisteringId` |
| 2 | `ErrorAddSSN` |
| 其餘 | `ErrAlreadyId` |

**實務上開發伺服器可以只回 id 43 status 1（`ErrAlreadyId`）**，客戶端就會停在
「此帳號已存在」，不會進入需要真實帳號後端的註冊流程。`outgoing.ts` 的
`checkIdResult()` / `registerResult()` 就是這兩個回應。

其餘已知但尚未實作的 id 會落到 `handlers/misc.ts` 的「同 id 空回應」，
讓客戶端不會卡在等待狀態。

### 4.2 `SILENT_ACK` 只放「客戶端真的會送」的 id

空回應的意思對客戶端是「你的請求收到了，但沒東西給你」，所以只有**客戶端會送**
的 id 可以放在 `SILENT_ACK`。有兩類 id 被錯放在裡面，已移除，並由
`server/test/schema.test.ts` 的兩個測試永久把關：

| 類別 | id | 為什麼不能回 |
|---|---|---|
| 只出現在 **伺服器→客戶端** 表（`INCOMING`） | 16, 125, 196, 198, 201, 204, 206, 208, 211, 224, 235, 237, 240, 248, 267, 268, 269, 294, 297 | 回這些等於**假裝成伺服器主動推送**（頻道公告、timebomb、session 更新），比不回應更糟 |
| 客戶端根本不會送（沒有任何 `CSendPacket` 建構點） | 48, 58, 61, 189, 191, 250–254, 256, 314, 317, 322, 362, 365–367, 381 | handler 永遠不會被觸發，只是污染 id 空間 |

其中 `61` 特別值得記一筆：`sub_65539A(this, 61)` 看起來像送包，實際上是
「把 61 寫進設定表」，`CSendPacket` 從來沒用過 61。真正的 keepalive 只有
**id 64**（`sub_4C4798`，`u16` payload，且 `*(this+1049)` 保證只送一次）。

沒有 handler 的客戶端 id 現在會用 `warn` 記錄（每個 id 每條連線只記一次），
不再只是 trace。狀態頁的 `/api/stats` 會把這些 id 列在 `unhandled` 陣列裡：

```json
{"port":7931,"sessions":[{"id":3,"state":"authed","account":"erik","sent":3,"received":1}],
 "packets":{"4":2},"unhandled":[50],
 "unrouted":{"server-client-id":[50],"no-handler":[2000]},
 "pushGaps":[1,2,3,8,10,11,...]}
```

**這是接真實客戶端時最該盯的欄位**：`unhandled` 空 = 客戶端送來的每個 id 我們都認得；
非空 = 那些 id 需要補 handler（或代表 `opcodes.ts` 的還原有誤）。

`unrouted` 把同一個集合**按原因拆開**，因為兩種原因的修法完全不同：

| reason | 意思 | 要修什麼 |
|---|---|---|
| `server-client-id` | 客戶端送來一個 `INCOMING` 表裡「我們應該送」的 id | 方向搞錯，或表裡有不存在的條目 |
| `no-handler` | 兩個表都沒有 | 只是還沒實作 |

`pushGaps` 是反方向的同一個問題：`INCOMING` 有、但我們從來沒送過的 id。
每個都可能是「客戶端在等一個永遠不來的通知」的位置，所以直接列出來，
不必等實機封包一個一個發現。

> `reason` 用穩定代碼而不是訊息文字。訊息只是給人看的，之前改過一次措辭，
> 就讓 `/api/stats` 的計數默默變成空陣列（`test/e2e.test.ts` 現在會抓）。

**不該被空回應的 id**（已從 `SILENT_ACK` 移除）：

| id | 來源 | 原因 |
|---|---|---|
| 7 | `sub_62D843` / `sub_6589AD` | 上傳 `CA_Crash_info.nfo`；回一個 id 7 等於叫客戶端再傳一次 |
| 8 | `sub_65879D` / `sub_65941E` | 上傳 `Crash_CA.dmp`；理由同上 |
| 9 | `sub_4DAA8D` → `sub_65879D` | 伺服器要求上傳 crash dump 的某個位移；客戶端會回 **id 8**，回 id 9 沒意義 |
| 10 | `sub_65D2A1` → `sub_65CE39` | 整份伺服器清單。客戶端先讀 `u8`，非 0 才接一個 CISmartStream 並**寫成 `channel2_??.ssd`**；要送就送 `u8 0`（`serverListAbsent()`），空回應會讓那個 `u8` 讀不到 |
| 12 | `sub_5CDCEE` | 伺服器清單的增量片段，同樣由伺服器主動送 |
| 11 | `sub_4E7E6A` | session 通知（stream） |
| 13 | `sub_4E1393` 的 vtable `+192` | 各 stage 自行覆寫的鉤子，語意未定 |

這些封包只在崩潰或特定 UI 操作時出現，開發伺服器遇到時記錄下來即可，
不需要回應。

---

## 5. 尚未完成（給重寫的進度表）

重寫方案的目標是 **TypeScript + Bun + SQLite**（目前程式已經是這個組合）。
剩下的差距現在有數字，由 `tools/server_gap.py` 從**執行中的程式**量出來，
不是人工維護的清單：

```
client can send : 206        # outgoing3.json：客戶端真的會送出的 id
  handled by server: 37
  NOT handled      : 169
```

### 5.1 已完成的

| 項目 | 狀態 |
|---|---|
| 線路格式（CRC/代換/cipher degree/分幀） | ✅ 四種 degree 全部 round-trip，有數值測試 |
| 登入握手與 `id 4` | ✅ 含錯誤碼分支 |
| `id 73` 角色資訊 | ✅ `userInfoSingle()` 153 bytes，自洽走訪驗證；`count=0` 可用 |
| `id 43/44/45` 帳號檢查與註冊 | ✅ 以「不騙客戶端」為原則回報狀態 |
| `id 284/285/286/288 → 328`、`280 → 98`、`293 → 336` | ✅ 見 `handlers/market.ts` |
| 25 個空 payload 的客戶端封包 | ✅ 已列入 `outgoing3.json`（`writes: []`） |

### 5.2 還沒做的，依「不做會怎樣」排序

| 優先 | 項目 | 為什麼 |
|---|---|---|
| 1 | **大廳 / 房間 / 角色建立** | 登入後客戶端會停住等待；`Session.state` 已預留 |
| 2 | **id 73 短記錄的實機驗證** | 153 bytes 是推論，真客戶端可能要求 604 |
| 3 | 169 個未處理的客戶端 id | 多數是 UI 操作，不回應只會被忽略（見下） |
| 4 | 每個欄位的**語意**（哪個是房號／道具 id） | `docs/05` 已有型別與用途證據，但沒有命名 |
| 5 | 實機封包 | 握手公式只在模擬客戶端驗過 |

### 5.3 不要一次補滿 169 個

未處理的 id 目前的行為是「記錄一次警告然後忽略」（`Session.unknown`）。
對一個客戶端主動送出的封包，**忽略通常是安全的**——客戶端不會斷線，只是
那個操作沒反應。反過來，亂回一個封包會破壞狀態機。

真正需要「一定要回」的只有 14 個（`tools/replies.py` 的反應圖裡，伺服器送 X
之後客戶端會送 Y，而 Y 目前沒接）：`78, 118, 280, 284, 285, 286, 288, 293,
353, 356, 357, 358, 359, 29`。其中 280/284/285/286/288/293 這一輪已補。
剩下的集中在**公會**（353/356/357/358/359）與**使用者市場的列表查詢**。

> 判讀原則：**先看反應圖，再決定要不要寫 handler。** 沒有出現在反應圖裡的 id，
> 多半是「客戶端自己做完就算了」，硬回反而危險。

## 6. 已知修正

* `01-wire-protocol.md` §3.3 的「第一包送 `0x67`」是算錯的：
  `231 ^ 142 = 0xE7 ^ 0x8E = 0x69`。文件與程式都已更正，並有數值測試把關。
* `CStage::sub_4E1393` 不是唯一的派發表；每個 stage 都有自己的 `+184` 鏈
  （見 `02-packet-structures.md` §2.2），舊版把大量 id 誤標為 inline。
