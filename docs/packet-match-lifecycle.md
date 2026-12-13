# 房間至對戰：slot 狀態、開局、結算與回房

[主規格](packet-protocol.md) · [大廳、房間與 UDP](packet-gameplay.md) · [發送索引](packet-send-index.md) · [接收索引](packet-receive-index.md)

此頁追的是**這份 Client 消費的封包和狀態**，不是 Server 如何判斷、產生或排程這些資料。`cfg(n)` 指 `0x6550AD(n)`；地址是 PE VA。下方 schema 省略外框及 dispatcher 已讀掉的 `u16 opcode`；`blob[N]` 指一個獨立欄位，仍按 degree 套用 blob codec，不可拆為 N 次 scalar 讀取。

## 1. 進房後，slot 身分與增量更新

一般大廳的建房 `82`／加入 `83` 成功會排程 stage `12`。stage factory 用 `12` 建 Prepare、`13` 建 Game（[case 12／13](../CA.exe.c#L499787)）。這是應用程式內的 stage ID，**不是**封包 body 內另有同值欄位。`0x62F96A` 只設定目標 ID；實際重建 stage 是 [主迴圈 `0x627214`](../CA.exe.c#L488191) 呼叫 [0x63394B](../CA.exe.c#L499699)，新物件才裝進 `CMainWnd+180`。不能把 `82/83` 讀取完畢與 Prepare 初始化當成同一個步驟。外層 `0x6341F4` 先試兩種 typed registry 才交當前 stage：本頁的 opcode schema 全依對應 stage 的 dispatch 路徑而定。

Prepare 內的房間資料修改另走[雙向欄位覆核](#prepare-room-info-83-94)，不要把 C→S `83` 當成 Lobby 加入結果。

### 一般大廳在哪一步清空 roster？

[session reset `0x62D16E`](../CA.exe.c#L493984) 逐 slot 重設記錄：清除 `playerKey`／`CUser`、將 slot `+56/+68` 設回 `-1`，也把兩個本機玩家的 room slot 映射設回 `-1`（session `+368/+380`）。各條路徑的清除時機不同：

| 路徑 | reset 時機與後續 |
|---|---|
| 一般建房 C→S `80`／S→C `82` | [建房 builder `0x4F2D3A`](../CA.exe.c#L214394) 在建包前 reset；[成功 `82`](../CA.exe.c#L203790) 不再於該分支 reset，而是交一般 strategy `0x4F2EA6` 寫房間欄位並排程 Prepare。`82` 的成功 body 不含玩家記錄。 |
| S→C `83` 加入 | [讀完 `result` 即 reset](../CA.exe.c#L204249)，不只成功分支。成功時一般 strategy `0x4F2C4B` 讀一個房間旗標並排程 Prepare；`0x4E3FD9` 隨後從封包與大廳快取填房間欄位，不填玩家。 |
| S→C `84` 找空房 | [成功分支](../CA.exe.c#L204607) 讀完結果尾段後先 reset，再查大廳快取。找到房間記錄才交一般 strategy `0x4F2C2E` 排程 Prepare；這個 strategy 不讀玩家記錄。請求端＝C→S `77` 自動加入（[建包](../CA.exe.c#L206437)立 `+252(this,1)` 等待旗，應答清）。 |

這些是正常路徑的**本機狀態變更**。不要把 `86` 房間明細的八組顯示資料當成進房後的 roster 初始化。

<a id="tcp-收包在切-stage-時暫停不丟棄下一個-frame"></a>

### TCP 收包在切 stage 時暫停，不丟棄下一個 frame

- [主迴圈 `0x627214`](../CA.exe.c#L488191) 的 `CMainSystem` vtable `0x81AD40+12 → 0x62F371` 比較 `CMainSystem+16` 的目標 stage 與 `CMainWnd+188` 的當前 stage；有差異就先呼叫 factory。網路更新 vtable `+20 → 0x631BCB` 呼叫 [0x630E7D](../CA.exe.c#L497300)，先後處理 manager `+52/+56` 的兩個 TCP socket，再處理 UDP。TCP 與 UDP 不應用同一個排程假設。
- 每條 TCP 的 [0x630C3B](../CA.exe.c#L497166) **每次取 frame 前**也檢查目標 stage 是否等於當前 stage。socket vtable `0x818DBC+56 → 0x5FB0F5 →` [0x7250D0](../CA.exe.c#L713970) 一次取一包；回 `0` 才交 `CMainWnd` vtable `0x81B084+160 → 0x6341F4`。回 `1/2`（未啟用或未有完整資料）就暫停；其他非零是另一條錯誤處理路徑。成功只從接收緩衝移除這一個 frame，保留尚未消費的 bytes，RX counter 也只對成功 frame 遞增。
- 所以在同一條 socket 上，即使成功 `82/83` 與後續 `103` 已一起進入接收緩衝，前者排程 `12` 後，後者不會再送進舊 Lobby。主迴圈完成 stage 切換後才續讀。Prepare 進入 callback `0x80A354+160 →` [0x5022C1](../CA.exe.c#L226666) 以本地 session 已有的 slot 資料初始化畫面；這解釋**何時可開始消費**後續 slot 更新，但不能反推官方 Server 的第一包必為 `103`、`105` 或 `135`，也不能斷言每個進房流程都有完整快照。

### S→C `103`：建立／替換單一 slot 玩家

Session [dispatcher `0x4D9538`](../CA.exe.c#L192691) 遇 `103` 呼叫 stage vtable `+364`，PE `.rdata` 比對如下：

| Stage vtable | +364（103） | +372（104） |
|---|---|---|
| Session `0x80853C` | `0x4D91E0` → `CSetPlayerPacket` | `0x4D9BB1` |
| Slot `0x8086FC` | `0x4DA8AE` → `CSetPlayerOnPreparePacket` | `0x4D9BB1` |
| Prepare `0x80A354` | `0x4DA8AE` → `CSetPlayerOnPreparePacket` | `0x4FBB93` → `0x4D9BB1`，再重讀 opcode／slot 更新 Prepare UI |
| Game `0x80AE94` | `0x4D91E0` → `CSetPlayerPacket` | `0x518585` → `0x4D9BB1`，另做對戰物件處理 |

`CSetPlayerPacket` [0x437ED2](../CA.exe.c#L56458) **從 opcode 之後開始**讀：

```text
slot:u8
playerKey:u32
joinIndicator:u8
slotAttrA:u8
slotAttrB:u8
unassignedByte:u8
if joinIndicator != 0: extra:u8
slotBits:blob[3]
user:UserBody
postUserValue:u32
postUserFlag:u8
if cfg(13): str extraUserText; u32 extraUserValue
```

- `slot` 用來索引房內玩家；`playerKey` 儲入 `CUser+32`，由 [0x62C449](../CA.exe.c#L493309) 複製到 slot 記錄 `+12`，再以 `0x66272D` 比對本機玩家識別值建立「本機玩家序號 → 房內 slot」關聯。因此 room slot、玩家 key、及帳號文字是三種不同欄位；UDP `P(slot)` 取的是這個 slot key 的低 8 bits。
- `joinIndicator` 非零在 `0x4D95D2` 的分支可能顯示 `JoinSession`／`MasterJoinSession`；不是「是否附玩家資料」開關。**等於 0 照樣讀 `slotBits` 和 `UserBody`**，只是沒有 `extra`。`postUserValue` 在 wire 是 `u32`，呼叫 `0x4C408E` 時只用低位資料；不能按 Hex-Rays 的 `char` local 註解把封包縮成 `u8`。
- `slotAttrA` 寫 slot `+116`（`0x62B6B7`）；`slotAttrB` 寫 slot `+20`（`0x62B617`），與 Prepare `105` 最後一欄共用目的地。
- `slotBits` 的三個 byte 分別交 slot state 與 UI；Prepare 用第二個 byte 的 `&0x3F`、第三個 byte 的 `&0x1F` 選圖像屬性。第一 byte 的 `bit0` 經 `0x4F9108 / 0x5022C1` 路徑對應 slot 開關；`bit1` 是本機房主判斷 `0x62C6C5` 用的 bit，`bits[4:2]==1` 是 `0x4FCF18` 檢查的 Ready 狀態。不是把整個 `slotBits` 當 `u24be` 讀。

`UserBody` [0x4C42FB](../CA.exe.c#L174857) 由 caller 傳 `playerKey`；**本段不重讀** ID。未命名欄用 CUser 目的 offset 追溯，排列如下（不是 CUser 記憶體結構）：

| 次序 | Wire | CUser 消費位置／備註 |
|---|---|---|
| 1 | `str` | `+8`，供 `0x7256C0` 取玩家顯示名稱 |
| 2–4 | `u8,u8,u32` | `+36,+48,+60`；後兩欄與 `151` 的更新路徑交叉對上，見下方結算 |
| 5–9 | `u16,u32,u32,u32,u32` | `+84,+96,+156,+108,+72`；`+96` 的低 byte 在 `0x62C449` 另複製到 slot `+44` |
| 10–11 | `u8,u32` | `+180,+120`；第二欄不因 `cfg(30)` 而消失 |
| 12 | `[cfg(30): str]` | `+132` |
| 後綴 | `u16,u16,u16,[0x6214E5():u16]` | `+228,+240,+252`；最後一個有條件地消耗，這個 parser 不保存 |

`CSetPlayerOnPreparePacket` [0x438259](../CA.exe.c#L56623) 先讀完上面的 `CSetPlayerPacket`，**接當前 cursor**，再讀 `CSlotAccessoryPacket` [0x43801F](../CA.exe.c#L56523)：

```text
accessoryLead:u16   # 被消耗但未使用；這個位置不是外層 opcode
countA:u8; countA × (u8 index, u16 value)
countB:u8; countB × (u32,u32,u32)
u8, u8, u32
countC:u8; countC × (u32,u32,u32)
```

`0x4DA715` 把 A 組交給 slot 與其畫面（清理並重建九個 index 屬性）；不能把三張表都稱為同一種裝備。相同 accessory parser 在 `115` 特殊模式的 player record 尾端重用；**都有前導 `u16`**，不能因為當作內嵌區就省略。

### 其他已定位的 slot 更新

| S→C | 讀取和作用 |
|---|---|
| `104` | `u8 slot,u32 playerKey,u8 kicked`（`+372`）。共用 handler 讀滿 6 bytes；slot 高 bit 為 1 或超出 stage 的 slot 上限時不進入移除流程。對目前 slot 玩家可顯示離房／踢人訊息，之後才比對完整 `playerKey`；詳見下方。 |
| Prepare `105` | `u8 slot; blob[3] slotBits; u8 slotAttrB`（`+392→0x5012DD`）。先寫 slot `+20`（`0x62B617`），再對符合 Prepare 範圍的 slot 經 `0x62B3E1 → 0x62AECD` 寫入全部三個 byte。更新外觀及 Ready／房主判斷所讀的位元；**不建立玩家身分或本機映射**。Game `105 → 0x517851` 只有 `u8,blob[3]`，同樣寫入全部三個 byte，但不讀最後一 byte、不改 slot `+20`。 |
| Prepare `107` | `u8 (slot<<4 \| lowNibble),u8 attr,u8 (otherSlot<<4 \| attrNibble)`（`0x4FBE7D`）。low nibble 寫第三個 slot byte 的低位並更新圖像；最後一欄高 nibble `15` 時不更新第二個 slot。C→S `87` 有相似 nibble 排列，但只有**一個 byte**。 |
| Prepare `108` | `u8 slot,u8 selection,u8 trailing`（`+376→0x4FA757`）。selection 更新第二個 slot byte 的低六位與 UI；trailing 在此讀後不用。C→S `88` 只有 local player index 和 selection，**不是**三欄。 |
| Prepare `109` | `u8 (slot<<4 \| flags)`（`+396→0x4F9108`）；低 bit 更新 slot 開／關，非 Ready 值。對比 C→S `90` 的房主操作，不能當作同方向 echo。 |
| Session `135` | 固定 8 組 `(u8,u8)`（`0x4D921F`），分別寫 slot `+56/+68`；暫命名為 `ringGroup, ringStyle`：前值須在 `[0, floor(slotCount/2))`，後值須在 `1..6`（含兩端）；無效時相應欄寫 `-1`。兩欄供情侶戒指圖示選圖，不是玩家身分快照。 |
| Session `136`／`190` | `136` 讀 `u8`，寫 session `+1424`（`0x62A5B7`）。Prepare 用非零值顯示 `Etc/FireSessionIcon`（[載入](../CA.exe.c#L226889)、[繪製](../CA.exe.c#L221468)，房型 `15` 例外），與房主判斷 `0x62C6C5` 分開；官方旗標名稱與數值分級未知。`190` 讀 `u8 slot`，以 `0x62B617` 將 slot `+20` 設為 `1`。 |

**順序對本機有什麼影響？** 合成測試把 `103/105/135` 的六種排列送入原生 Prepare dispatcher，檢查每包結束時的 cursor、slot 記錄和本機映射。在一般分支中，`135` 先到或後到都不影響身分建立，`103/105` 也不覆寫它的兩欄。相反，`103` 與 `105` 都寫三個 `slotBits` 和 slot `+20`，所以同一 slot 以後到者為準。若 `105` 在 `103` 前先寫房主 bit，還沒有本機 slot 映射供 `0x62C6C5` 查詢；若 `103` 隨後帶不同的位元，會直接覆寫。因此「先能存 slot 狀態」不等於「玩家已進房」。測試替換畫面／物件依賴，未跑完整 UI，也不證明官方 Server 的發送順序或每個房間的初始封包集合。

### `104`：移除單一玩家與退出房間是兩層判斷

1. [共用 handler `0x4D9BB1`](../CA.exe.c#L193049) 先讀三欄。對合法 slot，若有目前玩家，`kicked` 非零可選 `BannedBySuperChief`，否則可選 `LeaveSession`；訊息判斷在 key 比對**之前**，不是移除成功的回報。`kicked` 不參與下面的身分比對。
2. [單一 slot 更新 `0x62D253`](../CA.exe.c#L494028) 比對完整 32-bit key；只有低 8 bits 相同不算匹配。匹配時，清掉 `slotBits[0]` 的 bit1（其餘位元與另兩個 byte 保留）、清除 key／`CUser`、相關本機映射及 slot `+32/+44/+116`。**slot `+20` 和 `135` 的 `+56/+68` 此時仍保留**；單一玩家離開不等同整房 reset。
3. key 不匹配時，一般頻道會走 [0x62D230](../CA.exe.c#L494020)，reset session 並排程 stage `11`。頻道類型 `80/81` 另有門檻：只有 `slot < session+332 所存的值` 才走同一復原路徑；等於或大於則不走。`115/368` 都將各自讀到的 `count` 存到這個欄位（[`115`](../CA.exe.c#L226239)、[`368`](../CA.exe.c#L226584)）。
4. [Prepare wrapper `0x4FBB93`](../CA.exe.c#L221847) 先取移除前的本機映射完整性，再呼叫共用 handler；然後重設 cursor，只重讀 opcode 和 slot 以更新對應畫面。如果本機玩家由「都有 slot」變成「至少一人沒有對應 slot」，另做整房 reset 並排程 Prepare 設定的返回 stage（通常 `11`，有分支是 `20`）。這層判斷不是只看 `kicked`。Game wrapper 則在共用 handler 後 [掃描 10 個 slot](../CA.exe.c#L248441)，清理已無 key、也無 `0x62A6DE` 替代狀態的對戰物件；它不走 Prepare 的畫面重讀流程。

<a id="135兩個-slot-欄位如何選情侶戒指圖示"></a>

### `135`：兩個 slot 欄位如何選情侶戒指圖示

[`0x4BAB58`](../CA.exe.c#L165844) 經 `0x62BF70 / 0x62BF8C` 取 slot `+56/+68`。第一欄為負時回 `-1`，否則計算 `ringGroup + 4 * (ringStyle - 1)`。[`CGameSlotFanfare` 的繪製分支](../CA.exe.c#L165925) 以 **unsigned** 檢查結果是否在 `0..23` 內，再把結果當 `Item/ItemCoupleRing_S` 的 frame 索引；例如 `(2,4)` 選 `14`，`(-1,3)` 不繪製。這解釋兩欄是圖示的分組與樣式選值，**Client 不用它們查找伴侶玩家的 room slot 或 ID**，也不能反推 Server 如何配對或分派樣式。

### 離房、踢人請求與投票不是同一個封包

- **C→S `78`**：[共用離房 helper `0x62F476`](../CA.exe.c#L495895) 先 reset session，再送**無 body** 的 `78`。欲返回哪個 stage 由 caller 先排程，不在封包內。`104` 的 key 不符復原路徑及 Prepare 的本機 slot 遺失路徑都可呼叫它；因此送 `78` 不一定來自玩家按下離房。Game 返回 Square 的 `0x62F4B5` 也先 reset，但送的是 **C→S `368`**，不是 `78` 或 S→C `368` 的開局 body。
- **C→S `91`**：[Prepare 請求 `0x5031B5`](../CA.exe.c#L227334) 寫 `u32 targetPlayerKey,u8 hasSuperChief`。首欄是以目標 slot 查出的完整 key，不是 slot 編號；第二欄 `0x62B409` 判斷任一本機玩家是否有 `Item/SuperChief`（[`0x62AD69`](../CA.exe.c#L491811)）。例如 Prepare 的文字指令路徑先確認本機具房主 bit、以名稱找同房玩家、排除本機玩家，再呼叫這個 builder。這些是 Client 的送出條件，不是 Server 的權限規則，也無法由此判斷是否一定進入投票。
- **S→C `112` → C→S `92`**：[Prepare `0x502AE6`](../CA.exe.c#L226995) 讀 `u32 targetPlayerKey,str displayText`，依**完整 key** 查房內記錄，並要求該 slot 有 `CUser` 才顯示 `BanAgree` 對話框。然後 `92` 寫 `u32 targetPlayerKey,u8 agree`，`1` 是肯定、`0` 是否定；查無玩家或 slot 沒有 `CUser` 時**仍回 `92`，但固定寫 `0`**。`displayText` 用於對話框，不代替 key 查找。ChattingStage `0x4D6180` 也有同樣的讀寫順序。

[Prepare `113` handler `0x504DBE`](../CA.exe.c#L228588) 先讀 `u8 subtype`。`2/3/5` 才再讀 `str`；`0/1/7` 在本 handler 都沒有尾欄。Client 用的訊息資源如下，不等於 Server 的投票門檻或處分規則：

| `113` subtype | 尾欄 | Client 訊息資源 |
|---|---|---|
| `0` / `1` | 無 | `SendBanMsg` / `ProcessBanMsg` |
| `2` / `3` / `5` | `str` | `BanUser` / `CannotBan` / `BanReflect`；`3` 在本機是房主時另更新按名稱記錄的次數 |
| `7` | 無 | `CannotBanInPlayWith` |

`113` 的訊息路徑本身不做 `104` 的 roster 移除。另有兩類 Prepare 的伺服端通知會讓本機離房：

| S→C | Prepare 讀取與後續 |
|---|---|
| `118` → [0x502D04](../CA.exe.c#L227092) | `u8 subtype`。`0/1` 多讀 `u16 warningValue`（傳給警告訊息格式化器，單位未確認），只提示，不送 `78`。`2/3/4` 無尾欄，分別走 `BanChiefNotStart` / `BanChiefOddSlot` / `BanChiefNoPlay`，reset 並排程返回 stage，接著由 `0x62F476` 再 reset、送 `78`。其他值在此 handler 不讀尾欄、不走離房分支。 |
| `119` → [0x4FD63F](../CA.exe.c#L223287) | `u8 reason`，進 handler 即 reset；`0/1/2` 對應 `BanCauseNoChief` / `BanCauseNoPlayerInPlayWith` / `BanCauseLoseTournament`。即使值不在 `0..2`，仍排程返回 stage 並呼叫 `0x62F476`。 |

另見 [`CChattingStage::0x4D846F`](../CA.exe.c#L191759) 的 `119 → 0x4D496D`，只對 `0/1` 顯示特定提示；不是上表的 Prepare handler。reason 對應不應放進跨 stage 的全域字典。

以上 RX schema 描述 Prepare 的第一層 handler。PE 在 `112/113/118/119` 的 handler 返回後還會清 cursor 並走共用 Session/Chat 分派；離線 cursor 驗證停在這次 rewind 之前，未模擬完整 UI。這些路徑也不能證明官方 Server 固定先送 `113` 再送 `104`，或一定等待 `78` 才更新其他玩家。


<a id="prepare-room-info-83-94"></a>

### Prepare 修改房間資料：C→S `83` 與 S→C `94`

這是 Prepare 的房間資料路徑，**不是** [Lobby S→C `83` 加入結果](packet-gameplay.md)，也不是 [Chatting C→S `94` 房名路徑](packet-flows.md#bootstrap-filter-consumption)。以下 `str` 為一般封包字串，不是 RX `51` SmartStream 裡的 `str32`。欄位表不含外框和 opcode。

| 方向／入口 | Body 與分支 |
|---|---|
| **C→S `83`，短版 [`0x4FDEBA`](../CA.exe.c#L223748)** | `str title; str password`。靜態路由 [`0x502974`](../CA.exe.c#L226934) 對頻道類別 `43..71` 走 Ladder 對話框 [`0x4FF97B`](../CA.exe.c#L224881)，在接受、資料有變更時呼叫短版。 |
| **C→S `83`，長版 [`0x4FDDDB`](../CA.exe.c#L223703)** | `str title; str password; u8 roomOption; u8 roomType`。同一入口對類別 `78` 走 Mission 對話框 [`0x4FFC8D`](../CA.exe.c#L225013)，其他非 `80/81` 類別走 [`0x4FF6D0`](../CA.exe.c#L224791)。後者依現有 `roomType` 和 `cfg(61)` 選對話框。`80/81` 在**此 UI 入口**不呼叫三支編輯路徑，不能外推為永遠不發。 |
| **S→C `94`，Prepare [`0x5053AF`](../CA.exe.c#L228895) → [`0x501DBA`](../CA.exe.c#L226442)** | 類別 `43..71`、`80`、`81` 只讀 `str title; str password`（[`0x4FDF83`](../CA.exe.c#L223791)）；其餘走長版 [`0x4FE0FE`](../CA.exe.c#L223876)，同順序再讀 `u8 roomOption; u8 roomType`。由本機頻道類別分派，**不是**由 `option`、封包長度或 TX 分支猜測。 |

**欄位語意來自 Client。** 兩個字串來自房間編輯對話框的標題與密碼欄，不是 RX `51` 詞表的兩欄。RX `94` 兩版都更新 Session `+444` 標題、`+1208` 密碼（[`0x62C8E2`](../CA.exe.c#L493588)、[`0x62C843`](../CA.exe.c#L493567)），值不同可顯示 `RoomInfoChanged`。長版另由 `0x62B5CA/0x62A785` 寫入 `+420`（protected）與 `+1372`；短版保留這兩處。`roomOption` 是**本地房間選項**：Mission caller 從控制項 `==4` 產生 `0/1`，一般 caller 可因對話框及 `cfg(31)` 取得 `2`，不能定義成全域布林。`roomType` 與 [`0x4F994B`](../CA.exe.c#L220089) 的本地分類／更新相連；完整值域與 Server 規則仍未定。

**14 次建包＋28 次不建包。** 原生 `0x62C6C5` 查是否有本地玩家對應到 `slotBits[0] & 2`；用 slot 查詢替身測無本地玩家、無房主 bit、有房主 bit（遇首個命中即停）。兩個 builder 皆在通過後呼叫零組、非零組過濾器，但**不根據兩次回值阻擋，也不採用正規化後的副本**。以 RX `51` 載入的 ASCII 詞表實測四種回值組合；送出的原標題保留大小寫及 `-`，第二個字串不經這兩次比對。唯一實測到的建包前標題改動是 byte 長度 `>22` 時截成前 **21** bytes；21／22 都原樣送。長版另核對兩個尾值只寫低 8 bits。測試比對的是送出入口的 **degree 2 body**（含編碼後 opcode），沒有進入傳輸。

**16 次 RX handler 重播。** 走 `0x5053AF` 的原生分派與實際欄位 readers，覆蓋類別 `42/43/71/72/79/80/81/82`，每類先更新再重播同值。以多餘 byte 核對游標：短版不讀候選尾兩欄；長版讀完兩欄但不多讀；兩版進 Session 父層前都將游標清零。Session 標題、密碼與數值經本地 accessor 核對，只有資料有變才呼叫通知入口。頻道類別來源、通知呈現、父層分派及 UI 後段有替身；不讀成逐筆線上成對記錄，也不證明 `94` 必是 `83` 的直接 ACK 或廣播，更不證明 Server 的房主授權、密碼政策、字元編碼或長度上限。

## 2. Prepare：Ready／房主 Start 與地圖同步

Prepare UI 的按鈕 `3500/0xDAC` 在 [0x503F26](../CA.exe.c#L227985) 查房主狀態。房主走 `0x4FD1C5`，其他玩家走 `0x4FCF18`；有本地檢查、不保證每次按下都送。

- **C→S `85` Ready：**[0x4FCF18](../CA.exe.c#L222844) 確認本機玩家皆有 slot（`0x62C59C`）並檢查 `slotBits[0]` 的狀態群組，送 `u8 ready (0/1); u32 eventCacheStamp`。成功入列後 Prepare pending 設 `4`，關閉部分按鈕。`0x6213C4()` 是此 send 分支的額外前提。`eventCacheStamp` 與 Start 共用，來自 `0x9192AC+136`；`0x650B00` 保存事件 SmartStream 的編碼區塊校驗值，不是帳號 ID；見下方[三個值的來源與用途](#三個-u32-各自的來源與用途)。
- **C→S `93` Start：**[0x4FD1C5](../CA.exe.c#L222998) 先檢查本地能否開始，再讓 [0x50B1C6](../CA.exe.c#L234086) 寫地圖段，最後 `u32 eventCacheStamp`；成功入列後 pending 設 `3`。發送索引僅列到**最後一個**顯式 writer，地圖段由 virtual writer 寫入，不是空的。PE `CSendPacket` vtable `0x818EB4` 的 `+32/+40` 確認是 `u8/u32` writers。

```text
u32 selectedMapIndex
u32 mapProperty     # sub_50953B(selectedMapIndex)，不直接命名地圖 ID
u8  zero            # builder 固定寫 0，未證實為保留欄位
u32 requestedMapIndex  # 可能與 selectedMapIndex 不同（隨機地圖分支）
u8  mapGroupCheck   # !sub_50AC53(selectedMapIndex)
if sub_62A749(session) != 0 and (randomSelection || mapProperty != 0):
  u8 mapDataCode
  if mapDataCode == 0: u32 mapDataCrc
u32 eventCacheStamp
```

`mapDataCode` 為 `1` 的分支並非都代表 random：還包括本地資料不存在或該地圖不需比對的路徑；只有 `0` 分支對本地 `map/…` 資料取 `0x6F2400(0,data,len)`，這是遊戲地圖核對欄，不是外框 CRC。

### Prepare 的 pending 不等於逐包 ACK

`CPrepareStage+10220`（`this[2555]`）是本機待處理狀態，不是封包欄位或請求序號。下表限一般 Prepare；`CPrepareStagePractice` 的同名 handler 不一定有相同條件。

| pending | 設定端 | 一般 Prepare 可清除它的路徑 |
|---|---|---|
| `1` | C→S `86` 地圖變更，[`0x4F9562`](../CA.exe.c#L219882) 寫 `u16 mapProperty,u32 selectedMapIndex`，房主且成功入列才設。不是 S→C `86` 的大廳房間明細。 | S→C [`111 → 0x4FA2E6`](../CA.exe.c#L220688) 讀 `u16 mapProperty,u32 mapIndex`，更新地圖後只清 `1`。 |
| `2` | C→S `90`，[`0x4F975D`](../CA.exe.c#L219978) 要求房主且成功入列，送 `u8 (roomSlot<<4 \| flags)`。 | S→C [`109 → 0x4F9108`](../CA.exe.c#L219646) 更新 slot 的 bit0；**本機是房主**才清 `2`，不要求更新的是房主自己的 slot。`105` 的 bit0 變動分支也能清 `2`。 |
| `3` | C→S `93` Start，成功入列。 | S→C [`114 → 0x50151A`](../CA.exe.c#L226014) 只清 `3`，然後讀 `u8 result`。例如 `0` 仍向按鈕 callback 傳 `0`（禁用）；不會因此切到 Game。 |
| `4` | C→S `85` Ready，成功入列。 | S→C `105` 可清除，見下方條件；其他人的 `105` 不會走本機 slot 清除分支。 |
| `5` | C→S `88`，[`0x4F9697`](../CA.exe.c#L219940) 寫 `u8 localPlayerIndex,u8 selection`，有本機 slot 映射且入列成功才設。 | S→C [`108 → 0x4FA757`](../CA.exe.c#L220933) 的第一欄是 **room slot**；它匹配任一本機玩家的 slot 映射，才清 `5`。非本機 slot 的外觀仍可更新。 |
| `6` | C→S `87`，[`0x4F95F2`](../CA.exe.c#L219910) 寫 `u8 (localPlayerIndex<<4 \| selectionNibble)`，成功入列才設。 | S→C [`107 → 0x4FBE7D`](../CA.exe.c#L222003) 的首欄高 nibble 改為 **room slot**；其 slot 記錄 `+32` 是本機玩家旗標，非零才清 `6`。第三欄的可選第二 slot 不參與這個判斷。 |

**`111` 的兩欄不能合成一個 ID。** `mapProperty` 保留完整 16 bits，寫入 session `+432` 與本機 context `+280`；`mapIndex` 原值交地圖畫面更新，選圖快取則另經 `0x5094B0`，索引無效時存 `0`。`111` 不改其他 pending 值。

**`105` 不檢查 pending 是否等於 `4`。** [`0x5012DD`](../CA.exe.c#L225913) 比較更新前後的 slot bit0：如果 bit0 不變，且更新的是本機玩家映射到的 slot，該分支直接把現有 pending 清為 `0`，不只 Ready。bit0 有變化則走另一分支，只在本機是房主且 pending 為 `2` 時清除。後續 UI 仍可禁用按鈕，例如本機 slot 的 `slotBits[0] & 0x1C == 0x1C`。因此 **pending 歸零不等於按鈕一定重新啟用**。

另有 [`280 → 0x4F8A00`](../CA.exe.c#L219106)：只讀 `u8 result`；`0` 直接把 pending 歸零，非零保留；該 handler 不呼叫按鈕 callback。這些都是 Client 的狀態變更條件，不能當作 Server 對各個請求回覆的唯一對應或發包順序。

<a id="練習房-preparepracticeai-slot-與難度"></a>

### 練習房 PreparePractice：AI slot 與難度

**如何進入。** Lobby 的 **S→C `90`** 走 [`0x4EC5C2`](../CA.exe.c#L209302) → [`0x4E693D`](../CA.exe.c#L204901)，先讀 `u8 result`。`result==0` 時透過 Lobby strategy vtable `+52` 呼叫成功路徑；**NormalLobbyStrategy** 的目標是 [`0x4F2C80`](../CA.exe.c#L214358)，續讀 `u16,u32`（首欄讀滿兩 bytes，但完整值交 `0x62B5D5` 寫入 session `+392` 的受保護欄位；第二欄寫入 `+416`），設定 `sessionType=15` 並排程 stage `18`。這不是 C→S `90` 的房主開關 slot。從 Game 回來則看 [`156`](#return-to-room-156)：一般頻道的回房分支在 `sessionType==15 && cfg(34)==0` 時回到 `18`，不是重新走 Lobby `90`。

[stage factory](../CA.exe.c#L499839) 以 [`0x4F70F5`](../CA.exe.c#L217844) 建立此階段。PE 的 vtable `0x809C5C+184 →` [`0x4F79F4`](../CA.exe.c#L218277) 直接接管下列四包；其餘先把 cursor 歸零交回一般 Prepare `0x5053AF`，其中 `103` 返回後另呼叫 `0x4FA384`。

| S→C／處理器 | 練習房 payload（opcode 之後）與狀態更新 |
|---|---|
| `105` → `+392` → [`0x4F749F`](../CA.exe.c#L218039) | `u8 roomSlot, raw[3] slotBits, u8 hasAI, [hasAI!=0: u16 level]`。先檢查 `roomSlot < stage[2549]`，通過才讀其餘欄位。更新 `slotBits`；第五個 body byte **不是**一般 Prepare 寫到 slot `+20` 的 `slotAttrB`。`hasAI!=0` 寫入 AI 記錄，否則清除。對 pending 的判斷仍分兩路：bit0 變動時，僅本機房主可清 `2`；bit0 不變且 slot 映射到本機玩家時，清任何 pending。 |
| `108` → `+376` → [`0x4F73BC`](../CA.exe.c#L218009) | `u8 roomSlot,u8 selection,u8 ignored`。更新 `slotBits[1]` 的低 6 bits。仍對本機映射做對應的 UI 更新，但**清 `5` 不要求 slot 屬於本機**，這點與一般 Prepare 不同。 |
| `109` → `+396` → [`0x4F76FB`](../CA.exe.c#L218135) | `u8 (roomSlot<<4 \| flags), [flags==0: u16 level]`。用 `flags` 的 bit0 取代 `slotBits[0]` 的 bit0；整個低 nibble 為 `0` 才讀難度並設 AI，任一低 nibble bit 非零即清 AI。僅本機房主可清 pending `2`。 |
| `110` → [`0x4F7693`](../CA.exe.c#L218115) | `u8 roomSlot,u16 level`。兩欄都先讀；**只更新已啟用的 AI slot**，且只清 pending `8`，再呼叫按鈕更新（參數為 `pending==0`）。若 slot 沒有啟用 AI，不建立記錄，也不改 pending。 |

AI 使用 session `+476` 指向的獨立陣列，每 slot 12 bytes；[`0x62A409`](../CA.exe.c#L490887) 在上列路徑存 `(1,0,level)`，清除則存 `(0,0,-1)`。`0x62A6DE` 先檢查 slot 是否在範圍內，再讀記錄的第一個 dword；`level` 並非 `slotBits` 的欄位。

**C→S `96`：按鈕送方向，不送目標難度。** [`0x4F7991`](../CA.exe.c#L218254) 將 `3600..3607`／`3700..3707` 轉成 `roomSlot=0..7`，再由 [`0x4F7858`](../CA.exe.c#L218189) 寫 `u8 roomSlot,u8 direction`（上調 `1`、下調 `0`）。需要 pending 為 `0`、本機玩家都有 slot 映射、本機玩家數為 `1` 或 `2` 且目標 slot 有啟用 AI。下調要求目前 `level>1`，上調要求 `level<31`。符合映射檢查卻不是 `1` 或 `2` 人時，走排程離開／session reset，而不是建立 `96`。送出路徑本身不先改本機 `level`。

[`0x661042`](../CA.exe.c#L541086) 以無號 `timeGetTime() - 上次通過時間` 判斷，低於 `200 ms` 返回 `0`。通過時若 manager `+40` 有 transport 才呼叫其 vtable `+80`；**即使 transport 不存在，或 callback 回傳 `0`，helper 仍更新時間並返回非零**。呼叫端只看這個回傳值，據此設 pending `8` 並傳 `0` 給按鈕更新。這不代表已入列或送達，也不能據此推斷 Server 保證以 `110` 回覆。離線測試覆蓋 15 組接收與 7 組按鈕／節流分支；Lobby 進入與 Game 回房條件依靜態分析。

### S→C `115`：切換到 Game 的地圖與玩家狀態段

[Prepare dispatcher](../CA.exe.c#L228895) `115→` [0x5015A8](../CA.exe.c#L226068)。通過地圖與本地載入檢查才排程 stage `13`。`114→0x50151A` 只先清除 Start pending `3`（若有），再依 `u8 result` 走按鈕或提示邏輯；不是開局 body。`116→0x4FCE8B` 讀的是房名 `str`，也不能與 `115` 互換。`368→` [0x501DF4](../CA.exe.c#L226451) 是 `cfg(56)` 才走的替代 schema，不能用 `115` decoder 代替。

1. 兩者先清理本地準備狀態；若 `0x62136D() || 0x6214C9() || 0x6214D7()`（Ladder 或特殊 Tournament 相關路徑），先有 **10 個** slot records：`u8 slotMarker`；非零僅 `blob[3] slotBits`；零則 `u32 playerKey, UserBody, blob[3] slotBits, u8 slotAttrA, [cfg(13): str,u32], AccessoryBlock`。這段**不是一般模式的固定 10 slots**，`slotMarker` 也不是普通 `1=present`。一般模式需保留先前的玩家狀態；進房發送端是否總以 `103/105` 逐個派送、及初始順序仍待封包樣本。
2. 兩者都有 `u32 roundContext, u16 mapNameIndex, str mapText, u32 mapSelector, u8 attrA, u8 attrB, u8 count`。`mapNameIndex` 索引 `0x52E70C` 的本地名稱，`mapText` 經 `_mbsnbcmp` 與本地名稱比對（用封包字串長度），`mapSelector` 經 `0x5094E2` 核對地圖可用性。`115` 在檢查後才讀最後三個 `u8`，`368` 在檢查前就讀。`roundContext` 存 session `+564`，已確認用作本地地圖隨機狀態的種子之一；不是 `137` 的計時欄。
3. `115` 重複 `count` 筆 `u8 slot,u8 attr104,u8 attr80,u8 attr92,u8 ignored,u32 userValue`；`368` 重複 `u8 slot,u8 attr80,u8 attr92,u32 userValue`，另在本機把 `attr104` 設 `0`。這三個 attr 按每 slot 的內部目標 offset 命名；`userValue` 以 signed ≥0 才更新玩家。
4. 對 slot `0..7` 呼叫 Prepare vtable `+408 →` [0x4F951C](../CA.exe.c#L219861)。若 `playerKey != 0`，要求該 slot 的 `attr80 != -1`；若 `playerKey == 0`，則 `attr80 < 0` 或 `0x62A6DE(slot) != 0` 才通過。`0x62A6DE` 查的是另一張每 slot 狀態表（不是 wire 讀取）。八個都通過後才讀 `u8 hasEventData`，非零再解析 `smart` (`0x650C37`)；編碼區塊的 stamp 不同時才重建事件表並嘗試寫入 `esfn.ssd` 事件快取。同一資料源的 stamp 在 C→S Ready／Start 送出。拒絕路徑可能提早退出，**Client 沒讀到某個尾欄位，不表示正常 wire 可以省略**。

<a id="3-game從載入到真正開始"></a>

## 3. Game：從載入到真正開始

Game `137 → 0x51EE2C →` [0x51DE10](../CA.exe.c#L252922)；`369 → 0x52110A` 只在 `cfg(56)` 時先重設 UDP peer 狀態，再使用**同一個** `0x51DE10` payload。這是在 stage `13` 已建立後啟用時鐘、播放開始 glyph、建 peer 的階段；不能把 `115` 與 `137` 當成同一種開始包。

```text
u32 clockArgument                  # 交給兩份 0x50C54F 計時物件的 +20
u32 gameToken                      # UDP T = low8(gameToken)，不是 prefix seed
u32 timerA; u32 timerB              # 各乘 1000 存入內部 timer
u8 tickMode                        # 非零選 30，否則選組態值
u32 udpServerIPv4; u16 udpServerPort
u8 localPeerAttribute
repeat localGameObjectSlotCount + 2:
  u8 peerPresent
  if peerPresent != 0: 3 × (u32 peerIPv4,u16 peerPort)
```

- 迴圈上限以 `0x50CF08()+2` 從本地已載入對戰物件取出，**不是 wire count**。UDP server IPv4 為 0 不設遠端 endpoint，但仍讀 port 和 `localPeerAttribute`。收到 absent 可移除原 slot；非零才讀三組位址，本地可用該 slot 時才交 `0x676434` 配置。不表示每筆地址都會上線或轉送。
- `0x50C54F` 以 `timeGetTime() - (RTT 平均 >> 1)` 初始化時間基準；`clockArgument` 是另存的值，**並非**直接把 wire 整數當 `timeGetTime()` 寫入。`137` 後重置 UDP 前次序號的八個 byte 為 255。用低 8 位做 UDP token 檢查的規則見[玩法頁](packet-gameplay.md#3-udp-gameplay-dispatcher-0x51bddd)。
- `171 → 0x5209CD` 另讀 `u32 clockArgument,u32 extraA,u32 extraB,u8 trailing`，設 `GameStage+10624=1`、初始化計時並更新角色；`trailing` 在這條路徑讀後未使用。PE `0x51BDDD` 入口連續呼叫 `516970` 和 `516986`，各用既有 GameStage 狀態擋 UDP；其中 `516986` 為 `this[2637]==2 && this[2656]==0`。因此 `171` 在這個模式解除其中一個前置條件，未證明每局都必須先收 `171`。

<a id="三個-u32-各自的來源與用途"></a>

### 三個 `u32` 各自的來源與用途

| 欄位 | 已追到的 Client 資料流 |
|---|---|
| `roundContext`（S→C `115/368`） | [0x62A67A](../CA.exe.c#L491135) 存 session `+564`；[0x60967B](../CA.exe.c#L460941) 取到地圖物件的 `+8`。在隨機道具選取分支 [0x608AA5](../CA.exe.c#L460306)，該副本每次更新為 `(214013 × state + 2531011) mod 2^32`，以 `(state >> 16) & 0x7FFF` 查道具表。`0x52CD14` 另複製一份給地圖 `Game/Bat` 生成路徑，`0x52E1BA` 在該路徑推進副本；它不是全域 CRT `rand()` 種子，`0x43EE6C` 另用本地 `timeGetTime()` 呼叫 `srand`。這能確認**部分本地 RNG 的種子**，不代表每種道具都走這條路或 Server 分配結果可由此推定。 |
| `clockArgument`（S→C `137/369/171`） | [0x50C54F](../CA.exe.c#L235228) 把它原樣存 `CGameClock+20`，本地 tick 基準則另存 `+16`。一般讀表時間的 [0x50C473](../CA.exe.c#L235138) 用 `now − [+16]`（暫停窗口例外），不讀 `+20`。`169` 的 subtype `1` 路徑 [0x51A93E](../CA.exe.c#L250318) 重設主 clock 時會保留既有 `+20` 並把它再傳給初始化函式；仍未確認 Server 為 `clockArgument` 選值的含義。 |
| `eventCacheStamp`（C→S `85/93`） | [0x724640](../CA.exe.c#L713463) 跳過 SmartStream 的 `[18][u32le L]`，把接下來 **恰好 `L` bytes** 交 [0x7238D0](../CA.exe.c#L712647)，以 **`Adler32(block, seed=0)`** 先算 stamp 再解碼。`block` 含壓縮旗標；若為 `1`，也含解壓長度與 zlib bytes。不是對解壓後資料、前五 bytes 或整個 `ssi1` 檔案算。`0x650C37` 用它與 `CEventManager+136` 比較；相同時略過事件表重建與寫檔。不同時 `0x650B00` 保存新值，後續 Ready／Start 送出該值。這也與 `esfn.ssd` 寫檔器對序列化後完整 SmartStream envelope 算的磁碟外封 checksum 不同。 |

RTT 的來源也可分開驗證：[`CStage` dispatcher `0x4E1393`](../CA.exe.c#L199887) 收 TCP `18` 時，把第一個 `u32` 交 [0x62EF15](../CA.exe.c#L495458)；樣本是本地 `timeGetTime() − 該值`，取最近最多三筆的整數平均存主迴圈 `+52`。`0x50C54F` 只用平均值的一半來校正本地起點。這條鏈沒有讀 `roundContext` 或事件快取 stamp。

## 4. Game 結算 `151` 與回房 `156`

[Game dispatcher `0x524A9A`](../CA.exe.c#L258124) 對 `151` 用 `+388 →` [0x523C29](../CA.exe.c#L257421)，載入地圖時建立的 `CGameResultDocument` 在 stage `+15948`。開始先 [0x442C83](../CA.exe.c#L67100) 讀 **5 個 `u8`**，依序保存為 `doc[983..987]`。`doc[985]!=0` 時直接走預設結果 parser；否則先試玩法元件 `+84`（`CreateGameResult`），無建立結果物件才走預設。**模式擴充不能以預設 parse 失敗後硬套**：此函式在呼叫這些元件的迴圈內沒有重設 packet cursor。

### 預設 `0x444D0B` 格式

前綴後，按 slot `0..7` 共讀 **8 筆**，每筆起始 `u8 kind`。下表中的 `+offset` 相對於該 slot 的 160-byte **本地**結果記錄，不是 wire offset。

| kind | [0x444A19](../CA.exe.c#L68842) 消費順序 |
|---:|---|
| `0` | 空 slot，無尾欄位；未辨識的 kind 在這個 parser 被改為 0，不加讀 payload。 |
| `1` | `u32`（讀後忽略，名稱從既有 room slot 取得）；`u8×4`（`+68,+72,+76,+80`）；`u32 value84; u8 value88; u32 value92; u16 stat96; u16 stat100; u16 value104; u8 flag108; [cfg(8):u8 flag112]; u16 flags116; u16 value120; u32 value124; [cfg(30):u8 value128]; [cfg(58):u16 stat132,u32 value136,u32 value140]`。三個 stat 有存值上限 999；PE `0x444C09/0x444C16` 對前兩個 stat 都用 `movzx eax,ax`。例如 `stat100=0xFFFF` 存為 999 而非負數；傳輸欄仍是 16 bits。 |
| `2` | `u8 outcome,u8 value72,u8 value76,u16 value104`（分別存入 `+68,+72,+76,+104`）。三個 `u8` 與 `u16` 都零擴展；`value104` 不套 `stat96/100/132` 的 999 上限。沒有玩家 ID、名稱或人類記錄的 cfg 欄位。 |

八筆**全部讀完後**，[0x442C4E](../CA.exe.c#L67083) 按 slot 順序只對 `kind==1` 再讀 **每人 1 byte** 存 `+156`，空 slot 和 AI 不佔這段長度。不要把它塞到各筆 `kind==1` record 的末尾。接著 [0x443B75](../CA.exe.c#L68088) 依 slot 記錄與 `flags116` 產生畫面標記，不消耗 wire 資料。

### AI 記錄的名稱與後續處理

- `0x444A19` 在本地用 `%s%d` 組名：前綴查 `AIName`（本 repo 的 `csysstr.ssd` 對應 `電腦`，CP950 bytes `B9 71 B8 A3`），數字為 **房間 slot − 本地玩家數 + 1**。字串管理物件不存在時傳入空前綴。名稱和序號都不來自封包，也不是按本包中先前出現的 AI 數量累加。
- `0x443B75` 計算 `doc[1320]` 時會計入任何 `kind!=0` 且 `+68<2` 的記錄，**包括 AI**，並非只統計人類；畫面總結果 `doc[1322]` 則另依本地玩家對應的 slot 判定。反過來，[`0x523C29` 的 `CUser`／本機玩家快取更新迴圈](../CA.exe.c#L257522) 只接受 `kind==1`：AI 的 `value104` 不會從這條路寫入 `CUser+84`，也不走人類的獎勵欄位更新。
- Captain／Survival 的逐人擴充與共用 `+156` 尾欄都**只**讀 `kind==1`。因此即使 AI 插在人類兩筆之間，下一個 byte 仍是下一個 slot 的 `kind`，不會因 cfg 或玩法再吃一個 AI 尾欄。StageClear 的整包 `u32` 尾欄則照常讀取。


### 同一 opcode 的玩法分支

以下是 `CComponent` 子物件 vtable **`+84`** 的實際 PE 指標。所有表列 decoder 都在前綴已讀完的位置開始；若 `doc[985]!=0`，[0x523C29](../CA.exe.c#L257421) 會跳過這些 component callbacks，直接用預設格式。

| 元件／vtable | `+84` handler → decoder | 相對預設格式的差異 |
|---|---|---|
| Base `0x80B4AC`、RabbitCatch `0x81020C`、AIBattle `0x81056C` | [0x5307EC](../CA.exe.c#L269809)、[0x55E576](../CA.exe.c#L312850)、[0x561993](../CA.exe.c#L316126) → `0x444D0B` | 不增欄。RabbitCatch 和 AIBattle 換結果 UI，不能因此判定存在額外 wire 尾段。 |
| Bula `0x80B5BC` | [0x5319D4](../CA.exe.c#L270895) → [0x444D3A](../CA.exe.c#L68975) | 預設資料後，複製元件 `+1168` 的 8 個本地 `u32` 至 `doc[1310..1317]`；**不是**再讀 32 bytes。 |
| Captain `0x80BA7C` | [0x536717](../CA.exe.c#L275325) → [0x444D64](../CA.exe.c#L68988) | 每筆 **kind=1 記錄內**加 `u8`（slot `+152`）及 `u32`（`doc[1308]`）。後者每人覆寫一次，最後一個人類 slot 的值保留；Captain UI 把它當 slot，決定旗幟位置。八筆後仍有共用的每人 `u8`。 |
| Event2004 `0x80BF44` | [0x5374EC](../CA.exe.c#L276132) → [0x444DC3](../CA.exe.c#L69012) | 預設資料後，掃描元件 `+26` 的 8 個本地 byte，首個非零的索引寫 `doc[1318]`；**不消耗**額外 wire。 |
| Survival `0x80CE64` | [0x5403BE](../CA.exe.c#L283715) → [0x444E0C](../CA.exe.c#L69039) | 每筆 **kind=1 記錄內**加 `u8,u8`（slot `+144/+148`）；UI 分別使用兩個值。八筆後仍讀共用的每人 `u8`。 |
| StageClear `0x80DE64` | [0x5485CA](../CA.exe.c#L291685) → [0x444DED](../CA.exe.c#L69028) | 預設資料**全部讀完**（包含共用每人 `u8`）後，追加一個 `u32` 至 `doc[1309]`。尚不命名其業務語意。 |

Captain／Survival 的新增欄位是**逐筆內嵌**，StageClear 是**整包最後追加**。Bula／Event2004 的差異來自本地狀態。只拿 `151` 或 payload 長度都不能唯一決定 parser；還要看該局建立的元件、前綴與 `cfg(8/30/58)`。

### 結算欄位與畫面：可確認的語意

- **勝負不是前綴 enum。** [地圖初始化 `0x5243F4`](../CA.exe.c#L257789) 建立結果文件時帶入本地玩家數與模式旗標；[文件初始化](../CA.exe.c#L67968) 留存本地玩家到房間 slot 的對照。單本地玩家、非特殊模式時，`0x443B75` 從所對應 slot 的 **`+68`（kind 和前導 `u32` 後，四個 `u8` 中的第一個）**取結果碼，寫至 `doc[1322]`（`+5288`）。雙本地玩家分支會參考兩個 slot，部分模式可再覆寫。`0x523C29` 用這個碼選 Win `0`、Perfect `1`、Lose `2`、Draw `3/4` 的 glyph，另有任務與特定模式分支。
- **`value104` 驅動玩家等級圖示。** `0x523C29` 更新 `CUser+84` 及按名快取 `0x4C4974`；[Prepare slot renderer](../CA.exe.c#L221618) 讀同一 `CUser+84` 交 [0x4B9C31](../CA.exe.c#L164912)，經 `0x638177 → 0x4B94B2` 算等級圖示索引（加上本地修正，再限制 `1..450`）。這支持命名為 *等級圖示的基本值*，但不是官方升級公式。
### 人類玩家的結算值：WP、段位、`value124`

[0x523C29](../CA.exe.c#L257522) 逐 slot 更新 `kind==1` 的 `CUser`；先以 `0x62BBBB` 反查本地玩家索引，只有本機對應的 slot 才另外更新 `CLadderInfo`。以下是同一欄位跨解析、快取和呈現的證據，**不是 Server 計分公式**。

| 欄位 | Client 確認用途 |
|---|---|
| `value84` (`u32`) | 原 32-bit 值覆寫 `CUser+60`，本機另經 `0x676A1C` 覆寫 `CLadderInfo+8+12×local`。`0x676A11` 讀的正是同一欄位：商店 [0x612C03](../CA.exe.c#L471375) 的商品類型 `17` 先以 `0x676A27` 更新它，再將**更新後的值**填入 `WPChanged`；商店檢查 [0x611206](../CA.exe.c#L469790) 也讀它。因而可標成 **WP 快取值**，不是本局賺取量；不另推定 WP 的官方全名或取得方式。PE `0x523D6D/0x67689E/0x438CE9` 傳並讀整個 dword；Hex-Rays 將參數顯示成 `char` 不代表只存低 8 位。 |
| `value88` (`u8`) | 零擴展寫 `CUser+48`，本機另寫 `CLadderInfo+32+12×local`。同一段位值用於頻道門檻 [0x6213C4](../CA.exe.c#L483085) 與 `OnlyGrade%dCanPurchase` 檢查；一般段位 getter `0x6769F0` 對 `100..106` 回 `0`，`0x676900` 則保留這批特殊碼。`7..10` 在部分 UI 走高段位顯示（入房通知以 `MasterJoinSession` 文案顯示其「段」數）。這不是經驗或加成倍率。 |
| `value124` (`u32` 傳輸位元、畫面按 `i32` 解讀) | 原 32-bit 值覆寫 `CUser+168`，沒有經由這段 handler 加到本機餘額。結算人類欄 `6` 把該值交 `0x4433B0`，以 signed `<0` 決定負號，再畫絕對值。例如 `0xFFFFFF85` 交給畫面是 `−123`，不是無號的大正數。另有 [0x51E99D](../CA.exe.c#L253508) 的明確 Lucci 通知／餘額路徑，讀寫的是不同欄位；不能據此把 `value124` 叫做 Lucci 餘額。此欄正式名稱與 Server 計算方式未證明。 |

結算畫面 [0x45D0AC](../CA.exe.c#L88698) 的欄 `4` 還取決於 `doc[986]`（前綴第 4 byte）：為 `0` 畫 `+72/+76`；非零時 `region(4)` 畫 `value84`，其次 `region(1)` 多數情況畫 `value84`，但 `value88=7..10` 改用 glyph `15`；其餘地區分支畫 `value92`。這裡的 `region` 是 `0x655101`，不是 `cfg(n)`。另 `value120` 非零只是本機 `Item/DoubleExp` 標記的一個條件，不能推定 `value84` 或 `value124` 是 XP，也不證明獎勵計算在 Client 完成。

同號不等於雙向同 schema：Prepare 的 [0x4F8958](../CA.exe.c#L219065) 也會發 **C→S `151`**，但沒有額外 body 欄位，不能套用上列 Game **S→C `151`** 結算格式。

<a id="return-to-room-156"></a>

### S→C `156`：回房或返回 Square

| 目前頻道類型 | `156` 的讀取與後續流程 |
|---|---|
| 非 `120/121` | [0x51F7AE](../CA.exe.c#L254192) 讀 `u8 sessionAttr`、對 8 slots 清掉 ready 群組與配對欄位；Ladder／Tournament 條件成立時**另外讀 3 筆**與 §2 類似的 `slotMarker`／玩家／accessory 段。`sessionType==15` 且 `cfg(34)==0` 時排程 stage `18`，否則 stage `12`。 |
| `120` 或 `121` | [0x6214E5](../CA.exe.c#L483185) 為真時，[0x518501](../CA.exe.c#L248411) **不接 packet 參數，不讀 `156` 的 body**。它通知玩法元件結束、清本地 session，排程 stage `20`，經 [0x62F4B5](../CA.exe.c#L495909) 送 **C→S `368`**（無額外 payload）。[stage factory](../CA.exe.c#L499862) 在 `cfg(36)` 下建 `CSquareStage`（[0x5F0EBB](../CA.exe.c#L437145)）。不能把這個方向的 `368` 套用 Prepare **S→C `368`** 的開局 schema。 |

頻道類型由 [0x62132B](../CA.exe.c#L483036) 以目前頻道索引查本地表，**不是 `156` 裡的 selector**。`0x518501` 也有其他 callers；它在非 `120/121` 的替代分支會排程 `11` 並送 C→S `78`，但 Game dispatcher 不會在該頻道把 `156` 導入此分支。`151` 不會做這些遷移。

## 5. 核對範圍與下一步

- 離線 [驗證程式](../tools/verify_packet_codecs.py) 交叉核對 Session／Slot／Prepare／Game 的實際 vtable 槽位與 `93` 的 virtual scalar writers；直接執行兩個 dispatcher，20 組路徑都命中預期 handler 且 cursor 停在 opcode 後。另用原始 x86 `442C83/442C4E` 在 degree 0 和 3 跑 8 組合成資料，驗證結算前綴固定 5 bytes、以及空、人類 slots 疏密不同時尾段的消耗順序與 cursor 終點。原生 decoder 再跑 384 組合成完整記錄（6 個 decoder × degree 0/3 × `cfg(8/30/58)` 的 8 種組合 × 四種 roster／名稱設定）；192 組含 AI。比對欄值、`doc[1320..1322]`、人類專屬尾欄、玩法擴充及 cursor。AI 的本地化查表和字串 formatter 以 stub 驗證呼叫參數，並用原 `csysstr.ssd` 的 `AIName` 回填；欄位解析、結果文件更新及名稱複製使用原 x86。未跑完整 `151` handler、UI 或雙端互通。
- 新增三組原生 TCP drain 測試：兩個 frame 同批進入、收到第一包後切 stage、第二包拆成兩段。測試以記憶體接收緩衝、合成 opcode 和替代 callback 驗證排程，不會執行真正的 `82` lobby handler 或 stage factory。另用合成本地頻道 `119/120/121/122` 驗證 `156` 的分派及 cursor，停在 handler 入口。
- 離線驗證 session 種子複製及兩次道具表的隨機選取、四組 RTT 樣本、兩個 clock 的初始化和 32-bit tick 回繞。另以原生事件快取 handler 測 4 組 raw／zlib SmartStream：內容相同但編碼不同會產生不同 stamp；重送同 stamp 不替換快取緩衝或呼叫寫檔。使用替代 clock、heap 及寫檔入口，沒有載入完整地圖或實際寫 SSD。
- 離線執行原生 `151` 預設解碼及人類更新迴圈，用本機／遠端兩筆結果驗證 `CUser` 和 `CLadderInfo` 的不同更新範圍。後續以 renderer 檢查 signed 顯示及地區／段位分支；畫圖、按名快取和其它周邊服務用替身，不跑完整結算畫面。
- 待追 `value124` 的正式名稱、結算欄位／`clockArgument` 的 Server 端選值，以及進房首批 `103/105/135` 的實際次序；仍需對照 UDP relay、欄位編碼及 TW feature flags 的合法雙向樣本。
- **仍不寫 Server。** 特殊模式、結算細項及 Server 規則未釐清，不能把已找到的生命週期路徑當作完整業務規格。
