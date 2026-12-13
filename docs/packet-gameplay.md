# 大廳、聊天室、房間、對戰與 UDP

[回主規格](packet-protocol.md) · [登入與轉服](packet-flows.md) · [發送索引](packet-send-index.md) · [接收索引](packet-receive-index.md) · [全域盤點](packet-census.md)

以下是已定位的子協定；不是完整 opcode 字典。`u16/u32` 指欄位 codec 解碼後的值；`raw` 是原始 bytes；`smart` 見主規格。相同數字在不同方向、階段或 TCP／UDP 上不必然相關。

進房後的 [slot schema、Ready／Start、進 Game、結算和回房](packet-match-lifecycle.md) 另頁整理。

## 1. TCP 分派脈絡

TCP 更新在每次取下一個 frame 前比對當前／目標 stage，切換時保留未消費的 bytes；詳見[進房時的 TCP 排程](packet-match-lifecycle.md#tcp-收包在切-stage-時暫停不丟棄下一個-frame)。`0x6341F4` 先試 General (`0x6341C2`)、再試 Game typed dispatcher (`0x634190`)、最後試 current stage vtable `+184`；三次各自重設 cursor。PE `.rdata` 直接核對：

| 階段 | 證據與行為 |
|---|---|
| Session／Slot | `0x80853C+184 → 0x4D9538`；`7→4D9281` 轉服並進 Chat fallback，`20→4D91B3`，`103/104→vtable+364/+372`，`135→4D921F`、`136→62A5B7(u8)`、`190→4D9264`；其餘重設 cursor 交 `0x4D27EA`。 |
| Prepare | `0x80A354+184 → 0x5053AF`，不是相鄰 vtable `0x80A340+184 → 0x4F9AB7`（無 packet 參數）。例：`111→4FA2E6`（地圖狀態）、`112→502AE6`、`113→504DBE`、`114→50151A`、`115→5015A8`（切至 Game）、`116→4FCE8B`（房名）、`117→4F9BD3`（讀 `u8 slot,u8,u8,u8,u16,u8`，更新 slot 與畫面）、`118→502D04`、`119→4FD63F`、`120→4FD893`、`121→4FD94B`、`126→4FDA0B`、`168→4F9807`、`187→4FE475`、`231→4FBA15`、`261→4F898F`。這些只確認 routing；尚不把相鄰數字猜成同一組遊戲事件。 |
| PreparePractice | `0x809C5C+184 → 0x4F79F4`（stage `18`）；接管 `105/108/109/110`，其餘重設 cursor 後走一般 Prepare。Lobby `90` 成功路徑、AI 尾欄與 C→S `96` 見[練習房](packet-match-lifecycle.md#練習房-preparepracticeai-slot-與難度)。 |
| Game | `0x80AE94+184 → 0x524A9A`，分派包含 `127→676292(u8)`、`137→51EE2C`、`138→51686F`、`142→519BF3`、`151→vtable+388→523C29`（結算）、`156→51F7AE` 或 `518501`（依模式）、`169→520917`、`171→5209CD`、`184→51BC2E`、`193→51D45C`、`194→52217C`、`270→518045`、`275→51C37A`、`276→520F79`、`277→51ADB1`、`278→523AB4`、`369→52110A`、`371→51C680`。有些 case 讀取後仍重設 cursor 並往 `5FD97C`、遊戲物件 handlers、Session 繼續分派，例如 `184`。 |
| Lobby／Chat | `0x4EC5C2` 的 `373→4E789C` 會轉往 Square，詳見轉服頁；`0x4D27EA` 為 Chat 受理鏈。不是每個人所在 stage 都收到或消費相同 opcode。 |

Prepare／Practice 不只上表例子，另見 [Prepare／Practice raw 分派](packet-dispatch-matrix.md#prepare-raw-dispatch)、[Session／Chat 共用 raw 分派](packet-dispatch-matrix.md#session-chat-raw-dispatch)、[CStage 共用 raw 分派及其選配下游](packet-dispatch-matrix.md#cstage-raw-dispatch)與 [Game／同步物件 raw 分派](packet-dispatch-matrix.md#game-raw-dispatch)；各自明列覆核與未覆核邊界。

### Typed packets 與相同 opcode 的不同方向

- **S→C `73` (`PUserInfoResult`)**：走 Game typed registry，見下方[原生路徑及 schema](#typed-user-info-73)。C→S `73` (`0x4DBD68` / `0x59601C`) 則有兩個 `u8`，不能套用回包結構。
- **S→C `186` (`PTimebombServer`)** 與 **C→S `147`** 是同一遊戲道具的不同路由，格式、角色與局部行為見[下方交叉覆核](#game-item-186-147)。同號的 **S→C `147`** 另進 Game stage 的 `51F086`，不能套用 C→S 的格式。

<a id="typed-user-info-73"></a>

#### S→C `73`：`PUserInfoResult` 的物件、欄位與 UI 路由

**分派經覆核後更正。** [`4DC11C`](../CA.exe.c#L195625) 裝 creator 到 `0x8D8FEC`，正是 Game creator table `0x8D8EC8 + 4×73`；`4DC14E` 是 creator vtable `+12` 的**建立方法**，配置 `0x25C` bytes 後進 `437959`，不是註冊操作。[`4E0CBB`](../CA.exe.c#L199533) 另以 `4E0C46` 登記 opcode `73` 的 handler callback；[`4DEC80`](../CA.exe.c#L197970) 以 `4DD184` **移除** callback 並解構 handler，不是 decoder。

`6341F4 → 634190 → 633CD2` 的 Game route 讀 opcode，經 creator vtable 建物件；[`633718`](../CA.exe.c#L499475) 將收包放在物件 `+20`，將來源 tag `+24` 置 `2`，走 `vtable+12 → 4374A5`，返回時清除 `+20`。`6340D2` 再依 opcode 查 callback：`4DB0BC` 走 handler subobject 的 `vtable+12`（原生 `CStage` 的 `0x8089C0+12 → 4DDDCB`，Chat 可先繞 `4C6122`），最後外層銷毀 packet。已識別型別但沒有 callback 時，仍可解析、銷毀並回報已接手；creator 缺失才走到 raw fallback（General 也未接受時）。這不是 opcode 全部 stage 都實作的證明。

**Typed blob 是 native 資料視圖，不是 TCP wire 一律裸 LE。** `43732D/437311` 在 tag `2` 分別 **tail jump** 到 `722A50/723680`；固定寬度欄位以 byte／LE 寫入目的物件，但 degree `1–3` 的 blob 先按本欄位解碼（分段 4/2/1）；字串仍是一般 `u16 byteLength`＋bytes。tag `1` 是另一個來源物件的 virtual `+56/+48`，不能套用 tag `2` 的證據。

**欄位順序**（不含已讀的 opcode）。以下 `b/w/d/s` 是寫入物件的 `1/2/4 bytes`／一般字串；`+offset` 均是**十進位物件位移**而非 wire offset。未證實的業務名稱不填：

| 條件／段落 | 依序寫入的物件欄位 |
|---|---|
| 一律讀結果 | `d36`；為零時在此結束，payload 共 4 bytes |
| 非零：頁型與早段 | `d28, [d28==1: b32], s68, b140, s436, s412, b408, [flag(4): s312]` |
| 非零：固定段 | `d144,d148,d152,d164,d168,d172,b345,d348,s352,w376,s380,d404,d184,b188,d192,d196,d200,d204,d208,d212,d216` |
| `cfg(8)` | 10 筆，`i=0..9` 各 `d(220+4i), b(260+i), d(272+4i)`。這是此表筆數，不是玩家上限 |
| 非零：中尾段 | `d156,d160,s460,w484,s44,s92,s116,d176,d180,d336,d340,b344,d488` |
| `d488 != 0` | `d492,d496,d500,d504`；是有／無條件，不用它作筆數 |
| 非零：尾段 | `d40,d508,b512,s516,d540,s544,s568, [cfg(30): d596,d600]` |

本版隨附 TW (`region=8`, `cfg(8)=cfg(30)=1`) 走**無** `s312` 的分支；`flag(4)` 用 bit mask，不是 `cfg(4)`。PE `437526→655101→655057` 只傳一個參數，C 反編譯額外的 `a2@ebp` 不是第二個 wire 參數。非零結果的固定 bytes（含字串前綴、不含字串內容與 opcode）為 `146 + [頁型1:1] + [flag4:2] + [cfg8:90] + [d488非零:16] + [cfg30:8]`。索引的 46 個 blob/13 個字串靜態 sites 不能代替此長度；重複表會多次執行同一 call site。

**已追到的局部消費。** [`4DDDCB`](../CA.exe.c#L197272) 依 `+36` 與 `+28` 分支：結果零或非零但頁型非 `0/1` 走提示（字串表存在才查 `NotRegisteredId`）；頁型 `1` 走 MyPage，另外用 `+32`；頁型 `0` 走 UserPage。對應 dialog 已存在時原生直接返回，不是 parser 不認得。開新 dialog 時分別進 [`5986A0`](../CA.exe.c#L366403)／[`598DF5`](../CA.exe.c#L366772)，兩者讀 `+408` 作頁內 gate；`+140` 供頁面性別顯示分支。**消費映射已補（C74）**：MyPage `5986A0` 讀 `+408/+192/+196/+236`（＝cfg(8) 區段 `i=4` 的 `d236`）`/+140/+176/+116/+172/+488`；UserPage `598DF5` 讀 `+408/+412/+140/+116/+188/+212/+180/+176/+336/+340/+192/+488`——兩者讀點全部對齊 decode 欄位序列（無孤兒偏移）。UI 標籤釘定：`+140`→`Female`／`Male`、另有 `Private` 與 `GlobalUI/Glob_ToolTip`。這不等於資料判定規則及 Server 的拒絕語意。

**驗證。** 98 組從 `633CD2` 進原生 creator／decoder／destructor，核對 degree `0/3`、缺結果、頁型 `0/1/2`、區域 bit、兩個 cfg、尾段 gate、跨欄位值與游標。另 6 組走 `6341F4`，包含 callback 登記與移除、警告、已有 dialog 的返回、已知型別無 callback、creator 缺失後的 raw fallback。未建立實窗、沒有連線；allocator、raw fallback 入口、警告 API 為替身，對話框內命令與 UI 後置仍未執行。

<a id="game-item-186-147"></a>

#### 遊戲道具：S→C `186`、兩個方向的 `147`

**S→C `186` 的 creator、callback、狀態物件是三層。** `5428F4` 把 creator 放在 `0x8D91B0`（`0x8D8EC8 + 4×186`），其 `+12 → 542857` 配置 `0x24` bytes → `43862F`；同一個 Game typed factory 以 `633718` 設 tag `2`，經物件 `0x7F98E4+12` 進 [`43852F`](../CA.exe.c#L56800)。它先讀一個定寬 blob 到 `+28`（解碼後 `u32le selector`），**僅 `2/3`** 再讀 4 bytes 到 `+32`；其他 selector 的 `+32` 是 constructor 的 `0xFFFFFFFF`，不是從 wire 讀入，也不是一般性的「可省欄位」。Degree 0 讀 raw bytes，degree 1–3 先解各 blob 的欄位 codec；不能固定把 on-wire bytes 註成 LE scalar。

[`542A80`](../CA.exe.c#L285681) 呼叫 `4E0C46` 登記 `186 → 542762`，後者進 component 次物件 `0x80D3B0+12 → 542657`。[`54295A`](../CA.exe.c#L285606) 則移除 callback 並走解構，**不是 TX `147` 的建包入口**。原生 `542657` 一律把已解 selector 存到 component `+80`；只有當 `+36` 有目前的 state 才將 packet 交給該 state 的 `+20`。已知 type 無 callback 仍可能被 Game registry 接手、銷毀，不等於 raw fallback。

| 局部 state 和 selector | 所見原生效果 |
|---|---|
| 無目前 state，`0/1/2/3` | 只記 selector，不執行 state handler；不是未解碼 |
| Nondetermined，`1` | `544B14 → 544D11 → 5426E6`：轉為 state `1`（Determining）；真正選哪一 state 由 component 的表決定 |
| Determining，`2` | `544968` 把第二欄存到 component `+28`，轉 state `2`（RouletteStopping）；entry `544BDD` 再把值複製到該 state `+12` |
| Determined，`3` | `544781` 把第二欄寫到輪盤物件 `+8`（若存在），呼叫 `5445A2` 更新目標，清 state `+12` 並走本機事件 `159`。原生目標查找 `542802` 要求 slot `0..7` 且本機存在；fixture 的 `-1` 不指定目標，不證明 Server 何時會送它 |

**C→S `147` 已見的 7 個建包點**都走 Base `CSendPacket`（`5FDBA7`，degree `2`），即使 PE 另有 `PTimebombClient` 型別，也不能據此把這些直接 sender 稱為 typed 建包。以下 `u8`／`u32` 指一般欄位 codec 解碼後的值：

| payload | PE 路徑與條件 |
|---|---|
| `u8(1)`／`u8(2)` | `544AA7`／`5448E6`；開始時保存遊戲時鐘值，與當前差值以 32-bit 回繞、無號嚴格 `>` `20000`／`3000` 才進建包，且送出 helper 即使回 `0` 仍設定本機一次性 latch；不是 Server timeout |
| `u8(3),u8(target)` | `542671`，第二欄是傳入值的低 byte |
| `u8(4)` | `5438E1`、`5445A2` 兩個 sender；後者在傳入值不是 `-1` 且本機目標不可用時建包 |
| `u8(5),u32(target)` | `544688` 的已選兩個目標仍不符合局部條件的路徑；目標欄不能與 `3` 的 `u8` 混用 |
| `u8(6),str` | `542714`；若干 state 的出乎預期 selector 分支將診斷文字交給此 sender |

**S→C `147`**：Game stage [`524A9A`](../CA.exe.c#L258400) 交給 [`51F086`](../CA.exe.c#L253882)。其共同前綴為 `u8(packed),u16 a,u16 b`；低 nibble 查本機 player slot，高 nibble 選分支。沒有該 player 時只消耗此前綴。各 subtype 的完整資料與副作用未在此驗收。

**離線驗證。** 20 組原生 RX `186`（16 組四種 degree／selector、3 組指定 state 分支、1 組移除 callback），14 次 TX `147` 呼叫覆蓋六種輸出與 timer 相等、超過、跨 32-bit 零點與送出回 `0` 仍不重試；另 1 組原生 RX `147` 驗證本機查不到 player 的游標。配置、送出、時鐘、部分目標條件與事件通知是替身；未執行動畫、完整玩家模型或真實雙端規則。

### 聊天與房間已識別的欄位模式

| C→S | 高可信度的 wire 順序／限制 |
|---|---|
| `21` | `u16,u32,str`（Prepare `0x5034D7`、另一入口 `0x6747FF`）；ChattingStage `0x4D6F47` 在其發送分支多 `u8=1`，Exchange `0x5C779E` 多 `u8=0`。文字與上下文尾碼有確認，前兩欄完整含義仍需查。 |
| `70` | `u8 subcommand,str`；`0x4D036A` 發 0、`0x4D185E` 發 1/2。後者由不同文字指令觸發，不是三個獨立 opcode。 |
| `66` | `str identifier,u8 subtype`；`0x4DE34D/0x4DE3F0` 發 subtype `1`，跟第三個 `u8`；多個 UI 發 `0` 不附第三欄。接收型別不能以 C→S opcode 推回。 |
| `75` | `0x4F0D01 / 4F165D / 4F22C1 / 4F3409 / 4F3F60 / 5EE727` 等根據 lobby strategy 寫不同欄位；有些從 `u8` 起首，有些從兩個字串起首，不能用一個固定 struct。見發送索引以入口對照。 |
| `76` | `0x4E6C69 / 0x4EA384 / 0x5EC6B5` 見下方加入房間：不是所有 builder 都有 selector；尾端有依本機玩家數重複的欄位。 |
| `87 / 90` | Session 和 Prepare 都各有 builder（`4D9FBE/4F95F2`、`4DA0C5/4F975D`）：單一 `u8 = (a2<<4) \| (a3&15)`。不先替兩個 nibble 命名。 |
| `95` | 多 stage 及 `CItemBoxOwner` 發 `u8,u8,u8,u16`；可證實共用發送格式，不能以 writer 次序推論裝備、道具或效果全部具有同一語意。 |

Prepare 的 S→C `103` 經 `0x4DA8AE → CSetPlayerOnPreparePacket`，先解析玩家記錄，再從當前 cursor 讀 `CSlotAccessoryPacket`。Accessory 前導 `u16` 會被消耗但不是外層 opcode；詳見[slot 及 accessory 格式](packet-match-lifecycle.md)。

離房 `78`、踢人請求與投票 `91/92`、通知 `112/113/118/119` 分開處理，見[房間至對戰生命週期](packet-match-lifecycle.md)。

### 建立、加入、房間明細：一般大廳已核對的分支

`0x4E280E` 依頻道類型建立 Normal、Exchange、Ladder、Mission 或 SpecialTournament strategy；`CLobbyStage +10196` 持有該物件。以下標示「一般」的尾段，只對 `CNormalLobbyStrategy` 的 PE vtable `0x8099D4` 確認：`+16→4F2EA6`、`+20→4F2C2E`、`+24→4F2C4B`、`+28→4F319F`，不能嫁接到其他 strategies。

| 方向／opcode | 讀寫順序、限制及證據 |
|---|---|
| C→S `80` 一般建房 | `0x4F2D3A` 在建包前 reset session，再寫 `u8 localPlayerCount`、逐人 `u8 playerChoice`、`u32`（`0x50B00C` 取值）。這不是其他 strategy 所發 `75` 的共用格式。 |
| C→S `76` 手動加入 | `0x4E6C69` 根據選中的房間記錄取 `u16 roomListKey,u32 roomValue`，接 `[channelType==128: u8=1]`、`str password`（`CSessionPasswdDlg`，未要求密碼可空）、`u8 localPlayerCount`、逐人 `u8 playerChoice`（`676E91` 或特殊條件的 12）。`0x621479` 測的是頻道類型 128，不能把常數 1 當所有房間都必送。 |
| C→S `76` 受邀分支 | `0x4EA384` 的 S→C `24` handler 顯示邀請；受邀同意分支送 `u16 roomListKey,u32 roomValue,u8=0,u8 localPlayerCount,repeat count: u8 playerChoice`，此分支沒有密碼字串。 |
| C→S `77` 自動加入（找空房） | [`0x4E86E4`](../CA.exe.c#L206437) 建包 `u8 localPlayerCount`＋逐人 `u8 playerChoice`（[`0x4E865F`](../CA.exe.c#L206402) 收集，channel128 特例寫 `12`）＋尾 `u8 joinType`（cfg(61) 取登入器存值，否則參數非空→`2`、空→`8`；UI 指令 `0x7DC`→`8`、`0x7DF`→`2`、`0x7DD` 開 `CSelectAutoJoinTypeDlg`）；送出後 `vtable+252(this,1)` 立等待旗，與 S→C `84` 配對（應答 `+252(this,0)` 清旗）。 |
| C→S `86` 房間明細請求 | [`0x4D3BA3`](../CA.exe.c#L188130) 只寫 `u16 roomListKey`，`+2550` 單飛閘（送出置 1、`4D3523` 刷新按鈕）；應答＝下表 S→C `86`。同 opcode 另有 `0x4F9562` 地圖變更（`u16+u32`）——以 body 餘長分辨（2 vs 6）。 |
| S→C `82` 建房結果 | `0x4EC5C2 → 0x4E52D1` 開頭 `u8 result`。一般大廳 `result=0` 的尾段是 `u16 roomListKey,u32 roomValue,u8 attrA,u8 attrB,u8 fireIconFlag`；經 strategy `+16` 寫本地 session 並請求 stage `12`。最後 byte 存 `0x62A5B7`，Prepare 以非零值控制 `FireSessionIcon`，不當房主 slot。非零錯誤分支見下。 |
| S→C `83` 加入結果 | `0x4EC5C2 → 0x4E5BAD` 先 `u8 result`，隨即 reset session。一般大廳 `0` 先讓 `+24` 讀 `u8 fireIconFlag`（`0x62A5B7`）、請求 stage `12`；再由 `0x4E3FD9` 讀 `u16 roomListKey,u8 attrB,u8 attrA`，以 key 從大廳快取取 roomValue、標題及地圖相關資料。不包含建房回覆所見的 `u32 roomValue`。 |
| S→C `84` 找空房結果 | `0x4EC5C2 → 0x4E62D9` 先 `u8 result`；`0` 時再讀 `u16 roomListKey,u32 value,u8 attrB,u8 attrA`（attrB 先、attrA 後），其中 `u32` 在此 caller 未使用；reset session 後，房間記錄找得到時才進 strategy `+20` 處理剩餘欄位，一般 `4F2C2E` 不再讀 packet。錯誤梯字串實存：`2`＝`CantFindEmptyRoom`、`3`＝`InvalidGrade`、`4`＝`InvalidLucci`、`5`＝`InvalidGachapon`、`6`＝`DontHaveTMItemJoin`、`7`＝`UserRejectJoinSession`、`8`＝`InvalidLevel`；`1` 與 `>8` 走 default 不讀尾欄、不離房。勿把這支當 `83`。 |
| S→C `86` 房間明細 | `0x4EC5C2 → 0x4E51B3` 讀 `u8 valid`，0 顯示 `NotValidRoomInfo`；一般 `valid!=0` 透過 strategy `+28`（一般＝`0x4F319F`）：恆定掃 **8 slots**，每 slot `u8 present`，非零再 `u8 attribute,str playerText,u16 attribute,u8 attribute,u8 attribute`。8 slots 後 `u32`，各欄送 `CRoomDetailInfoDialog`。請求端＝上表 C→S `86`（`u16` 單飛形）。 |

`82` 的非零結果碼 `1..11` 分別走 `SameRoomExist`, `NoEmptySlot`, `CantCreateRoom`, `NoAuthority`, `InvalidGradeCreate`, `InvalidLucciCreate`, `InvalidGachaponCreate`, `DontHaveTMItemCreate`, `UserRejectCreateSession`, `InvalidLevelCreate`, `TournamentAlreadyStarted`。`83` 的 `1..8` 分別走 `WrongPassword`, `CantJoinRoom`, `InvalidGrade`, `InvalidLucci`, `InvalidGachapon`, `DontHaveTMItemJoin`, `UserRejectJoinSession`, `InvalidLevel`。這是 Client 的訊息映射，不是 Server 發出結果的權限／判斷規則。

<a id="2-udp-transport-及-peerrelay-層"></a>

## 2. UDP transport 及 peer／relay 層

本節各表的逐項盤點、硬編碼清冊、殘餘未知與三族「5」的分辨見 [UDP 專項覆核](packet-udp-review.md)。

### 2.1 Datagram 分段與 CRC

每段為 `[u8 L][segmentBody: L-1 bytes][u8 crc]`，`L = 1 + len(segmentBody)`。**CRC8 的輸入包含長度 byte `L`**：`CRC8(seed=0, [L] || segmentBody)`，多項式 `0x07`，MSB-first，無 final XOR。它不含 CRC byte 本身、UDP/IP header 或前一段。例：`segmentBody=04` 時，完整段為 `02 04 36`；只對 `04` 算會得到 `1C`，原始 reader 不接受。

- [0x71E510](../CA.exe.c#L708195) 每次發送造一段；通用 [0x71F110](../CA.exe.c#L708777) 與 `MTUDPPeer` vtable `0x81E490+28 →` [0x6755B5](../CA.exe.c#L559165) 可從同一 datagram 連讀多段。兩個 reader 都檢 `CRC8([L] || segmentBody || crc)==0`，每段找到並驗過就各自入列。後段截斷或 CRC 錯即停止後續解析，**不會回滾已入列的前段**。
- 一般非空 `segmentBody` 上限為 **254 bytes**。原發送器也有空段路徑（例如 `01 07`）；`0x71F940` 不會把零長度資料入列。`0x71F7D0 → 0x71F940` 帶固定序號參數 `0`，走不以序號比較拒絕的分支；隨資料傳入的另一個參數是 `GetTickCount()`，也不是 gameplay seq。`0x71E440` 取出一筆 segmentBody 並回填來源 IPv4/port，不把整個 datagram 交給 gameplay。

### 2.2 Peer manager：直連、relay 與接收的拆封

| TX 路徑 | 交給 `0x71E510` 的 segmentBody |
|---|---|
| 直連 `0x676129 / 0x6761C0` | `u8=1,u8 localSlot,gameBody`。`localSlot` 取 manager `+1952` 的低 byte（`0x51DE10` 尾端以本地玩家 0 的 room slot 設定）。前者走至多 12 個已建 peer，後者選指定 peer；第二個 byte 不是收件 peer index。 |
| Relay `0x675A06` | `u32be localKey,u32be remoteKey`，再接上列 segmentBody。`0x51DE10 → 0x676434 → 0x6756C6` 表明 `localKey` 取第一個本地玩家 `0x662268(...,0)` 的值，`remoteKey` 取房間 slot 的 `0x62A5DF` 玩家 key。未證明兩個 key 是正式帳號 ID，也未驗證 relay 轉送邏輯。 |
| `CUDPPeerServer` 端點 `0x67610F` | `0x6758C6` 把 caller 的資料原樣交發送器，不套上述 `[1,slot]`。`0x5174ED → 0x675F79` 設這個物件的端點為目前 TCP 伺服器 port `+1`；`0x51DE10 → 0x675FC3` 設的則是另存的 relay 候選端點。這兩個設定不能合併。 |

[0x675A06](../CA.exe.c#L559438) 在 peer `+112==0` 才送。`+76!=0` 時可先送 relay，然後**仍然**送選中直連端點，或在 `+88!=0`／尚無已選端點時遍歷最多三個非空候選。因此 relay 不一定取代直連。由外框容量反推，`gameBody` 上限是直連 **252**、relay **244** bytes；不是上層檢查 `<=254` 就保證兩條路都能入外框。

[0x675FE5](../CA.exe.c#L559832) 在 framing/queue 之外再讀入站 `segmentBody` 的首 byte：

| 首 byte | 入站消費行為 |
|---:|---|
| `1` | 下一個 `u8` 作 peer slot，呼叫 `0x675C2A` 更新／核對 peer；成功才剝掉前兩 byte，把剩餘 `gameBody` 往上交。 |
| `0` | 下一個 `u8` 同樣被這個 parser 當 peer slot，更新／核對 peer，**不交 gameplay**。此路徑不把第三 byte 當 slot；不可直接比照下方的 3-byte outbound control 來解釋。 |
| `4` | 進 manager vtable `+36 → 0x6760F3`，更新 `manager+1956` 時戳；沒有 gameplay payload 上交。 |
| 其他 | 此 manager 路徑不交 gameplay。 |

入站 `0/1` 檢查為 `slot<=12`；vtable 配置 `0x675E97` 是 **12 個 client peers（0–11）再接一個 server peer（索引 12）**。通用 UDP 路徑 `0x627187/0x62F5C1` 可先從另一個 MTUDP socket 直接取，不一定經 `0x675FE5`。前置 `u32be × 2` 的 relay envelope 只在上述 outbound 有證據；此入站 parser 沒有剝那 8 bytes，官方 relay 是否轉換、由誰轉換仍待證據。

### 2.3 探測、時戳與 TCP 控制

- `CUDPPeerClient` vtable `0x81E4E0+32/+36` 寫 `[00 00 peerIndex]` / `[00 01 peerIndex]`，走同一個 `+24 → 0x675A06` 發送路徑。[0x6756FB](../CA.exe.c#L559269) 定期檢查 peer 狀態：state `2` 超過 6000ms 可觸發 `HIWORD=0` 的通知；state `3` 檢查最後接收／活動的 timeout，並在距最後發送超過 500ms 的對應分支呼叫 `+36`。兩個 outbound selector 的正式名稱及對端如何回應未確定。
- [0x5FE581](../CA.exe.c#L450233) 在非自身 socket 通知分支送 TCP `148: u8 event,u32 elapsedMs,u8 managerAttr`（`HIWORD=1`；後兩欄取 `now-manager[+1956]`、`low8(manager[+1948])`）或 `150: u8 event`（`HIWORD=0`）。`150` 也以該 `u8` 呼叫 `0x676292`；Game S→C `127` 同樣讀 `u8` 再呼叫，後者有 relay 端點已設時才對 peer 開 `+76` 的條件。`managerAttr` 由 `0x51DE10` 的 endpoint 後一個 `u8` 設定，不是 peer slot。`0x5CADEE` 的 raw port `+1` 發送另算，不能套 gameplay frame。

離線驗證兩種原生 reader、queue 及 dequeue（14 組 RX），也執行原 TX framer（4 組，以 stub 擷取 `sendto` 的參數）。另測 manager 拆封／時戳（5 組）、直連／relay 同時送及 control builders（在外框入口擷取資料）。沒有呼叫任何真實 socket，未驗證 relay 互通。

<a id="3-udp-gameplay-dispatcher-0x51bddd"></a>

## 3. UDP gameplay dispatcher `0x51BDDD`

這裡的「長度」包含 payload 的 `u16 opcode`，不含上面的 `[len]`、CRC 或外層 peer controls。`T = low8(GameStage+10476)`，`P(slot) = low8(0x62A5DF(..., slot))`。`0x511ED3` 發 sender 在一個 local state 條件不成立時用 0 取代 `P(slot)`；接收會取自己的 peer table 值比較。這是遊戲端的一致性檢查，不是身份認證。

| opcode | 長度 | 欄位（不含 opcode）與讀寫比對 |
|---:|---:|---|
| 0 | 8 | `u8 (T XOR P), raw32le packed, u8 seq`。`0x511ED3` ↔ `0x51BDDD`；`packed` 的 bits `[3:0]=slot, [13:4]=x, [23:14]=y, [31:24]=state`。解出三數值交 `0x44E85E`，其 x/y 會與角色位置比較。 |
| 1 | 13 | `u8 T, u8 slot, u8 P, u8 state, u16 x, u16 y, u8 a, u8 b, u8 c`。同一 builder；尾部三個 `u8` 去 `0x44B64D / 0x458F52`，**末 byte 不是 0/3 的 seq**。下游讀者已定位（C34）：a,b 進 `0x458C34` 四元組 `(state′, f33, a, b)` 對物件 `+30/33/36/39` 逐 byte 比對，並作 `0x458AD8` 的 `Character/%s` key 參數（`458A64/458989/469D29`）；c 交 `0x43D9AE` 寫子物件 `+8`（`438C73`／`438F32`）。欄位業務名稱仍未知。 |
| 2 | 9 | `u8 T, u8 packedSlot, u8 state?, u16 a, u16 b`。`0x512114` 送 `packedSlot=(a2<<4)\|(field&15)`；RX 只使用 low nibble 選物件，再把末三欄交 `0x45EB6B`。兩個 `u16` 為物件位置欄（C33）：`45EB6B` 對 vslot104/108（位置 getter）比對並存 `+41/42` 位置快照，傳送判定 `\|dx\|+\|dy\|≥20` 即位移距離；**上 nibble 在 RX 無任何消費者**（無匹配，TX-only 不對稱保留，F13）；state 以 signed 讀入（`51C234`），業務語意外部。 |
| 3 | 26 | `u8 (T XOR P), raw32le packed, raw[16] ext, u8 a, u8 b, u8 seq`。`0x511ED3` 對應，`0x44EB63` 消費額外 block；`raw[16]` 是兩個 8-byte 欄**verbatim** 存入 double 型別欄 `+9048/+9056`（dup `+9280/+9288`），兩 `u8` 存 `+9040/+9044`（dup `+9272/+9276`）（C34）。是否為 IEEE double 由下游語意決定，不由 Hex-Rays 型別推 wire schema。 |
| 4 | 依物件類型 | `u8 T,u16 objectId, …`；`51BDDD → 5FC817 → 5FC451`，查 object，再交 object vtable `+136`。不是單一固定尾欄位。 |
| 7–11 | 依功能 | 對應 `51B3C3 / 516E29 / 516E8B / 51B635 / 516F00`，全部受 `cfg(56)` 限制。例 `9`：`u8 count; smart`，stream 內每組 `u8,u16le` 餵 `0x608780`。例 `11`：`u8 count; smart`，stream 內每組 `[u8 值][u8 槽]`——TX `0x51B323` 對 `stage+14720` 的 8 個 presence byte（`438F32`，>7 跳過）以（值＝迴圈索引 0..7、槽＝存值）成對寫出，RX `0x516F00` 同序讀出交 `0x45DA4F(obj, 槽, 值, 0, 0)`（obj＝`field+8+2528·槽`）；TX→RX 原生回環已固定兩側同序，舊「TX/RX 排序差異」為誤讀（[C27](packet-review-register.md)）；同訊息的 Game TCP `0x51A021` 兩 byte 次序與 UDP **相反**（`[槽][值]`），落位＝「值」兩路皆寫 pair+132、「槽」寫 pair+120（UDP／TCP 全量分支）或 `stage+14720` 陣列（TCP 增量分支）（[C35](packet-review-register.md)）。其餘尚不宣稱完整。 |

`0/3` 共同用 `GameStage +10492 + slot` 的前次序號表；接受 `new > old || old - new >= 10`，不是簡單 `u8` modulo 256 半區間排序。`seq % 5 == 0` 且角色條件允許時更新 slot 的 last activity tick。`0x51DE10` 把其中八個 byte 初始化成 `255`。sender 的 `byte_9195D0++` 是這兩個分支的序號來源；下層 datagram 的排序、重送和 relay 規則仍需驗證。

<a id="game-start-events"></a>

### UDP 狀態的 TCP 來源

- `0x51DE10` 按序讀四個 `u32`，其中第 2 個寫 `GameStage+10476`，後兩個乘 1000 後進 `+14708/+14712`（時間值；**讀寫已閉環（[C37](packet-review-register.md)）**：另有 TCP `171` `0x5209CD` 直寫 raw u32×2，讀者 `0x51A70F` 以 `+14708≠0` 閘控 TX `126` 建包）；第 1 個進 `0x50C54F` 的兩份計時狀態，`u8` 則控制步進間隔來源。後段有 `u32,u16` 的 endpoint、`u8` peer manager 屬性，以及各 slot 的有無 peer 旗標、三組 `u32 IPv4 + u16 port`；交 `0x676434`。完整讀取次序與 `137/369` 的差異見[對戰生命週期](packet-match-lifecycle.md#3-game從載入到真正開始)。
- **Game TCP S→C `169` (`0x520917`)**：`u8 subtype,u32 T32,u16 context`；`T32` 覆寫 `+10476`。`subtype=1` 讀八個 `u8` 再進 `51A93E`；`2` 另讀 `u16 componentWord,u8 componentByte`，見下；`0` 在本地 `+10540==2` 時呼叫 `520851`。不要把 7-byte 共通 payload 當整包長度。
- **Game TCP S→C `184` (`0x51BC2E`)**：`u8 slot,u8 itemTypeCandidate,u8 gridX,u8 gridY`；以 board 寬高檢查座標，查玩家和格子，再走道具／角色處理。這是對欄位語意的消費證據，但非伺服器權威規則。

<a id="game-169-subtype2"></a>

**`169` subtype `2` 的後半段。** [`0x520917`](../CA.exe.c#L255035) 由 session 以 [`0x62BFE0`](../CA.exe.c#L492981) 取八個本地 slot 值（**不從 wire 讀這八筆**），呼叫 [`0x51A83A`](../CA.exe.c#L250277)；其原生 reader 再讀兩欄 `u16 componentWord; u8 componentByte`，共 **10 payload bytes**。共通 `context` 以完整 `u16` 傳給虛擬交接 `+376`，另外 [`0x62B5F6`](../CA.exe.c#L492359) 只取低 byte 寫保護欄。若找到類型 `14` 的 component，兩尾欄各零擴存 `+384/+388`（[`0x5483C5`](../CA.exe.c#L291583)）；找不到也照樣建 **C→S `131`: `u8(1)`**。不把回包或本機 component 欄值當 Server 權威。

用兩個離線案例核對 component 存在／不存在，跑原生分派、讀取、欄寫和 TX 序列化；slot accessor 的輸出、context setter、遊戲更新／UI、查找、配置與送出均有替身。欄位的業務單位、玩法語意和正式訊息順序仍未證實。

## 4. 未閉合的證據

待查：房間建立與加入的各種成功／拒絕 schema、進房首次玩家快照的排列與到達順序、特殊模式的準備／結算分支、TCP 與 UDP 事件的權威來源與順序、relay 實際轉送與探測回應、道具與特殊模式欄位、未走到的 typed/virtual 分支。兩份索引只是工作清單；不使用行數或 opcode union 自報「已完成百分比」。四類未結項的總清冊見[全域盤點](packet-census.md)。

## CGO 道具與遊戲物件類譜（C82，126 類）

`CGO*`＝client 端遊戲物件/道具類族（IDA RTTI 名，vftable 註記全庫擷取）——「道具與特殊模式欄位」的消費端真身：

- **道具**：CGOItem／CGOItemBox／CGOItemBird／CGOSOSItemBird／CGOUseGachaponItemEffect。
- **炸彈與角色**：CGOBomb／CGOBombDomino／CGOBombSprinkler／CGOBomber／CGOGameBomb／CGOGameBomber／CGOCaptainBomber／CGOPracticeBomber／CGOSealBomb／CGOSimpleBomber／CGOSquareBomber／CGOSquareNPCGuideBomber／CGOStageClearBomber／CGOSurvivalBomber／CGOTimebombBomber／CGOTutorialBomber／CGOBula／CGOShip／CGOGhost／CGOHedgehog／CGORabbit。
- **障礙**：CGOObstacleGum／CGOObstacleLaser／CGOObstacleLaser1／CGOObstacleLaser2／CGOObstacleTrap／CGOObstacleTrapH／CGOObstacleTrapV。
- **NPC**：CGONpcAttackMon／CGONpcBasicMon／CGONpcBombMissile／CGONpcBombMissile2／CGONpcIceMon／CGONpcMonEgg／CGONpcObject／CGONpcPudadakMon／CGONpcRobotMon／CGONpcSealMon／CGONpcSmallRobot。
- **瓷磚地形**：CGOTile／CGOTileFixed／CGOTileFixedBox／CGOTileGBB／CGOTileGround／CGOTileLap／CGOTileMovableBox／CGOTilePassable／CGOTileStatic／CGOTileStaticButton／CGOTileStaticLucci／CGOTileStaticReactive／CGOTAvatar／CGOTTile。
- **結果結算**：CGOGameResult／CGOGameResultBula／CGOGameResultCaptain／CGOGameResultEvent2004／CGOGameResultRabbitCatch／CGOGameResultStageClear／CGOGameResultSurvival。
- **字形/提示（glyph）**：CGOAllClearGlyph／CGOBonusGlyph／CGODrawGlyph／CGOHurryUpGlyph／CGOLoseGlyph／CGOMissionGlyph／CGOPerfectGlyph／CGOStageChangeGlyph／CGOStageClearGlyph／CGOStageStartGlyph／CGOStartGlyph／CGOWinGlyph。
- **模式專用**：CGOSurvivalDisplay／CGOSurvivalHeadcount／CGOTimebombDisplay／CGORabbitCatchDisplay／CGORabbitCatchHeadcount／CGOBonusStageObject／CGOFinalFlag／CGOFirstPlaceFlag。
- **裝飾/UI/雜項**：CGOAvatar／CGOBoids／CGOCaptainDisplay／CGOCharDecorator／CGOCharDecoratorFollower／CGOCharDecoratorSet／CGOChatBalloon／CGOCoinEffect(3/5)／CGOCoupleNeedleEffect／CGOEatQuestionMarkEffect／CGOEmotionActor／CGOEvent2004Display／CGOExCoinEffect(2)／CGOFanfareActor／CGOFlame／CGOFootprint／CGOFuelGauge／CGOHedgehogDisplay／CGOIdTag／CGOInnerSoul／CGOOuterSoul／CGOKartDisplay／CGOKartSand／CGOMonsterStopEffect／CGONice／CGOPCRoomLucciBonusEffect／CGORescueCoinEffect／CGOResurrectionCardEffect／CGOSlotDecorator／CGOSquareObject／CGOWalkable／CGOXTimes。

模式族名實見：**Survival／Timebomb／RabbitCatch／Bula／Captain／Event2004／StageClear**（與特殊模式準備/結算分支 C81 的 cfg(56)/cfg(58) 閘族對應；欄位語意留業務）。
