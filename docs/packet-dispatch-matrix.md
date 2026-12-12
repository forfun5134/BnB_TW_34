# BnB TW 34：分派矩陣（已核對範圍）

[覆核總表](packet-review-register.md) · [reader 位置索引](packet-receive-index.md) · [房間與對戰生命週期](packet-match-lifecycle.md)

<a id="tcp-typed-registry"></a>

## S→C TCP：typed registry、callback 與 raw fallback

這節從 Client 已解外框的 TCP reader 開始，不含外框、UDP 或 Server 行為。以下 offset 都是物件／vtable 的 **byte** offset，不是 wire 欄位。

### 接手規則

1. [`CMainWnd::0x6341F4`](../CA.exe.c#L500306)（`0x81B084+160`）先讀一次 `u16`（回傳值未用），再清 reader `+28` 游標，試 **General**（`[0x92177C] → 0x6341C2`）；失敗才清游標試 **Game**（`[0x8D8EC4] → 0x634190`）。再失敗且 `window+180` 有 stage，才清游標並呼叫該 stage vtable `+184`。公共出口也清游標；stage 不存在時不執行 raw callback。頂層原值不是可靠的布林「業務處理成功」通知（例如找不到 stage 時 EAX 為 `window+180`）。
2. Factory 在 dispatcher `+32`。General `0x633D0E`／Game `0x633CD2` 各自讀 opcode；零不查表，其餘以 zero-extended `u16` 索引 `[0x9222A8+opcode*4]`／`[0x8D8EC8+opcode*4]`。空 slot、或 creator vtable `+12` 回傳 null，才算 typed lookup miss；**不以反編譯推測的 `8D8EC8[73]` 宣告當容量**，也不把這兩段讀取範圍解讀成完整已註冊表。
3. 非空物件交 `0x63373A`／`0x633718`：暫把 reader 掛在 typed `+20`、設 typed `+24=2`、呼叫 decoder vtable `+12`、清 `+20`；factory 回傳物件，不以 decoder 的 EAX 決定是否往下。General `0x634131`／Game `0x6340D2` 取 **typed 物件 `+12`** 作 key，在 dispatcher `+8` 樹找對應組，以節點 `+20` receiver／`+24` callback 呼叫 `callback(receiver, typed)`，用 `0x67D650` 迭代。不讀 callback 回傳值決定是否接手。派送後呼叫 typed vtable `+0`、參數 `1`，該 typed 層回 `1`。**零 callback 也接手，不走 raw**；這和沒有 creator、沒有命中、或 Server 未實作是不同的事。

4. **接手序定案（C68）**：`0x6341F4` 函式體為必經順位——General typed（`dword_92177C`）先、Game typed（`dword_8D8EC4`）次、兩者皆查無物件才落 stage vtable `+184` raw 分派（dispatcher `+45`＝當前 stage）。登錄寫點全 asm 掃描＝Game `73`／`186` 兩處直寫（`4DC13C`／`542914`）、無 `[reg*4+base]` 間接寫、General 零寫點；靜態登錄面全集於此收斂。

### typed 後續包結構（C73）

creator 物件（registry 槽指向）的 `+12`＝**factory**；factory 建出的包物件 `+12`＝**decode**。全案：

| Game opcode | 包類名 | factory（creator 物件 vtable） | 物件 | 包 vtable | decode |
|---:|---|---|---|---|---|
| 73 | `PUserInfoResult` | `4DC14E`（vtable `8088A8`） | 0x25C（604B） | `7F9808` | `4374A5` |
| 186 | `PTimebombServer` | `542857`（vtable `80D378`） | 0x24（36B） | `7F98E4` | `43852F` |

**`PTimebombServer::43852F`**：`+28` u32；值 `2`/`3` 時條件讀 `+32` u32（兩欄制）。

**`PUserInfoResult::4374A5`**（讀取器 `43732D` 固定長、`437311` 字串；`a1+N`＝dword index＝byte 4N）：前導旗 `+36` u32（≠0 才進主體）→ `+28` u32（==1 時 `+32` u8）→ str@68 → u8@140 → str@436 → str@412 → u8@408 → 版本閘 `655101(4)` 時 str@312 → u32@144/148/152/164/168/172 → u8@345 → u32@348 → str@352 → u16@376 → str@380 → u32@404 → u32@184 → u8@188 → u32@192–216 → **`cfg(8)` 閘**（變長區段：索引迴圈 `v6−52`／`+260`／`v6` 三欄組）→ u32@156/160 → str@460 → u16@484 → str@44/92/116 → u32@176/180/336/340 → u8@344 → u32@488（≠0 時 u32@492/496/500/504）→ u32@40/508 → u8@512 → str@516 → u32@540 → str@544/568 →（尾閘）u32@596/600。**總 604B 全閉合（末欄恰達物件尾）**。

### 已定位的註冊與生命週期

| Registry／opcode | Creator 明確寫入 | Callback 登錄／移除 | 創建及上層證據 |
|---|---|---|---|
| Game `73` | `0x4DC11C` 於 `0x4DC13C` 寫 `0x8D8FEC`，值為 handler `+8`；vtable `0x8088A8+12 → 0x4DC14E` | `0x4E0CBB` 於 `0x4E0CE9` 加 `(receiver,73,0x4DB0BC)`；`0x4DEC80` 於 `0x4DECA9` 移除 | `0x4E0FB5 → 0x4E0F12`，內部 `0x4E0F23 → 0x4E0CBB`；[UserInfo 欄位與實際 callback](packet-gameplay.md#typed-user-info-73) |
| Game `186` | `0x5428F4` 於 `0x542914` 寫 `0x8D91B0`，值為 handler `+8`；vtable `0x80D378+12 → 0x542857` | `0x542A80` 於 `0x542AB1` 加 `(receiver,186,0x542762)`；`0x54295A` 於 `0x542986` 移除 | `CTimebombComponent::0x542B0A` 內 `0x542B2C → 0x542AC2`，再 `0x542AD3 → 0x542A80`；[Timebomb 欄位與實際 callback](packet-gameplay.md#game-item-186-147) |
| General | 定址掃描只得 `0x633D1F` 索引讀，**未定位明確 creator 寫入**（C68：全 asm 寫點掃描＝0） | 有 callback 查找／迭代實作；未定位對應的實際 General 註冊 tuple | General 優先權以明示的合成 creator 核對；不是新增一種 General 封包 |

- 正常初始化的 dispatcher 配置各 `0x28` bytes，非空時 `0x628C5D` 先建 General `0x62896C`，`0x628C7D` 再建 Game `0x6287D2`。兩個 ctor 的 singleton 寫入分別是 `0x628994`／`0x6287FA`；`0x626DAD`／`0x626D78` 是另外的設指標 helper，不是那兩個正常 ctor 寫點。Factory ctor 裝 vtable，不負責把 creator 填進表。啟動並不因此自動掛上 `73`／`186` 的 callback；那是上表各 handler 建構路徑的工作。
- Game `0x4E0C46` 先以 `0x4DD184` 移除相符 `(receiver,opcode,callback)`，再由 `0x4DEA87` 插入；相同 opcode 的不同 receiver 可並存。相同 tuple 重加不增加筆數；同型另一 handler 的 creator 寫入會換掉單一 slot 的指標，**不是**同步移除舊 receiver。原生案例核對兩 receiver 依加入順序被遍歷；不把這當作任意重入／修改 callback 樹的保證。
- Handler 解構會移除自己的 callback，並解構內嵌 creator。上述兩個物件的 PE 和原生案例中，解構**不把相應 slot 寫零、也不回復較早的 creator 指標**；兩者都只觀察解構後 slot 與物件 vtable，未在此狀態下再次派送，也未證明正式流程會在此狀態派送。需分清「明確移除 callback」、「creator 已經解構」和「slot 已清空」三件事。
- 關閉路徑 `0x627583/0x627592` 先 General、後 Game，非空則走各 dispatcher vslot `+0`（`0x628A3A`／`0x628950`）。解構本體 `0x6289C0`／`0x628902` 清本 dispatcher 的樹與 singleton；不是清 creator slot 的程序。這是所列生命週期，不代表所有 stage 切換、錯誤復原、同步或關閉時序都已覆核。

**重跑與結案界線。** `audit_packet_inventory.py --json` 的 `typed_registry` 列出兩段 `base` 到 `base+0x40000`（不含末端）的 GNU `objdump` 指令 operand、dispatcher singleton 引用、選定路徑及 vtable；兩段合計只見 **2 個 Game 明確寫點與兩個索引讀點**。掃描會包含以 literal 形式寫出的 base 或 base+offset，**不**求解任意暫存器算址、動態寫入或間接 CFG，也不以 `.rdata`／`.data` 的近似位址字樣當程式碼引用。`verify_packet_codecs.py` 在起始零填充狀態以原生 ctor 掛上兩個 Game 類型後，重播 **65,536** 個 opcode（兩個 typed、65,534 個往 raw 替身）；另驗同 tuple、更換／移除 receiver、無 callback 仍接手、creator 配置回 null 退回 raw、零 opcode 略過 slot、無 stage 與 General 優先權。已知 Game decoder、樹與主派送原生執行；配置、callback 觀察邊界、raw 目標與 General creator 為受控替身。實際 `73`／`186` callback 行為另見上表的案例。這不是完整 App 啟動重播，亦不能證明所有 selector 在實際 TW 執行時可達、General 不存在、或對端的用途與權威。

<a id="prepare-raw-dispatch"></a>

## S→C TCP：Prepare／PreparePractice 的 raw 分派

範圍從 **已解外框、交給 stage 的 raw packet** 開始。外層 [`0x6341F4`](../CA.exe.c#L500306) 先嘗試兩個 registry，任一非零接手便不到 stage；須以 [typed/raw 接手規則](#tcp-typed-registry)分別記錄。別把本表的 stage 落點當成 TCP 全域表、今天 TW 的可達性或 Server 發送清單。

| Stage | primary vtable `+184` | 可封閉的邊界 |
|---|---|---|
| Prepare | `0x80A354 → 0x5053AF` | `u16` opcode；本層 26 個明確 selector。21 個呼叫後續層、5 個在本層返回。其餘 **65,510** 個值未走本層 handler，直接往下；不是已知保留、no-op 或未實作。 |
| PreparePractice | `0x809C5C → 0x4F79F4` | 4 個 override 不進 Prepare、另有 `103` 先跑繼承路徑再執行 post-handler。其餘 **65,531** 個值單純交給繼承路徑，沒有 Practice 專屬 handler。 |

`續`：重設 cursor 至 0，交 `CSessionStage::0x4D9538`，若 `stage+9930*4` 有子物件則再次重設 cursor 至 0 並呼叫子 vtable `+16`。`返`：不執行這兩個下游。`終止`：Practice override 後直接返回。`後置`：繼承層跑完才呼叫 Practice handler。**明確 selector 不等於完整 body；下表的 body/read 說明只限列出的 handler。** `+offset:VA` 是 PE vtable 的 byte offset 及解出的目標，不是封包欄位。

### Prepare 基底 `0x5053AF`

| Opcode | PE call VA | 直接／虛擬目標 | 本層出口 | 欄位／用途與疑慮 |
|---:|---|---|---|---|
| 94 | `505444` | `501DBA` | 續 | 房名／密碼；頻道類別決定兩個尾 byte，有原生案例（C19） |
| 105 | `505436` | `+188:5012DD` | 續 | slot + blob[3] + u8；slot 狀態，非玩家建立 |
| 107 | `505427` | `4FBE7D` | 續 | 3 × u8；兩個 slot 的 nibble 更新 |
| 108 | `505419` | `+178:4FA757` | 續 | 3 × u8；選擇值及局部 pending 行為 |
| 109 | `505409` | `+18C:4F9108` | 續 | packed u8（高 nibble 是 slot，低 bit 寫 slotBits[0]）；沒有 Practice 的條件 u16 |
| 111 | `5053FA` | `4FA2E6` | 續 | u16 + u32；地圖屬性／索引 |
| 112 | `505451` | `502AE6` | 續 | u32 + str；投票詢問（具名 `BanAgree`，C70），另可發 TX 92 |
| 113 | `5054B7` | `504DBE` | 續 | u8 subtype 六值具名（C69）：`0`=SendBanMsg、`1`=ProcessBanMsg、`2`=BanUser、`3`=CannotBan、`5`=BanReflect、`7`=CannotBanInPlayWith（`4`／`6` 無 case，其餘走 default）；禁踢投票語系（與原「投票狀態」註一致）。 |
| 114 | `5054AA` | `50151A` | 續 | u8 result；Start pending，非開局 body |
| 115 | `50549D` | `5015A8` | 續 | 開局資料（C78）：讀序 `u8,u32,u8,str2,u32,u32,u16,str2,u32,u8×5`＋`cfg(13)` 閘；含 `InvalidMapReturnToLobby` 拒絕支；Stage 後段仍開放（L10） |
| 116 | `505490` | `4FCE8B` | 續 | str；房名通知 |
| 117 | `505483` | `4F9BD3` | 續 | u8×4、u16、u8（C75）：`438C73` 寫 slot anti-tamper 12B（`this+3·v4+9478`，反篡改族）＋`4B96A7` 更新 stride-3528 slot 物件五欄（`v7,v8,v9,v5`＋slot `v4`）；欄名待對照（L09）。 |
| 118 | `505476` | `502D04` | 續 | u8 subtype `0`＝BanChiefWarning 系／`1`＝BanChiefOddSlotWarning・BanChiefNoPlay 系；u16 旗 `&0x1/&0x2/&0x4/&0x8/&0x100/&0x200` 各有獨立檢查（C69）；警告值單位未知。 |
| 119 | `5054C4` | `4FD63F` | 續 | 提示／回房分支；u8：`1`=`BanCauseLoseTournament`、else 鏈=`BanCauseNoPlayerInPlayWith`→`BanCauseNoChief`（C71）；見生命週期文件 |
| 120 | `505534` | `4FD893` | 續 | 本 handler 不讀 body，設 pending=7／LadderWait；父層仍繼續 |
| 121 | `50552A` | `4FD94B` | 續 | 本 handler 不讀 body，只在 pending=7 時清零／LadderCancel；父層仍繼續 |
| 126 | `505520` | `4FDA0B` | 續 | u8 值域（C71）：`0`=`InvalidGrade`、`1`=`InvalidLucci`、`2`=`InvalidGachapon`、`3`=`InvalidTMItem`、`4`=未具名支、`≥5`=`InvalidLevel`；`v30` 旗 `&0x1/&0x2/&0x4/&0x8/&0x100/&0x200` 分布各支；回退行為（C78）＝`(v30 & 0x10)` 條件→`62F96A(dword_8D1AC0,…)`＋`62F476`（回大廳族）。 |
| 168 | `505516` | `4F9807` | 續 | u8（`≤7` gate）、u16×2（C75）：經 `66249E(dword_8D1810)`／`62BECD(dword_8D1814)` 選路比較（`==v2` 與 `!=i` 條件）後 `438996` 寫 `this+9464` 三欄；業務值待對照（L13）。 |
| 187 | `505509` | `4FE475` | 返 | u8 非零選 `AdminControlRoom%d` 文案；零走 vtable +296；不是授權資料（L13） |
| 231 | `5054FC` | `4FBA15` | 續 | `u8,u16,u8`；u8==1 選 `PwdChangedSuccess`，其他選失敗；全具名五法（C70）：`PwdChangedSuccess`／`PwdChangeFailed`／`ChiefBanned`／`BannedBySuper`／`BannedByLeader`；未證明 Server 驗證規則 |
| 261 | `50553E` | `4F898F` | 返 | `4DBF05 → 577CA3` 讀 u8：零顯示 `CannotConnectToShopServer`，非零走本地 Shop 後段；雙端流程待查（L13） |
| 280 | `505585` | `4F8A00` | 續 | u8 result；零清 pending |
| 365 | `50557B` | `4F99C4` | 返 | 本 handler 無 body read；Session+1516=2 |
| 366 | `505571` | `4F99A6` | 返 | 本 handler 無 body read；Session+1516=1，另一物件+256=0 |
| 367 | `505567` | `4F99D6` | 返 | 本 handler 無 body read；Session+1516=3（類別 81 時為 0），另一物件+256=1 |
| 368 | `50555D` | `501DF4` | 續 | 開局替代 body（C78）＝**與 115 同 schema**＋`cfg(56)`／`cfg(13)` 雙閘；同 `InvalidMapReturnToLobby` 支；尾 `62F476`（L10） |

### Practice `0x4F79F4` 的差異

| Opcode | PE call VA | 直接／虛擬目標 | 本層出口 | 欄位／用途與疑慮 |
|---:|---|---|---|---|
| 103 | `4F7A2C` | `4FA384` | 後置 | 繼承 Prepare 路徑完成後才進本地畫面更新；非另一筆 packet |
| 105 | `4F7A50` | `+188:4F749F` | 終止 | Practice slot 更新；不同目標 |
| 108 | `4F7A46` | `+178:4F73BC` | 終止 | Practice 選擇值；第三 u8 已讀未用 |
| 109 | `4F7A3C` | `+18C:4F76FB` | 終止 | packed u8；低 nibble=0 才讀 u16 |
| 110 | `4F7A33` | `4F7693` | 終止 | u8 slot + u16；不是一般 Prepare 的本層路由 |

**交叉驗證。** 從 [Prepare 的 C 比較鏈](../CA.exe.c#L228895)與 [Practice 的 C override](../CA.exe.c#L218278)獨立列 selector：C 的 `case 'i'/'l'/'m'/'n'` 是反編譯把 **105/108/109/110** 顯示成 ASCII 字元，實際讀的是 `u16`。靜態掃描逐列核對 PE 呼叫指令及映像內 vtable（普通／Practice 分開）。再以原生 opcode reader 和分派器對兩種 stage 各重播 **65,536** 個值，載入實際 vtable；handler／父層／子物件以替身記下入口和 cursor，並額外抽驗無子物件分支。這證明的是所列分派與重讀順序，**不證明不同 opcode 的實際 body 或 Server 是否送出**。

**367 等分支不是 no-op。** 另外原生跑 `365/366/367`，核對三個本地寫入分支（`367` 類別 `81` 與其他類別分開），送入尾端 sentinel 確認本 handler 不消費它。`Session+1516` 同偏移其他 stage 也可能寫；未查完其權威值域、重置生命週期與全部消費者（L09／L13）。不把這些本機整數當成 wire payload。

**補到可證的下游（靜態 PE/C）。** 同一個 `Session+1516` 在 [SelectServer S→C `13`](packet-flows.md#select-server-wait) 的 `cfg(52)`／類別 `80` 路徑可由兩個 byte 設為 `0/2/3`；不是 `365/366/367` 的 body。[`0x4DDC13`](../CA.exe.c#L197186) 與 [`0x4DE6C3`](../CA.exe.c#L197681) 都在 `cfg(52)` 且該值非零時可走 `CannotUseTournamentShop`，但前者還檢查類別 `80`，後者這個判斷點不檢查。另有 [Lobby 畫面分支](../CA.exe.c#L212451) 在類別 `80` 檢查精確值 `2/3`，跳過顯示 `CreateTournamentRoom` 的路徑。這些是可定位的本地賽事相關用途，不是官方 enum、Server 權限或完整狀態機；本輪沒有執行商店或畫面。

<a id="session-chat-raw-dispatch"></a>

## S→C TCP：Session／Chat 共用 raw 下游

從 raw stage 邊界開始；不是 typed registry 的完整表。Session [`0x4D9538`](../CA.exe.c#L192691) 自己讀 `u16` opcode；以下 **7 個**值有本層處理，其中只有 `7` 處理後仍進 Chat。其餘 **65,529** 個值不進 Session 本層 handler、直接走 Chat。交給 Chat [`0x4D27EA`](../CA.exe.c#L186875) 前，**游標清零**，讓它重讀 opcode。Chat 也會在轉交 [`CStage::0x4E1393`](../CA.exe.c#L199887) 前清零；CStage 的下游屬於另一範圍。

### Session 共用 `0x4D9538`

| Opcode | PE call VA | 目標（`+offset` 為虛擬表 byte offset） | 本層出口 | 欄位／用途及待查事項 |
|---:|---|---|---|---|
| 7 | `4D95BC` | `4D9281` | 續 | `u8 status` 非零才再讀 `u8 selector,u32 ordinalRaw,u32 ipv4,u16 port`；具名分支 `ServerDisconneted`／`CantConnectChannel`／`MasterJoinSession`／`BannedBySuperChief`（C70/C71）。交接成功可送路由版 TX `6`；見[轉服流程](packet-flows.md#redirect-tx6-builders)。Chat 本層不比對 `7`，仍下傳 CStage。 |
| 20 | `4D95B2` | `4D91B3` | 返 | PE `4D91B3` 是 tail jump 到 Chat 也會用的 `4D1115`，Session 直接返回、**不再透過 Chat dispatcher 呼叫第二次**。共同 handler 先讀字串；`//` 比對與剩餘資料影響後續欄位——**C79 全構**：`44CEC8(str,"//")` 前綴閘＋剩餘→補讀 str＋`v27=1`（指令形）＋u8；主閘 `6232F2(dword_8D1ACC,…)`＋`438F32(dword_8D1ACC+172)`（56 同源）；`4C6225` 過濾→樣式 `9680F0`／`9680E8`；渲染＝` : `／`,` 切接＋`      ` 縮排＋`\n` 累積 1916B（`9680EC`）、存 `+1462`。 |
| 103 | `4D95A7` | `+16C` | 返 | 建立／替換 slot 玩家＝**`CSetPlayerPacket`**（vtable `7F981C`，C76）：外層 `+8 u8、+12 u32、+16 u8、+20 u8、+36 u8`＋棄 u8＋`+32 u8`，`+28`＝**CUser** 子物件（`4C42FB` 讀體：slot→str@+8→u8→u8→u32→u16→u32×4→u8→[條件 u32/str/u32]→u16×3→[條件 u16]），u32 經 `4C408E` 存入、`+40 u8`、`cfg(13)` 閘（str→user+264、u32→user+288）；apply＝虛擬 `+368`。不同物件的 vtable 落點如下。 |
| 104 | `4D959A` | `+174` | 返 | 移除玩家；具名收實（C76）：`4D9BB1`（`u8,u32,u8`；`BannedBySuperChief`）、`4FBB93`（`u16,u8`；`ChiefBanned`/`BannedBySuper`/`BannedByLeader` 禁族）。不同物件可執行畫面後段。 |
| 135 | `4D958E` | `4D921F` | 返 | 八組 `u8,u8`；[戒指選圖欄位](packet-match-lifecycle.md#135兩個-slot-欄位如何選情侶戒指圖示)，與玩家身分不同。 |
| 136 | `4D9584` | `62A5B7` | 返 | 在 dispatcher 內讀 `u8`，寫 Session `+1424`；FireSessionIcon 消費不等於房主。 |
| 190 | `4D956C` | `4D9264` | 返 | `u8 slot`；透過 `62B617` 把該 slot 的 `+20` 設 `1`；不再交 Chat。 |

| 物件 | primary vtable | `103 +364` | `104 +372` | Chat `76 +344` |
|---|---|---|---|---|
| `CChatStage` | `807AD4` | — | — | `4D185E` |
| `CSessionStage` | `80853C` | `4D91E0` | `4D9BB1` | `4D185E` |
| `CSlotStage` | `8086FC` | `4DA8AE` | `4D9BB1` | `4D185E` |
| Prepare | `80A354` | `4DA8AE` | `4FBB93` | `4D185E` |
| PreparePractice | `809C5C` | `4DA8AE` | `4FBB93` | `4D185E` |
| Game 基底 | `80AE94` | `4D91E0` | `518585` | `4D185E` |

這是共用函式被呼叫時的 vtable 解析，不代表每類物件把 `4D9538` 直接裝在自己的主要入口，或每個 Game 子類都不覆寫這些槽。

### Chat 共用 `0x4D27EA`

**30 個 selector**：24 個固定續、4 個固定返、2 個依條件決定；其餘 **65,506** 個值沒有 Chat 本地匹配。`續` 表示交 CStage；`返` 表示 Chat 本層直接返回。遇到條件分支，即使未執行 local handler 也可能仍交 CStage。未列值走 fallback，不宣稱保留或 no-op；`分支` 行使用 PE block 位址而非呼叫位址。欄位與 UI 名稱只作所見路徑的界線，未列不表示零長度。

| Opcode | PE 位置 | 目標／標記 | 本層出口 | 欄位／用途及待查事項 |
|---:|---|---|---|---|
| 17 | `4D2912` | `4D146C` | 續 | 讀取簽章 `str,str,u32,u8,u8,str,u8,str,str…`（L186017 起 840 行）；u8 selector switch 值域 **0–9**（C71）：`0`＝AskEx 系五支（`AskExIgnoreAll`／`AskExYesOrNo`／`AskExRespondYes`／`AskExRespondNo`／`AskExRespondDeny`，內含子條件）、`1`=`AskExAnswerYes`、`2`=`AskExAnswerNo`、`3`=無具名支、`4`=`NoAvailableExchangeSlot`、`5`=`AskExNoUser`、`6`=`AskExCantAsk`、`7`=`AskExCantEnter`、`8`=`AskExBusy`、`9`=`AskEx2PUser`；文字政策仍未全驗。 |
| 20 | `4D2905` | `4D1115` | 續 | Chat 直接入口走共同文字 handler，再傳 CStage；與 Session `20` 的出口不同。 |
| 22 | `4D28F8` | `4C81EB` | 續 | app `+36/+172` 都為零才呼叫；任一非零仍交 CStage。 |
| 23 | `4D28BB` | `4CFFF6` | 續 | `u8,str`；具名 `NotInSameChannel`（不同頻道提示）（C70）；UI 後置＝`657E73`→`489817`→`4C83F6` 管線（C80，與 26 共用）。 |
| 25 | `4D2EE9` | `4CB8F4` | 續 | `str,u8`；與 `264` 共用尾段。 |
| 26 | `4D28A5` | `4CD76B` | 續 | `u8,str`；u8 映射（C71）：`12`=`eventGoldFlag`、else=`eventCoupon`；值域語意仍未全驗；UI 後置＝`657E73`→`489817`→`4C83F6`（C80，與 23 共用）。 |
| 27 | `4D2897` | `4C819D` | 續 | 是 S→C opcode；不能套用同數值的本機聊天命令。 |
| 30 | `4D291F` | `4CBCAD` | 續 | 仍可在 CStage 重讀；不能將兩層讀取相加當 wire。 |
| 47 | `4D29E5` | `4CC803` | 返 | `str`，加換行送文字顯示入口。 |
| 55 | `4D29D8` | `4C89B0` | 返 | 直接讀 14 個 `u32`＝**7 組時:分對**（C75 全案）：OPEN（`v3,v8`）／CLOSE（`v6,v7`）／RANKGEN START+FINISH（`v9` 組）／SERVER FROZE+RELEASE（`v4` 組）／SERVER TIME（`v5`）；負值顯示 `Not defined`；顯示格式字串即語意。 |
| 56 | `4D29CB` | `4CD513` | 續 | 子格式（C69）：anti-tamper 門 `438F32(dword_8D1ACC+172)==0` 後讀 `u?×2＋str×2`，以 `61C8CF(dword_8D1930, key)` 雙 key 查物件、兩 key 皆命中才進後段。 |
| 74 | `4D2983` | `分支` | 續 | `stage+280` 非零走 `4CE82E` 並清旗；否則兩個視窗全域都空時走 `4CDD43`。 |
| 76 | `4D2978` | `+158` | 續 | 呼叫 vtable `+344`，不是 C→S `76` 加入房間。 |
| 80 | `4D2969` | `4CAE54` | 續 | 與 C→S `80` 建房分開。 |
| 122 | `4D295C` | `4CD97D` | 續 | `u8,str,u16,u16,u8`；映射（C71）：`2`=`ImperialUpgradeRoom`，`EventNiceWinUp`／`EventNiceExpUp`／`EventNiceLucciUp` 經 `v31[1]` 符號位與 `62BECD` 比較選支。 |
| 194 | `4D29F2` | `4CED17` | 返 | `u16 slot,u8`；u8 為變體選擇——具名 `BannedByHack2`／`BannedByHack`（C70），第二欄位消費於選擇。 |
| 226 | `4D2A7B` | `4C801D` | 續 | u8 subtype＋str＋`u32`（C69/C70）；`v3≠0` 走 `CDialogWnd` 對話框路徑並寫 `dword_8D1814`；`v3=0` 另路徑。 |
| 227 | `4D2A6E` | `4C7909` | 續 | u8＋具名 `CantChangeZzangId`（C69）；獨立 schema，勿單靠連號合併。 |
| 228 | `4D2A61` | `4C7A0A` | 續 | u8＋str；映射（C71）：`v2≠0`=`DbErrOrNotExistId`、else=`PmChangedOngameNet`。 |
| 229 | `4D2A54` | `4C7BDC` | 續 | u8＋str；映射（C71）：`v2≠0`=`DbErrOrNotExistId`、else=`PmChangedNormalFromZzang`；獨立 schema，與 228 同名不同支。 |
| 230 | `4D2A47` | `4C7DAE` | 續 | u8＋str；映射（C71）：`v2≠0`=`NotHaveMark`、else=`PmChangedNormal`。 |
| 233 | `4D2A3A` | `4CA8CA` | 續 | str＋u8×2（C69）；`v2==0` 分支，後段另一 u8 再讀。 |
| 234 | `4D2A2D` | `4C811E` | 續 | str＋`u?`（C69）；`__stdcall` 靜態入口（無 this），命中非空物件才進後段。 |
| 249 | `4D2A88` | `4CC866` | 返 | 讀取序＝**`str2,u32,u32,u8`**（C80 二次勘誤：`7236A0`＝str2 讀器在首行；C71「無 str read」只對 `723680` 成立）＋兩 u32 經 `701670` 三元分解＋`6F4FD0`（`6F2F80()` 模式 switch）格式化＋`657A65(dword_8D89F4,str)` UI 顯示＝雙項目結果顯示；`6F4FD0` 兩次字串建構；用途留待原生重播。 |
| 264 | `4D2EC5` | `分支` | 續 | 先讀兩個 `u8` 交 `676B8C`，接共用 `4CB8F4` 的 `str,u8`；實測共用入口游標差 2。 |
| 266 | `4D2D13` | `分支` | 條件 | `u8 result` 非零才讀 count (`i32` 作 signed 比較)；count 正數開列表並返回，否則提示後交 CStage；列表子欄見下。 |
| 323 | `4D2CC5` | `分支` | 續 | 本地字串來源 `6631C7` → UI `+280`；此分支未直接讀 body。 |
| 324 | `4D2BC8` | `分支` | 條件 | 本機旗標控制對話框；取消直接返回，確認可發含兩個字串的 TX `325` 後續交 CStage。原生覆核旗標關閉與顯示後取消；確認發送分支僅靜態核對。 |
| 325 | `4D2AD2` | `分支` | 續 | 取本機 `62C117` 選 `ToggleItemUnlimited` 訊息；本分支未直接讀 body。 |
| 361 | `4D2AC8` | `4D025E` | 續 | `u8,u8`；具名 `TimeGiftWinningMsg`／`AskExWaitPlease`／`ProcessOther`（C70）。 |

**補查 `266` 正數分支。** [`0x46F88D`](../CA.exe.c#L107397) 先將顯示筆數限制在 `1024`，再讀一個前導 `str` 和 `min(count,1024)` 個 `str`；兩種字串分別存進對話框 `+1260` 和 `+1284` 起的 24-byte 本機字串物件陣列。`24` 是記憶體中物件的步距，不是 wire 長度。原生 parser 用 count `1/1024/1025` 核對字串讀數、位置及末端 sentinel；`1025` 的超額項未讀。status `0`、count `0/-1` 分別核對短讀與提示出口。未知：前導字串的正式名稱、ID 列項的業務規格、Server 真正會傳的上限。

**交叉驗證及限制。** 人工從兩個 C 比較鏈列出 selector，另由 `audit_packet_inventory.py` 核對 PE 呼叫／分支點、Session `20` 的 tail jump 與 16 個有效 vtable 槽，再由 `verify_packet_codecs.py` 跑兩個 **65,536** 值掃描：直接 Chat（基底 vtable）與從 Session 進入（Prepare vtable，後續走原生 Chat）。全值掃描只驗 dispatcher、call target、游標及續／返；與 CStage 的接點以替身接收。另抽驗其他 vtable、`22` app gate、`74` 旗標及視窗 gate、`324` 取消、`266` 狀態與列表，並跑 `25/264` 共用 reader、`135/190` 到各 setter 的實際讀取、`136` 直接寫入。UI／部分 handler 或寫值邊界為替身，沒有開啟 Client、連線或執行整個 Server 回合。

**不混入的 selector。** 緊鄰的 [`0x4D2F23`](../CA.exe.c#L187312) 分支數值來自 `4C54FC` 的本機命令分類回值，不是這裡的 S→C opcode。該函式可另行建 TX（例如 `364`）；那是送出端證據，不應併進此 RX 表。Game／CStage 的完整比較鏈，以及 registry 接手適用的變體仍屬 L01。

<a id="cstage-raw-dispatch"></a>

## S→C TCP：`CStage::0x4E1393` 共用 raw 層與選配下游

本表從 CStage 入口開始：基底 vtable `8089D4+184` 直接指向此處，Chat 也會清零游標後直接呼叫。上層可能已攔截同數值，例如 Prepare 會先處理 `365/366/367` 並返回，因此不能拿本表替代上層矩陣。這裡用原生 `u16` reader，包含 PE 的兩組索引／跳表，不把反編譯顯示的 `'0'/'5'/':'/'='` 當字元欄位。

**75 個本層 selector**：39 個續、36 個返；其餘 **65,461** 個值無本層匹配。`續` 表示進共用尾段，依條件交選配下游；`返` 表示不進該尾段。沒有本層 selector 的值也進尾段；不代表保留或收包無作用。表中的 `+offset` 為十六進位 primary vtable byte offset；未註欄位的列只結案分派，不宣稱空 body。

| Opcode | PE 位置 | 本層代表目標 | 出口 |
|---:|---|---|---|
| 9 | `4E1437` | `4DAA8D` | 續 |
| 10 | `4E141F` | `65D2A1` | 續 |
| 12 | `4E140E` | `65D0EF` | 續 |
| 13 | `4E13FC` | `+C0` | 續 |
| 14 | `4E1446` | `+C8` | 續 |
| 16 | `4E14BC` | `4DD3B1` | 續 |
| 18 | `4E14AC` | `+C4` | 續 |
| 19 | `4E147A` | `+DC` | 返 |
| 21 | `4E146A` | `+D4` | 續 |
| 31 | `4E14CB` | `+E0` | 續 |
| 48 | `4E1551` | `4BF108` | 返 |
| 53 | `4E1518` | `返回` | 返 |
| 58 | `4E1540` | `6631B1` | 返 |
| 61 | `4E152F` | `4DB638` | 返 |
| 64 | `4E152F` | `4DB638` | 返 |
| 65 | `4E158D` | `4DB594` | 返 |
| 66 | `4E1580` | `4DB677` | 返 |
| 69 | `4E1573` | `4C50F2` | 續 |
| 72 | `4E159E` | `4C5051` | 續 |
| 78 | `4E161B` | `4DB48D` | 續 |
| 79 | `4E160E` | `4DB449` | 續 |
| 81 | `4E1601` | `4DB987` | 續 |
| 91 | `4E15F4` | `4DB9A9` | 續 |
| 100 | `4E15E7` | `4DBE0A` | 返 |
| 124 | `4E15DA` | `4DCE4B` | 續 |
| 125 | `4E15CD` | `4DB54F` | 續 |
| 188 | `4E162A` | `+130` | 返 |
| 189 | `4E16E1` | `4DB3E7` | 續 |
| 191 | `4E170B` | `4DBE57` | 返 |
| 192 | `4E171C` | `4BBE30` | 返 |
| 196 | `4E1661` | `4DB622` | 返 |
| 198 | `4E166E` | `4DB62D` | 返 |
| 201 | `4E1654` | `4DB5DB` | 返 |
| 204 | `4E1698` | `4DB643` | 返 |
| 206 | `4E16C3` | `50BED9` | 續 |
| 207 | `4E16D4` | `5515D9` | 續 |
| 208 | `4E167B` | `4DEF00` | 返 |
| 211 | `4E16A5` | `4DB8F5` | 續 |
| 213 | `4E168A` | `+EC` | 續 |
| 224 | `4E16B2` | `4DB992` | 續 |
| 232 | `4E16F0` | `+F4` | 續 |
| 235 | `4E16FE` | `4DBDE4` | 續 |
| 237 | `4E1729` | `4DC567` | 續 |
| 240 | `4E1787` | `4C5168` | 續 |
| 248 | `4E1794` | `4DBE62` | 續 |
| 250 | `4E17A5` | `63FA88` | 返 |
| 251 | `4E17C7` | `63DD3F` | 返 |
| 252 | `4E17D8` | `63FD1D` | 返 |
| 253 | `4E17B6` | `63FC3C` | 返 |
| 254 | `4E17F3` | `63FCE9` | 返 |
| 256 | `4E1776` | `4DB778` | 續 |
| 260 | `4E1816` | `+144` | 返 |
| 263 | `4E18C4` | `618615` | 返 |
| 267 | `4E1896` | `4DBF1D` | 續 |
| 268 | `4E1889` | `4DD5B0` | 續 |
| 269 | `4E187C` | `4DAAA7` | 返 |
| 280 | `4E186F` | `4DE88D` | 續 |
| 298 | `4E1862` | `4DFC86` | 續 |
| 306 | `4E1855` | `5B78E7` | 續 |
| 311 | `4E18D1` | `4E0571` | 續 |
| 315 | `4E1A19` | `4E092D` | 續 |
| 317 | `4E1A0C` | `4DBF28` | 返 |
| 318 | `4E1A00` | `4DC913` | 返 |
| 319 | `4E19F3` | `4E11B6` | 返 |
| 320 | `4E19E6` | `4DC9E8` | 返 |
| 322 | `4E1952` | `74C870` | 返 |
| 326 | `4E19BA` | `6550AD` | 返 |
| 362 | `4E1A2C` | `7236A0` | 返 |
| 363 | `4E1BDC` | `4DBFD2` | 續 |
| 364 | `4E1BD2` | `4DF80E` | 續 |
| 365 | `4E1BC5` | `4DC058` | 返 |
| 366 | `4E1BB8` | `4DC046` | 返 |
| 367 | `4E1BAB` | `4DC06A` | 返 |
| 374 | `4E1BA0` | `+D8` | 續 |
| 381 | `4E1B91` | `630792` | 返 |

### 選配下游（`4E1BE1` 起，依序，不是擇一）

| 順序 | 條件（皆指 Client 程序內狀態） | PE call VA | 目標及 `this` |
|---:|---|---|---|
| 1 | `8D2768` 非空 | `4E1BF5` | `66CD65`，由該物件 `+8` 取 `this` |
| 2 | `8D89E8` 非空 | `4E1C0C` | `59A573`，該物件 |
| 3 | `8D89EC` 非空 | `4E1C23` | `59407A`，該物件 |
| 4 | `8D29F8` 非空 | `4E1C3A` | `47816F`，該物件 |
| 5 | `cfg(17)` 非零且 `8D8EB0` 非空 | `4E1C5D` | `646DB8`，該物件 |

每個實際呼叫前各自將 `packet+28` 設為 `0`；若都跳過，尾段本身不清游標。這五條是同一個 packet 的重讀，不是複製到五筆收包，也不依前一個 handler 的回值來決定後一個。`306` 有獨立的 `8D8EB4` gate，不屬於這五條。

其中第 5 條 [`646DB8`](../CA.exe.c#L517241) 是另一個 raw 比較鏈：`200→642AAA`、`257→6469F7`、`258→646C3A`、`259→64436D`。這四個值在 CStage 主表都沒匹配，但在此路徑確實找到下游；以目標 handler 替身核對游標 `2`。其餘四個選配接收者內部還有各自 dispatcher，未在此表結案。

### 同一層仍要區分的欄位與副作用

- `10` 的 `65D2A1` 後另呼叫 `661200`，才進共用尾段；`252/254` 則在代表 handler 後分別呼叫 vtable `+138/+13C`（無 packet 參數），再直接返回。
- `18` 本層先讀 `u32 echoedTick,u32 timingValue`（暫名），把前者交 [`62EF15`](../CA.exe.c#L495458) 計算 `timeGetTime()-echoedTick` 的近三次平均，再把兩值以 `(timingValue,echoedTick)` 交 vtable `+C4`。Game 基底用 [`51688D`](../CA.exe.c#L246436) 校正其時鐘；不能和 Game 局部 opcode `138` 的 body 合併。
- `53` 是本層明確返回：不讀 body、不交任何選配下游；僅就 CStage 呼叫而言，不能據此宣布整個協定未實作 `53`。`61/64` 則確實共用 `4DB638` 後返回，不只數值接近。
- `260` 讀一個 `u8`，vtable `+144` 收到的是整數而非 packet。基底 `4DAC30` 只回 `1`；Prepare／Practice 為 [`4F9971`](../CA.exe.c#L220100)，有額外狀態查詢與畫面更新。
- `263` 讀 `u8,u32`：第一欄寫 `8D1AC0` 指向物件 `+156`；第二欄交 [`618615`](../CA.exe.c#L474643) 作本機 `fxstock.ini` 路徑的比對輸入。第一欄的完整消費和第二欄的正式名稱未確定。
- `322` 與 `326` 匯入同一個 `cfg(25)` 尾段，開啟時才再讀 `u8` 交 [`5CAF16`](../CA.exe.c#L406574)。`322` 此前另有使用短樣本覆核的資料交接：讀 `u32`、取其低 16 位為後續資料的長度，交外部元件邊界；後續 TX `363` 是靜態所見，未執行外部元件或回覆。
- `362` 讀 `str`，做 `TimeGiftYouSelectedWiningUser` 本機提示後返回。`381` 呼叫 `630792(2)`，本層不直接讀 body；副線／還原見[轉服 facade](packet-flows.md#redirect-facade-state)。`365/366/367` 的本層 handler 寫 `Session+1516`，不同於 [Prepare 的直接返回路徑](#prepare-raw-dispatch)：此處 `366/367` 不碰 Prepare 另寫的輔助物件 `+256`。

### 本輪交叉驗證與結案界線

- 從 [C 比較鏈](../CA.exe.c#L199887) 獨立列出 selector，以 PE 指令、兩組跳表入口、實際 vtable 槽再核對。五張 vtable：CStage `8089D4`、Chat `807AD4`、Prepare `80A354`、Practice `809C5C`、Game 基底 `80AE94`。所列槽中，Prepare／Practice 覆寫 `+144`、Game 基底覆寫 `+C4`；其他子類及完整可達性未證明。
- 以原生 CStage 跑 **65,536** 個值；`322` 停在外部元件入口，其出口只作靜態核對。再用 **256** 個探針核對 `cfg(17)` 與五個接收者指標的 `2×32` 組組合，各跑 4 個代表 opcode；另測 `306` 的獨立 gate、`326` 的 `cfg(25)`、實際 `18/263/365–367` 寫值、第五接收者 8 個探針，以及 Chat 進 CStage 的 `30/53`。`18` 的時間來源由 fixture 提供；Windows UI、外部元件、完整下游及實際收包時序不在結案範圍。

<a id="game-raw-dispatch"></a>

## S→C TCP：Game `0x524A9A` 與同步物件分派

範圍從 Game raw 入口開始；外層 `6341F4` 先經 General／Game typed 必經順位（C68 定案）、未命中才進本表。同一數值不得跨層、跨 stage 或與 UDP 混用。Game primary vtable `80AE94+184` 指向 [`524A9A`](../CA.exe.c#L258124)；本 PE 的 `.rdata` 對齊字只有這一處直接指向它，不以此排除其他呼叫方法或子物件 handler。

**50 個本層 selector**：14 個續、36 個返；其餘 **65,486** 個只走共用下游，並非明確未實作。`+offset` 是十六進位 vtable byte offset；`156` 列的是分支判定點，`16` 是直接返回的跳轉指令。表只結案分派，並不表示所有 body 都已解完。

| Opcode | PE 位置 | 本層代表目標 | 出口 |
|---:|---|---|---|
| 16 | `524ADE` | `返回` | 返 |
| 20 | `524B50` | `521D89` | 續 |
| 22 | `524B43` | `521F98` | 續 |
| 105 | `524B20` | `517851` | 返 |
| 117 | `524B12` | `+180` | 續 |
| 122 | `524B03` | `51FA39` | 返 |
| 127 | `524B6D` | `676292` | 返 |
| 137 | `524BC5` | `51EE2C` | 返 |
| 138 | `524BB8` | `51686F` | 返 |
| 139 | `524BAB` | `51791E` | 續 |
| 140 | `524B9E` | `5186CA` | 續 |
| 141 | `524B91` | `518882` | 續 |
| 142 | `524BD2` | `519BF3` | 續 |
| 143 | `524BF4` | `5188E5` | 續 |
| 144 | `524C01` | `519D37` | 續 |
| 145 | `524C0E` | `518971` | 續 |
| 147 | `524C1B` | `51F086` | 續 |
| 148 | `524C28` | `5177BC` | 返 |
| 149 | `524C35` | `5198E5` | 續 |
| 151 | `524C7E` | `+184` | 返 |
| 152 | `524C8C` | `518A17` | 返 |
| 154 | `524C99` | `51EED5` | 返 |
| 156 | `524C3F` | `6214E5` | 返 |
| 157 | `524C62` | `517974` | 返 |
| 159 | `524C6F` | `51A021` | 返 |
| 160 | `524CA6` | `51A12A` | 返 |
| 161 | `524CFC` | `5238EB` | 返 |
| 167 | `524D23` | `51AB23` | 返 |
| 168 | `524CE2` | `517E86` | 返 |
| 169 | `524CEF` | `520917` | 返 |
| 170 | `524D09` | `51AA63` | 返 |
| 171 | `524D16` | `5209CD` | 返 |
| 172 | `524D30` | `52463F` | 返 |
| 173 | `524D3D` | `51788F` | 返 |
| 174 | `524D4A` | `519A3A` | 續 |
| 176 | `524D57` | `51ACB4` | 返 |
| 177 | `524D64` | `516BF6` | 返 |
| 183 | `524D71` | `517F13` | 返 |
| 184 | `524D7E` | `51BC2E` | 續 |
| 185 | `524DE2` | `5167AB` | 返 |
| 187 | `524DD5` | `51D9E4` | 返 |
| 193 | `524DC8` | `51D45C` | 返 |
| 194 | `524DBB` | `52217C` | 返 |
| 270 | `524DAE` | `518045` | 返 |
| 275 | `524DEF` | `51C37A` | 返 |
| 276 | `524E8A` | `520F79` | 返 |
| 277 | `524E80` | `51ADB1` | 返 |
| 278 | `524E76` | `523AB4` | 返 |
| 369 | `524E6C` | `52110A` | 返 |
| 371 | `524E62` | `51C680` | 返 |

### 下游順序與重讀

`續` 與本層未匹配值會進 `524E13`：① 清零游標，呼叫 `524E1F→5FD97C`；② 掃 `Game+0x3B58` 的鏈表，以該位址為哨兵。每個節點 `+8` 的物件非空時才再次清零，呼叫 `524E3C→物件 vtable+36`；空物件不截斷後續節點；③ 再清零，`524E57→4D9538`（Session）。前段與各物件 callback 的回值不控制是否下傳。鏈表順序是本機物件順序，不等於 Server 封包順序。

- `16` 本層只讀 opcode 就返回，因此 **不會**到 CStage `16`。`20` 則先走 Game `521D89` 再走尾段，最後 Session `20→4D91B3→4D1115` 會從頭解讀同一份 body，不是收到兩筆。Game 端直接讀 `str,u8`，Game 端的 `u8` 在這支未見後續使用，不能用它推定 Session 的後段欄位。`22` 先檢 app `+36`；非零不跑 Game 本地 handler，但尾段照走，不能把它當成 Chat 端 `+36/+172` 的同一個 gate。
- vtable `+180→5167EE`（Game `117`）、`+184→523C29`（`151`）。前者讀 `u8×4,u16`，第一欄 `0..7` 才再讀 `u8`；後者是[結果解碼入口](packet-match-lifecycle.md)，玩法元件分支不在本表。`156` 兩條都返：`6214E5` 真時 `524C4A→518501`（不傳 packet），假時 `524C55→51F7AE`。詳見[回房／返回 Square](packet-match-lifecycle.md#return-to-room-156)。
- `127` 讀 `u8` 交 [`676292`](../CA.exe.c#L559988)。`0..11` 才按 `140` bytes 的本機記錄步距寫旗標及本機 tick，`8D8EA8` 指向的物件 `+1936` 非零另寫一個旗標；這些不是 packet 陣列或權威計時。`138` 讀 `u8` 後設 Game 記錄，與 [CStage `18` 的時鐘](#cstage-raw-dispatch)不同。
- `174` 讀六個 `u8`：首欄分高／低 nibble，第二欄送局部物件入口，後四欄按兩對格座標檢查。`184` 的 Game 本層讀四個 `u8`（見[玩法文件](packet-gameplay.md)），不等於下游同步物件例程的欄位。

### `5FD97C` 的第二層比較鏈

這是 `[9195CC]` 同步物件管理器的 raw 分派，不是 `634190` 的 typed registry。以下欄位以本層入口重讀完 opcode 後起算；`blob[n]` 表示跟著 packet degree 走的固定長度 byte 區段。

| Opcode | PE 位置 | handler | 本層讀取與界線 |
|---:|---|---|---|
| 178 | `5FDA31` | `5FD5B8` | `u16 objectKey,u8 selector,u16 typeKey,blob[24]`。先讀完，管理器 `+72/+120` 計數和小於 `50` 才嘗試建立；型別查找及 `blob[24]` 的多型子格式未全部查完。 |
| 179 | `5FD9DE` | `5FCC57` | `u16 objectKey,u8 slot`。找到物件後，比對該 slot 是否對應本機玩家，再更新物件旗標／清單；不是 Server 所有權證明。 |
| 180 | `5FD9BB` | `5FCBA1` | `u16 objectKey,u32 value`。找到物件才進 vtable `+156` 與清單處理；`value` 的各型別語意待查。 |

所以 `178–180` 不在 Game **本層**卻有同步物件落點；`184` 雖會呼叫 `5FD97C`，在這支只重讀 opcode 並不匹配，後面仍會走鏈表與 Session。`50` 是本機建立嘗試的門檻，不能拿來當 wire 陣列上限或原 Server 物件配額。

**原生交叉覆核。** 人工從 C 比較鏈列出 50＋3 個 selector；PE 逐列核對兩組跳表、所有 Game 本層 call、選定同步物件落點及 vtable。逐一重播 `0..65535`，同時執行原生 `5FD97C` 比較鏈，模型鏈表採兩個非空節點中間隔一個空節點；再以空鏈表／只剩後一個物件、`22` 跳過、`156` 另一側、原生 Session 接續 `20` 等案例反覆核對。另驗 `117` 的條件讀取、`127/138` 的本地寫入及 `178/179/180` 的 reader 步距／參數；`178` 用計數和 `49/50/51` 證明三組都先讀 body、只有 `49` 交建立入口。Game handler、鏈表物件 callback、時鐘與實際同步物件的建構／所有權狀態仍有替身；本輪沒有執行 UDP 或宣稱完整對戰。

## cfg 旗閘矩陣（C81）

config 旗讀器＝`6550AD(N)`／`655101(N)`；全庫旗宇宙 **0–84、55 旗實見**、300+ 查詢點。分派鏈 handler 的閘分佈（列號＝本文件第一欄）：

| cfg 旗 | 分派鏈 handler（列） | 備註 |
|---|---|---|
| `cfg(4)` | 56（anti-tamper） | 與 `dword_8D1ACC+172` 反篡改族同支 |
| `cfg(13)` | 115、368 | 開局資料雙支（C78 同構 schema） |
| `cfg(18)` | 16 | Session/Chat 16 |
| `cfg(25)` | 78 | RaceInitiation 族 |
| `cfg(34)` | 137 | 座標串流（C60） |
| `cfg(56)` | 368、369、371 | 特殊模式準備族（368＝替代 body） |
| `cfg(58)` | 144（×1）、122（×2） | 特殊模式密集旗（`522388`×7、`523C29`×5、`51BDDD`×5 為閘重區） |
| `cfg(64)` | 147 | 147（typed 消費端） |

「特殊模式準備／結算分支」結構收斂＝`cfg(56)`／`cfg(58)` 閘路徑族；旗值玩法語意留業務對照。

## 線材 codec 對偶表（C83）

同一 reader/writer 類（C 定義群 `722330`–`724700`）的讀取/寫出對偶：

| 型別 | 讀取（recv 端） | 寫出（send 端） |
|---|---|---|
| u8 | `7228C0` | `723FC0` |
| u16 | `722920` | `724010` |
| u32 | `722990` | `724060` |
| str | `723680` | `7244F0` |
| str2 | `7236A0` | `7244F0` |
| raw block | `722A50(buf,n)`（寬鬆短讀）/`7245A0(buf,n)`（嚴格、拋例外） | `723D20(buf,n)` |

- **raw-block 尺寸詞彙**（全庫實見）：`3`（u8×3 頭）／`4`／`8`（u64/時間）／`0x10`（16B 座標）／`0x18`／`0x24`（36B）。
- **線材頭形＝u8×3＋u16**：讀＝`722A50(,3)`＋`722920`；寫＝`7245A0(,3)`＋`724010`（C71 「u8×3+u16 讀取器與 C2S 寫出器」的機制定案）。
- **第二 codec 實例**：讀 u8/u16/u32＝`722BF0`／`722C50`／`722CC0`（+`722D20`）；str 寫對＝`723740`／`723760`——平行類（不同流/緩衝）。
- 雜項：`723DD0`＝ini/ssd 檔載入、`724700`＝檔寫、`7238D0`/`723D20`＝區塊寫變體、`723960`/`7239D0`＝reset/init。

### 打碼層與幀重組鏈（C85）

- **變換拷貝**：reader `this+8`（mode）＝0 純 memcpy；1–3 經 `6F2AB0` 逐寬解碼（4/2/1 組尾）。
- **XOR 打碼金鑰（硬編碼，盤點 §3 硬編碼第 7 類實證）**：byte＝`^0x5A`（`6F29C0`）；u16＝大端組裝後 `^0xA569`（`6F29D0`）；u32＝大端組裝後 `^0x96CA5395`（`6F29F0`）。
- **幀重組鏈**：TCP→stream buffer（`this+3`／limit `this+6`）→分塊 `[u32 len][payload]`（`721B00` 讀長＋`722A50` 取塊）→`CISmartStream::SetBuffer`（magic `0x18`＋inner u32）→payload→packet 頭 u8×3＋u16→body。

### 打碼 encode/decode 對偶全族（C86）

| 型別 | encode（寫入打碼） | decode（讀取解碼） | 鍵 |
|---|---|---|---|
| u8 | `6F2830` | `6F29C0` | `^0x5A` |
| u16 | `6F2840` | `6F29D0` | `^0xA569`（BE 組裝） |
| u32 | `6F2860` | `6F29F0` | `^0x96CA5395`（BE 組裝） |
| u64 | `6F2890` | `6F2A20` | `^0x71B18589`（8B BE 組裝、int 截斷觀測） |
| raw | `6F2900`/`6F2980` | `6F2AB0`（迴圈）/`6F2B30` | 逐寬套用 |

無碼 BE 頭欄讀族：`6F2720`（u16）／`6F2730`（u32）／`6F2750`；`6F2B30`＝u16 長度字串（+2 拷貝＋NUL）。
