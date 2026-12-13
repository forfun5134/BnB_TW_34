# UDP 專項覆核：未知、疑慮、硬編碼與缺失盤點

[逐項總盤點](packet-review-register.md) · [主規格](packet-protocol.md) · [技術稽核](packet-audit.md) · [玩法](packet-gameplay.md) · [對戰生命週期](packet-match-lifecycle.md) · [全域盤點](packet-census.md)

**結論：以這一版 Client 的 PE／C 為邊界，UDP 面已逐項盤點並重跑完畢；可離線閉合的發現項全部閉合（F01–F24 共 24 項：20 項純【原生】、3 項【原生】＋【靜態】混合、1 項純【靜態】），殘餘未知全部收在「外部證據」與「缺失／不在交付」兩類，沒有用合成樣本補對端語意。** 本表是[總表 C26](packet-review-register.md) 的證據主體，也是 [E08](packet-review-register.md#external-evidence)／L11 的 UDP 部分待辦明細。發現項、疑慮與硬編碼各自編號計數；**不以 opcode 聯集、表列行數或本表條目換算任何覆蓋率**。

## 0. 範圍、方法與計數規則

- **邊界**：checkout 內 `CA.exe`（PE32）與 `CA.exe.c` 的 UDP 相關路徑。不包含 Server、relay 服務、真實 socket、雙端封包或 UI 執行；fixture 內的時鐘、socket、allocator、UI 均為替身。
- **方法**：objdump／C 交叉比對定位；Unicorn 2.1.4 執行可隔離的**原生**程式碼，只在明列邊界（Winsock 匯入、時鐘、查詢 API、個別業務虛函式）換替身；重跑雙份比對輸出。
- **證據等級**：【原生】＝原生指令在 fixture 內執行且可重跑；【靜態】＝只由 PE 指令／C 讀出，未執行；【外部】＝沒有獨立雙端證據前不得結案。
- **計數**：§2 的發現項 F01–F24 是不重複審核項（一項可含多個 fixture）；§3 疑慮 U01–U12、§4 硬編碼 H01–H12、§5 缺失 M01–M06 各自獨立編號，**不與 F 相加**，也不當分母。
- **一致性判定用語**（與[總表](packet-review-register.md)一致）：本機效果／無匹配／已知 no-op／未知證據／未實作交付五類分開，不用其中一類冒充另一類。

## 1. 重跑清單（原生邊界，雙份輸出一致）

| 驗證組（`tools/verify_packet_codecs.py`） | 覆蓋內容 | fixture 計數 |
|---|---|---:|
| `verify_udp_transport` | 兩種原生 reader（`0x71F110`／`0x6755B5`）佇列與 dequeue、TX framer `0x71E510`、manager 拆封、直連／relay 同時送、control builders、adapter 優先與 control 延後 | 14 RX、4 TX、5 拆封案例 |
| `verify_udp_gameplay` | `0x51BDDD` 全 65,536 opcode 軌跡、TX/RX 0–3、序號邊界、物件 prefix、cfg56 探針、物件尾 `+136/+140`、server-peer 狀態建包 | 65,536 routes＋分組邊界案例 |
| `verify_udp_auxiliary_probe` | cfg25 raw probe 建送、重試邊界、cfg 收訊閘、`5CAF16` 三指令、兩個 Login override 四案例×2 表 | 6＋3＋8 組 |
| `tools/audit_packet_inventory.py` | TX 454／RX 516 計數、162 條 PE edge、1,774 個相對連結、registry 段落計數 | 確定性輸出 |

兩次全量執行（verifier＋inventory）輸出逐 byte 相同；`CA.exe`／`CA.exe.c` SHA256 不變（`f1128774…b14f`／`78786f2a…b2b3`）。

## 2. 發現項（F01–F24；20 純原生、3 混合、1 純靜態）

### 2.1 Framing／transport

| ID | 發現 | 等級 |
|---|---|---|
| F01 | 分段 `[u8 L][L−1 body][u8 CRC8]`，CRC8(poly `0x07`, seed 0, MSB-first) 輸入含 `L` byte；body 上限 254；空 body 不入列；後段截斷／CRC 錯**不回滾**已入列前段。詳見 [gameplay §2.1](packet-gameplay.md)。 | 【原生】 |
| F02 | TX framer `0x71E510` 每送一段；有空段路徑（擷得 `01 07`）；255 bytes 直接拒絕（回傳 2，不送）。 | 【原生】 |
| F03 | 佇列／dequeue／`0x71E440` 回填來源 IPv4:port；manager 內部另有 BE32 長度欄（`0x71F940/0x71FA10`），不是 wire 格式。 | 【原生】 |

### 2.2 Peer／relay

| ID | 發現 | 等級 |
|---|---|---|
| F04 | 直連 segmentBody `[u8 1][u8 localSlot][gameBody]`，`gameBody` 上限 252；第二 byte 不是收件 index。 | 【原生】 |
| F05 | Relay TX 前置 `u32be localKey,u32be remoteKey`，上限 244；`0x675A06` 的 `+76/+88/+112` 閘使 relay 與直連**可同時發出**。此為 outbound 證據。 | 【原生】 |
| F06 | 入站 `0x675FE5`：首 byte `0/1` 檢查第二 byte ≤12，僅 `1` 剝兩 byte 交 gameplay；`4` 更新 `manager+1956`；其餘首 byte 不交 gameplay。入站 parser **不剝** relay 8 bytes。 | 【原生】 |
| F07 | Client peer control builders 寫 `[00 00 idx]`／`[00 01 idx]`（vtable `0x81E4E0+32/+36`），走 `+24 → 0x675A06`；正式名稱與對端應答未知（U02）。 | 【原生】 |
| F08 | Adapter `0x62F5C1` 優先序：aux singleton `0x91F490` 先於 peer manager `0x8D8EA8`，origin 標記 0／1；**消費 control 不等於當次產出 gameplay body**（回傳 0 的該次仍可能已更新狀態），排隊 game body 可由下一次呼叫交付；重複段只證明到**佇列層**各交一份，非端到端去重結論。 | 【原生】 |
| F09 | Server peer 是第三條發送路徑：peerman vtable `+40 → 0x67610F` 轉 `server peer +24 → 0x6758C6`，交 `0x71E510`（index 0），**不套** `[1,slot]` 外框與 relay key。端點由 `0x675F79`（TCP 伺服器 port+1）設定，與 relay 候選 `0x675FC3` 是兩個不同寫入，不可合併。 | 【原生】 |
| F10 | `CGameStage+392 → 0x517A8F`（`0x80AE94` 表，PE 對表）週期狀態建包：`0x9197F0` 閘 ≥1000ms、per-slot 抑制旗 `stage+0x2904+4·slot`；body 為 `u16be 1,u32 玩家,u16 模式,u32 屬性,2×(u32 peerKey,u16 port),u32,2×(u8 slot+3×u8 或 u32 −1)` 共 36 bytes，經 F09 路徑送出。欄位來源（`0x662268/0x62A5DF/0x527F65`）已補來源圖（C29），正式定義與 Server 語意未定（U08）。 | 【原生】 |

### 2.3 Gameplay dispatcher 與同步物件

| ID | 發現 | 等級 |
|---|---|---|
| F11 | `0x51BDDD` 以 `u16be` 查表 0–11，>11 走預設收尾；65,536 條 opcode 軌跡全數核對（矩陣見[分派矩陣](packet-dispatch-matrix.md#game-raw-dispatch)）。 | 【原生】 |
| F12 | opcode `0/3` 序號規則 `new>old \|\| old−new≥10`、每第五筆才更新 activity、`0x51DE10` 對其中 8 個 byte 初始化 255；`0/3` 的 `(T XOR P)`、`1/2` 的 T／P 欄與 `0x511ED3` sender 交叉核對。**非身份認證**，Server 權威見 U04。 | 【原生】 |
| F13 | **opcode 2 的不對稱保留**：TX `0x512114` 把 slot 同時放兩 nibble（`(a2<<4)\|(field&15)`），RX 只消費 low nibble；state byte 以 signed 讀（`0x51C234`），兩個 `u16` zero-extend。**已部分收斂（C33）**：兩個 `u16` 為物件位置欄（`45EB6B` 對 vslot104/108 比對、存 `+41/42`），上 nibble 在 RX **無消費者**（無匹配）。 | 【原生】形狀＋下游 |
| F14 | opcode 4：`0x5FC817 → 0x5FC451` 讀 `u8 T,u16be id` 查物件（`0x5FC432`）後把**其餘 stream 交 object vtable `+136`**；查無物件不消費尾段。（case 4 先 `a2[7]=0` 游標回捲、opcode u16 重讀為閘，見 C41。） | 【原生】 |
| F15 | `+136` 預設 `0x5FDDD6`（17 表中 15 個）：讀 `[u8 state][i16 x][i16 y]`（兩個 word 為 signed），`\|dx\|+\|dy\| ≥ 10×速度(+152)` 走傳送（`+100`）並清 `+38` 旗後換 state；小位移的方向分支（`+144` 0–3）已補原生分支用例（C30，見 U12）。 | 【原生】傳送路徑＋小位移分支 |
| F16 | `CGONpcIceMon`／`CGONpcSmallRobot` 覆寫 `0x555497`：目前 state≠20 整段轉交 `0x5FDDD6`；=20 時只讀 1 byte——≠20 僅換 state（**不讀 x/y**），=20 已知 no-op。兩路徑均核對游標與呼叫。 | 【原生】 |
| F17 | `+140` 全 17 表都是 `0x5FDD99`（無覆寫）：TX 鏡像，經 serializer `+32/+36` 依序寫 `[u8 state][16 x][16 y]`，與 `+136` 解碼同序。 | 【原生】 |
| F18 | cfg56 限制的 opcode 7–11 形狀（`0x51B3C3/0x516E29/0x516E8B/0x51B635/0x516F00`）；**opcode 11 排序經原生 TX→RX 回環更正（C27）**：兩側 wire 均為每筆 `[u8 值][u8 槽]`——TX `0x51B323` 對 `stage+14720` 的 8 個 presence byte（`438F32`，>7 跳過）以（值＝迴圈索引 0..7、槽＝存值）成對寫出；RX `0x516F00` 同序讀 `(值, 槽)` 交 `0x45DA4F(obj, 槽, 值, 0, 0)`；TCP `0x51A021` 的兩 byte 次序與 UDP **相反**（`[槽][值]`，落位見 C35）。**舊敘述「loop index 在前、值 ≤7」把槽的過濾讀成值的範圍，並誤判兩側不一致——該差異不存在（U06 已解）**。**C93 收案（recv 家族回填）**：★「離線 native」——分派宿主＝`51BC2E`（4-byte ID 頭＋opcode switch 3/4/7–11）；opcode 7–11 recv＝`51B3C3/516E29/516E8B/51B635/516F00` 全數 C 回填、一律 cfg56 閘。 | 【原生】形狀＋回環；recv 家族已回填 |

### 2.4 Stage handler 與 TCP 控制

| ID | 發現 | 等級 |
|---|---|---|
| F19 | 共用 `+228 → 0x4DB7C8`（17 stage 表中 14 個）：函式體只有一個條件——`u16be==5` 且 `cfg(25)` 才呼叫 `0x5CAD3E`，其餘一概**讀掉 2 bytes 後無行動**。 | 【原生】＋【靜態】 |
| F20 | Login 兩個覆寫 `0x5CD778`（China）／`0x5D230F`：只接受 `u16be==2` 且來源＝目前 TCP host（`0x8D2760+24`）port＋1（`+28+1`）；命中才關 aux（`0x71E860` on `0x91F490`）並交對話框接續（`0x48946F`，stage `+0x163C`／`+0x1790`，受 `+0x196C`／`+0x1AC0` 旗閘）。非 2 或端點不符：讀 2 bytes、無行動。 | 【原生】 |
| F21 | cfg25 probe：`0x5CADEE` 以 `0x6F2620` 寫 raw `u16be 5`（**不是** gameplay frame），目的地＝TCP host／port＋1，`0x71EF60` 加入→`0x71E510`（index 0）→`0x71E6C0` 移除；`CCheckLadderRestrict`（`0x8D8EC0`）狀態機：`0x5CAF16(1/2/0)`→state 2／1／0；`0x4DB353` 嚴格 >1000ms 重試、至多 3 發、>5000ms 未滿 3 回→state 3；`0x5CAD3E` 計回應、≥3 清 state 0。以替身時鐘／端點核對邊界，**沒有真實應答端**（U03）。 | 【原生】 |
| F22 | TCP 控制來源屬 CStage 共用 raw 層：`CStage::0x4E1393` 的 selector `322`／`326` 匯入同一 `cfg(25)` 尾段，讀 `u8` 指令交 `0x5CAF16`（[CStage 矩陣 322/326](packet-dispatch-matrix.md#cstage-raw-dispatch)）；`322` 此前把資料以低 16 位為長度交外部元件 `0x74C870`，後續 TX `363` 僅靜態所見（U09）。`326` 的 `cfg(25)` 尾段已有原生探針。 | 【原生】尾段＋【靜態】外部元件 |
| F23 | TCP 觸點 `148/150`（`0x5FE581`）與 S→C `127`（`0x676292` ≤11，relay 端點已設才對 peer 開 `+76`）見 [gameplay §2.3](packet-gameplay.md)；「event ≠ socket event」的 HIWORD 語意保留為疑慮（U10）。 | 【靜態】 |

### 2.5 三個「5」必須分開（F24）

| ID | 三族分流與語意 | 等級 |
|---|---|---|
| F24 | ① **aux `00 05`**：`u16be` 訊息，走 aux singleton `0x91F490` 佇列，由 stage `+228` 消費（共用 `0x4DB7C8` 做 probe 回應、Login 覆寫忽略、Game 當 opcode 5）。② **peer control**：`[00,0/1,idx]` 三 byte，走 peer manager `0x8D8EA8` 佇列，在 `0x675FE5/0x6760F3` 內消費，**永不**以 gameplay body 上交。③ **gameplay opcode 5**：game body 的 `u16be`，`0x51BDDD` 表列與 6 共用收尾 `0x51C2D8`（pop×3／leave／`ret 8`）＝**已知 no-op**。同兩 byte `00 05` 依附著 stage 不同而語意不同；三族各有自己的佇列與 parser，不得互套。 | 【原生】＋【靜態】 |

## 3. 未知與疑慮（U01–U12；未取得獨立證據前不得結案）

| ID | 疑慮 | 怎樣才算閉合 | 歸屬 |
|---|---|---|---|
| U01 | Relay RX 的 8-byte envelope 由誰剝除、如何轉換（入站 parser 無此程式碼）。 | relay＋雙 Client 合法對照或官方規格。 | E08 |
| U02 | `[00 00 idx]`／`[00 01 idx]` 兩個 selector 的正式名稱、對端應答與選路效果。 | 雙端樣本中對照應答。 | E08 |
| U03 | Probe 真實應答端、CheckUDP 成功判定與 UI 分支（`CheckUDPChecking/CheckUDPError` 字串僅 UI 引用）。**C92 收案（判定與 UI 分支）**：★「離線 native」——狀態物件＝`CCheckLadderRestrict`（`dword_8D8EC0`）、狀態欄 +8（1/2/3＝`CheckRestrictIP`/`CheckUDPChecking`/`CheckUDPError`、0＝OK）；完成＝type-5 三 strike（`5CAD3E`：+24 計數達 3→清 0）；閘形＝三處「cfg(25)==0 或 5CAF6B(8D8EC0)!=0」（OK 判定＝state==0）。殘餘＝真實應答端（對端/Server）。 | 合法應答樣本＋完整 Client 過程。 | E08（判定已收案；應答端留外部樣本） |
| U04 | Server 權威：序號／state 的裁定、端到端去重、UDP 層排序與重送規則。 | Server 規格或雙端資料；本地行為不可冒充。 | E08／L11 |
| U05 | opcode 2 的 signed state 業務語意（形狀與兩位置欄已歸 C33；high nibble＝RX 無消費者）。 | 對照遊戲規則或雙端樣本。 | 外部（E07） |
| U06 | ~~opcode 11 TX/RX 排序差異的正式解釋（F18）。~~ **已解（C27）**：「差異」為誤讀，兩側同序 `[值][槽]`，真 TX serializer 建包回餵 RX 的原生回環已固定（count、游標、5 筆 `(槽, 值, 0, 0)` 落點全中）。殘餘＝`45DA4F` 落位（`+120`=槽、`+132`=值；皆 `438C73` 反篡改保護槽，C35）的業務語意，同 U05／U07 一類；跨表身分同一性已收斂（C39：actor `+120`＝op11 槽欄＝op1 `state′` 同一保護槽）。 | 回環已做（`verify_udp_gameplay`「opcode 11 pair order」）。 | 離線已補；業務語意外部 |
| U07 | opcode 1／3 尾段欄位的**業務名稱**（讀者已定位，C34：1 尾三 `u8` → `458C34` 比對／`Character` key、`43D9AE` 子物件 `+8`；3 `raw[16]`＝2×8-byte 欄 verbatim 進 double 欄＋兩 `u8` 進 `+9040/9044`）。 | 對照遊戲規則或雙端樣本。 | 外部（E07） |
| U08 | F10 狀態建包各欄的正式定義（玩家 id／key 來源）、抑制旗由誰設定、Server 消費方式。**部分已解（C29）**：抑制旗寫入源＝Game raw `138`（`524BB8→51686F`，`stage+10500+4·u8=1`，讀者 `516D32`）；各欄來源已定（`662268`=`s+95+i`、`527F65`、`62BE5E`、`62A5A9`、`62A5DF`）。 | 殘餘＝各欄正式定義與 Server 消費方式，須雙端對照；**第二消費者已補（C72）**：`517ABC` 週期建包閘＝旗≠0 抑制該 slot、<1000ms 節流（`GetTickCount` 對 `0x9197F0` 差 `≤0x3E8` 跳過）。 | 離線已補＋外部（E04） |
| U09 | TCP `322/326` 尾段之後：TCP `363` 回包用途（**已解 C72**：＝中繼元件應答上轉通道——`CStage::sub_4E1393` 內 `sub_74C870(v54+2, LOWORD(v54[0]), &v55)` 回填 `u16 len`＋402B buffer，TX `363`＝`u32(len)+blob`，`cfg(25)` 閘後續 u8 尾讀）、`0x74C870` 外部元件（**邊界契約已盤點（C43）**：載入/init blob/22 個 selector/雙回呼/回傳碼 0/1/2/257/3、sel 18 錯報）與 `CCheckLadderRestrict` 下游。 | 殘餘＝元件本體與 Server 對照（不載入、不呼叫、不分析內部）。 | 外部 |
| U10 | `0x5FE581` HIWORD 的 event ≠ socket event 語意。 | 對照 Server 通知定義。 | E08 |
| U11 | Login 覆寫只認 `u16be 2` 的原因；`00 05` 在登入期被讀掉無行動是否為預期；`0x48946F` 接續本體未稽。**大部分已解（C28）**：`00 05` 讀掉＝共用 `4DB7C8` 尾段常規（F19），非 Login 特例；`0x48946F`＝等待對話框狀態 `1→3`（`4894A8` 置 `+47=0`＋計時器；CWaitForLoginDlg 家族，stage `+1423`／`+1508` 內嵌）。 | **C88 收案**：只認 `2`＝`5CD778`（`u16-2==0`＋`8D2760` +24 會話／+28 u16+1 序號雙查→`71E860` dequeue＋`48946F` 狀態 1→3）；`00 05` 無行動＝**預期**（登入 consumer 只掛 2＋stage `4DB7C8`＝u16==5＋`cfg(25)` 閘→`5CAD3E` 雙層）。殘餘＝aux `2` 類的 UI／Server 語意（外部）。 | 離線已補（結構全案）；UI 外部 |
| U12 | `0x5FDDD6` 小位移方向分支（`+144` 0–3）與 `+38` 旗的完整語意。**大部分已解（C30）**：`+144` vslot＝方向態判定（`45D520`：5–8→−5、9–12→−9、13–16→−13、−1=任一）；state 不等→`+92` 換態並置 `*(this+38)=1`，state 相等時面向軸對齊→不變、錯位→置旗；三例原生用例已驗。 | 殘餘＝`+144` override 的 per-class 語意——**override 全圖已補（C72）**：`6B1E63`×2（NpcObject／Walkable）、`553417`×8（NPC-family→`vslot272==1`，C36）、`5576DF`（SealBomb，恆 0）、`55D592`（Rabbit，恆 0）、`534A20`（InnerSoul，條件布林 `a2≠−1`／`v4<2`／`+88` 槽 5–10）、`535485`（OuterSoul，對稱形）；基底＝`_purecall` 純虛擬；旗的下游消費已收斂（C42：tick「貼齊」閘）；**殘餘語意**＝各 override 的遊戲規則含義與 `6B1E63` 本體，須對照遊戲規則或雙端樣本判定。 | 離線已補＋外部 |

**U07 負面結果存證（C72）**：`458C34`／`458F52`／`45D520`／`43D9AE` 消費者路徑（函式體全跨度）無任何具名字串或 script 方法呼叫——opcode `1`/`3` 尾段的業務名稱**不在本 PE 內**，維持外部判定。

peer／Server 權威、真實選路、真實 probe 應答、relay 實際轉送一律標【外部】；不以本表任何合成 fixture 推定（對齊 [E08](packet-review-register.md#external-evidence) 驗收）。

## 4. 硬編碼清冊（H01–H12；交叉分類，不計入 F／U 條數）

| ID | 常數群 | 分類 | 處置 |
|---|---|---|---|
| H01 | CRC8 poly `0x07`／seed 0／MSB-first；`[u8 L]` 外框；254／252／244 上限 | 線上格式 | 這一 build 的 codec 證據，分層、以測試固定；不當認證。 |
| H02 | Peer 外框 `01`／control `00 00\|00 01`／`00 04`／aux `00 05`／server-status `u16be 1` | 線上格式 | 各族分開命名（F24）；不互套解析。 |
| H03 | 12 client peers＋1 server peer（`0x675E97`）、peer stride 140、actor stride 2528、slot≤12 | 本機布局 | 這一版布局事實；不推成 Server 設計。 |
| H04 | `+10540/+10548/+10624` guard、`stage+0x2904` 抑制旗、`manager+1948/1952/1956`、`GameStage+10476/10492` | 本機布局 | 逐 offset 標明讀者／寫者；不猜測語意。 |
| H05 | 50ms poll（peer tick `≤0x32`）、6000ms state2 timeout（同函式 **state-2 分支** `≤0x1770`）、500ms 重送（同函式 `>0x1F4`）、10×speed 傳送門檻（F15 原生）；state-3 分支另有參數化超時＝1000×(manager+1948)（`6756E7`） | 執行期值 | 四值皆有原生比較式／fixture 釘定（三時序閘已入 manifest 位元組釘定）；部署調整不推定。 |
| H06 | probe 1000ms 重試、5000ms timeout、3 發上限、3 回應清 state、狀態週期 1000ms | 執行期值 | 邊界已原生核對（嚴格 `>` 比較）；數值來源即程式常數。 |
| H07 | 序號規則 `>old \|\| old−new≥10`、每第五筆 activity、初始化 255×8 | 執行期值 | 以測試固定；不是 Server 規則宣告。 |
| H08 | `cfg(25)`／`cfg(56)` 閘；隨附 TW 兩者皆 0 | 區域／預設 | 只對「隨附 TW」profile 作此判定；部署值另見 E03。 |
| H09 | port＋1 派生（`0x675F79`／`0x5CADEE`／Login 檢查）、TCP `363`、opcode 9 TX ID 126–249 skip −1 | 線上格式 | 來源與算法即證據；不補猜其他端點。 |
| H10 | Login 旗 `+0x196C/+0x1AC0`、接續 `+0x163C/+0x1790` | 本機政策 | 對話框／UI 本機狀態，不是協定欄。 |
| H11 | opcode 2 nibble 打包 `(a2<<4)\|(field&15)`、opcode 0/3 packed bits | 線上格式 | 高／低 nibble 差異按 F13 保留，不用猜測補齊。 |
| H12 | vtable VA、fixture 的 RFC 5737 位址、sentinel key／tick | 測試／定位 | 只限本 PE fixture；不寫入對端實作。 |

## 5. 缺失／未實作（M01–M06；五類判定分開）

| ID | 缺什麼 | 判定類 | 說明 |
|---|---|---|---|
| M01 | Client 入站 parser 沒有 relay 8-byte 剝除／轉換。 | 無匹配（本層）＋未知證據（對端） | F06 是本機事實；實際由誰轉換屬 U01，不得補造。 |
| M02 | UDP 層沒有 gameplay 重送／重排／端到端去重；僅 peer control 有 500ms 重送與佇列層可見重複。 | 未實作交付 | Server 規劃時須自行決定，不能從 Client 行為反推。 |
| M03 | opcode 5／6 已知 no-op（`0x51C2D8`）；>11 預設收尾（`51BDDD` switch 枚舉＝0–4＋7–11，C41）；未知 peer control 首 byte 直接丟棄。 | 已知 no-op／無匹配 | 三者分開記錄，不列為「未知 opcode 總數」。 |
| M04 | 隨附 TW `cfg25=0`、`cfg56=0`：probe 與 opcode 7–11 在此 profile 關閉。 | 已知 no-op（閘） | 是組態閘，不是功能壞掉；部署值不推定。 |
| M05 | Login 覆寫忽略 aux `00 05`（讀掉無行動）；共用 stage 才消費 probe 回應；Game 當 opcode 5 no-op。 | 本機效果差異 | 依附著 stage 分流（F24）；是否為預期屬 U11。 |
| M06 | 無 Server／relay／雙 Client／真實 socket／UI 端到端。 | 未實作交付 | 同 [N01/N02](packet-review-register.md)；不能啟動即不能宣告互通。 |

## 6. 完整性再確認

1. **面的閉合**：靜態清冊識別的 UDP 面——framing／佇列（2 readers＋1 framer）、peer manager（直連／relay／control／server-peer 三路徑）、adapter 分流、17 個 stage `+228` 槽、17 個同步物件 `+136/+140` 對、cfg25 控制、已定位 TCP 觸點——每面都有 F 編號與證據等級；沒有只列不查的面。
2. **可做的都做完**：所有可離線執行的路徑已進 `tools/verify_packet_codecs.py`（含本輪新增的物件尾解碼／TX 鏡像、兩個 Login override、server-peer 狀態建包）；兩次全量輸出逐 byte 相同。RTTI／vtable 清冊（附錄 A）逐表列出，其中關鍵槽已由 verifier 直接斷言（從【靜態】升為【原生】斷言，不等於動態覆蓋全部呼叫端）。
3. **不溢出的界線**：U01–U12 沒有一項被合成 fixture「測過就算」；差異保留項（F13）維持開放，F18 的「排序差異」已更正為誤讀（C27，原生回環）；三族「5」分開後不再有混淆風險。本表**不是**全域完成證明：未定位的路徑沒有分母，Server／雙端行為在通過 [E 表](packet-review-register.md#external-evidence) 驗收前一律未知；[Server 開工門檻](packet-review-register.md#server-implementation-gate)不受本表影響，其狀態見該節（已裁定通過、驗收③未過）。四類未結項的總清冊見[全域盤點](packet-census.md)。

## 附錄 A：RTTI／vtable 清冊（【靜態】掃描；★＝verifier 已原生斷言——直接釘定位址或經 vtable 槽值釘定後原生執行，兩式同證）

**`CSyncGameObject` 系 17 表**（`+136` 解碼／`+140` 編碼）：

| 類別 | vtable | `+136` | `+140` |
|---|---|---|---|
| CGONpcObject | `0x7FCDEC` | `0x5FDDD6` | `0x5FDD99` |
| CGOWalkable | `0x80B9C4` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcAttackMon | `0x80E474` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcBasicMon | `0x80E684` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcBombMissile | `0x80E874` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcBombMissile2 | `0x80EA1C` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcIceMon | `0x80EBC4` | `0x555497`★ | `0x5FDD99`★ |
| CGONpcMonEgg | `0x80ED74` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcPudadakMon | `0x80EF1C` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcRobotMon | `0x80F0C4` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcSealMon | `0x80F2CC` | `0x5FDDD6` | `0x5FDD99` |
| CGONpcSmallRobot | `0x80F4BC` | `0x555497` | `0x5FDD99`★ |
| CGOSealBomb | `0x80F60C` | `0x5FDDD6` | `0x5FDD99` |
| CGORabbit | `0x80FE84` | `0x5FDDD6` | `0x5FDD99` |
| CSyncGameObject | `0x818F94` | `0x5FDDD6`★ | `0x5FDD99`★ |
| CGOInnerSoul | `0x819054` | `0x5FDDD6` | `0x5FDD99` |
| CGOOuterSoul | `0x81910C` | `0x5FDDD6` | `0x5FDD99` |

**`CStage` 系 17 表**（`+228` UDP 分派；第四欄為 `+232` 鄰槽，用途未確認，僅列差異）：

| 類別 | vtable | `+228` | `+232` |
|---|---|---|---|
| CChatStage | `0x807AD4` | `0x4DB7C8` | `0x4D0AF7` |
| CChattingStage | `0x80816C` | `0x4DB7C8` | `0x4D0AF7` |
| CCreditStage | `0x80836C` | `0x4DB7C8` | `0x4D0AF7` |
| CSessionStage | `0x80853C` | `0x4DB7C8` | `0x4D0AF7` |
| CSlotStage | `0x8086FC` | `0x4DB7C8` | `0x4D0AF7` |
| CStage | `0x8089D4`★ | `0x4DB7C8`★ | `0x4D0AF7` |
| CLobbyStage | `0x809464` | `0x4DB7C8` | `0x4E291E` |
| CPrepareStagePractice | `0x809C5C` | `0x4DB7C8` | `0x4D0AF7` |
| CPrepareStage | `0x80A354` | `0x4DB7C8` | `0x4D0AF7` |
| CGameStage | `0x80AE94`★ | `0x51BDDD`★ | `0x51BBBC` |
| CShopStageNew | `0x81232C` | `0x4DB7C8` | `0x4D0AF7` |
| CExchangeStage | `0x8152F4` | `0x4DB7C8` | `0x4D0AF7` |
| CLoginStageChina | `0x815D14` | `0x5CD778`★ | `0x4D0AF7` |
| CLoginStage | `0x8161B4` | `0x5D230F`★ | `0x5D1F8E` |
| CSelectServerStage | `0x8165B4` | `0x4DB7C8` | `0x5D6CDD` |
| CUserMarketStage | `0x816D74` | `0x4DB7C8` | `0x4D0AF7` |
| CSquareStage | `0x817E74` | `0x4DB7C8` | `0x4D0AF7` |

清冊為 lineage 首要表掃描結果；非首要／混入表不在此列，不宣稱為類別總數。
