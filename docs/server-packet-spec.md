# Server 實作規格：BnB TW 34 線上行為面彙整

<a id="server-spec-scope"></a>
## 0. 目的、技術棧與判讀法

本文件把多輪 Client 逆向（`CA.exe` PE32＋`CA.exe.c` IDA 匯出、C01–C146）所得的**全部線上行為面**整理為 Server 實作規格。需求方指定棧：**TypeScript 7.1＋Bun 1.4.5＋SQLite**。實作前門檻＝「絕大部分 Packet 結構的語意和相關用途」已弄清——**已由需求方裁定通過並開工**（判定沿革見 §9；實作狀態見 §10）。

- **證據等級**沿用[總表](packet-review-register.md)：【原生】＝原生指令在 fixture 內執行且可重跑；【靜態】＝僅 PE／C 讀出；【外部】＝無獨立雙端證據。
- **判定詞**沿用既有詞彙：本機效果／無匹配／已知 no-op／未知證據／未實作交付。
- **未決標記**：凡 Client 證據沉默處標 `【Server 決定】`——Server 實作自行選定；一經選定即此部署的協定語意，Client 相容性注意列於各節。

<a id="server-spec-wire"></a>
## 1. 線上層與外框

| 層 | 規格（本 build 驗證值） | 證據 |
|---|---|---|
| TCP Base 外框 | 初始 RX／TX 緩衝 40／40、成長步進 3／3、欄位 XOR、CRC 多項式、SmartStream／SSD magic | [硬編碼分類](packet-audit.md)§3「須保留的 wire 常數」；[主規格](packet-protocol.md) |
| TCP 帧 | BE32 長度＋body；部分讀取／黏包語意屬連線層 | [protocol](packet-protocol.md)；E02【Server 決定】逾時／重試 |
| UDP 分段 | `[u8 L][L−1 body][u8 CRC8]`（poly `0x07`、seed 0、MSB-first、輸入含 L byte）；body 上限 254；空段不入列；截斷／CRC 錯不回報 | [UDP F01–F03](packet-udp-review.md)【原生】 |
| UDP 直連段 | `[u8 1][u8 localSlot][gameBody]`（gameBody≤252）；第二 byte 非收件 index | [UDP F04](packet-udp-review.md)【原生】 |
| UDP relay 段 | 前置 `u32be localKey,u32be remoteKey`＋body≤244；relay 與直連可同時發出 | [UDP F05](packet-udp-review.md)【原生】 |
| UDP 入站剝除 | 首 byte `0/1` 檢查第二 byte≤12；僅 `1` 剝兩 byte 交 gameplay；`4` 更新 manager 狀態；其餘不交 gameplay | [UDP F06](packet-udp-review.md)【原生】；relay 端 8-byte 剝除＝E08【Server 決定】 |

<a id="server-spec-connect"></a>
## 2. 連線建立（Connect 0）

| 步 | 形狀 | 語意與用途 | 證據 |
|---|---|---|---|
| C→S Connect `0` | 32 bytes：`u32 key`＋28 bytes 槽位（Client 端不透明） | 首包；key 寫 stage+112 | [flows Connect](packet-flows.md)【原生】 |
| S→C Connect `0` 回覆 | 37 bytes；5 個 row（起點 17／43／69／95／121）；256 種單 byte 前綴＋兩個 signed status 分層驗收 | Client 依 prefix latch 選 row；**Server 選 row 規則＝E01【Server 決定】**（建議：固定 row＋前綴常數，需自洽於 client 接受集） | [audit P0](packet-audit.md)【原生】16 組 table rows 串接 |
| seed／online info | `u32` 前導＋`u8` 版本尾（封裝序 2/2/3/4） | seed 由【Server 決定】提供 | [flows](packet-flows.md)【原生】 |
| Base `+1` | 尾隨 frame；值未實線取得（E01 殘餘） | 【Server 決定】＋【外部】 | [audit P0](packet-audit.md) |

<a id="server-spec-session"></a>
## 3. Session：登入、bootstrap、選服、轉服

| 訊息 | 方向 | 形狀／語意 | 證據 |
|---|---|---|---|
| S→C `3` | S→C | 8 bytes：`u8 status(0..4)`＋2×u16 分段計數＋`u32 unix`＋`u16` 尾段（status=0 亦帶全形；成功尾段欄位＝L06 名稱未知、形狀已知） | [login-reply-first-pass](packet-flows.md#login-reply-first-pass)【原生】 |
| C→S `4` | C→S | 註冊提交＝兩型（C142；r85 舊列「4 bytes＋key bytes」＝方向標錯＋形狀過時——PE 無此建包，「status 3→ErrLoginUnknown、status 4→依 cfg(32)／flag(64) 選錯誤文案」實為 S→C `4` 回覆側）：`u8 mode,str,u8`（mode0/1）／`u8,str,u8,str,u8`（mode2）＝`sub_4B1CAE`；`str×5,u8,str×2`＝`sub_4B35B1` | [flows](packet-flows.md#login-success-sequence)【原生】；形狀＝packet-review-register C142【原生】 |
| bootstrap 快取 | S→C | Quest 表 `78`（raw＋分段維度）、`79`、`10` 接收分支；影像清單（`ndadata\`、`.pak`）；filter 正規化集合 29 bytes | [channel-cache-refresh](packet-flows.md#channel-cache-refresh)、[quest-config](packet-flows.md#channel-quest-config)、[filter](packet-flows.md#bootstrap-filter-consumption)、[image](packet-flows.md#bootstrap-image-consumption)【原生】；內容檔＝L05／L07【Server 決定】資料面 |
| SelectServer `12` | S→C | stage 差異（槽步進 20）；本機 gate | [select-server-exchange](packet-flows.md#select-server-exchange)【原生】 |
| C→S `5` | C→S | `u8 channelSelector; u32 ordinal; [cfg(5): u16 extra]` | [flows](packet-flows.md)【原生】 |
| S→C `7` | S→C | `stage+21004==1` 讀 `u8 result`（＋`14` 讀字串） | [flows](packet-flows.md)【原生】 |
| C→S `6`（轉服） | C→S | 三變體 13／26／39 bytes（CSendPacket 建包族） | [redirect-tx6-builders](packet-flows.md#redirect-tx6-builders)【原生】 |
| S→C `7`（重導） | S→C | result=1 分派 stage 12／18／20（各 result 語意） | [redirect-facade-state](packet-flows.md#redirect-facade-state)【原生】；整段串接＝L08 |
| C→S `9` | C→S | 首輪 2 bytes＋stage gate＋3 變體尾段差異 | [flows](packet-flows.md)【原生】 |

<a id="server-spec-lobby"></a>
## 4. 頻道／Lobby／房間／準備

- **chat 群組 `13`**（C→S／S→C 同群組）：raw 首輪＋typed registry（Game `73`／Game `186`／General）雙軌；callback 登錄／移除生命週期已定位——[dispatch-matrix](packet-dispatch-matrix.md)【原生】。
- **S→C raw 清單**（list 群組）：組 32／231／322／326＝房間清單家族；`322/326` 尾段之後 TCP `363` 回包（H09；用途＝U09 殘餘）。Server wire 面已落地（C123–C126）：C→S `32`＝`u8 count`＋`count×(str,u8,u32)` decode＋記錄、S→C `231` 密碼結果回覆、S→C `322`（`u32` 低16位長度＋空 blob【Server 決定】）、C→S `363`／`326` 記錄——內容格式與配對仍＝U09，不捏造。
- **Prepare／PreparePractice raw 分派**：primary vtable+184（Prepare `0x5053AF`／Practice `0x4F79F4`）；本層 26 個明確 selector（94 房名／105 slot／107／108／109 packed／111 地圖／112 投票詢問／113 投票狀態／114 Start pending／115 開局條件／116 房名通知／117 四欄／118 警告離房／119 提示回房／120 LadderWait／121 LadderCancel／126 拒絕提示…）——[dispatch-matrix](packet-dispatch-matrix.md)【原生】；欄位業務名＝L09。
- **開局鏈**：`115 → 137` 已實作（C→S `93` Start 鏈尾廣播；137 schema、peer 迴圈 10 筆與字段【Server 決定】見覆核總表 C121）；`368`（cfg(56) 替代開局 schema）、`369`／`171`（未證每局必收，不發）仍留 L10；C→S `368`（回 Square 無 body）＝record-only 已實作（C131）——[audit P0](packet-audit.md)【原生】局部。
- **cfg 值域**：登錄後 cfg(2)×5（flags）。此包隨附 TW 組態＝區域 `8`、版號 `34`、35 個整數預設＋2 個具名（couple／quest）——[bundled-tw-config](packet-audit.md#bundled-tw-config)【原生】；部署值＝E03【Server 決定】。

<a id="server-spec-game"></a>
## 5. 遊戲層（TCP）與同步物件

- **Game raw 分派**：入口 `0x524A9A`（外層 `6341F4` typed registry 可能先接手）；50 個本層 selector、65,486 個共用下游——[game-raw-dispatch](packet-dispatch-matrix.md#game-raw-dispatch)【原生】。
- **同步物件 17 表**：`+136` 解碼（預設 `0x5FDDD6` 讀 `[u8 state][i16 x][i16 y]` signed、位移門檻 ≥10×速度(+152)）／`+140` 編碼鏡像（全 17 表 `0x5FDD99`）；`CGONpcIceMon`／`CGONpcSmallRobot` 覆寫 `0x555497`（state=20 只讀 1 byte）——[UDP F14–F17](packet-udp-review.md)【原生】，68 槽值機器驗證（manifest 稽核）。
- **結算 `151`**：slot 段步進 12、8 筆結算、欄位 XOR 與長度推導、`stage+11392` 深鏈——[audit P0](packet-audit.md)【原生】；輸出欄業務語意＝L12／E07【Server 決定】。
- **opcode 2 不對稱**：TX 把 slot 放雙 nibble、RX 只消費 low nibble；signed state 業務語意＝U05【外部】。

<a id="server-spec-udp"></a>
## 6. UDP 遊戲層（GameStage raw）

- **分派 `0x51BDDD`**：`u16be` opcode 0–4、7–11（5/6＝no-op `0x51C2D8`；>11 預設收尾）；65,536 軌跡全核——[UDP F11／F18](packet-udp-review.md)【原生】。
- **opcode 0／3**：序號 `new>old \|\| old−new≥10`、每第五筆更新 activity、8 byte 初始化 255、`(T XOR P)` token 槽位（P＝`0x62A5DF` 生成式）——[UDP F12](packet-udp-review.md)【原生】；Server 權威序號裁定＝U04【外部】。
- **opcode 1／2／4**：1 尾三 `u8`＋`Character` key＋子物件+8（C34）；2 見 §5；4 查物件後尾段交 vtable+136。
- **opcode 7–11**：cfg56 閘形狀；11 雙側同序 `[值][槽]`（C27 更正）；op2 key `2528·(b&0xF)`（C38）。
- **peer／control／server-peer**：peer 上限 12＋server peer 1、stride 140、actor stride 2528（H03）；control builders `[00 00 idx]`／`[00 01 idx]`（U02 名稱【外部】）；server-peer 狀態建包 `u16be 1`＋週期 ≥1000ms＋per-slot 抑制旗（F10）。
- **probe**：`00 05`／回 `01 05`（port＋1）；cfg25 閘（此包 0＝關）；1000ms 重試、5000ms timeout、3 發上限（H06）——真實應答＝U03【外部】。
- **時序**：peer tick 50ms poll、6000ms state2 timeout、500ms 重送、10×speed 傳送門檻（H05；三閘位元組已釘定）。

<a id="server-spec-timings"></a>
## 7. 時序與常數總表（Server 需對齊）

| 值 | 用途 | 出處 |
|---|---|---|
| 50ms | peer tick poll 閘 | [UDP H05](packet-udp-review.md)【原生】 |
| 6000ms | peer state-2 timeout | [UDP H05](packet-udp-review.md)【原生】 |
| 500ms | peer control 重送 | [UDP H05](packet-udp-review.md)【原生】 |
| 1000ms／5000ms／3 發 | probe 重試／逾時／上限 | [UDP H06](packet-udp-review.md)【原生】 |
| 1000ms | 狀態建包週期（`0x9197F0` 閘） | [UDP F10](packet-udp-review.md)【原生】 |
| 200ms | 快取 flush 節流（`0x512D57`） | C44【原生】 |
| 100／10000 | bootstrap poll interval／timeout | [flows](packet-flows.md)【原生】 |
| 10×speed | 物件位移傳送門檻（+152） | [UDP F15](packet-udp-review.md)【原生】 |

<a id="server-spec-decisions"></a>
## 8. Server 設計決定清單（Client 證據沉默處）

| 決定 | 對應開放項 | 影響級 | 建議起點 |
|---|---|---|---|
| Connect row／前綴選擇策略 | E01 | **協定必需** | 固定 row（69 起頭前綴不變點）＋常數前綴；客戶端接受集已驗 256×5 |
| TCP partial I/O／逾時／重連 | E02 | 連線層（工程常數） | 標準長度前綴 framing；逾時自訂 |
| 組態 profile（區域／版號／defaults） | E03 | **部署必需** | 先照隨附 TW（8／34／35＋2）實作、值可配置 |
| 轉服／Lobby／Square 交接與恢復 | E04 | 流程完整性 | 先實作單線；恢復語意後補 |
| Login status 尾 word 單位／賽季欄 | E05 | 業務數值 | 形狀已知；單位自定（unix 秒制候選） |
| 房間快照／增量發布與排序、房主權限 | E06 | **核心玩法** | 快照制先做；增量序列化已知形狀 |
| clock／value124／結算獎勵道具規則 | E07 | **核心玩法（需規格）** | 遊戲規則引擎＝N03；先 stub 常數 |
| UDP relay 封裝轉換、peer 應答、選路、重送 | E08 | **UDP 必需** | 直連先做；relay 轉換自訂（client 已知兩側形狀） |
| 私有枚舉語意／未識別功能 | E09 | 語意補完 | 不阻擋骨架 |

上表各項自開工起已於 `server/` 以【Server 決定】註解逐項落地（本輪狀態見 §10）；一經選定即為此部署的協定語意，官方對照仍待雙端證據。

<a id="server-spec-cosmetic"></a>
## 9. 業務欄位名缺口（不阻擋實作）與門檻判定

- 欄位**形狀**已全數驗證（families：u8/u16/u32/str/blob/key/idx/packed）；缺的只是業務**名稱**與部分值域（L06／L09／L12／L13、U05／U07／U12 殘餘）——實作以形狀＋行為為準即可，名稱列於程式註解待對照真實版。
- 資料面（SQLite）實體：帳號／角色（Login 3/4）、頻道（SelectServer 5/12/7）、房間與準備（Prepare 94–126）、賽季與 Quest 表（78/79/10）、結算與道具（151；規則＝E07 決定）。
- **門檻判定（對齊總表「Server 開工門檻」方法論）**：「絕大部分」不以已結案 ID／writer site／reader 函式數為分母；分母＝[分派矩陣](packet-dispatch-ledger.md)（方向×transport×stage×opcode 軸逐格語意狀態）。本輪已建矩陣骨架（機器生成、逐格行為狀態）；subtype 語意與業務欄名部分收斂（C69–C71：113／118／56／226–234 具名＋全矩陣讀取簽章與具名掃描＋值域映射（17 全案 0–9、126 六值等）＋249 勘誤）；typed 後續包結構已結（C73：PUserInfoResult 604B 全欄位／PTimebombServer 兩欄制）；其餘仍未結（L09／L13 業務用途等；typed 兩層接手序已結＝General→Game→stage +184 必經順位）。**門檻已由需求方裁定通過**（指令原文：「開始仔細寫個完整的Server，方案為 TypeScript 7.1 + Bun 1.4.5 + SQLite」）；本文件為規格來源，§8 清單已逐項作成設計決定並記錄於 `server/` 程式註解，實作狀態見 §10。

<a id="server-spec-status"></a>
## 10. 實作狀態（`server/` 專案）

分層與驗證方式（每階段固定跑型別檢查、單元測試、四連線冒煙與[稽核電池](../tools/run_all_audits.py)×2 逐 byte）：

| 層 | 內容 | 狀態 |
|---|---|---|
| `net/` | 幀外框（prefix／長度／frame XOR／CRC）、欄位 codec（u8/u16/u32/u64／str／blob）、E/D 替換表 | 完成（原生 codec 驗證組） |
| `protocol/` | 每封包族 codec：connect、login、channel（含 CUserMap 頁索引 64/79 解碼）、select、udp、room（大廳＋Prepare＋自動加入 77/84＋明細 86＋清單家族 32/231/322/326/363＋ladder 120/121＋回房 156）、prepare（Ready/Start/地圖/host ops/離房/踢人投票 91→112→92→113＋拒絕 118/119）、game（137 開局 init／126 錄／99/100/101 錄）、dialog（103/104/105 對話框提交録）、settlement（151 結算全案，C128） | 完成 |
| `server/` | 連線管線、opcode registry、handlers（session／lobby／prepare／room／chat／game／register 七組）、房間狀態（slot/bits/key/開關）、UDP 傳輸 | 完成 |
| `db/` | SQLite DDL（帳號等表） | 完成 |
| 遊戲層 | 開局包 137／126（C121）、結算 151＋回房 156 觸發（C128/C129）、ladder 120/121（C127）、清單家族 wire 面（C123–C126）、CUserMap 頁索引 64/79＋道具狀態 99＋exchange/shop 100/101＋對話框 103/104/105＋聊天變體 16/47/20/22/68/71＋註冊族 4/34/35/36/45/39＋低頻 12/13/74＋崩潰 7/8/11、profile 29/37/43/44/65/292/293/295/296/320/321、大廳 67/81/264/306、重建 108/135、頁面 325/364 record-only（C136–C146）已實作 | 部分——Game TCP gameplay 後段、UDP gameplay 與結算數值規則**未實作**（缺遊戲規則與對端權威證據＝E07） |

驗證：`cd server && bunx tsc --noEmit`（0 錯）＋`bun test`（126 tests 全綠）＋冒煙（登入→選服→建房→加入→Prepare→Ready/Start/137→地圖→host ops→投票→明細/自動加入/118/119→離房→密碼231/ladder120-121/清單32/326/363→156 觸發結算151+回房156→368 靜默→房名94/聊天97+20/槽位89+96/市場98→頁索引64/79、道具99、exchange100、shop101、對話框103/104/105、聊天16/47/20/22/68/71、註冊4/34/35/36/45/39、低頻12/13/74、崩潰7/8/11、profile29/37/43/44/65/292/293/295/296/320/321、大廳67/81/264/306、重建108/135、頁面325/364 全鏈靜默）＋電池兩輪逐 byte 相同。未實作項與開放殘餘見[全域盤點](packet-census.md)與[覆核總表](packet-review-register.md)；本節不宣稱驗收第三關已過。
