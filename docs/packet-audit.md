# BnB TW 34 協定覆核：缺口、疑點與硬編碼

[逐項總盤點](packet-review-register.md) · [主規格](packet-protocol.md) · [啟動與轉服](packet-flows.md) · [玩法](packet-gameplay.md) · [對戰生命週期](packet-match-lifecycle.md) · [UDP 專項覆核](packet-udp-review.md)

**結論：這份 PE 的基本編解碼及部分 Client 分支可重現；實際 TW 連線設定與雙端行為尚未閉合；[Server 開工門檻](packet-review-register.md#server-implementation-gate)已由需求方裁定通過（`server/` 實作中），雙端行為仍未閉合。** 這次用反編譯查呼叫與資料來源、用 PE 指令／vtable 核對型別和分派，再用 Unicorn 執行可隔離的原生路徑。這些方法都基於同一份 Client，不能替代獨立的合法雙向樣本；測試沒有啟動完整 Client，也沒有連線。

## 1. 優先盤點：哪些已知，哪些仍卡住

| 優先 | 部位 | 已確認 | 缺口／判定所需證據 |
|---|---|---|---|
| P0 → 本地基線已確認 | TW 組態 | 找到 checkout 內的 `XML/init`，送入原生 XML／組態 parser 後確認區域 `8`、版號 `34`、35 個整數預設及兩個具名項（§2）。 | 仍須確認實際部署／session 使用的資源是否相同；其他資源覆蓋、替代啟動路徑及實際雙端樣本不在這次驗證範圍。不能將這組 profile 固定為所有版本。 |
| P0 | Connect 首包、TCP | 原生串接 16 組已驗證 table rows 的 Connect `0` → Base RX/TX；另對 256 種單 byte 前綴與兩個 signed status 做分層檢查（§4）。 | **Server 首包如何選 row 仍未知**；Client 的 prefix latch 不能當成 row 檢查。4 組 extension 已局部重播；仍缺實線 Base `+1` 的值、extension 下游／例外流程及雙端樣本。 |
| P0 | 登入、bootstrap、轉服 | Connect `0` 與 [bootstrap 原生首輪](packet-flows.md#bootstrap-verification) 已驗證，另有[原生快取串接](packet-flows.md#bootstrap-native-integration)與本機保存、重讀及失敗分支；[登入 `4` 首輪](packet-flows.md#login-reply-first-pass) 已補拒絕分支測試；[Square 轉服](packet-flows.md#redirect-facade-state) 已核對主／副 slot 切換。[登入成功 handler](packet-flows.md#login-success-sequence) 的玩家表、C→S `9` 與賽季尾段有局部原生串接；[頻道快取](packet-flows.md#channel-cache-refresh) 已分出 `78/79/10` 接收分支、[原生 `78` Quest 表](packet-flows.md#channel-quest-config)，並驗證 raw 清單解析、[套用、選中索引重算與 `12` 更新](packet-flows.md#channel-cache-application)。[SelectServer](packet-flows.md#select-server-exchange) 已覆核 `12` 的 stage 差異、C→S `5` 與 S→C `7` 的本機 gate／交接；[三種 C→S `6` 變體](packet-flows.md#redirect-tx6-builders) 有原生建包及局部轉服交接驗證。 | 缺整段串接；登入成功後置狀態及 status `5` 下游、A/B 有效期、轉服失敗是否保留或重建連線、cache 過期策略均未閉合。見[詳細覆核](#startup-and-redirect-audit)，不能靠固定 result、token、端點或成功順序填空。 |
| P0 | UDP／relay | Datagram 邊界、CRC、Client 直連與 relay **送出**封裝、部分入站拆封有離線驗證；逐項與殘餘未知已收 [UDP 專項覆核](packet-udp-review.md)（F01–F24／U01–U12）。 | 入站所見 parser 不剝 outbound relay 的 8 bytes；缺 relay 轉換、雙端權威、重送／順序、peer 探測應答；[`169` subtype 2](packet-gameplay.md#game-169-subtype2) 已拆尾欄與回包，玩法副作用尚未執行。需要兩個 Client 加 relay 的合法對照，直連樣本不能代替。 |
| P1 | 房間與 stage | NormalLobby 與 PreparePractice 的多條分派、slot/pending 更新、`104` 條件、房主 bit 已查。 | `103/105/135` 六種排列只證明 Client 行為，不代表官方初始快照。其他 Lobby strategy 的成功尾段、完整入房與失敗路徑、Session/Chat/CStage 下游處理、`115/368` 到 `137/369/171` 的完整帶 UI／資源流程仍缺。`156` 的離線案例停在目標 handler 入口，沒有走完 stage `18/12/20`。 |
| P1 | 結算與遊戲事件 | `151` 多玩法 decoder、八筆記錄、人類專屬尾欄與若干結果消費者已驗證。 | `value124` 正式名稱／Server 算法、`clockArgument` 的選值、[`PUserInfoResult`](packet-gameplay.md#typed-user-info-73) 的畫面後置、其他 typed／raw 路徑、特殊模式與道具事件尚缺；不可用 Client UI 名稱或猜測寫判定規則。 |
| P1 | 邊界與拒絕 | 已測若干 CRC 拒絕、TCP 拆／黏包、UDP transport、slot 範圍與選定拒絕分支。 | 有效 schema 和防呆行為要分開。TCP 基線 body 2–38 bytes，另增 22 個大 frame 合法長度（`0x7FFF/0x8000/0xFFFF` 及 degree 3 的 `0x10000`）；另驗 RX counter `0xFFFFFFFE→1→4`、[一般／keyed 字串 64 組與巢狀欄位 40 組](packet-protocol.md#nested-field-verification)，以及 [TCP 佇列生命週期](packet-protocol.md#tcp-queue-lifecycle) 17 組（本機擴容、TX 回繞、短讀／短寫、關閉與新建）。仍缺真實 I/O／重連與未定位的上層派送；四份隨附 SSD 與記憶體檔案重讀不代替 Windows 檔案系統。缺欄時 reader 回 0，不可據此把欄位標為可選。 |
| P2 | 索引與可再現性 | 已有 TX 454 個建包／reset call sites、RX 516 個 reader 函式的定位表。 | 兩者分母不同，不能拿來算完成率。TX 線性掃描不是逐路徑 schema，RX 顯式 switch 不涵蓋比較鏈、間接分派與所有 typed 路徑。[`audit_packet_inventory.py`](../tools/audit_packet_inventory.py) 可重掃這個 helper 集合、獨立比對既有清冊；不重建線性 writer 註解與 switch 意義，仍缺間接分派和逐路徑 schema。 |

<a id="bundled-tw-config"></a>

## 2. 已確認：這份資源如何得到 TW 組態

1. [一般初始化](../CA.exe.c#L489638) 在 `CNewConfig` 之前，透過 [`0x6282FE`](../CA.exe.c#L489205) 掛載 `Fx → CharTE → EmoTE`。[`0x6560AA`](../CA.exe.c#L531539) 將區域欄歸零，再由 [`0x655CCB`](../CA.exe.c#L531386) 找 `xml/init`；[`0x6FC2B0`](../CA.exe.c#L679627) 從最後掛載的索引往前，用不分大小寫的 `_mbsicmp` 查名稱。PE 另有磁碟 `init.xml` 讀取函式 [`0x655DFD`](../CA.exe.c#L531446)，但未見一般啟動必經這條路。根目錄沒有 `init.xml` 不影響內嵌資源這條路徑。
2. 三份 `.idx` 以 [掛載時的參數](../CA.exe.c#L489224) 和 [`0x6FBE50`](../CA.exe.c#L679330) 解碼；Python 的獨立解碼結果與原生 helper **逐 byte 一致**。三份都是 `[u32le 0, u32le 15, u32le count]`，每筆 `u32le nameLength, nameBytes, u32le offset, u32le size, u32le mask, u32le check`，由 [parser](../CA.exe.c#L680765) 及 [資源消費者](../CA.exe.c#L680478) 交叉定位。`Fx/CharTE/EmoTE` 分別有 **5,115／3,695／3,541** 筆，12,351 筆都核對到各自資料檔長度範圍。**只有 `Fx.idx` 含 `XML/init`**；另外兩份沒有同名資源可蓋掉它。
3. 索引給出 `.idd` 成員內偏移 **113,797,617（`0x06C869F1`）**、長度 **117 bytes**、`mask=0, check=0`。[`0x6FD460`](../CA.exe.c#L680478) 下這筆走原始資料路徑。離線直接讀 `Fx.idd.zip` 的 `Fx.idd` 成員，不把 ZIP 檔案偏移和解封後偏移混用；也不主張 Windows Client 會直接開 ZIP。這筆正好結束於成員尾端，內容是 **`u32le 113` + 113 bytes XML**：`nation name="taiwan"`，以及 `couple`、`quest` 各 `attr0="1"`。
4. 將原始 XML 交原生 TinyXML [`0x74B00F`](../CA.exe.c#L749134) 和組態載入 [`0x655B40`](../CA.exe.c#L531308)，確認 [`0x654DBB`](../CA.exe.c#L530678) 得出區域 **8**、[`0x62EE5B`](../CA.exe.c#L495397) 回傳版號 **34**。具名查詢 [`0x655326`](../CA.exe.c#L531012) 得到 `couple="1"`、`quest="1"`，不存在的名稱回空字串。這與 `cfg(id)` 是**兩張表**，不能將具名項直接當作數字 `cfg`。測試替代記憶體配置／釋放和 ASCII 不分大小寫比較；原生 XML parser、`CNewConfig` 載入、插入、查詢與版號函式都實際執行，未啟動完整 Windows Client。
5. [`0x6553C1`](../CA.exe.c#L531036) 的 TW 分支起於 PE `0x65550F`，由 [`0x65539A`](../CA.exe.c#L531025) 建 `(id,1)`。對這份資源載入後的初始表做原生查詢，`0..66` 中以下 35 個 ID 為 `1`，其餘為 `0`：

```text
0 1 2 6 8 9 10 12 13 15 16 17 23 24 26 27 28 29 30 35 36 38
41 42 46 47 48 51 52 55 59 61 62 64 66
```

直接影響現有文件的例子：`cfg(8/13/17/23/30/36/52)=1`、`cfg(4/5/32/34/37/50/54/56/58)=0` 是**這份資源初始化後的 TW 組合**。區域欄固定在 `8` 的測試中，`flag(8)` 與 `flag(12)` 為真、`flag(4)` 與 `flag(68)` 為假；因為是「mask 有交集」，不是 region ID 的等號比較。這些結果可當作有來源的測試 profile，不是所有客戶端、部署或樣本的固定值。

## 3. 硬編碼分類與處置

| 類別 | 代表項目 | 審核處置 |
|---|---|---|
| **須保留的 wire 常數** | 本 PE 的 Base/Connect framing、初始 RX/TX `40/40`、步進 `3/3`、欄位 XOR、CRC 多項式、SmartStream／SSD magic。 | 以版本和分層具名管理，不任意改；不要將磁碟 checksum 套到網路 frame，或強迫兩個方向使用同一 degree。CRC／固定遮蔽不是認證。 |
| **此 Client 的區域預設與狀態規則** | §2 的 cfg 初始表、TW 路徑的版本 34、stage `12/13/18/20`、Practice 上下限 `1/31` 和本機 `200 ms` 節流；透過頻道型別 `120/121` 的回 Square 特例。 | 分開記為版本／Client 行為或初始 profile。不可把 stage/pending 值塞進 wire，也不能把限速與 UI 規則當 Server 規則。 |
| **Dispatcher 內建分支值** | `status=3 → ErrLoginUnknown`、`status=4` 依 `cfg(32)`／`flag(64)` 選欄位與訊息；轉服 `7` 在不同 stage 的 `result` 語意不一。 | 以方向、transport、stage、opcode 和子狀態標記；不能用一張全域結果碼表，也不能把 UI key 當 Server 驗證規則。 |
| **局部上限，不是全域玩家數** | `151` 結算的 8 筆；特定 `115/368` 路徑的 10 筆；UDP manager 的 12 個 client peers 加 1 個 server peer；一般、練習 handler 的 slot 門檻也不全相同。[道具狀態](packet-gameplay.md#game-item-186-147) 的 `0..7` 是本機目標查找，`20000/3000` 是遊戲時鐘差值的本機門檻，不能用作 Server 政策。 | 依 caller、mode、資料結構各自命名；用單一 `MAX_PLAYERS` 會把序列解析錯位。 |
| **本機文字政策** | [過濾器 `0x8C897C` 的 29-byte 正規化集合](packet-flows.md#bootstrap-filter-consumption)與兩組 wrapper 的回值極性。 | 這是本 build 的本機比較邏輯，不是網路欄寬、指令 ID 或正式部署的字元政策；不可用 ASCII fixture 宣稱多位元編碼。 |
| **本機影像政策／預設路徑** | [影像清單](packet-flows.md#bootstrap-image-consumption)以 `ndadata\`、`.pak` 準備套件名稱；挑選模式 `11` 用頻道類別鍵，`255` 是候補值，額外權重為零時本機改 `1`。 | 這些是資源處理、初始路徑與選圖門檻，不是指令碼、遠端服務預設或 Server 分配規則。 |
| **本地套件／登記狀態** | [`PACK0001`、本機登記 `1/2`、清理判斷與影像 ready](packet-flows.md#bootstrap-local-package)。 | 外封 magic、套件登記與影像載入成功分屬不同層；不將本機整數傳回值寫成網路成功碼。 |
| **隨附資源的查找順序** | [原生 IDX/IDD 掛載](packet-flows.md#bootstrap-bundled-pack-mount)以兩種次序重播同名項，後掛載者命中，卸載後可回退前一包。 | 只證明這版管理器對這三份資料及所列次序的行為；映射為替身，不能當成 Windows 部署、影像 ready 或 Server 政策。 |
| **PE 內建端點／啟動路徑** | [`CMultiServer` 的區域查詢字串、候補清單、預設 port `3838`](packet-flows.md#bootstrap-endpoint-sources)；Connect／bootstrap 的本機輪詢參數 `10000/100 ms`、Square 的 Windows 訊息 `0x402`。 | 將「歷史 build 內建值」與 SSD 清單、啟動指定值、線上更新及 redirect 分開。候補不是現行服務預設；輪詢不是 Server timeout，`0x402` 也不是 wire opcode。 |
| **執行時／資料值，不能硬填** | 握手 seed、`multisvr.ssd` 歷史端點、redirect endpoint 與玩家值、room type、cache stamp、地圖索引、`clockArgument`。 | 追讀取來源與生命週期，歷史清單只當離線資料，不用第一筆當服務預設。`CP950` 已有個別字串證據，不能成為所有欄位的編碼。 |
| **離線測試的硬編碼，不是協定** | PE SHA-256、VA/vtable、object offsets、映射位址、`A5`/`EE`、假時鐘、固定亂數、合成 slot/key、替身 UI／allocator／transport。 | 保留 build pin；測試 metadata 與 wire 值分離。新 PE 應重定位，不可只換 hash 或拿 fixture 常數填未知欄位。 |

**可重跑的 literal 小計。** 此表僅統計選定 helper 的 C 呼叫點。以 `655101 → 655057` 的 PE 尾跳與 `655106` 的反向條件核對語意；同一數字在兩個欄位不能合併，例如 `cfg(8)` 與 `flag(8)`。

| Helper | 解讀 | 呼叫點 | 各 helper 不重複 literal |
|---|---|---:|---:|
| `6550AD` | cfg ID | 537 | 54 |
| `655057` | 區域 mask | 317 | 25 |
| `655101` | 同一區域 mask API 的入口 | 233 | 15 |
| `655106` | 對區域 mask 測試取反 | 25 | 5 |
| **總計** | mask 的三個入口合併後有 **28 種** literal，而非 45 種 | **1,112** | 不跨語意合計 |

`73` 的 `flag(4)`、`cfg(8)`、`cfg(30)` 屬於條件與預設；`10` 筆與上述 offsets 屬於本 decoder／物件配置，不拿來覆寫其他 schema。其餘比較常數、computed mask、執行期資源與未選 helper 不在這筆 literal 小計。

<a id="config-pe-census"></a>

### 四個 cfg／mask helper：C 文字計數與 PE 指令計數的差異

| Helper | C 直接 literal | C 非 literal 拼法 | PE 直接 `call` |
|---|---:|---:|---:|
| `6550AD` | 537 | 5 | 541 |
| `655057` | 317 | 1 | 354 |
| `655101` | 233 | 1 | 235 |
| `655106` | 25 | 0 | 25 |
| **合計** | **1,112** | **7** | **1,155** |

另有一條 `655101→655057` 的直接 tail jump，不與 `call` 合計。這是選定四個 API 的**靜態呼叫位置**，不代表所有硬編碼數量、不同常數數量，或 TW 實際走到的次數。

七處 C 非 literal 拼法逐一回查：六處其實是**常數經暫存變數或暫存器傳入**，只有 `655106→655057` 轉送 caller 的參數後取反；不能把這七筆一律記成動態 wire 值。六筆已還原的常數也沒引入新的 literal 值域。

| C 呼叫 | PE call VA | 確認輸入 | 消費範圍 |
|---|---|---|---|
| [Lobby 資源](../CA.exe.c#L211910) | `4EF77C` | `cfg(61)` | Quick Join 相關本機畫面 |
| [選配子 dispatcher](../CA.exe.c#L368163) | `59A69F` | `cfg(30)` | cursor 清零後，非空 `91E178` 才續傳；與 `59A678` 同 cfg，但不同分支／接收者 |
| [登入一條成功尾段](../CA.exe.c#L411037) | `5D0668` | `cfg(8)` | `6631A6` 的條件呼叫 |
| [另一條登入成功尾段](../CA.exe.c#L413556) | `5D39EC` | `flag(1)` | `5D394D/5D394F` 設 `EBX=1`，`5D39E5` 傳入；開啟才讀另一個 `u8`，寫本機 `+684` |
| [同一條登入尾段後段](../CA.exe.c#L413574) | `5D3A82` | `cfg(8)` | TX `9` 之後的 `6631A6` 條件，不與上一個地區 mask 合併 |
| [Connect extension](../CA.exe.c#L541555) | `661781` | `cfg(4)` | 決定讀取 `u16` 並寫 `+514`；不是前面 `flag(4)` 的三個 bytes |
| [取反 wrapper](../CA.exe.c#L530909) | `65510A` | caller 傳入的 mask | 轉送 `655057` 再取反；不是新增常數 |

**差額已定位，不等於 Client 漏實作。** `1,119` 個 C 呼叫拼法加 `39` 個未對應的 PE 呼叫，再扣 `3` 個 C 文字重複，正好是 `1,155`。`39` 個由六段各六筆的 mask 比較（起於 `4C23B5/4DA972/62D754/62EE14/6581C7/664282`）、`4DAACE` 的 `flag(4)`、`62EDD7/62EDF8` 的兩次 `cfg(15)` 組成；以 PE 位址為準，不強行掛到相鄰的 C 函式。反向差額都在 [`6231ED`](../CA.exe.c#L484958)，C 四個出口重複寫 `cfg(22)`，PE 由三條分支匯入同一個 `623275` 區塊，只有 `623277` 一條 call。掃描器會列出 PE call、尾跳、C 非 literal 與差額位置；未對四個 helper 以外的常數做同等強度的逐指令盤點，也未由這些分支認定部署值。

<a id="connect-seed-audit"></a>

## 4. Connect 再覆核：首包查表列、握手 seed 與 queue 是三件事

| 取值／狀態 | 證據 | 可下結論／不能推定 |
|---|---|---|
| **首 byte 反推的 seed** | [`0x724F30`](../CA.exe.c#L713854) 的 x86 以 `movzx` 將算出的 byte 放入 socket `+36`。用 [`0x7251E0`](../CA.exe.c#L714010) 僅餵 1 byte，驗證 256 種輸入皆設 latch、回「尚不完整」，RX counter 仍為 `40`。 | 這步會產生 `0..255`，**不是** selector 範圍驗證。256 組都未進入查表／opcode parser，不能說 256 列都可用。 |
| **Degree 0 lookup row** | `0x7251E0 → 0x722370 →` [`0x725580`](../CA.exe.c#L714204)。PE 指令直接用 `256*selector+byte`，未取模；E、D 各自的 16 列已逐列確認互逆。這次只對 `0..15` 執行完整合成 Connect `0`。 | 16 列都能走通合成握手。不能以 `& 0xF` 代替真實選擇規則；也不把超出表範圍的值當合法封包、不以其行為推算 Server 驗證。先前 `0x12` 的例子仍只是 prefix 算式，不是首包向量。 |
| **握手 body 的 `u32 prefixSeed`** | [`0x66163D`](../CA.exe.c#L541501) 讀 full `u32`；正常分支由 socket vtable `+28/+32` 設 degree 3 與 seed。用高位不同、低 byte 都是 `0xA7` 的兩個**合成**值交互測試。 | setter 存入**完整 32-bit**，後續 prefix 只取低 byte；切到 degree 3 的 Base RX 不用 degree 0 lookup。此時 `0xA7` 能用不代表它可當首包表列。Server 實際 seed 分布未證實。 |
| **Counter 與 frame 切換** | 先向 native Connect reader 餵破碎 prefix，再餵完整首包與緊接的 Base frame。Connect 只消耗自身，後一 frame 保留；正常 parser 跑完，Base 下一包成功；另跑兩組 `-1/-2`。 | frame 成功解封才 `R:40→43`，後續 Base 成功再 `→46`；seed setter 不動 `R/T`。就算 `-1/-2`，外框已消耗、`R` 已到 `43`；但 parser 不切 degree、不改 seed，並在讀完字串後、extension 旗標前返回。未執行外層 `0x661AC8` 的 Winsock／斷線流程。 |
| **Base `+1` 與 TX 成功判定** | 不只測 serializer；原生 [`0x7252F0`](../CA.exe.c#L714050) 連續入列兩個合成 degree 2 frame，先在兩個位置填不同 byte。queue 與 prefix setter 都沒改 `+1`；第一個 `T=40`、第二個 `T=43`。Base RX 也接受測試中另填的 `+1`。 | `+1` 在已核對路徑可保留緩衝區原值，不能寫死為「線上固定 0」或 fixture 填充值。**入列增 counter 不等於送達**；未以真 socket 驗證 flush 或線上 byte 分布。 |

**硬編碼處置：** `102/192/231`、counter 初值與步進、degree 轉換是這版 Client 已核對的行為；首包表列與協商後 seed 是兩個不同時點的值，不硬填樣本。`0x1FFFE`／`0xC000` 是 [Client constructor](../CA.exe.c#L446381) 傳入的初始收／送容量，不是通用封包最大 payload。TCP 分段、併包、部分送出與 transport flush 仍需分層看；原生入列與短寫行為見[佇列生命週期](packet-protocol.md#tcp-queue-lifecycle)，不等於真實網路收送。新增 4 組合成 extension 以驗 parser 與下一個 Base frame；extension 下游、完整 bootstrap/login/redirect 與雙端流量仍不算完成。

## 5. 疑點已澄清與測試護欄

- **S→C `119` 的 reason `1/2` 沒有對調。** Prepare [`0x4FD63F`](../CA.exe.c#L223287) 的 x86 比較鏈是 `0`、`1`、`2`，分別對應 `BanCauseNoChief`、`BanCauseNoPlayerInPlayWith`、`BanCauseLoseTournament`；原生第一層測試驗證的是對話框／重置／送出分支，**字串 key 映射是靜態核對**。另有 [`CChattingStage::0x4D846F`](../CA.exe.c#L191759) 的 `119 → 0x4D496D`，只特判 `0/1`，不能把它當成 Prepare 的 fallback 或複製為全域表。
- **PreparePractice Lobby `90` 首欄保留 `u16`。** [成功路徑](../CA.exe.c#L214358) 的 decompile 把本機暫存猜成 `char`；PE 用 `movzx esi, ax`，`0x62B5D5 → 0x4C0F62` 在保護欄內實際寫兩個 bytes。`105` 的 AI tail 與 `96` 的 helper 成功也不能解讀為 `slotAttrB` 或 transport 成功。
- **測試原本可能在 `-O` 下輸出誤導性的通過訊息。** 現在明確拒絕 `-O`／`PYTHONOPTIMIZE`；共用原生呼叫 helper 也核對實際 EIP 到達正常回傳點或明列的 hook 停點，不把指令數上限耗盡視作成功。保留測試中的替代邊界，並把它們當作覆蓋限制。

<a id="startup-and-redirect-audit"></a>

## 6. 再稽核：啟動、登入與轉服的成功判定及清理範圍

下表區分 **原生局部驗證**、**靜態核對**和**仍待樣本**；前兩項都不是 Server 的行為證據。

| 發現 | 交叉核對結果 | 仍缺／不可硬填 |
|---|---|---|
| **輪詢是次數預算，不是 10 秒的硬截止。** | [`0x660F73`／`0x660FCB`](../CA.exe.c#L541032) 用 `preset / interval` 整除決定上限；PE `idiv`、vtable `+52/+56` 和 Sleep IAT 對得上。兩條原生 loop 共跑 12 組；`10000/100` 用盡時各做 100 次 pump／parse／Sleep，最後一次 parse 成功則不 Sleep，pump 回 `10` 則在 parse 前退出。沒有用真時鐘等待。 | 不是 Server timeout，也不是實測牆鐘 10 秒；仍缺真實 partial receive、斷線事件與重連樣本。不要把測試 callback 的回值當 wire status。 |
| **Bootstrap 的回 `2` 不是 TX 或磁碟成功。** | [`0x626F1D`](../CA.exe.c#L488095) 呼叫 TX helper 後未分支檢查回值，最終 `51` handler 的回值也不用。加跑「替身 TX 回 `0`，之後注入完整 RX」仍回 `2`；這只證明上層不依該回值分支。另以[原生 handlers 串接](packet-flows.md#bootstrap-native-integration)重現 `192` 因 stamp 不符拒絕、未寫檔，仍完成回 `2`。 | 不能解讀為真線路送失敗後 Server 會回覆；五個本機 handlers 的資料處理已覆核；仍缺上層復原、實際 Windows I/O、更新業務規則及真實 Connect 至登入的完整流程。`0x626F1D` 正常出口只見 `0/2`，外層的 `1 → ErrLoginNoReply` 文案不能當 wire 規格。 |
| **登入首輪已覆蓋，不等於登入成功。** | [18 組原生案例](packet-flows.md#login-reply-first-pass) 核對等待 gate、`status=2` 條件建包、`status=4` 的欄寬／key／參數順序、回到 `CStage` 前游標清零；這 18 組的成功 handler 入口及 `CStage` 是替身，另有 [4 組原生成功前綴](packet-flows.md#login-success-prefix) 證明先存 word 再比人數，count 不符共用 `ErrLoginUnknown`。A/B 原生 accessor 保存完整 `u32`；[`cfg(8)` 賽季尾段](packet-flows.md#login-season-tail) 已單測 6 組實際容器，`cfg(30)` 已核對每人兩欄的位置與原生儲存；`status=5` 只有靜態 UI 路由。 | `status=4` 的兩個 `u16` 不知道單位或日期基準；`status=0` 後有 3 組[原生解析／建包串接](packet-flows.md#login-success-sequence)，但玩家模型、UI、cache 載入和送出不是實線；A/B 有效期與賽季欄位的部分語意仍未定。不要固定 scope、玩家值或據文案猜日期格式。 |
| **清副 slot 與全關不是一回事。** | [`0x66121D`](../CA.exe.c#L541237) 只清副 slot。 [`0x6613C0`](../CA.exe.c#L541375) 若 active 非空，依序清主、副欄位，再清 active 與 selector；若 active 為空，**直接回 0、不清存放欄位**。x86 和原生記憶體測試一致；析構函式是替身。 | 只證明 helper 的分支。初次進 Square 時副 slot 空不先關主 slot，**不保證後續建連／握手失敗仍保有主連線**：部分下層失敗路徑有呼叫全關 helper，需以當時 active／slot 狀態判讀。尚未執行完整失敗或自動還原流程。 |
| **SelectServer 等待 `2`、對話框結果 `2` 與 Server 拒絕不是同一個值。** | [原生等待與失敗尾段](packet-flows.md#select-server-wait) 確認 S→C `13` 只在本機狀態 `2` 轉入讀取，等待 deadline 取登入的 `u16` 而非 Connect 輪詢常數，失敗尾段會呼叫全關 helper 並排 stage `1`。 | 上述失敗案例沒有真時鐘、完整失敗 modal loop、重登或 Server 回覆；成功 modal 的另一組驗證見下列。 |
| **`13` 排 stage，不直接關等待框，也不立即建 Stage。** | [原生 modal／factory 交接](packet-flows.md#select-server-stage-handoff)以兩個相鄰的記憶體 frame 確認：ID 不相等先停止下一次 TCP 取包、讓等待框回 `1`；外層迴圈才執行 factory。 | 廣場配置關閉是人為反例，不是隨附 TW 預設；它不回退到 Lobby。 |
| **Connect parser 回值、上層布林判斷、轉服接受是不同層。** | 靜態核對 [`0x661AC8`](../CA.exe.c#L541714) 對 parser 測非零，`0x630F17` 再檢查輸出 signed word；但 [`0x661E10/0x661E9D`](../CA.exe.c#L541860) 這一路沒有同一個 word 比對，外層只測 helper 是否為零。離線 `-1/-2` 回歸僅執行 parser，沒有整段 socket 路徑。 | 不要把布林 helper 非零、`stage+0x7DF4=1` 或 C→S `6` 已建包當成已通過區域版號、轉服驗證或 Server 確認。需要經授權的正常／拒絕雙向樣本。 |

**先補的證據：** ① 合法雙向 Connect → bootstrap → 登入樣本：對照首包表列、seed 切換、cache 更新前後及成功 handler 的進出；② 正常與失敗的 Lobby／Square 轉服：分別核對主／副連線狀態、是否建出 `6`、回主線時的清理；③ 雙 Client 的直連／relay 對照。對照資料不需真實帳密或可重用的 session 資料。沒有這些樣本前，保留未知欄位，不以合成案例升格成 Server 規格。

重跑：在已安裝 `unicorn==2.1.4` 的 Python 3.9+ 環境執行 `python tools/verify_packet_codecs.py`。本次完整套件通過，原始 `CA.exe`／`CA.exe.c` SHA-256 與[主規格](packet-protocol.md) 相符。

在取得上述樣本之前，適合先補離線 fixture 與索引產生器，但不宜把合成測試變成 Server 業務實作的依據。
