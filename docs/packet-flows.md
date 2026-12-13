# 啟動、登入、轉服和組態封包

[回主規格](packet-protocol.md) · [發送索引](packet-send-index.md) · [接收索引](packet-receive-index.md)

本頁的 schema 都省略外框；除特別註明，opcode 後欄位以 [欄位 codec](packet-protocol.md#2-tcp-prefixbody-codec-和-crc) 解析。`flag(x)` 指 `sub_655057(x)` 的 `(regionFlags & x) != 0`，`cfg(n)` 指 `sub_6550AD(n)` 的整數設定值：**是不同資料源**。PE `0x655101` 是直接跳至 `0x655057` 的 thunk，只吃一個 mask；IDA 把部分呼叫猜成兩個參數是錯的。`flag(8)` 在 `0x630F17` 同一版本處理區段選 TW patch 路徑（原始碼 `497481`）且 `0x62EE5B` 在其他更優先 region flags 未命中時回 `34`；不代表手頭 binary 所有 feature flags 固定。以下不是叫 Client 連歷史端點的操作說明。

[本 checkout 的 TW 組態](packet-audit.md#bundled-tw-config) 已由 `Fx.idd` 內的 `XML/init` 及原生 parser 確認：區域值 `8`、版號 `34`、35 個啟用的初始 `cfg`，以及獨立具名項 `couple="1"`／`quest="1"`。在這個 profile 下，Connect `0` 的 extension 若出現，`flag(4)` 三欄及 `cfg(4)` 閾值欄不讀；bootstrap 不預期 `cfg(37)` 的 `67`；登入 S→C `4` 的 `cfg(8/30)` 分支啟用，`cfg(5)` 的兩個前綴欄不讀。這是對已記載的 Client 條件代入本地組態，不是正式流量樣本，也不刪除其他 profile 的分支。

## 1. 新 TCP connection：伺服器先送 Connect 0

`0x661453` 建新 socket 後 `0x661AC8 → 0x660F73` 以 Connect reader 輪詢（preset `10000`／間隔 `100 ms`，輪詢次數預算而非牆鐘截止），不是 C→S 先送 Base login。`0x66163D` 比較第一個 byte 的 decoded opcode `0`；PE 指令 `0x661663–0x6616B8` 可逐項核對，`0x6616C4` 以後是有條件的尾段。

| Connect S→C 欄位（degree 0） | 型別 | 消費與確定程度 |
|---|---|---|
| `opcode` | `u8 = 0` | 非 0 不接受。不是 Base `0:u16`。 |
| `versionWordA` | `i16` | `0x66163D` 讀入獨立輸出參數；目前只確認欄寬，`0x630F17` 的主要比較用下列第二個 word。 |
| `versionOrStatus` | `i16` | 正常路徑與 `0x62EE5B` 的 client 版號比較；`-1` / `-2` 是特別狀態，不進入下列 extension／seed setter。`0x66163D` 回傳帶符號的非零值；`0x661AC8` 和上層的處理不同，見下。 |
| `prefixSeed` | `u32` | 在成功路徑用 socket vtable `+32 → 0x724E90` 設定；prefix 算式只取低位。它不覆寫 body counter。 |
| `serverText` | `str` | 交給 `0x6636FE` 進內部狀態，也參與不符版本的後續流程；不先命名為具體 URL 或公告。 |
| `hasExtension` | `u8` | 讀到 `1` 才解析尾段；否則直接設後續 degree。Client 的 sequential reader 缺 bytes 可回 0，不等於官方 canonical frame 保證省略該 byte。 |
| `extension`（僅 `hasExtension==1`） | 見下 | 改用 Base degree 3 的決策不是由任意 extension 值決定：兩個正常分支都設 `3`。 |

Extension 順序：`u8 extensionLead`（讀後未用）、`str extensionText`（`0x665749`）、`u32 dynamicAssetState`（`0x4BBF5B`）、`if flag(4): u8 a, u8 b, u8 c`（global `0x8D1790 +372/+376/+380`）、`u8 patchHandlingFlag`（非 0 影響 `0x630F17` 版本不符處理）、`if cfg(4): u16 latencyThreshold`（global `+514`，和 connect 開始到握手完成的時間差比較）。先讀基本欄位，再處理 `-1/-2`，正常路徑 `socket +28 → 724E70(3)`，`+32 → 724E90(prefixSeed)`。[0x661AC8](../CA.exe.c#L541714) 把 parser 的**任何非零**回傳（包括 `-1/-2`）當成內層完成，登錄 Winsock events 33（`FD_READ|FD_CLOSE`），自身回 `1`；其失敗分支另會關閉連線並檢查輸出 word。上層 [0x630F17](../CA.exe.c#L497332) 即使拿到非零，仍另讀 `versionOrStatus`，將 `-1/-2` 直接傳出，不繼續正常路徑。正常握手成功後 Client 的下一個 TCP RX counter 是 43，首個 TX counter 仍是 40；每條新 socket 重來一次。

[首包再覆核](packet-audit.md#connect-seed-audit)：原生離線串接證明 Connect 的起始 selector 與成功後的 `u32 prefixSeed` 可不同。正常無 extension 案例會留下緊接的 Base frame 給 degree 3 讀取；`-1/-2` 已消耗 Connect frame，但不會執行 seed／degree setter。這不提供官方 Server 的 selector 選值規則。另加 4 組 extension：交叉切換 region mask `4` 與 `cfg(4)`、核對 patch flag／欄位偏移／游標，接續讀到下一個 Base frame。素材文字與狀態的消費者用替身，只驗參數與順序，不執行更新。

## 2. Bootstrap：不是玩家帳密登入

`CFxApp` 的初始化先經 `0x627F43` 建 bootstrap 連線，再呼叫 `0x627BE2 →` [`0x626F1D`](../CA.exe.c#L488095)，之後 `0x62F929` 關閉該連線。已確認 **Base C→S `0`（degree 2）→ Base S→C `192`、`2`、可選 `67`、`1`、`51`（receive degree 3）**。`0x626F1D` 每一步都以 `10000, 100` 呼叫輪詢 helper，次序不符就中止；不能把 `0` 當無內容 keepalive。對 `1` 之前又設一次 degree 3，沒有切成另種 framing。

| 方向／opcode | payload（依 wire 順序） | 消費者／用途 |
|---|---|---|
| C→S `0` (`0x0000`) | `u32 dynImgCacheStamp; u32 systemStringsStamp; [cfg(37): u32 auxStringsStamp]; u32 serverListStamp; u32 filterStamp; [flag(4): u32 extraServerListStamp]` | 從各 cache／狀態物件取現值，不把 SSD 外封 checksum 直接填進封包；來源欄位見下。Server 的過期規則未驗證。 |
| S→C `192` (`0x00C0`) | `u8 updated; if updated!=0: smart` | `0x4BBE30 / 0x4BBD2A`；動態影像 cache `fxdynimginfo.ssd`。解析內為 `u16le count`、每筆 `u8 category; str32 path; u8 attr; [cfg(54): u8 extra]`；category `<8` 才插入，`6` 另進資源入口（先查本地）。 |
| S→C `2` (`0x0002`) | `u8 updated; if updated!=0: smart` | `0x65814A / 0x657FB5`；系統字串表 `csysstr.ssd`，無更新時複製已載入的 stream（保留游標）。stream 為 `u16le count` 後反覆 `str32 key; str32 value`。 |
| S→C `67` (`0x0043`，僅 `cfg(37)`) | `u8 updated; if updated!=0: smart` | `0x657DDC / 0x657C89`；Quest 字串表 `csysqstr.ssd`：`u16le count` 後每項 `str32 key; str32 value`，key 通過 `0x6F1980` 再索引；與 `78` 的 Quest config 為不同表。 |
| S→C `1` (`0x0001`) | 常態 `u8 updated; if updated!=0: smart`；`flag(68)` 分支讀兩個 `u8==1` 判斷，各自可跟一個 `smart`；parser 回 true 且 `flag(4)` 時 caller 再讀 `u8` | `0x660D5A / 0x6606F1 / 0x660873`；伺服器清單及可選 `multisvrn.ssd`。flags 語意須保留區域差異（`68` 是 mask，不是 cfg ID）。 |
| S→C `51` (`0x0033`) | `u8 updated; if updated!=0: smart` | `0x64F1EA / 0x64EFDE`；非零用收到的 stream，零複製當前 RAM stream，若已到 EOF 就不再消費。stream：`u16le count`，每筆 `u8 listSelector; str32 pattern; str32 secondaryText`；第二字串＝write-only（全 listing 無讀者，[C40](packet-review-register.md)），業務語意未定。 |

`str32` 是 stream 內的 `u32le` 長度前綴（不是 UTF-32）。用手頭四份 SSD 交叉對照 `ssi1` 外封、checksum、zlib 解壓與結構終點：`multisvr` 116 bytes (`0xCF451835`)，`fxdynimginfo` 281／8 筆 (`0x74E84256`，無 cfg(54) 尾 byte)，`csysstr` 226599／5335 筆 (`0xC240D0CE`)，`filterstr` 410／30 筆 (`0x76064A25`)。常態清單 payload (`0x6606F1`)：`u8 groupCount`，每組 `str32 a, str32 b, u32le attr`；`u16le endpointCount`，每組 `raw[4] IPv4, u16le port, u8 flags`；再 `u8 options`。`multisvr.ssd` 的樣本證實實際長度、port 和表尾，不含任何 group 項目，兩個 group 字串的語意尚不能從這個樣本證明。

<a id="bootstrap-verification"></a>

### 原生 bootstrap 覆核：發送欄位、分派與失敗界線

- [`0x626F1D`](../CA.exe.c#L488095) 真正序列化的 `u32` 來源依序為：動態影像 `+8`、系統字串 `+88`、`[cfg(37)]` 附屬字串 `+88`、伺服器清單 `+108`、過濾表（[`0x64E8AB`](../CA.exe.c#L524359) 取物件 `+68`）、`[flag(4)]` 附屬清單 `+112`。代入 TW 初始組態後，C→S `0` 的**內層**是 `2-byte opcode + 4×u32 = 18 bytes`；兩個條件各加 4 bytes，這不是 TCP frame 長度。欄值來自當次 cache 物件，不是版號、端點或 fixture 常數。
- SSD 的外封 checksum 從 file offset `8` 算；[`0x7238D0`](../CA.exe.c#L712647) 的 stream stamp 從 offset `13` 所對應的編碼區塊算（兩者都是 seed-0 Adler32）。用本地檔案、Python 與原生 checksum 交叉得到影像 `084341A5`、系統字串 `E734D04F`、伺服器清單 `B99817E0`、過濾表 `000E496D`。這是**磁碟樣本的計算值**，不是實際截獲的 TX 值；cache 未載入、被替換或更新時不能直接套用。
- 原生路徑跑 **8 組完整 fixture、18 組逐位置的無回覆／錯 opcode**。`cfg(37)` 與區域 mask 分開測；原生 opcode reader、`u8` reader、serializer 與 degree setter 均執行。只在清單 consumer 正常回非零**且** `flag(4)` 成立時，再讀一個 `u8` 存 `dword_8D1ACC` 指向物件的 `+3348`。這個 byte 的業務名稱仍未知。這組測試替換輪詢、送出、關閉、配置、`cfg(37)` 和 cache handlers；餵的是已解外框、欄位仍按 degree 3 編碼的 body，**不含原生 cache handler、Winsock 或併包**；cache handler 有[獨立原生覆核](#bootstrap-cache-consumers)，另有[原生串接](#bootstrap-native-integration)。
- `0x626F1D` 遇輪詢失敗或 opcode 不符，兩者都走 PE `0x627132` 的關閉路徑並回 `0`；順序走完回 `2`，不檢查起始 TX helper 或最後 `51` handler 的回值。額外的離線替身案例已測 TX 回 `0` 後仍進輪詢，不代表線上送失敗仍會收到回覆。外層 [`0x627BE2`](../CA.exe.c#L488823) 雖有回值 `1 → ErrLoginNoReply` 的對話框，但在本 build 的**正常回傳指令**和這些案例中，未見 inner helper 回 `1`。因此不要把該文案當成網路結果碼，也不要把回 `2` 當成每份 cache 都已成功寫入。
- 過濾表：[`0x64EFDE`](../CA.exe.c#L524874) 將兩個字串分開存入記錄，`listSelector` **只分零與非零兩組**，每組有六桶；[`0x64F2B5`](../CA.exe.c#L525049) 的比對用的是第一字串。隨附 `filterstr.ssd` 的 30 筆均為 selector 0、第二字串長度 0；這份樣本不能證明第二字串是替換詞。更新路徑會交給 [`0x64ED48`](../CA.exe.c#L524713) 比較 stamp，只有不等時才嘗試寫 cache；不是每個非零 `updated` 都一定寫檔。

<a id="bootstrap-cache-consumers"></a>

### 原生 bootstrap `1/2/67`：清單與字串的寫回行為不同

**S→C `1`，11 組本機啟動／更新案例。** 實際執行 [`0x660B22`](../CA.exe.c#L540832)、[`0x660D5A`](../CA.exe.c#L540935)、兩個表 parser、容器操作與 SSD codec，在記憶體中模擬檔案 API；`inet_ntoa` 只用四個 bytes 轉文字。測試包含隨附 `multisvr.ssd` 的 16 筆端點，其他清單與端點均為合成資料，未連線。

| 情境 | 此版 Client 已驗行為 |
|---|---|
| 啟動：主檔、候補與指定值 | 主檔載入成功時，將 stream 的 stamp 寫到 `+108`；缺檔時複製候補 group／endpoint 向量（測試先置入候補），主 stamp 歸零。非空的測試指定字串入列、使用 port `3838`，設 `+144=1`，不讀主檔。 |
| 更新：常態（TW 初始 mask `8`） | `updated=0` 不讀取 stream、不換清單；**任何非零**都解析並替換主清單，包括合法空表。`+144` 只在這條路抑制**主檔寫回**，不阻止 RAM 清單替換，仍回 `1`。[`0x6606F1`](../CA.exe.c#L540618) 的 group／endpoint 記錄步距分別為 `60/36`，表尾 `u8` 存到清單物件 `+44`，不是 caller 在 SmartStream 外另讀的尾 byte。 |
| 更新：雙清單（`region & 68 != 0`） | 兩個 update byte **分別等於 `1`**才解析對應 stream，`2` 不算更新。無論 `+144` 為何，更新主檔皆嘗試寫入。只有主表更新且寫回成功才回 `1`；只更新副表正常回 `0`。副檔寫入開檔失敗不改 handler 回值，新表留在 RAM、記憶體檔案仍是原內容。這是 caller 在 `flag(4)` 時判斷是否再讀尾 byte 時用的回值，不是「任一張表有更新」。 |
| 副表格式與重讀 | [`0x660873`](../CA.exe.c#L540692) 讀 `u8 count`，每筆為 `u8 selector; str32 a; str32 b`；以 `selector==0`／非零分進 `+8/+116`，保留 selector 原值，步距 `56`。雙清單啟動重讀副檔填 `+112`；缺檔時把 `+112` 歸零、未清掉同一測試物件既有的副表。`0x660D5A` 的更新路徑不重設 `+108/+112`。 |

**只做靜態核對的失敗界線：** 若主清單嘗試寫回而 writer 回 `0`，兩條分支均在已解析 RAM 清單後匯入 `0x660E17 → 0x725940` 構造 `CAppException`，接著 `0x660E28 → 0x6B0041` 進入 throw，而不是正常回 `0`。未執行 Windows 例外展開或上層復原。隨附檔沒有 `multisvrn.ssd`，主表樣本也沒有 group；合成測試不證明兩個字串、`attr` 或各 selector 的業務語意。

**S→C `2/67`，共 14 次原生讀取／更新／重播。** [`0x65814A`](../CA.exe.c#L533501) 與 [`0x657DDC`](../CA.exe.c#L533323) 分別操作 `CStringMan` (`csysstr.ssd`) 和 [`CQuestStringMan`](../CA.exe.c#L533218) (`csysqstr.ssd`)。兩者皆以 `u16le count × (str32 key, str32 value)` 疊加到現有表，ASCII 案例確立 key 不分大小寫、重複項最後一筆覆蓋、未列出的舊項保留、查無 key 回傳輸入字串。這不是 S→C `78` 的整表替換。測試僅用 ASCII 並替換 CRT 的 locale 小寫轉換，不據此推論多位元字集行為。

- `updated=0` 複製**物件已載入的 stream 與現有游標**，不重新開檔；非零回 `1` 表示走更新分支，不代表已存檔。兩個 handler 都先套用字串，再交 [`0x64ED48`](../CA.exe.c#L524713) 做 stamp 比較；stamp 不等先換 RAM stream 與物件 `+88` 的 stamp，再由 [`0x64EBDF`](../CA.exe.c#L524626) 嘗試寫回。相同 stamp 不嘗試寫檔，不表示略過查表資料的解析。
- 模擬開檔拒絕：新字串、stamp 留在 RAM，舊 SSD 不變，下一次同 stamp 不重試；在同一物件沿用 `updated=0` 時，從已消費完畢的游標複製，parser 在 EOF 不再套用，查字串仍得到已套用的 RAM 值；新建物件後才重讀舊 SSD。兩個檔名均用同構合成資料走完整寫入／重讀；`csysqstr.ssd` 不在隨附檔中，不代表部署永遠沒有。未執行 Quest 腳本或 UI。

<a id="bootstrap-image-filter"></a>

### 原生 `192/51`：影像表先清再判 stamp，過濾表追加且保留游標

| 路徑 | 本機原生驗證與界線 |
|---|---|
| **RX `192`／動態影像（7 組）** | 啟動／Connect 側的 [`0x4BBF5B`](../CA.exe.c#L166926) 先設 `context+8` 再由 `0x4BBF04` 讀檔；缺檔回 `0` 並將該欄歸零。隨附檔 8 筆分布於 category `0/4/5/7`。RX [`0x4BBE30`](../CA.exe.c#L166865) 遇零只回 `0`，不重讀 SSD、不清清單。非零進 [`0x4BBD2A`](../CA.exe.c#L166803)：**先清 8 組記錄**，再比較 `+8`；欄值非零且不等於 stream stamp 時，表已清、欄值歸零、回 `0`，不寫檔。欄值為零或相等才消費記錄並嘗試保存，成功不把 stream stamp 回填 `+8`。因此不能把 `+8` 寫成「最後成功落盤的 stamp」。 |
| **RX `192`／條件欄與類別** | 合成 `cfg(54)=1` 核對每筆額外 byte 的位置；兩個欄位存入 28-byte 記錄的 `+24/+25`。category `8` 仍完整讀完該筆但不插入，後一筆 category `7` 對齊；`6` 先呼叫 [`0x63D4E2`](../CA.exe.c#L509142) 才插入。最初的 parser 測試只捕捉入口；另以[原生資源路由與挑選](#bootstrap-image-consumption)驗本地索引、套件名稱與兩個欄位的局部消費，不跑下載或 UI。影像開檔寫回失敗靜態可見 `0x4BBEDA → 0x725940` 再經 `0x4BBEE8 → 0x6B0041` throw，未執行 Windows 例外展開。兩欄的局部用途見下；不據此推定 Server 正式欄名。 |
| **RX `51`／過濾表（6 次）** | [`0x64EEAE`](../CA.exe.c#L524797) 建立 `CCurseFilter` 時載入 `filterstr.ssd`；無更新的 [`0x64F1EA`](../CA.exe.c#L525009) 可從初次載入的 stream 追加 30 筆，沒有重新開檔。非零解析後追加，而不是替換；`+8` 只記該次解析的筆數，不是所有桶的總數。同 stamp 再送資料仍可追加重複項，但不寫檔。selector 零／非零進 `+144`／`+72` 各六桶，依第一字串首 byte（ASCII 大寫轉小寫）對 6 取餘。以原生字串 accessor 核對兩字串，不從桶資料猜第二欄用途。 |
| **RX `51`／RAM 與磁碟** | stamp 不同時，`0x64ED48` 複製已消費的 stream，再嘗試寫檔；開檔拒絕則 RAM 的桶、stamp 留下，磁碟維持舊內容。`0x723820` 保留游標：後續 `updated=0` 複製的是 EOF，parser 不再追加。解構後新建物件從磁碟載入時，才以新 stream 從頭解析磁碟保存的批次，不是 RAM 所累積的所有桶。目前的 [`0x64F2B5`](../CA.exe.c#L525049) 比對只取第一字串，wrapper [`0x64F450/0x64F487`](../CA.exe.c#L525172) 分別選用零／非零的桶；另見[原生比對與消費者覆核](#bootstrap-filter-consumption)；多位元字元與 Windows 實際檔案失敗仍未驗。 |

<a id="bootstrap-image-consumption"></a>

### `192` 的影像清單如何被使用：本地索引、套件名稱、挑選欄位

**Category `6`：8 組原生路由。** [`0x63D4E2`](../CA.exe.c#L509142) 先用**完整原始路徑**查 `0x6FC6F0 →` [`0x6FC2B0`](../CA.exe.c#L679627)。原生查找由後掛的索引往前走，在各索引的 144-byte 記錄內做二分查找。以兩個合成已排序索引驗證後掛未命中才查較早索引、ASCII 大小寫、以及只存在同名尾段不算完整路徑命中。查到的是**索引記錄**，不等於成功打開或繪製影像。

- 未命中時，`0x63D4E2` 取**第一個** `/` 後的剩餘字串；沒有 `/` 則保留原字串。拼上 `0x9650AC` 的初始 `ndadata\` 後交 [`0x66581E`](../CA.exe.c#L545190)。該 helper 依另一個獨立前綴字串 `0x965D00` 的**長度**截掉前段，剩餘非空才加 `.pak` 並呼叫 `0x665567`；尾段為空則不進該入口。PE `0x7EE00B`、`0x7EEA6A` 證實兩個初始字串皆取同一 literal，不應假設兩個物件永遠不能分開改動。
- 測試在 [`0x665567`](../CA.exe.c#L545032) 的入口攔截，另讓空白基底字串的真實早退分支回 `0`，確認沒有進入後段。在目錄缺項且入口回 `0` 的案例，**清單仍入列、SSD 仍可寫回**。對同份 cache 重載、且索引後來有這個完整項目時，保留該清單列但不再準備套件。這些案例只驗證兩層名稱與分支；[另有本地註冊、解包與影像開啟邊界的測試](#bootstrap-local-package)。在本組，鎖和 CRT 比較為替身，沒有下載、建立 `.pak`、掛載資源或啟動 UI。

**影像挑選：17 組隨機／gate 邊界、3 組類別鍵。** 這兩個 wire byte 在此 build 有局部消費證據，不再把兩者都列為完全未知：

| 記錄欄 | 本機已驗語意 | 驗收界線 |
|---|---|---|
| `+25`（`cfg(54)` 的額外 `u8`） | [`0x4BBB89`](../CA.exe.c#L166703) 只對 category `0` 且 `cfg(54)` 開走 [`0x4BC5A8`](../CA.exe.c#L167414) 的加權抽選。零權重在 RAM 改為 `1`，用 `rand() % sum + 1` 查累計權重；既有 SSD 不因選圖而改寫。其他有效 category 或關旗時用 `rand() % count`；空表、負值及越界回 `-1`。 | 固定 RNG 驗證權重邊界與回繞，不代表線上分布。SelectServer [`0x5D8FA0`](../CA.exe.c#L417828) 有呼叫及儲存這個結果的靜態證據，沒有驗實際畫面。 |
| `+24`（固定 `u8`） | [`0x4BC8C6`](../CA.exe.c#L167648) 收到本地挑選模式 `11` 時，先以 [`0x62132B`](../CA.exe.c#L483036) 的頻道分類低 byte 查 [`0x4BC780`](../CA.exe.c#L167533)，取第一個 byte 鍵相等的列；沒有才找 `255`，都沒有則回 `0`。 | 驗同鍵首筆、`255` 候補、兩者缺少三組；頻道分類來源與影像開啟入口用替身。`11` 是本機挑選模式，`255` 是候補鍵，兩者都不是 opcode。未將這段用途推廣到所有類別或其他版本。 |

<a id="bootstrap-local-package"></a>

### 本地套件、索引註冊與影像開啟是三個不同的成功條件

| 階段 | C／PE 與離線原生案例確認的行為 |
|---|---|
| **本地套件受理（8 組）** | [`0x665567`](../CA.exe.c#L545032) 先檢查 `agent+60` 是否為空；空則回 `0`，不查檔。非空且 mode `0` 時，以完整 `.pak` 路徑查 `agent+12` 的表。**已有 key 就回 `1`，不看其狀態值，也不重新開檔或解包**；未登記且本地檔案大小回非零才走本地註冊。本輪只走這些既有本地案例，設有 guard 阻止進入下載分支。 |
| **套件註冊與狀態** | [`0x665246`](../CA.exe.c#L544918) 去掉 `.pak`，先探查 `.idx`、`.idd`；兩者大小皆非零時不重解包，否則呼叫 `0x663F4E`，此路徑傳入 `remove=0`。解包回 `0` 寫狀態 `2`，外層仍回 `1`。若有資源管理器才呼叫 `0x6FD940`，使用本版直接傳入的常數 `0x05B201FC`，再查對應 `ObjectTable/` 項目。**測到資源掛載替身回 `0` 或管理器不存在時，這兩條路仍寫狀態 `1`**；不能用狀態或回值推斷資源已可開啟。再次查詢狀態 `2` 的 key 仍走既有 key 分支，本機不重試。 |
| **`PACK0001` 解包（3 組）** | 獨立執行 [`0x663F4E`](../CA.exe.c#L543790)：使用 Python 產生兩個有效 zlib 成員，核對 8-byte magic 後依 `.idx`、`.idd` 順序，各為 `u32le compressedLength, u32le rawLength, compressedBytes`。原生 zlib 解出與預期完全相同的兩段 bytes；兩個成功案例分別保留／移除套件，缺檔案例走回 `0`。讀、寫及刪除均在記憶體模擬；成員是合成位元組，**沒有把它當成可掛載的真實 IDX/IDD**。此結論不涵蓋損壞檔或途中 I/O 失敗。 |
| **影像可開啟（4 組）** | [`0x4BC70D`](../CA.exe.c#L167498) 走 `0x4BC49D` 查資源；空路徑或未索引且不重試時，不進影像載入入口。查到索引才進 [`0x4BC1BD`](../CA.exe.c#L167175) → `0x6F3F60`。即使套件表仍為狀態 `1`，載入入口回空指標時仍可能開啟失敗；只有非空結果才在此路徑寫 `unit+80=1` 與 `unit+88=結果`。測試只替換最後的影像載入回值，並未解碼或呈現真實影像。 |
| **清理（1 組）** | 原生 [`0x664EA5`](../CA.exe.c#L544706) 解構走訪本地登記表：對狀態不等於 `1` 的路徑呼叫刪除，保留狀態 `1` 的路徑，再釋放本機結構。本案例核對只有狀態 `2` 的套件收到刪除，未改動 checkout 檔案。 |

本地註冊測試實跑查表、檔案大小探測、狀態寫入與清理；檔案 API／鎖、套件註冊用例中的解包、IDX/IDD 掛載與物件表消費用替身，解包器另在有效合成外封上原生驗證。**尚未把真實套件一路掛載並打開／繪製影像**，不推論部署的檔案覆蓋次序或下載政策。隨附套件另有[原生掛載與記錄讀取](#bootstrap-bundled-pack-mount)覆核。

<a id="bootstrap-bundled-pack-mount"></a>

### 隨附 IDX/IDD：原生掛載、同名查找與讀取

**靜態證據：** 本版 [`0x6282FE`](../CA.exe.c#L489207) 的正常分支依序掛載 `Fx → CharTE → EmoTE`；前一包失敗不繼續下一包。PE 三個 call 位址為 `0x62833D`、`0x628389`、`0x62839E`。這是**本版這個啟動函式**的順序，不是所有環境或後續額外套件的優先序。

**離線原生重播：** 直接呼叫 [`0x6FD940`](../CA.exe.c#L680670)，未跑完整啟動函式。確認它先開啟 IDD 並由 [`0x6FCDD0`](../CA.exe.c#L680174) 要求唯讀映射，再讀 IDX、由 [`0x6FBE50`](../CA.exe.c#L679330) 解碼、經 [`0x6FD740`](../CA.exe.c#L680590) 建立索引。兩種掛載次序均把全部 **12,351 筆**原生索引與獨立解析比對：`Fx`（seed `0x719CAB30`，5,115 筆）、`CharTE` 與 `EmoTE`（seed `0x05B201FC`，3,695／3,541 筆）。三份均為 v15；每筆原生記錄長 144 bytes，比對名稱、`+128` 的 IDD 映射位址加檔內 offset，以及後續三個 `u32`（第一個是讀取長度）。

| 驗證項 | 原生執行結果 |
|---|---|
| 索引命中不等於已讀資料 | [`0x6FC6F0`](../CA.exe.c#L679841) 與 [`0x6FC2B0`](../CA.exe.c#L679627) 核對有／無項目；後者在 miss 不改動輸出。另用 [`0x6FC4E0`](../CA.exe.c#L679753) 開啟記錄、[`0x6FBA10`](../CA.exe.c#L679119) 分兩次讀出，與 IDD 對應範圍逐 byte 比對。**9 次成功讀取、2 次未命中**；成功讀完再讀 1 byte 回 `0`，游標留在記錄末尾。抽樣包含 `XML/init`、`CharTE`／`EmoTE` 各一個獨有項，以及同名項。 |
| 同名項由後掛載者優先 | 三份索引忽略 ASCII 大小寫後，只有 `icon/set_defaulticon` 跨包同名：`Fx` offset `18878427`／`2950` bytes，`EmoTE` offset `41486853`／`2157` bytes，內容不同。查 `ICON/SET_DEFAULTICON` 時，`Fx → CharTE → EmoTE` 讀到 `EmoTE`，反序 `EmoTE → CharTE → Fx` 讀到 `Fx`，與 PE 由後往前搜尋的迴圈一致。`CharTE` 獨有項在第一種順序仍可往前找到。 |
| 卸載與正常清理 | 第一種順序以 [`0x6FD1F0`](../CA.exe.c#L680358) 卸載 `EmoTE` 後，同名項回退 `Fx`，`EmoTE` 獨有項不再命中。替身記錄到依序解除映射、關閉映射 handle、關閉檔案 handle；兩次 [`0x6FD000`](../CA.exe.c#L680259) 解構後，fixture 都沒有殘留配置、handle、視圖或未配對的鎖。 |

**界線：** IDX 是 checkout 原檔，IDD 視圖只填入實際讀取的範圍；`Fx.idd.zip` 以串流取樣，不展開到磁碟。Win32 I/O／同步、CRT ASCII 比較／路徑格式化、配置都是替身。驗到的是本版資源管理器對真實資料的掛載、查找、讀取及正常清理，不是 Windows 實際生命週期或失敗 unwind。樣本也不是遠端下發的 `category=6` 套件；沒有把 `.pak` 解包、影像解碼、畫面或下載接成實測路徑。

<a id="bootstrap-filter-consumption"></a>

### 過濾表如何被使用：兩組選擇、回值極性與局部 UI 邊界

[`0x64F2B5`](../CA.exe.c#L525049) 先複製輸入字串，以 PE `0x8C897C` 的 **29-byte 內建字元表**正規化副本，再走選定組的六個桶。逐候選取**第一字串**做不區分大小寫的子字串比較，命中回 `0`、沒命中回 `1`；不會把第二字串覆寫進輸入。這些常數是本版 Client 的比對政策，不是協定欄位或 Server 的過濾規則。

| 入口 | 讀哪一組 | 命中／未命中 |
|---|---|---|
| [`0x64F450`](../CA.exe.c#L525172) | `listSelector=0` 的桶（物件 `+144`） | `0 / 1` |
| [`0x64F487`](../CA.exe.c#L525188) | `listSelector!=0` 的桶（物件 `+72`） | `0 / 1` |
| [`0x64F410`](../CA.exe.c#L525156) | `listSelector=0`，與 `0x64F450` 同組 | **`1 / 0`**（只反轉回值，不是第三組表） |

**41 組離線 ASCII 情境。** 先用 `51` 將合成詞表載入，再執行原生 wrapper、正規化迴圈、桶選擇和比較迴圈；涵蓋兩組隔離、相反回值、大小寫、子字串、空輸入與全部 29 個硬編碼字元。比對替身記下實際 pattern 參數，均只來自第一字串；第二字串單獨出現在輸入時不會在此路徑觸發。Windows 字元步進、locale 字串比較與 ATL 字串配置是受限的 ASCII 替身，**不驗證真正的多位元編碼或其他比對器**。

**消費者不能共用同一個回值判讀。** [`CShopTextDlg` 的 `0x4A772A`](../CA.exe.c#L151381) 掃描 24 個文字欄，只查零組；命中設對應欄位為 `1`，若控制項存在才請它設空字串，空值或未命中存 `0`。原生單輪驗了有／無控制項、空值、命中與未命中，控制項取值與呈現用替身。另由 PE/C 靜態核對 [`CChattingStage` 的命令 `27`](../CA.exe.c#L191110)：在其房名分支依序查兩組，任一回 `0` 走 `CurseWarnMsg`；均未命中才到後面的長度處理及 TX `94`。未重播該視窗路徑或送出封包。第二字串已全 C listing 掃描確認**無任何讀者**（C40：僅 parser 寫入與 record ctor/dtor 觸碰；間接整筆複製不點名欄位，不宣稱絕對）。 [Prepare C→S `83`](packet-match-lifecycle.md#prepare-room-info-83-94) 則確實執行兩組 matcher，但忽略回值，行為不可套用到命令 `27`。

<a id="bootstrap-native-integration"></a>

### 四組離線串接：TX stamp、RX 副作用與尾 byte

在 [`0x626F1D`](../CA.exe.c#L488095) **直接執行五個已定位的快取 consumer**（`67` 受 `cfg(37)` 控制），每組先由記憶體檔案載入初值，再從輸出的 TX `0` 驗證 stamp 順序與完整內層 bytes，並核對各 RX 在分派重設游標前消費的長度和 SSD 嘗試寫回的順序。

- 初始 TW 相關選項（mask `8`、`cfg(37)=0`）：無附屬 stamp，不讀 RX `1` 的額外尾 byte。第二組同選項故意讓影像 stream stamp 不符；RX `192` 沒寫回、影像 stamp 歸零，其餘成功完成，dispatcher 仍回 `2`。
- 合成分支（mask `4`、`cfg(37)=1`）兩組：**只更新副表**時副檔寫回，RX `1` 的尾 byte 不消費，`app+3348` 不變；**主副都更新**時才消費該 byte，寫入 `app+3348`。尾 byte 的業務含義仍未知：C 與 PE 的直接位移交叉掃描另見同偏移 setter [`0x6268B4`](../CA.exe.c#L487604)，但沒有可靠的同物件讀者；其他類的相同偏移不能算證據，間接讀取也未排除。

替身僅供檔案、分配／亂數／ASCII locale、設定查詢、TX 擷取、已解框的 RX 交付與已標記的資源入口。這是 dispatcher 和本機資料狀態串接，不含真實 TCP、Windows 磁碟／例外、更新服務或實際畫面。

<a id="bootstrap-endpoint-sources"></a>

### 端點來源覆核：內建常數、磁碟與執行時選擇

| 來源 | 本版證據與範圍 |
|---|---|
| **PE 內建端點** | [`CMultiServer` constructor](../CA.exe.c#L540748) 有區域分支的初始化查詢字串及預設 port `3838`，另呼叫 [`0x65F8AC`](../CA.exe.c#L540185) 建候補清單。由 PE 靜態核對，TW 分支的候補是 4 筆（ID 1–4，共用 `3838`）；**候補清單和 constructor 的單一查詢欄位不是同一處**。此處未執行查詢或連線。 |
| **磁碟 cache／啟動指定值** | [`0x660B22`](../CA.exe.c#L540832) 有接受啟動提供字串的分支；走一般清單載入時，`multisvr.ssd` 載入成功就用其解析內容和 stamp，失敗才複製內建 group／endpoint 清單並把主 stamp 歸零。隨附 SSD 的 16 筆端點與 TW 的 4 筆候補不是同一清單。 |
| **實際選擇與 redirect** | [`0x630F17`](../CA.exe.c#L497332) 透過 [`0x65E301`](../CA.exe.c#L539018) 取 bootstrap 候選；selector 會優先使用非空的啟動指定欄位，否則依選定值從現行清單建候選。收到 `7/373` 後的 redirect 端點則是另一條路（§4）。歷史常數與 SSD 都不能證明目前服務位置。 |

## 3. 帳密登入與回覆

### 普通登入送出（`0x62F408 → 0x661B90`）

Base **C→S `2`（degree 2）**，連線存在、內部 endpoint ID `-1` 且本機 player count 為 `1` 或 `2` 才走這條路。

```text
playerCount:u8
repeat playerCount:
  if flag(2): credentialSize:u32, credential:blob[credentialSize]
  else:
    accountId:keyStr(key=0x11223344)
    password:keyStr(key=0x44332211)
    if flag(4): decimal6:str, feature:u8
clientEnvironment:blob[16]
clientEnvironmentCode:u32
localIPv4Value:u32
```

帳號和密碼分別從 `0x662288 / 0x662516` 取出；固定 key 是欄位遮蔽，不是 modern password hash。`0x62F408` 的後兩個環境欄位來源為 `0x6E52B0` 回傳本機資料區與 `0x6E5470` 的本機環境分類；`0x661E64` 也可呼叫同 serializer，傳零的 16 bytes 和 code 0。`localIPv4Value` 自 `gethostname → gethostbyname` 的 `h_addr_list[0]`，x86 將四個 native bytes 當 dword 再透過 `720A80` 編碼；以封包數值和網路位址顯示分開記錄，不把它當遠端來源 IP。`decimal6` 由 `%06d` 產生，後一 byte 的實際業務身份尚未定。

另見 Base **C→S `31`** (`0x661531`)：`u8 playerCount` 後每人 `keyStr accountId, keyStr password`，與 `2` 不同，沒有 client 資料尾。這個函式存在但在匯出中未找到正常直接 caller；記為備用候選，不聲稱 TW 必走。C→S `33` (`0x5CCB9B`) 為另一套登入相關組裝並顯式選 degree 2；不要和 `2/31` 合併。**死 builder 勘驗（r103，PE 全映像掃描）**：對 `0x661531` 與 Base **C→S `106`** [`sub_4BB968`](../CA.exe.c#L166569)（send-index 空 payload）各掃 `.text` 的 `E8/E9 rel32` 直接呼叫與映像指標引用（vtable 槽），兩者皆 **0 命中**（對照組 `sub_4DAB2E`＝4 個直接呼叫，掃描器有效）；`sub_4BB968` 於 CA.exe.c 亦僅有定義行。故 `31` 與 `106` 同屬「存在但本版無任何引用」的死建包器——`106` 不是 TW 可達路徑，Server 不設 handler；此為 r103 補記（此前僅有 send-index／ledger 站列）。

### Login stage S→C `4`

[`CLoginStage::0x5D5D83`](../CA.exe.c#L415365) 以 `u16` 選到 `0x5D5042`，先驗 `stage+6848` 是否正在等待登入；為零時呼叫 `0x62F929` 關閉流程，連 `status` 都不讀。非零才讀 `u8 status`；`0` 進成功路徑，其他值見下表。

<a id="login-reply-first-pass"></a>

| `status` | 第一層讀取與分派 | 證據 |
|---|---|---|
| `0` | `[cfg(5): u8 optA, u8 optB]`，再進 `0x5D346B`。 | 原生案例覆蓋 cfg(5) 開／關，僅到成功 handler 入口。 |
| `1` | 無額外欄位；`ErrLoginNotRegistered`。 | 原生 cursor／key trace。 |
| `2` | 無額外欄位；`ErrLoginAlready` 確認框。只有框的回值非零才建 Base C→S `10`（degree 2、無 body），再顯示 `ReqDisconn`。 | 原生建包及兩種對話框回值；未送出，也不表示 Server 已斷開任何連線。 |
| `3` | 無額外欄位；`ErrLoginUnknown`。 | 原生 cursor／key trace；**不是**未識別 status 的 fallback。`status=0` 若 count 不符也會走同一文案。 |
| `4` | `u8 lead; u16 valueA; u16 valueB; [cfg(32): u8 scope]`。`lead` 被讀但未用；兩個 word 都為零時用不帶期限的 key，任一非零走 `…Until`。 | 原生 cursor、key 及 formatter 參數 trace；未解出兩個 word 的時間單位或語意。 |
| `5` | 進 `CNewUserDlgChina` 類別的額外註冊分支。 | 靜態確認 PE `0x5D50D8–0x5D5142` 的對話框呼叫；未執行該分支，不列為已驗證 schema。 |
| 其他 | 本層讀完 `status` 就返回；不顯示 `ErrLoginUnknown`。 | PE `0x5D50D2 → 0x5D598E`；原生測 `6`、`255`。 |

`status=4` 在隨附 TW profile 的 `cfg(32)=0` 下不讀 `scope`。若 `cfg(32)` 開且 `scope!=0`，會選 `ErrLoginForbiddenNexonID[Until]`；兩個 word 任一非零且 `flag(64)` 成立時，該區域分支優先，改用 `ErrLoginConnectionForbiddenUntil`，並把 formatter 參數順序從 `(A,B)` 改為 `(B,A)`。兩 word 均零時不適用此換序。

18 組原生案例從 `CLoginStage` dispatcher 進入，在 `0x5D5DF5` 核對首輪 cursor，也確認 dispatcher 隨後將 cursor 歸零再交 `CStage`。在這 18 組案例中，UI／翻譯、transport、成功 handler 與 `CStage` 下游皆為替身，不把它們算作完整登入。另有下述 4 組原生 count-gate 案例。

<a id="login-success-prefix"></a>

### `status=0` 的前置檢查與 A/B 欄位

前綴為 `[cfg(5): u8 clientOptA, u8 clientOptB]; u16 eligibilityWord; u8 playerCount`，其中 `eligibilityWord` 是暫名，不暗示每個 bit 有獨立語意。

- [`0x5D346B`](../CA.exe.c#L413312) **先寫後比**：原生 setter [`0x66318F`](../CA.exe.c#L542908) 將完整 `u16` 存到 `dword_8D1790` 物件 `+252`，再用 [`0x66249E`](../CA.exe.c#L542242) 核對 `u8 playerCount` 是否與本機 count 相等。PE `0x5D348C–0x5D34B9` 和 4 組原生測試一致：`1↔2` 兩個不符案例只消耗前綴，保留已寫入的 word，呼叫控制項並顯示 `ErrLoginUnknown`；`1=1`、`2=2` 都到達相等分支入口 `0x5D3575`。**匹配案例在入口停止、未讀玩家表。** 本層 count 不符也沒有呼叫「不在等待登入」分支用的關閉 helper；`CStage` 下游未測。
- 相等後才開始更新本機玩家狀態。靜態 C／PE 顯示這個 word 在該處只以**整個 word 是否為零**選擇一人／雙人的 `ForbiddenAuthen…` 文字設定，之後仍進玩家紀錄解析；無法據此推出每 bit 的 Server 語意。
- `accountValueA` 與 `accountValueB` 都是 **per-player `u32`**。A 的 [`0x662276 / 0x662268`](../CA.exe.c#L542063) 直接保存 `local+380+4*i`；B 的 [`0x6623E7`](../CA.exe.c#L542201)／[`0x662547`](../CA.exe.c#L542305) 經 12-byte stride 的本機儲存欄位。PE `0x5D384C–0x5D3866` 傳／讀全 `EAX`，setter 也推入整個 dword，不能依反編譯的 `char` 把 B 截為 8-bit。獨立原生 accessor 測試證明兩名玩家高位不丟失、相同低 byte 不互相覆蓋；未執行玩家表整段或真實轉服。
- 靜態核對 B 的 zero-check 是**完整 32-bit 比較**，將「有任一 B 為零」反映到迴圈後的 `0x66241B` 匯總值；沒有在該檢查點立即退出玩家迴圈。這個匯總值的後續業務規則、A/B 的發行與有效期仍無雙向證據，不能把 B 的零值當 Server 接受或拒絕規則。

每人欄位順序如下；函式目的欄位用於再追 UI／消費者，**未命名不表示是保留欄位**。

| 次序 | 欄位型別 | 已知使用／仍需釐清 |
|---:|---|---|
| 1–5 | `u32, u32, u16, u16, u32` | `676AC0 / 676ADA / 676B6D` 取部分低位後寫玩家屬性；這不是 wire `u8`，需分開看。 |
| 6 | `u32 accountValueA` | `662276`，由 `662268` 取回並重送在 C→S `6`；看得出是 reconnect per-user 數值，生命週期未明。 |
| 7–9 | `str accountOrDisplayA; u8 prop; str accountOrDisplayB` | 分別入 `66229B / 6623CD / 6622D2`。兩個顯示 ID 的關係尚待證實。 |
| 10–13 | `u32, u8, u16, u8` | 入 `676A78 / 5CD8AE / 676A5F / 676A06`。 |
| 14–15 | `[cfg(30): u16 localStateA, u16 localStateB]` | **每位玩家各兩欄，在 B 之前**。PE `0x5D3806–0x5D3844` 是兩次 `722920` 加 `movzx eax,ax`，依序交給 `4DC7EC / 4DC7A6`。用兩名玩家的原生 setter/getter 核對高 byte、欄位順序與分開儲存；未執行整列登入 parser。暫名不等於已知列舉。 |
| 16–20 | `u32 accountValueB; u8; u8; u32; u8` | `6623E7 / 662440 / 66245A / 662426 / 5D24D8`；`accountValueB` 同樣在某種 C→S `6` 由 `662547` 取回。 |

玩家表後的固定序列 `u8,u8,u8,u8,u16,u8,[flag(1):u8]` 寫到 `0x8D1790` 的 `+288,+292,+356,+368,+512,+680,+684`（`+356` 經 setter）。走完本機玩家表與共通欄位後，Client 先組 **C→S `9`: `u32 channelCacheStamp`**，再依 `cfg(8)` 繼續讀同一封包的賽季階梯資料。`cfg(30)` 是**每筆**玩家的欄位開關，`cfg(8)` 是**整張**玩家表與共通欄位之後的尾段開關，不能把兩者合成同一個版本條件。

<a id="login-success-sequence"></a>

### 玩家表 → C→S `9` → 賽季尾段：原生串接

- [`0x65CC09`](../CA.exe.c#L537461) 只讀 `CChannelCache+48140`（PE `+0xBC0C`）。[`0x65CB84`](../CA.exe.c#L537436) 從 `channel2_%03d%s.ssd` 載入時填 **SmartStream stamp**，載入失敗填 0。這不是 A/B、帳密或登入旗標，也不是磁碟外封 checksum；此測試直接設合成 stamp，沒有讀寫該檔。`9` 是 **degree 2、內層 6 bytes**：2-byte opcode 加 4-byte stamp，不含 TCP 外框。
- [`0x5D346B`](../CA.exe.c#L413312) 的順序是：讀完共通欄位 → `session+1416` 設 0 → 建 `9` 並呼叫送出 helper → 視現值更新 `app+97` → 寫 `settings+296` 本機 tick 及 `+300=1` → 查 `cfg(8)` 並按需解析。PE `0x5D3A0C–0x5D3A98` 沒有根據送出 helper 的回值跳過後段；替身回 0 的一組仍寫狀態並解析賽季表。這只說明 Client 呼叫順序，不代表 `9` 已入列、送達或獲得回覆。
- 3 組原生案例自 `0x5D346B` 的 eligibility word 進入（不跑外層登入 dispatcher）：TW 型條件的一人、雙人，以及 `cfg(8/30)` 關閉並帶 `flag(1)` 的合成對照。執行實際讀取器、A/B 與 `cfg(30)` 儲存、建包與階梯 parser；對照了兩段字串、共通欄位值及游標、C→S `9` 所用 stamp、送出和讀尾段的相對順序。`cfg(8)` 關閉時不讀尾段，也不清現有賽季表。UI、部分玩家屬性 setter、登錄檔、時鐘、配置與送出邊界為替身；**不是完整 Client 登入、真實 cache 更新或雙端驗證**。

<a id="login-season-tail"></a>

### `cfg(8)` 賽季階梯尾段

`0x6631A6` 將游標交給 [`0x652B92`](../CA.exe.c#L528440)，資料存到設定物件 `+520` 的 [`CLadderSeasonInfo`](../CA.exe.c#L528319)。wire 依序是 `i32 recordCount`，接 `recordCount` 筆 `u32 recordId; u16 groupKeyBits; u8 displaySlot; str label; u8 attr`。`recordId`、`attr` 仍為暫名，`str` 是一般封包字串，不是 SmartStream 的 `str32`。

- **依相鄰紀錄分組，不會全表合併或排序。** `A,A,B,A` 產生三組 `AA / B / A`。PE `0x652C3A–0x652C73` 以 `movsx` 將 16-bit key 存成有號 32-bit 值；例如測試的 `0x8001` 在本機是 `−32767`。這佐證儲存寬度與比較方式，不證明官方會發負 key。
- **先清舊組，再讀新筆數。** 若 `recordCount <= 0`，Client 不進 record loop，已有組別也不保留；負筆數是合成回歸，用來確認有號判斷，**不是**官方空表的格式。沒有用缺欄或短讀當作可選尾段的證據。
- **用途有消費者交叉證據。** [`CSeasonLadderWnd`](../CA.exe.c#L376596) 的 [`0x5A5F18`](../CA.exe.c#L377367) 按組索引選組，只把 `displaySlot=1..4` 的資料用於該處畫面；parser 本身沒有把這個 UI 門檻當成 wire 篩選。`8000/8001` 是 [`0x5A60C5`](../CA.exe.c#L377474) 的畫面控制事件，不是 opcode。沒有啟動畫面，也尚未給 `attr` 或每個 group key 指定業務語意。

6 組離線案例從已解框、非零 cursor 的 body 呼叫原生尾段，讀回實際容器與字串，確認 degree 0/3、相鄰分組、清除舊表與終止游標；只替換記憶體配置／釋放。上節另有從成功 handler 進入的合成串接，兩者都不包含真實轉服或 Server。

Login stage 其餘保留的 opcode → handler（由 `0x5D5D83` 比較鏈還原）：`5→5D2FD8, 6→5D4D12, 11→5D3AB8, 12→5D24FD, 57→5D2565, 59→5D59B3`，最後重設 cursor 轉交 `CStage`。SelectServer stage `0x5DAE29`：`7→5D7652, 12→5D7499, 15→5D81AD, 48→4BF108, 50→4DBDE4`，其餘進 `CStage`。這是分派證據，不是結果碼表。

<a id="channel-cache-refresh"></a>

### 頻道快取更新：C→S `9` 與接收 opcode 不同

| `CStage` 收到的 opcode | 第一層路徑與本機條件 |
|---|---|
| **S→C `10`** | PE `0x4E1418` 直接呼叫 `0x65D2A1 → 0x661200`，無下列 stamp 前綴與 `app+97` gate。更新資料從 `u8 updated` 起。 |
| **S→C `79`** | [`0x4DB449`](../CA.exe.c#L194775)：`app+97==0` 才讀 `u32 cacheStamp`，與 `0x65CC09` 的本機 stamp **全 32-bit 相等**才走 `10` 相同的套用／重算索引路徑。非等值不進快取 handler；`app+97` 非零時連 stamp 都不讀。 |
| **S→C `78`** | [`0x4DB48D`](../CA.exe.c#L194798) 先交 `0x6631B1` 消費（[Quest config 表](#channel-quest-config)），再看 `app+97`：為零才**先設 1**、再建 C→S `9`。之後建無 payload 的 C→S `82`；`cfg(25)` 開時另建無 payload 的 C→S `365`。隨附 TW 預設 `cfg(25)=0`。 |
| **S→C `9`** | [`0x4DAA8D`](../CA.exe.c#L193946) 是另一條診斷路徑，不是頻道快取回覆；本次未執行。 |

6 組原生 `CStage` dispatcher 測試核對了 `78/79/10` 的分派、游標、本機狀態 gate 與 TX 內層建包。`0x65D2A1`、重算索引、`78` 的 body consumer 與傳輸是替身。**不能僅憑 opcode 對應宣稱 Server 收到 C→S `9` 就固定回 `10` 或 `79`**；例如登入成功 handler 會自己更新 `app+97`，而 `79` 偏偏要求它仍為 0。

#### `0x65CE39`：來源選擇、載入與原生清單解析

- [`0x65CE39`](../CA.exe.c#L537569) 讀 `u8 updated`：**非零**讀封包內 SmartStream，交 `0x65CCC7` 解析成記憶體清單，再嘗試保存；**零**從已選定的本機檔名載入，成功才替換記憶體清單。替身回報本地檔缺失時，已有記憶體資料保留，helper 仍回 `1`。非零路徑的寫檔錯誤有獨立例外分支，未執行。
- [`0x65CCC7`](../CA.exe.c#L537509) 讀 `u16le count`，每筆 `str32 name; u16le v0; u8 v1; u8 v2; u16le v3; u8 v4; u8 v5; u8 v6; u8 v7; u16le v8; u16le v9; u8 v10; u8 v11`。`str32` 指 `u32le` 長度及原始 bytes；`v0..v11` 是暫名。已確認一個 **Client 本機轉換**：`v2==10` 且 `v5` 在 `5..9` 時，記憶體改存 `v2=18`、`v5%=5`；不能把它當作修改 wire 或存檔內容的規則。
- 4 組原生 cache 測試覆蓋 `updated=1/2` 與 `updated=0` 的讀檔成功／缺檔。原生 raw SmartStream、解析後陣列及保存 helper 收到的**原始 decoded 資料**與預期一致；測試中 `CChannelCache+48140` 的 stamp 在這條 handler **不會就地改寫**。讀寫檔、記憶體配置／釋放、ASCII 名稱複製是替身；未量測實際磁碟重讀、更新時機或 Server 過期規則。repo 目前沒有 `channel2_*.ssd` 供實檔對照。

- 另以 3 組案例直接串 `65CE39 → 723DD0/724870`：封包清單保存、清除測試用記憶體欄位後從同一份 SSD 重讀、隨後模擬缺檔並保留已載入的清單。原生完成 `ssi1` 包裝／checksum、SmartStream 編解碼、`10/7 → 18/2` 映射，stamp 保持不變。僅替代檔案 API、配置／釋放和 ASCII 名稱複製；`channel2_042.ssd` 是 fixture 名稱，沒有實體檔案。寫入失敗時的例外及上層 `10/79` 連動仍未一起驗證。

<a id="channel-quest-config"></a>

**S→C `78` 的表格 payload：** [`0x6631B1`](../CA.exe.c#L542927) 把 `settings+552` 傳給 [`0x649EB8`](../CA.exe.c#L519974)。Client 先清空 `CQuestConfigTable` 的舊索引，再讀 `i32 count`；`count > 0` 才讀 `count × (u32 key, str value)`。PE 使用 `jle` 判斷 count，key 插入時作無號比較。字串經 `0x7236A0`，degree 3 的長度與內容皆走一般欄位 codec；不是未轉換的 ASCII，也不是頻道清單 blob。Quest UI 會用 key [查表](../CA.exe.c#L375395)，但這不證明 value 的官方命名或所有值的編碼。

3 組原生案例從 `CStage` 重播：含重複 key 的三筆（保留同批第一筆）、不同 key 的覆蓋批次、空表清除。核對原生 reader、插入、查找及清表，並確認後續 TX `9/82` 條件未變；配置／釋放及送出用替身。未執行下游 Quest UI／腳本，也未推定 Server 的重複 key 政策。

<a id="quest-resource-routing"></a>

**Quest value 的本機用途。** [`5A3745`](../CA.exe.c#L374940) 以既有 Quest 記錄的 key 查 [`6631BC`](../CA.exe.c#L542933)，取得設定字串；[`5A3ED4`](../CA.exe.c#L375323) 也使用同一 lookup，在非空時把字串與事件名 `OnShowQuest` 交給 [`59FD6B`](../CA.exe.c#L372391)。查無 key 時 `649698` 回表內預設字串，不是下載動作。`59FD6B` 先接 `Quest/c`（`c` 後**沒有**斜線），找到 `.luc` 則替換第一處為 `.lua`，再取除最後四 bytes 的 key。它先查無尾四 bytes 的資源 key；只有第一個 key **不存在**才查完整名稱。第一個 key 存在但開啟失敗，直接回 false，不嘗試第二個。兩者都不存在才走 `59FC92` 診斷。靜態成功支線會從 `CData` 取 bytes 再經 `744CF0` 進本機腳本執行；不表示 RX `78` bytes 自身是腳本。

**交叉覆核。** 由原生 RX `78` 放入 `Demo.luc`／`Init.lua`，再走原生 `6631BC/649698` 查兩個 key、缺 key、清表後再查。四組原生名稱解析案例核對：無資源、兩個 key 都存在但優先 key 打不開、僅完整名稱存在、原本已是 `.lua`。查存、開啟、缺資源通知與鎖是替身；斷言不進 `744CF0`，沒有執行腳本、建立資源或假稱驗證遊戲內容。頻道快取及實際 Quest 內容仍是不同待驗事項。

<a id="channel-cache-application"></a>

#### 清單套用、選中索引與 S→C `12`

1. **套用清單。** `10`／通過 gate 的 `79` 執行 [`0x65D2A1`](../CA.exe.c#L537857)：先跑 cache handler，再把 cache 的 count、名稱和欄位複製到 `CChannelInfo`，並將每筆 `+0x6014 + 12*i` 的獨立欄位設為 `-1`。即使 `updated=0` 且本地檔缺失，也會從仍保留的 cache 重建清單，並把這個欄位重設。成功載入 count `0` 則讓有效清單變空；不代表清零每個底層陣列槽。
2. **重算選中索引。** [`0x661200`](../CA.exe.c#L541226) 以 facade 原有的 `u8 selector`（`+12`）和 `u16 ordinal`（`+16`）查找，將**整張清單的零基索引**寫入 `+20`，找不到寫 `-1`。[`0x65D027 / 0x65D050`](../CA.exe.c#L537692) 比對前會把每筆儲存的 selector `18` 視為 `10`，但不轉換查詢鍵；ordinal 是符合該 selector 的第幾筆（從 `0` 起），不是 wire 上的頻道 ID。例如清單儲存 `[18, 10, 11]` 時，`(10,0)→0`、`(10,1)→1`，`(18,0)` 則找不到。
3. **獨立欄位更新（`CStage`）。** S→C `12` 在 `CStage` 由 PE `0x4E1407` 呼叫 [`0x65D0EF`](../CA.exe.c#L537758)：讀 `u16 count`，**等於現有清單長度**才按原索引讀 `count × i16`；每值以 `movsx` 擴成 32-bit 寫入上述欄位。count 不相符只消費 count，不讀尾表；`0==0` 也不讀任何 entry。這條路徑不改 count、不重算選中索引；[SelectServer 的 `12` 覆寫了此規則](#select-server-exchange)。靜態可見 [`0x4C1213`](../CA.exe.c#L172225) 讀這欄，[選頻道檢查](../CA.exe.c#L173045) 將 `-1` 視為不可選；另有 [UI 比較路徑](../CA.exe.c#L417312)，但不能據此主張 Server 給值的單位或算法。

**原生重播：**另外 6 次透過 `CStage` 跑到套用及重算索引，覆蓋 `10`／`79`、缺檔保留、讀到替換清單、空清單；另 3 組 `12` 覆蓋 count 不符、符合及空表。`12` 的 `0x012C / 0x8001 / 0xFFFF` 分別讀回 `300 / -32767 / -1`。`10/79` 的封包來源案例使用 degree 3 內層資料：更新 byte 後是受保護的 `u32` 長度與 block；block 還原後為 `18`（十六進位 magic）＋ `u32le` payload 長度＋ raw 模式 `00`＋清單。原生 reader、清單複製、欄位讀寫與查找都有執行；檔案 I/O、配置／釋放、固定亂數與 cache ASCII 名稱複製仍為測試替身。未執行整個 UI、真實磁碟寫入或網路，也未驗證 Server 的發送順序。

## 4. 選頻道及轉服

| 路徑 | 觀測到的格式／狀態遞移 |
|---|---|
| C→S `5` (`0x4C1124`) | `u8 channelSelector; u32 ordinal; [cfg(5): u16 extra]`；`65D027 / 65D0AB` 分別取[查找用 selector 與該 selector 內的零基序號](#channel-cache-application)，序號從 `u16` 零擴成 `u32`（builder 靜態確認）；extra 是條件下的 `663157` 或 0。 |
| SelectServer S→C `7` (`0x5D7652`) | 僅 `stage+21004 == 1` 讀 `u8 result`。`14` 另讀字串查詢訊息；前往新端點的分支讀 `u8 selector; u32 ordinalRaw; u32 ipv4; u16 port`，**只用 `ordinalRaw` 低 16 位**。見[下方原生覆核](#select-server-exchange)。 |
| Lobby S→C `7` (`0x4E75E8`) | `u8 rejectedOrAccepted`，0 提示 `CantConnectChannel`；非 0 讀 `u8 routeType; u32 endpointId; u32 ipv4; u16 port`，IP 或 port 0 都失敗。舊連線關閉、新連線 handshake 後 C→S `6`。 |
| Lobby S→C `373` (`0x4E789C`) | `u8 result`，`1` 才讀同一組 endpoint。**只在 IP、port 同時為零時先行拒絕**，與 Lobby `7` 的任一零即拒不同；進入 Square 副連線流程，用事件訊息 `0x402` 與 `0x66189D` 的 C→S `6`。 |
| 其他 redirect/回場 | `CSessionStage` S→C `7 → 0x4D9281` 同樣讀非零 result、endpoint、連線建立後送 `0x6619F7` 變體。上下文不同，不能以 opcode 7 單獨選 schema。 |

<a id="redirect-tx6-builders"></a>

#### C→S `6`：三種內層格式，不是同一個封包加固定尾碼

共同開頭是 `u8 playerCount`，每筆從本機玩家表取得 `str userId; u32 accountValueA`。`str` 是 `u16` 長度＋原始字串 bytes，外層欄位遮蔽仍按 degree；不是以 NUL 結尾的 wire 字串。原生驗證全部使用 **degree 2** 內層建包。

| 變體 | 差異及已核對的呼叫路徑 |
|---|---|
| 基本 | [`0x6617D9`](../CA.exe.c#L541571) 不加尾欄。Lobby [`0x4E75E8`](../CA.exe.c#L205559) **不是呼叫 `0x6617D9`**，而是內嵌同格式 builder，從一般 Game send helper `0x5FDCA3` 交出。 |
| 路由 | [`0x6619F7`](../CA.exe.c#L541678) 在玩家表後加 `u8 routeContext`。`CSessionStage` 的 [`0x4D9281`](../CA.exe.c#L192552) 取 `session+568`，只送低 byte（測例 `0x1234→0x34`）；[另一呼叫端](../CA.exe.c#L189006) 改用 `0x62F67C(app)`（靜態）。 |
| 擴充 | [`0x66189D`](../CA.exe.c#L541607) 在**每筆**的 A 後馬上寫 `u32 accountValueB`，B 為零也寫。玩家表後加 `u8 connectionState; u32 contextA; u32 contextB`。state 取 `facade+8` 的低 byte；SelectServer `7`／Square `373` 從 `0x8D2A1C` 指向的物件取 `+888/+892` 與 `+896` 向量。 |

**只有擴充版的 `cfg(50)` 分支**追加 `u8 count; count×(str, u32)`：count 由 `(end-begin)/28` 得出；每槽起首是字串物件、`+24` 是 `u32`，沒有直接複製 28-byte 記憶體槽。`cfg(50)` 關閉時連 count 都不寫；開啟而向量為空則寫 `0`。隨附 TW 初始 `cfg(50)=0`；開啟案例是測試分支，不代表 TW 流量。

**本機狀態與送出邊界：**三個 facade builder 都先檢查 active slot（`facade+40`），為空就不建包，擴充版也不清 state。有 active slot 時，透過 `0x6612CC` 呼叫該 slot 的 `vtable+80`；擴充版在此呼叫返回後清的是 **整個 `facade+8` 的 `u32`**，不是只清送出的那個 byte。原生案例讓送出替身回 `0`，仍觀察到清零。Square 的測例另外區分：重連 helper 回非零可先設 `stage+0x7DF4=1`，但如果 active slot 仍空，擴充 builder 仍不建包；這是刻意隔離兩道 gate 的測例，不表示實機重連一定能回非零而未配置 slot。

**離線原生重播：**8 組 builder（含 3 組空 slot）和 6 組轉服交接，後者覆蓋 Lobby `7`、Session `7`、SelectServer `7`、Square `373`。核對原生玩家 ID 重建、A/B 讀值、字串與純量寫入、向量索引、分派後 state 與完整內層 bytes。重連、UI、下游查找及傳輸是替身，配置／釋放與亂數由測試提供；不代表發送完成、Server 接受或帳號欄位已確定是憑證。

S→C `7/373` 的 endpoint 四個值直接進 `0x6611CB`，`0x661453` 對 IPv4／port 用 `htonl/htons` 後交給 socket；這和本地 SSD 存網路位址原始 4 bytes 並非同一欄位編碼。此處可核對轉服是哪個 endpoint 及何時重連，但 Server 如何發行 session／token、容許哪個 route、如何驗證前服狀態，沒有 Server 或雙端記錄可確認。

<a id="select-server-exchange"></a>

### SelectServer 選頻道：`12`、C→S `5`、S→C `7`

**SelectServer 的 S→C `12` 不走通用 count gate。** [`0x5DAE29`](../CA.exe.c#L419246) 交 [`0x5D7499`](../CA.exe.c#L416513)，後者先看本機 `CChannelInfo` 長度：為零時只消費 opcode，不讀 body；非零時讀 `u16 count` **直接覆寫**長度，再逐筆以符號擴展寫入 `count × i16` 的欄位。不需與舊長度相等，也不呼叫清單重建或索引重算。原生驗證空表略過，以及有資料時從 `3→2→3` 並保留尾槽。這是普通有效資料的覆核，不是任意長度的安全保證。

**選擇與建包是兩層 gate。** [`0x5D6BFE`](../CA.exe.c#L416019) 僅在 `stage+21004=0` 時檢查選擇；通過 [`0x4C22B6`](../CA.exe.c#L173037) 後先寫 `1`，才呼叫 [`0x4C1124`](../CA.exe.c#L172171)。後者若 `session+620` 為零就直接返回，**此段不回滾等待狀態**。7 組原生案例涵蓋等待中、索引超界、欄位 `-1`、builder gate 與三種建包：degree 2 內層含 opcode 共 7 或 9 bytes；`cfg(5)` 關閉時不寫尾欄，開啟時依 `session+552` 非零與否寫 `settings+516` 的完整 `u16` 或 `0`。本機區域值與 mask `64` **無交集**時（TW `8` 如此），`0x655106(64)` 為真，建包後的送出 helper 返回時就寫 `session+1544=1`，即使替身回 `0` 也一樣。這不是送達證據。區域反向判斷是原生的；`cfg(5)` 的值由測試注入，隨附 TW 初始值為 `0`。

**接收 `7` 先驗本機狀態，再解析結果。** 18 組原生案例從 SelectServer dispatcher 進入 [`0x5D7652`](../CA.exe.c#L416605)：

| 條件 | 已核對的 Client 行為 |
|---|---|
| `stage+21004 != 1` | 不讀 `result`，顯示 `ErrDisconnect`，交 `0x5D6FA0`；其關閉／後續動作未重播。 |
| `result = 0, 2, 4, 5, 11, 12, 13, 15, 16, 17` | 只讀 result，選各自的訊息 key，等待欄歸 `0`。 |
| `result = 14` | 另外消費 `str`（`u16` 長度＋字串），把內容當**訊息查詢 key**，不是直接作為 UI 文案；等待欄歸 `0`。 |
| `default`，IP 或 port 為 `0` | 讀完整端點後走 `ErrCannotConnect`，等待欄歸 `0`，未到關閉舊連線／重連入口。 |
| `default`，IP、port 皆非 `0` | 先呼叫關閉 helper，再由原生 `0x6611CB` 寫 facade 並查找選中索引；傳入的 `u32 ordinalRaw` 只取低 16 位。接著交重連入口 `0x631F28(app, 0)`。回 `0` 選 `ErrDisconnectByServer` 並進失敗尾段；回非零先進 `0x66189D`（C→S `6` 的入口），再把等待欄設 `2`，進等待對話框。對話框回 `2` 亦進失敗尾段，其他測試回值直接返回。 |

選擇測試只涵蓋切往不同頻道，本機管理器與玩家資料檢查的下游 helper 有替身；回覆測試核對的是訊息 key、原生解析、facade 欄位及交接順序。字典、對話框、失敗尾段、連線和 `6` 的送出入口均以替身攔截。`default` 是 Client 的解析路由，**不是已證實的 Server 成功碼集合**。

<a id="select-server-wait"></a>

### SelectServer 送出 `6` 後：S→C `13`、等待上限與失敗清理

**S→C `13` 不是 S→C `7` 的第二個 result。** [`SelectServer dispatcher`](../CA.exe.c#L419246) 先讀 opcode，未命中自有分支時將游標歸零再交 `CStage`。後者的 `13` 呼叫 vtable `+192`；SelectServer 的 slot 指向 [`0x5D736B`](../CA.exe.c#L416441)，只在 `stage+21004 == 2` 才進 [`0x4DB6BE`](../CA.exe.c#L194938)。狀態 `0/1/3` 的重播只消費 opcode、未讀 body。狀態 `2` 時讀：

```text
[cfg(17): u8 packed]; [cfg(23): u8 option]; u8 a; u8 b
```

- `packed` 進 [`0x62A4CF`](../CA.exe.c#L490949)：十位以上是否非零寫到 `session+1408`；個位 `0/1/2/3` 對 `+1400/+1404` 寫 `(0,0)/(1,1)/(0,1)/(1,0)`，其餘個位保留這兩欄。`option` 經 `0x62A62D` 零擴寫入 `session+1412`。這些是原生存值規則，並非欄位業務名稱。隨附 TW 初始 `cfg(17)=1, cfg(23)=1, cfg(52)=1`，因此這個 profile 讀 **4 個 payload bytes（連 opcode 共 6 bytes）**。先前寫成 `cfg(23)=0`／3 bytes 是把替身配置誤當成 TW 預設，已更正。
- `a,b` **固定讀取**，但只有 `cfg(52)` 開且本機選中頻道的分類值為 `80` 時才寫 `session+1516`：`a==0` 寫 `0`；否則 `b==0` 寫 `2`，非零寫 `3`。分類查詢 [`0x62132B`](../CA.exe.c#L483036) 走已重算的選中索引，**不是**拿 `a/b` 或 C→S `5` 的 selector 當分類。進入此 handler 會寫 `[*0x8D189C]+188 = 21`，分類 `120/121` 排 stage `20`，其餘排 `11`。10 組 RX 案例核對游標、狀態、欄位與原生 stage setter；`13` 本身沒有寫等待對話框的 return slot；後續交接由[另一組重播](#select-server-stage-handoff)核對。

**等待上限是登入資料，不是 Connect 的固定輪詢預算。** [`0x5DB062`](../CA.exe.c#L419410) 靜態確認將 `timeGetTime()` 存到對話框 `+988`，把登入共通 `settings+512` 的 `u16` 複製到 `+984`（PE `0x5DB247–0x5DB265`）。[`0x5DAFAA`](../CA.exe.c#L419361) 用無號 32-bit tick 差，嚴格 **`elapsed > threshold`** 才經原生 dialog setter 設結果 `2`；相等不觸發。tick 回繞、threshold `0`／`0x8000` 均有案例。另 [`0x5DAF95`](../CA.exe.c#L419349) 的命令 `2` 也設結果 `2`，不需等超時。這 13 組以固定 tick 替代時鐘，驗 callback，不是實測等待時長，也不能將結果 `2` 當成 Server 拒絕碼。

**失敗尾段與保留主連線是兩回事。** [`0x5D709C`](../CA.exe.c#L416283) 是 `7` 的重連 helper 回 `0` 或等待對話框回 `2` 時的尾段。它先把等待框 return slot 設成 `1`，再跑 `0x62F929 → 0x6613C0`，顯示失敗對話框後排 stage `1`，不在這段把 `stage+21004` 改回 `0`。2 組原生記憶體案例確認：active 非空時按 **主→副**順序清除兩個 slot；active 空時不動已存 slot，尾段仍排 stage `1`。析構、失敗對話框與時鐘是替身；這兩組未執行實際 socket 關閉、完整失敗 modal loop 或重登。成功路徑另見下節。

<a id="select-server-stage-handoff"></a>

### S→C `13` 如何退出等待並切換 Stage

**`21` 是這一刻寫入的 stage ID，不是新建出的 stage。** [`0x4DB6BE`](../CA.exe.c#L194938) 寫 `CMainWnd+188=21`，同時經 setter 排上 `CMainSystem+16=11/20`；此時 `CMainWnd+180` 仍指向原 `CSelectServerStage`。[`0x62F371`](../CA.exe.c#L495864) 只比較 `+188` 與 `+16` 是否相等，不比較指標，也不要求特定的舊 ID。

| 位置 | 不相等時的行為 |
|---|---|
| TCP drain [`0x630C3B`](../CA.exe.c#L497166) | 在下一次 `GetPacket` 前停住，已收到但未取出的 frame 留在該 socket FIFO。`0x630E7D` 仍按主 slot `+52`、副 slot `+56` 呼叫 drain，之後另有排隊工作迴圈；**不是**全域停掉 packet dispatch。 |
| 等待框 [`0x732B0A`](../CA.exe.c#L724989) | 迴圈開頭及各 pump callback 後檢查 stage。drain 觸發不相等後會回到迴圈檢查，將 `dialog+176` 經 vtable `+152` 寫入 `dialog+136`，執行關閉 callback、還原視窗管理器的 `+68`，回傳 `+136`。 |
| 外層迴圈 `0x62F387` → [`0x63394B`](../CA.exe.c#L499700) | PE 中 `0x627214` 尾跳到 `0x62F387`。外層 loop 見不相等，才以要求的 ID 呼叫 factory；factory 呼叫舊 stage `+164`、清理、析構，清空 `+180` 並寫入新 ID，接著建物件並呼叫其 `+160`。 |

對新建的 SelectServer 等待框，預設結果 **`1`** 來自 [`CDialogWnd` 建構式](../CA.exe.c#L724783)。靜態核對 [`CWaitForConnSvrDlg` 建構式](../CA.exe.c#L419300)、[`0x5DAFF6`／`0x5DB062` 初始化](../CA.exe.c#L419389) 與 `0x732A04`：這條等待路徑的初始化不覆寫 `+176`。因此若 `13` 先造成 stage 不相等，且未先被其他事件結束，框回 `1`；[`7` 的呼叫端](../CA.exe.c#L417082) 只在回 `2` 時走失敗清理。這是**本機 modal 結果**，不是 Server result，也不代表 `13` 直接寫入該值。

| 分類 | 要求 | Factory 分支 |
|---|---:|---|
| 非 `120/121`（例如 `80`） | `11` | `0x7DF8` bytes → [`0x4EE46B` / `CLobbyStage`](../CA.exe.c#L211026) |
| `120/121`，`cfg(36)=1` | `20` | `0x48B0` bytes → [`0x5F0EBB` / `CSquareStage`](../CA.exe.c#L437145)；隨附 TW 預設開啟 |
| `120/121`，`cfg(36)=0` | `20` | **不回退到 Lobby**。舊 stage 已卸除，`+180` 為空；顯示 `Close Program` / `ERROR`，設 quit flag。靜態可見配置開啟但分配失敗也到同一錯誤尾段。 |

**原生離線重播（3 組）：** 以 `80`／主 slot、`120`／副 slot（皆用相關 TW 預設）及 `121`／副 slot（人為關閉 `cfg(36)`）各預載 `13` 與後續一個測試 frame。執行原生 socket decoder、drain、視窗分派的 fallback、SelectServer `13`、modal loop、外層 loop 及 factory。三組皆在換 stage 前回 `1`、還原 `+68`，且完整保留第二個 frame；再跑一次 drain 也不消費它。兩個成功分支核對舊物件退出／析構、分配大小、建構入口與新物件進入順序，接著另跑一次 drain，第二個 frame 才進新 stage 的替身 callback。關閉 `cfg(36)` 的分支沒有建構或進入 callback，且第二個 frame 仍留在 FIFO。視窗／registry、時鐘、配置查詢、記憶體配置及 stage 生命週期 callback 均有替身；不執行真實 UI、Lobby／Square 內容、排隊工作的副作用或網路收送。後續 frame 只用來觀察跨 stage 邊界，不主張 Server 會送這個順序。

<a id="redirect-facade-state"></a>

### Lobby `7` 和 Square `373` 不共用關閉策略

- **Lobby `7`：替換原連線。** [`0x4E75E8`](../CA.exe.c#L205559) 在端點通過本機檢查後，依序呼叫 `0x661308` 保存原 route／ID／索引、`0x6613C0` 關閉、`0x6611CB` 寫新 metadata、`0x631F28(1)` 建立連線並握手。helper 非零才建該路徑的 `6`；失敗設退出旗標並呼叫 `PostQuitMessage`。PE `0x4E7740` 呼叫的 [`0x62A69B`](../CA.exe.c#L491155) **只是 getter**，不能當成房間狀態重置的證據。
- **Square `373`：切換至另一個 socket slot。** [`0x4E789C`](../CA.exe.c#L205698) 先清 `stage+0x7DF4`；通過端點檢查才呼叫 [`0x66132A`](../CA.exe.c#L541324) 切換 active slot、備份原 endpoint，再寫新 endpoint。當副 slot 尚空，`0x661453` 看到的是新 active slot 為空，不先關主 slot；它另建 socket、重設新 socket 的 counter。`0x661E9D` 回非零才設 `stage+0x7DF4=1`、呼叫 `0x66189D`；這是 **Client helper 的返回條件**，不是 Server 已接受轉服的證據。
- **返回：** [`0x630792`](../CA.exe.c#L496897) 以同一 helper 還原主 slot／endpoint，再由 [`0x66121D`](../CA.exe.c#L541237) 清副 slot，排 stage `11`。原生記憶體 fixture 已核對備份、替換、還原，以及只清副 slot；另確認全關 `0x6613C0` 在 active 非空時清兩 slot，active 空則不動。這裡只測 helper，使用替身析構及 channel lookup。初次切至副 slot 不關主線，不代表後續失敗一定保住主線。這不涵蓋 Winsock 或失敗後的完整恢復流程；另見[建包交接](#redirect-tx6-builders)與 [SelectServer 等待失敗尾段](#select-server-wait)的局部重播。見[失敗與清理邊界](packet-audit.md#startup-and-redirect-audit)。
