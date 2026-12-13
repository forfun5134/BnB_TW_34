# 全域盤點：未知、疑慮、硬編碼、缺失（總表）

本表把**全專案**（不限 UDP）仍然未知、有疑慮、硬編碼與缺失／未實作的項目一次盤點成可稽核清冊，與 [審核總表](packet-review-register.md)（L／E／N／C 各表）、[UDP 專項覆核](packet-udp-review.md)（U／H／M／F 各表）互相對齊，並由 `tools/audit_packet_inventory.py` 做三方一致性檢查（本表所列 ID 集合必須與兩份來源完全相等）。

計數規則：

- 數的是**不重複的審核 ID**，不是「所有未知欄位」的總數；一條可涵蓋多個 handler。未定位的路徑沒有可靠分母，**不換算完成率**。
- 主項用 [審核總表](packet-review-register.md) 的 L／E／N ID；UDP 專項的 U／H／M 是所屬主項的**明細**，各自獨立編號、**不重複計入主項數**。
- 五類判定沿用 [UDP 缺失表](packet-udp-review.md) 的先例：**本機效果**／**無匹配**／**已知 no-op**／**未知證據**／**未實作交付**。
- 已結案對照（不計入下列四類）：C01–C146（146 條比對與更正）、UDP F01–F24（24 條發現；F18 為誤讀更正，見 C27）。

**總數**：未知 14 主項（L）；疑慮 9 主項（E）＋12 條 UDP 明細（U01–U12）；硬編碼 7 交叉分類＋12 條 UDP 明細（H01–H12）＋實測計數；缺失／未實作 3 主項（N）＋6 條 UDP 明細（M01–M06）。

## 1. 未知——尚無結論、可離線再補（14 主項）

| ID | 主題 | 已定位（至 C34 為準） | 殘餘未知 | 五類歸屬 |
|---|---|---|---|---|
| L01 | virtual／typed／raw 分派全景 | 共用 raw 層（Prepare／Practice、Session、Chat、CStage、Game）與兩層 typed 接手已建矩陣（C20–C25）；UDP 面已逐項（C26–C27）；註冊器直接呼叫者全集＝18 點全圖（C45，三註冊器 `458C34`／`458F52`／`45D520`；幻影地址勘誤 C46）；typed 接手序定案（C68：General→Game→stage +184 必經順位）、登錄寫點全 asm 掃描＝Game 73／186 兩處直寫、無間接寫 | 各 stage 時序／可達性、其餘子類與 component callback 內部；typed 後續包與其餘 subtype 業務語意（113／118／56／226–234 已收 C69、全矩陣具名掃描 C70、值域映射 C71；L13／L09 其餘） | 未知證據 |
| L04 | Connect extension 與動態素材 | 分派入口 `0x665749` 已列 | 版本不合 `-1/-2` 外層路徑、非正常啟動資源覆蓋、實際素材消費 | 未知證據 |
| L05 | bootstrap 快取與影像 | 五個 consumer（C13/C14）；RX `1` 尾 byte＝寫 `CConfig +3348`（C32：singleton 身份、setter `6268B4`、直接讀者＝無）；過濾表第二字串＝write-only 無讀者（C40，無匹配） | `+3348` 間接讀者與業務名稱、影像解碼樣本、Windows 錯誤清理、上層例外／復原 | 未知證據 |
| L06 | Login `4` status `5` 成功尾段 | UI 路由已判 | 玩家模型、共通欄位、賽季合併、cache 副作用全出口 | 未知證據 |
| L07 | Quest `78` 與頻道檔案 | 名稱解析（C12）；離線案例串原生 handler（三組） | Quest 資源／腳本／UI 副作用、Windows 檔案生命週期與寫入失敗上層行為 | 未知證據 |
| L08 | 轉服整段 | 個別 opcode 已拆 | 登入→重連→`6`→`13`→stage 後置整段、主副線持有／還原、建立失敗 | 未知證據 |
| L09 | 建房／入房與 Lobby strategy | Prepare 房間資料（C19） | 成功／拒絕 schema、Session／Chat／CStage 下游更新、快照排列（次序由 E06 驗證） | 未知證據 |
| L10 | 開局 `115/368 → 137/369/171` | 個別 codec 已拆 | UI／資源與 stage 連續路徑、`156` 回房目標入口 | 未知證據 |
| L11 | Game 事件與重送消費 | `169` subtype `2` 兩尾欄＝glyph 顯示（C31，本機效果）；道具 `186/147`（C11）；`+14708/+14712` 時間欄閉環（C37）；`+10476` token 全圖（C38）；op1 tuple 跨表同步（C39）；UDP 分派 selector 全集（C41）；`+38` 旗下游（C42）；重送／去重分支全圖（C44） | 真實 component 其餘用途、op4 各物件 vtable+136 內部 schema、其他 Game TCP 事件、動畫與目標模型 | 未知證據 |
| L12 | 結算 `151` 輸出 | decoder→狀態→結果畫面部分分支 | 其餘輸出消費、特殊玩法、人類／AI 尾欄組合（計分規則＝E07） | 未知證據 |
| L13 | typed 後續包與低頻事件 | `73` decoder／入口（C10） | 頁面後續命令／欄位用途、道具／任務／聊天／廣場等索引候選 | 未知證據 |
| L14 | 讀者／無消費／no-op 分類 | 既有分類先例（C20–C23、`5DAF90`、`169` 非 0/1/2） | 其餘 handler 的逐項三分類 | 已知 no-op／無匹配／未知證據 逐項分列 |
| L15 | 靜態 scanner 手工 schema | scanner 可重跑、`--json` 定位清冊 | switch case 控制流圖、opcode immediate 映射未機產 | 未知證據 |
| L16 | 常數散落 | 四個 cfg／mask helper 差額（C24） | 未選 API、資料驅動查表、部署覆蓋（＝E03） | 未知證據 |

## 2. 疑慮——沒有獨立來源就不能宣稱完成（9 主項＋12 條 UDP 明細）

### 2.1 主項

| ID | 仍未知或具疑慮 | 最少需要的證據 | 歸類 |
|---|---|---|---|
| E01 | Connect 首包 selector 選擇、seed／版本提供者、線上 Base `+1` 值與回覆次序 | 授權脫敏的雙端正常與拒絕序列 | 外部 |
| E02 | 真實 TCP partial I/O、斷線／重連、入列送達、timeout；bootstrap／cache 伺服器更新規則 | 雙端合法錄製或對端原始實作 | 外部 |
| E03 | 這包區域 `8`／版本 `34`／35 個 defaults 與部署是否一致 | 來源可核的實際資源與覆蓋順序 | 外部 |
| E04 | Lobby／Square 轉接、驗證結果、主副線恢復，TX `6` 變體與 A/B 有效期 | 正常／拒絕雙向證據或對端規格 | 外部 |
| E05 | Login status `4` 兩個 word 單位／日期、賽季與欄位名稱、字集 | 對端規格或多份對照樣本 | 外部 |
| E06 | 房間快照／增量的 Server 承諾、房主權限與真正排序 | 正常／拒絕多 Client 對照 | 外部 |
| E07 | `clockArgument`、`value124`、結算／獎勵／道具規則、事件權威 | 有輸入輸出對照的遊戲紀錄或規格 | 外部 |
| E08 | UDP relay 封裝轉換、peer 探測應答、選路、重送／順序雙端行為 | 直連與 relay 分開的合法對照 | 外部 |
| E09 | 私有枚舉語意與未識別功能總數 | 對端／符號／版本文檔 | 外部 |

### 2.2 UDP 明細（掛 E07／E08／E04；不重複計數）

| ID | 明細 | 現況 | 歸類 |
|---|---|---|---|
| U01 | relay RX 8-byte envelope 由誰剝除、如何轉換 | 開放（F06 為本機事實） | 未知證據（對端） |
| U02 | `[00 00 idx]`／`[00 01 idx]` 正式名稱、對端應答與選路效果 | 開放 | 未知證據（對端） |
| U03 | probe 真實應答端、CheckUDP 成功判定與 UI 分支 | 開放（本機狀態機已原生核對） | 未知證據（對端） |
| U04 | Server 權威：序號／state 裁定、端到端去重、重送與排序 | 開放（本機規則已固定為事實） | 未知證據（對端） |
| U05 | opcode 2 signed state 業務語意 | 形狀與兩位置欄已歸 C33；high nibble＝RX 無消費者 | 外部（E07） |
| U06 | opcode 11 業務語意 | 「排序差異」為誤讀（C27，原生回環）；`+120/+132` 落位＝`438C73` 保護槽（C35）；跨表身分同一性已收斂（C39） | 外部（E07） |
| U07 | op1／op3 尾欄業務名稱 | 讀者已定位（C34）；是否 IEEE double 不由型別推定 | 外部（E07） |
| U08 | 狀態建包各欄正式定義與 Server 消費 | 寫入源與欄位來源圖已定（C29） | 外部（E04／E08） |
| U09 | TCP `322/326` 尾段之後：`363` 回包、`0x74C870` 元件下游（邊界契約已盤點 C43） | 殘餘＝元件本體與 Server 對照 | 外部 |
| U10 | `0x5FE581` HIWORD event ≠ socket event 語意 | 開放 | 外部（E08） |
| U11 | Login aux `2` 類的 UI／Server 語意 | 接續本體與 `00 05` 行為已解（C28） | 外部（UI） |
| U12 | `+144` override 的 per-class 語意 | 分支與置位已解（C30）；基底＝`_purecall` 純虛擬、NPC-family＝`553417`（C36）；`+38` 旗下游已收斂（C42） | 外部／未知證據 |

## 3. 硬編碼——交叉分類，不用猜測補常數（7 類＋12 條 UDP 明細＋實測計數）

### 3.1 七類處置（[審核總表](packet-review-register.md) 全文一致）

| 種類 | 處置 |
|---|---|
| 線上格式 | frame offset、罩碼、CRC 多項式＝這一 build 的 codec 證據；分層、以測試固定，不當認證。 |
| 磁碟格式 | SSD／SmartStream／資源索引／容器欄位各自命名；checksum 不代替 cache stamp。 |
| 區域／預設 | `cfg(id)`、`flag(mask)`、具名表分開；只對「隨附 TW」profile 判定。 |
| 本機政策 | stage／pending／modal、輪詢、節流、player／slot 上限按用途定義。 |
| 歷史端點與資源 | 內建候選、SSD、執行時指定、redirect 分來源；不改成現行端點、不發連線。 |
| 執行期值 | selector／seed／token／stamp／排序與遊戲計算由相應來源提供。 |
| 測試／定位 | SHA、VA、vtable、scratch、固定 RNG／tick、sentinel 只限本 PE fixture。 |

### 3.2 UDP 明細（[UDP 覆核 §4](packet-udp-review.md) 全文一致；分類欄對應 3.1）

| ID | 常數群 | 分類 |
|---|---|---|
| H01 | CRC8 poly `0x07`／seed 0；`[u8 L]` 外框；254／252／244 上限 | 線上格式 |
| H02 | peer 外框 `01`／control `00 00\|00 01`／`00 04`／aux `00 05`／server-status `u16be 1` | 線上格式 |
| H03 | 12＋1 peers、peer stride 140、actor stride 2528、slot≤12 | 本機布局（本機政策類） |
| H04 | `+10540/+10548/+10624` guard、抑制旗、manager／GameStage offsets | 本機布局（本機政策類） |
| H05 | 50ms poll、6000ms timeout、500ms 重送、10×speed 門檻 | 執行期值 |
| H06 | probe 1000／5000ms、3 發／3 回應、狀態週期 1000ms | 執行期值 |
| H07 | 序號規則、每第五筆 activity、初始化 255×8 | 執行期值 |
| H08 | `cfg(25)`／`cfg(56)` 閘；隨附 TW 皆 0 | 區域／預設 |
| H09 | port＋1 派生、TCP `363`、opcode 9 TX ID 126–249 | 線上格式 |
| H10 | Login 旗 `+0x196C/+0x1AC0`、接續 `+0x163C/+0x1790` | 本機政策 |
| H11 | opcode 2 nibble 打包、opcode 0/3 packed bits | 線上格式 |
| H12 | vtable VA、fixture 位址、sentinel key／tick | 測試／定位 |

### 3.3 實測計數（可稽核數字；不當總數分母）

- cfg／mask 四 API（`6550AD/655101/655057/655106`）：**1,112** 個 C literal＋**7** 個非 literal；PE **1,155** 個直接 call＋**1** 個 tail jump（C24）。
- 隨附 TW 組態：區域 `8`、版本 `34`、**35** 個整數預設＋**2** 個具名（couple／quest；E03 界線：不等於部署值）。
- bootstrap RX `1` 尾 byte：寫 `CConfig +3348`（C32）；業務名稱未定，不補造。
- `438C73`／`438F32`＝反篡改保護值（12-byte blob、checksum `0x9A65`、111 寫／55 讀重隨機、回呼 `dword_967B5C`）：op11 對位＝actor byte +120/+132、op1 比對欄＝元素 byte +120/132/144/156（C35）；同 offset 不同 host 不混用（`+144`：actor 直寫清零 vs 列元素保護槽）。
- vtable `+144` 實裝清冊（C36）：17 張 sync 表＝`_purecall`×3、`553417`×10、`5576DF`／`55D592`／`534A20`／`535485` 各一。
- 時間欄（C37）：`+14708/+14712` 寫＝`51DE10`（×1000）＋TCP `171` `5209CD`（raw）；讀＝`51A70F`（閘控 TX `126`）。
- 檢查 token（C38）：`CGameStage+10476` 寫＝`524F25`（ctor 0）／`51DE10`／`520917`；讀＝`51BDDD` op0–3 檢查 byte＋`5FC451`（op4）＋TX `511ED3/512114/5FB97B/5FC085`；getter `5101D7` 死代碼。
- 保護槽欄位約定（C35/C39）：actor root `+120`＝op11 槽欄＝op1 `state′`；列元素（`CGameStage+15528`，176-stride）與 Block 內嵌 tuple（+2056）同組值分佈。
- 分派面（C41）：`51BDDD` switch＝u16 opcode **0–4＋7–11**（5/6/默認 no-op）；case 4＝游標回捲＋opcode 重讀閘＋`u16be` key 物件派發（vtable+136）。
- 旗（C42）：CSyncGameObject `+38`（byte 152）＝「貼齊／追步」閘；getter `5FDF52`、setter `5FDF59`、清位 `5FDD6B`、步進 `5FDF82`（byte+136 active 閘）。
- 外部防護元件邊界（C43）：`LoadLibraryA`＋`74BE16(mod, 0xA)` 解析、init blob 9 槽（雙回呼 `74BE00/74BE0B`）、22 個 dispatch selector `{0,2,4–20,31,33,34}`、回傳碼 0/1/2/257/3、sel 18 錯報。
- 重送／去重（C44）：`CGameMsgCache` 200ms flush；TCP 重建 opcode **107/108/110/111/112**（56/60-byte 記錄布局）；op111 只送一次（`rec+20` 標記）；RX op0/3 十筆序窗＋每 5 筆 activity；TX seq＝`byte_9195D0++`。
- 註冊器直接呼叫者全集（C45）：三 tuple 註冊器 18 個直接 call site（`458C34`×4、`458F52`×2、`45D520`×12）；op1 長度 13 case 雙寫同 tuple（Block 表內嵌＋`52F253(stage+15528,slot)` 176-list）。勘誤（C46）：`45F112`／`50A4E2` 係 mid-instruction 幻影地址非函式入口，「純間接註冊器」主張撤銷；指令邊界×文件落點全量交叉僅此二假想。
- 全域地址引用交叉檢查（C47）：14 份文件 4,471 個 hex token 五方交叉（PE 段表＋指令邊界＋call/jmp 目標＋C `sub_` 名＋asm 運算元）；code 4,129／data 179 全數解析、22 個明載非 VA 約定、7 個 C46 已記錄幻影、134 個映像外常數，**未解釋＝0、無新幻影**；永久工具 `tools/audit_doc_addresses.py`。
- 全域偏移／常數引用交叉檢查（C48）：`+N` 偏移 774 個＋`0xNNNN` 常數 624 個雙源驗證（asm 運算元／C 字面，同時接受 byte 偏移與 dword-index 兩種記法）；1,398 項全數收斂、**未解釋＝0**；負對照（虛構值）確認鑑別力；永久工具 `tools/audit_doc_offsets.py`。
- 硬編碼 helper 普查複核（C49）：四 helper 的 C literal／非 literal／不重複 literal／PE call（`537/5/54/541` 等，合計 1,112／7／1,155）、mask 三入口合併 28 種（naive 45）、尾跳 1 條、差額恆等式 1,119＋39−3＝1,155 全部重算相符；永久工具 `tools/audit_config_helpers.py`。
- C 行號連結稽核（C50）：1,543 條 `CA.exe.c#L` 連結逐一驗證（label 位址宿主函式＝目標行宿主函式），修正 7 條缺陷（3 條指向錯誤函式、4 條指向空白行）；跨文件過時計數掃描 0 殘留；永久工具 `tools/audit_c_links.py`。
- 文件結構與引用完整性稽核（C51）：ID 引用全宇宙／全部引用全數解析（數字見工具輸出）；F 表組成過時宣稱改正（實況 F01–F24 共 24 項＝20 純原生／3 混合／1 純靜態）；表格缺欄 1 處、分隔列多欄 1 處、code span 未轉義 `\|` 10 處全數修正；永久工具 `tools/audit_doc_structure.py`。
- 類別算術與五類詞彙稽核（C52）：三處總計宣稱（摘要分項、標題、盤點主項總數）與實際列數機器比對；盤點 L/E/N/U/M 判定欄五類標記全數通過；同工具擴充。
- 完成度 lint（C53）：佔位符 0 殘留、列 ID 無重複、各類連續（缺號僅記錄合併之原 L02／原 L03）、五類宣告 16 處詞彙全數合法、表格空格 0；同工具第 6–9 項檢查。
- 驗證組一鍵化與版本固定（C54）：`tools/run_all_audits.py` 收斂六稽核＋行為驗證＋輸入釘選（每項 ×2 逐 byte）；語料納入 git 追蹤，每輪結案後推送。
- 連結目標完整性與宣稱一致性（C55）：170 條 fragment 連結（不含行號連結）全數命中顯式 `<a id>` 錨點，8 個標題補錨點；連結計數宣稱改為即時比對，C50 兩處陳舊數字更正為實測值。
- 量化宣稱即時比對（C56）：29 條規則註冊比對全部工具可重推的量化宣稱；抓出 6 個陳舊數字（token 總數／code 範圍數／非 VA 約定數／偏移數／常數數／掃描總數）修正；行為驗證組數在電池內對 verify 輸出比對。
- 連結語法與錨點健全性＋跨工具一致性（C57）：五類語法缺陷與工作樹衛生全掃零殘留並入永久稽核；inventory／structure 跨工具算術閉合；`--json` 能力聲明逐處驗證；註冊表大小自參防漂。
- 整編一致性與鏡像／排序稽核（C58）：盤點鏡像節與 UDP 覆核源節逐 ID 相等、清冊列序升冪入永久稽核；TX／RX／PE edge／相對連結計數納入註冊比對（抓出相對連結數漂移並修正，註冊表擴至 26 條）；重跑入口以一鍵電池為主。
- ★ 斷言證據釘定＋建包目標普查（C59）：附錄 ★ 九址全數釘定於 verifier（4 條槽值斷言補強）；TX 建包九目標逐值與 inventory 相符、總和閉合；兩式建包計數宣稱補入註冊（28 條）。
- 抽樣重推與語意勘誤（C60）：註冊器 18 呼叫點、組態 35 整數預設重推全中；「35 個具名 defaults」語意勘誤為 35 整數預設＋2 具名；SHA-256 引用與電池工具覆蓋入稽核。
- UDP 終盤與歸屬綁定（C61）：§1 fixture 計數與驗證組輸出逐字相符；「未知」語 12 處全綁 U／M／E；U 歸屬與 M 判定類轉為機器檢查（claims）。
- 附錄清冊機器化（C62）：附錄 A 兩表 68 槽值全數對 CA.exe 位元組重推相符（新增 manifest 稽核）；H 分類綁定＋H03 抽樣重推。
- §1 覆蓋綁定＋U 閉合紀律（C63）：verify_udp 三組列 5 址全被對應原始碼引用（機器檢查）；U 閉合欄必含外部證據類詞；U12 閉合欄補證據要求。
- F 表證據綁定＋H05 逐值重推（C64）：【原生】F 列 VA 必被 verifier 引用（21/23 綁定、2 零址註記）；50ms/500ms 比對式坐實、6000ms 參數化機制追平、數值維持未知。
- 6000ms 坐實與時序閘釘定（C65）：H05 6000ms＝peer tick state-2 分支 `≤0x1770` 比對式雙源坐實（修正前輪截斷誤判）；三時序閘位元組入 manifest 釘定 3/3。
- Server 備料與 L01 矩陣骨架（C67）：server-packet-spec（行為面六層＋設計決定清單）＋packet-dispatch-ledger（機器生成矩陣 193/249/516 格）；門檻分母已立、typed 接手序與 subtype 語意未結前不開工。

## 4. 缺失／未實作——不在交付或未做到（3 主項＋6 條 UDP 明細）

### 4.1 主項（[審核總表](packet-review-register.md) 全文一致）

| ID | 沒有做到什麼 | 判定 |
|---|---|---|
| N01 | 沒有相容 Server、relay 服務或遊戲規則引擎 | 部分已實作（C119、C123–C146：`server/` 已達 codec＋雙向 Connect＋SQLite＋房間／Prepare／開局／結算回程／清單家族＋房名94／聊天97+20＋頁索引64/79、道具99、exchange100/101、對話框103/104/105＋聊天變體16/47/20、註冊族4/34/35/36/45/39、低頻12/13/22/68/71/74＋崩潰7/8/11、profile29/37/43/44/65/292/293/295/296/320/321、大廳67/81/264/306、重建108/135、頁面325/364 wire 面）；relay 與遊戲規則引擎仍缺＝E01–E09 外部 |
| N02 | 沒有獨立 Client／protocol library；沒有真實 Windows 網路、UI／圖形、登錄檔、patching 端到端 | 未實作交付（fixture 替身不是部署功能） |
| N03 | 隨附根目錄沒有獨立 `init.xml`、`channel2_*.ssd`、`multisvrn.ssd`、`csysqstr.ssd` 或解封 `Fx.idd`；其他 EXE／DLL 未做功能覆蓋稽核 | 未知證據／範圍外（不推論永不產生、不補造資源） |

### 4.2 UDP 明細（[UDP 覆核 §5](packet-udp-review.md) 全文一致）

| ID | 缺什麼 | 五類判定 |
|---|---|---|
| M01 | 入站 parser 沒有 relay 8-byte 剝除／轉換 | 無匹配（本層）＋未知證據（對端） |
| M02 | UDP 層沒有 gameplay 重送／重排／端到端去重 | 未實作交付 |
| M03 | opcode 5／6 no-op（`0x51C2D8`）；>11 預設收尾（`51BDDD` switch 枚舉＝0–4＋7–11，C41）；未知 peer control 首 byte 丟棄 | 已知 no-op／無匹配 |
| M04 | 隨附 TW `cfg25=0`、`cfg56=0`：probe 與 opcode 7–11 此 profile 關閉 | 已知 no-op（閘） |
| M05 | Login 覆寫忽略 aux `00 05`；共用 stage 才消費 probe 回應；Game 當 opcode 5 | 本機效果 |
| M06 | 無 Server／relay／雙 Client／真實 socket／UI 端到端 | 未實作交付 |

## 5. 五類判定 ↔ 清冊對照

| 五類判定 | 出現在 | 含義 |
|---|---|---|
| 本機效果 | M05；C31 glyph、C33 位置欄等已結案項 | 有可重播的本機行為證據；不代表對端或 Server 規則。 |
| 無匹配 | M01（本層）、M03、C33 high nibble、L14 部分 | 本層路徑找不到消費者；不等於「功能不存在」。 |
| 已知 no-op | M03、M04、L14 部分 | 讀到 function body／閘條件的明確不做；不列「未知 opcode 總數」。 |
| 未知證據 | 全部 L 主項、U01–U04／U10／U12、N03 | 證據門檻未達；保留未知，不以合成 fixture 冒充。 |
| 未實作交付 | N02、M02、M06（N01 已部分實作→C119） | 本專案交付範圍外或未做；Server 骨架已建、遊戲規則留 E 表。 |

## 6. 完整性判定

1. **三方一致性**：本表所列 L／E／N／U／H／M ID 集合與 [審核總表](packet-review-register.md)、[UDP 專項覆核](packet-udp-review.md) 完全相等，由 `tools/audit_packet_inventory.py` 的 census 檢查強制；主項總數 **172**（C=146、L=14、E=9、N=3）。
2. **可做的都做完**：離線可補的收斂（C27–C121：op11 回環、U11 對話框、U08 抑制旗、U12 方向分支、RX `169` glyph、CConfig `+3348`、op2 位置欄、op1/op3 讀者、op11 保護槽與 TCP 差序、`_purecall` 更正、時間欄閉環、`+10476` token 全圖、op1 tuple 跨表同步、過濾表第二字串無讀者、UDP 分派 selector 全集、`+38` 旗下游、外部元件邊界契約、重送／去重分支、註冊器直接呼叫者全集、幻影註冊器地址勘誤、全域地址引用交叉檢查、全域偏移／常數引用交叉檢查、硬編碼 helper 普查複核、C 行號連結稽核與過時計數掃描、文件結構與引用完整性稽核、類別算術與五類詞彙稽核、完成度 lint、驗證組一鍵化與版本固定、跨文件連結目標完整性與連結計數宣稱一致性、量化宣稱即時比對、連結語法與錨點健全性與跨工具一致性、鏡像／排序稽核與整理、★ 斷言證據釘定與建包目標普查、抽樣重推與語意勘誤、UDP 終盤與歸屬綁定、附錄清冊機器化、§1 覆蓋綁定與 U 閉合紀律、F 表證據綁定與 H05 逐值重推、6000ms 坐實與時序閘釘定、Server 備料與 L01 矩陣骨架、typed 接手序與登錄寫點定案、開局鏈 137／126 Server 實作）皆以原生 fixture 或 PE 全文掃描固定，兩次全量輸出逐 byte 相同。
3. **不溢出的界線**：未知／疑慮項不以合成 fixture「測過就算」；五類分開不互套；本表**不是**完成率證明；[Server 開工門檻](packet-review-register.md#server-implementation-gate) 已由需求方裁定通過，但驗收第三關（獨立雙端證據）仍未過。
