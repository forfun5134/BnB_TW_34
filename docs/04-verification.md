# 用實機客戶端驗證

> 目標：把「已由反編譯推導」變成「已由真實封包證實」。
> 這份文件說明如何抓包、如何解讀，以及每一步應該看到什麼。

---

## 1. 為什麼需要這一歩

目前所有結論都來自：

* `CA.exe.c` 的反編譯逐行閱讀
* `ref/protocol.py` 與 `server/src/protocol/` 的互相對照（200 組隨機向量）
* 模擬客戶端的端對端測試（`server/test/e2e.test.ts`）

**還沒有的**：真正的 `CA.exe` 連上我們的伺服器所產生的封包。
下面三件事只有實機才能定案：

| 問題 | 為什麼靜態分析不夠 |
|---|---|
| 伺服器第一包的 header byte 是否被接受 | `sub_724F30` 的第一包分支無條件回傳 true，但 `keyIdx` 落在哪一列只有實機能看 |
| id 73 `PUserInfoResult` 的版本閘門 | `sub_6550AD(n)` 讀 `init.xml`／伺服器下發的版本表，靜態看不出實際數值 |
| 各 stage 的 id 鏈是否與實際安裝版本一致 | 舊版客戶端可能少幾條分支 |

---

## 2. 抓包

```bash
# Linux（伺服器端）
sudo tcpdump -i any -s 0 -w bnb.pcap 'tcp port 7000'

# 或在 Windows 上讓客戶端連到本機
#   init.xml 內的伺服器位址改成 127.0.0.1、port 改成 7000
#   用 Wireshark 抓 loopback（需要 Npcap loopback adapter）
```

注意：

* **體積**：`-s 0` 很重要，截斷的封包會讓長度欄位對不上。
* **pcapng 不支援**：請存成 classic pcap（tcpdump 預設就是）。
* 只抓遊戲埠，不要抓整台機器。

---

## 3. 解讀

```bash
cd server
bun run tools/decode-pcap.ts ../bnb.pcap --port 7000
```

輸出範例（用合成 pcap 驗證過，`test/pcap.test.ts` 會重跑這個情境）：

```
=== connection 10.0.0.5:40000 ===
  client -> server  id=4 len=10 [0x4b1cae ran-out] u8=0 str16="zoe" str16="pw"
  server -> client  id=4 len=1 [CLoginStageChina sub_5CFA34] [partial] u8=0 raw=5a
  server -> client  id=237 len=26 [CStage sub_4DC567] [exact] u16=3 u16=0 ... raw=...
  server -> client  id=45 len=1 [CLoginStageChina sub_5CEC84] [partial] u8=0 raw=5a

4 packets decoded from 4 frames

--- work plan ---
  client id whose schema is ran-out: 4
```

* 兩個方向都會**解欄位**：`client -> server` 用 `OUTGOING`（寫入順序），
  `server -> client` 用 `INCOMING`（客戶端 handler 的讀取順序），
  並且都會印出 stage / handler 名稱。
* `server -> client` 的 `<handler>` 後面若有 `✱`，代表那個 id 的讀取序列是
  由條件域推定的，不是精確命中；對不上時先懷疑這裡。
* **`[quality]` 標籤**（兩邊都有）：

  | 標籤 | 意思 |
  |---|---|
  | `exact` | 欄位序列完全重現 payload，這個 id 可以信任 |
  | `trailing +NB` | 欄位都讀完了但**還剩 N bytes** → schema 少欄位 |
  | `ran-out` | payload 用完但欄位還沒讀完 → schema 多欄位或長度錯 |
  | `partial` | 只讀到「無條件前綴」（`require`），對這個 status 是**合法**的 |
  | `no-schema` | 兩張表都沒有這個 id |

  注意 `partial` 是成功不是失敗：id 45 的 status 0 本來就只有一個 `u8`，
  id 4 的 status 0 只有一個位元組。**把 `partial` 當錯誤修，會把對的東西改壞。**
* `server -> client` 會套用 `lists`（計數驅動的重複）與 `require`（條件尾巴）。
  少了 `lists` 的支援，任何多筆清單都會在第二筆之後顯示 `ran-out`——這是
  這個工具自己的 bug，已修並有測試。
* 兩個方向都會附 `raw=`（原始 hex），方便手工比對。

### 3.1 尾端的 work plan

工具最後會把「需要處理的 id」按原因列出來，這是抓完封包後真正要看的部分：

* `client id with no recovered sender` → `outgoing3.json` 缺這個 id
* `client id whose schema is trailing/ran-out` → 欄位序列要修
* `server id with no recovered reader` → `incoming2.json` 缺這個 id
* `server id whose reader is trailing/ran-out` → 客戶端讀取順序要修
* 全部 `exact` 時會印 `every packet matched its schema exactly`

`--dir in|out|both` 可以只看單一方向。

---

## 4. 判讀檢查表

| 現象 | 意義 | 下一步 |
|---|---|---|
| 完全沒有 `client -> server` | 客戶端沒連上（位址/埠/防火牆） | 先確認 TCP 有建立 |
| 第一包就 `[decode error] crc8 mismatch` | keyState 或遮罩順序錯 | 對照 `docs/01-wire-protocol.md` §5 |
| 第一包 OK、第二包 `header byte mismatch` | header byte 公式或 keyState 遞增錯 | 檢查 `192`/`102` 常數與 `+3` |
| 客戶端收到 id 4 後直接斷線 | 登入封包欄位長度不符 | 對照 §5 的角色清單欄位 |
| 客戶端停在讀取畫面 | 缺少後續 id（例如 73） | 看 trace 最後一包是哪個 id |

---

## 5. 目前的自動化覆蓋

| 測試 | 檔 | 數量 |
|---|---|---|
| 線路格式（含遮罩）對照 Python 參考實作 | `test/vectors.test.ts` | 200 組向量 |
| CRC / chain XOR / 代換表 / framing | `test/wire.test.ts` | 20+ |
| 滾動握手、分片、壞包 | `test/packetSocket.test.ts` | 6 |
| TCP 登入端對端 | `test/e2e.test.ts` | 3 |
| pcap 重組與解碼 | `test/pcap.test.ts` | 2 |

```bash
$ bun test
 49 pass
 0 fail
```

## 8. 覆蓋率的誠實計算（`tools/inventory.py`）

「我們還原了 307 個 id」這句話只有在**每一項都確實還原**時才有意義。這個腳本把每個
id 拆成四個彼此獨立的軸，並印出每個軸失敗的 id 清單：

| 軸 | 通過 | 說明 |
|---|---|---|
| schema | 307 / 307 | 已記錄 payload 形狀（至少一個方向） |
| site | 307 / 307 | 至少一個方向有具體函式或已記錄 dispatcher 路由；**不等於 307 個具體 handler** |
| direct_site | **294 / 307** | 至少一個方向位址解析為具體函式（含 jmp thunk） |
| purpose | **190 / 307** | 有字串／設定閘門／state／vtable slot 證據 |
| handled | 40 / 307 | 伺服器實際有處理（client→server） |

四項全過：**32 個**。這些數字由 `server/test/inventory.test.ts` 斷言，文件不會與程式碼分岔。

方向分布：雙向 107、只有 client→server 99、只有 server→client 132。

### 8.1 這份文件自己抓到的三個「假進步」

寫這支腳本的過程中，覆蓋率一度顯示 146 → 323 → 300 → **190**。每一次下降都是修掉
一個讓數字變好看的錯誤：

1. **`purpose.py` 的 `callees()` 從未被呼叫**。docstring 寫「會看直接呼叫的函式」，
   程式碼沒有。所以 192 個 id 的證據其實一直是空的。修好後（depth=2）跳到 323。
2. **323 是虛的**：淺層走訪把**序列化基礎設施**當成語意證據。`sub_720A40`（u8 寫入器）
   被 128 個 id 呼叫、`sub_7228C0`（u8 讀取器）被 129 個 id 呼叫——它們的「證據」對
   每個封包都成立，因此等於沒有證據。加入「被 >40 個函式呼叫就視為基礎設施」的過濾後
   降到 300。
3. **300 還是虛的**：`via` 表裡塞了 `sub_XXX: {}` 這種**空物件**，而「有沒有證據」的
   判斷只看 key 存不存在。修成「空物件不寫入」後才是 **190**。

> 教訓與 §7 一致，但方向更惡毒：前兩個錯誤是**讓分析師少看到東西**（會被發現），
> 第三個是**讓報表多看到東西**（不會被發現，而且看起來像成功）。

### 8.2 目前真正未知的部分

* **117 個 id 沒有任何語意證據**（清單見 `python3 tools/inventory.py` 輸出）。
* **103 個 id 客戶端會送、但伺服器端從未觀察到對應的 incoming id**。這不代表它們
  server→client 不存在——可能是只在特定流程觸發，也可能是被 stage vtable 攔掉。
  在確認前不應假設「client 只送不收回應」。
* **166 個 id 沒有處理器**（206 個 client→server 送出中）。

## 9. 分派表本身也需要交叉驗證（`tools/dispatch_audit.py`）

`incoming2.json` 不是「一次讀 C 的結果」，而是**多次執行的累積**：求解器跟不上的
id 會沿用上一次的舊值並標 `carried`。實測 **240 筆裡曾有 45 筆是 carried**，也就是
19% 的入向表其實是記憶體，不是二進位。

這輪寫了一支刻意笨的獨立解析器 `tools/dispatch_audit.py`，只做一件事：沿著
`vN = vM - k` 的算術鏈推出 id，再看那個分支呼叫誰。它不知道求解器的存在，所以兩者
一致才有意義。

### 9.1 結果

* 4 個主要分派器共推出 **39 個葉節點**，其中 **31 個可比較**，**31 個一致**。
* 剩下 8 個是 `vtbl+N` 或 `inline`，這支工具看不到，不列入比較（這是它的極限，
  不是「通過」）。

### 9.2 這支工具自己的六個 bug（都修了，記錄下來）

獨立驗證器的假陽性比被驗證對象的錯誤更危險——它會讓你把對的東西改掉。這輪它錯過
六次，每一次都是我先相信它、再去 read C 才發現：

| # | 症狀 | 真因 |
|---|---|---|
| 1 | 回報 50 個不一致 | 把別的 stage 的 id 拿來跟 `CStage` 基礎表比；應按 dispatcher 比 |
| 2 | 把 reader 當 handler | `sub_7228C0(a2)` 是讀 byte，不是處理器 |
| 3 | 把 `if (sub_438F32(...))` 的條件當 handler | 條件運算式不是語句 |
| 4 | 整段 `else` 的呼叫歸給 `then` | 沒做括號/縮排邊界 |
| 5 | `v4 = v9 - 1` 這種宣告行覆蓋了鏈值 | `int v4;` 是宣告不是賦值 |
| 6 | id 264/22 誤判 | 分支結尾的 `LABEL_nn` 是匯合點，不是該分支的處理器；`LOBYTE(v8)=f()` 的賦值是返回值重用 |

### 9.3 真正的發現（本輪修掉的表錯）

| id | 舊值 | 新值 | 依據 |
|---|---|---|---|
| 64 | `inline`, `[]` | `sub_4DB638`, `stream` | `v3 == 64` → `goto LABEL_35` → `sub_4DB638` → `sub_61D6AF` 解析 CISmartStream |
| 23 | (carried 舊值 `sub_4DD3B1`) → 一度誤記為 `sub_4C81EB` | `sub_4CFFF6`（`u8`，`u8 != 0` 才再讀 `str16`） | `v7 = v6 - 1` 在 `if (v6 == 0)` 的 `else` 裡，所以 `v7 == 0` 是 id 23；`sub_4C81EB` 是 `v6 == 2`（id 22）那一支，我把 label 的擁有者當成前一分支的處理器 |
| 24 | `sub_4DD3B1`（stage 錯） | `sub_4CB8F4`, `str16 u8` | `v9 = v8 - 1` 的 `v9 == 0` → `goto LABEL_106`；`LABEL_106` 屬於 `v9` 這一支，不是 id 23 |
| 25 | `sub_4DD3B1`（stage 錯） | `sub_4C819D`, `str16` | 同一個 `v9 == 1`，處理器讀一次 `sub_723680` |
| 353 | 缺 | `sub_596A60`, `u8 u32 u8`（`require: 1`） | `sub_59A573`：`v3-224-38-91`，`v10 == 0` |
| 356 | 缺 | `sub_596D8D`, `u8 u32 u8`（`require: 1`） | 同一個鏈，`v10 == 3` |
| 61 | 缺 | `sub_4DB638`, `stream` | 同一個 `LABEL_35`（`case '='`） |
| 260 | `inline`, `[]` | `vtbl+324`, `u8`（**exact**，非 per-stage） | `v20 = sub_7228C0(a2)` 由分派器自己讀，讀完才呼叫 `(*this+324)`；長度已知，只是被呼叫者按 stage 不同 |
| 263 | `inline`, `[]` | `sub_618615`, `u8 u32` | `sub_7228C0` + `sub_722990` 兩次讀取 |
| 362 | `inline`, `[]` | `sub_47B181`, `str16` | `sub_7236A0(a2, v61)` |

> 這裡我要記一筆自己的錯：**第一次修 64 時我寫 `[]`**，理由是「`sub_4DB638` 只有
> 一行、沒讀東西」。`tools/verify_schema.py` 立刻回報 `CALLEE-READS`——它看穿了
> 這個一行 wrapper。也就是說，**防呆機制抓到了我，而不是我抓到了它**。修好後
> `atlas_review.json` 裡留了完整理由。

### 9.4 `vtbl_dispatch.py` 的 `SLOT_IDS` 寫錯一個 id —— 而它不在 `regen.sh` 裡

`tools/vtbl_dispatch.py` 的 `SLOT_IDS` 一直是 `12: 192`。正確的是 **13**: 
`sub_4E1393` 算的是 `v6 = v3 - 9 - 1 - 2 = v3 - 12`，所以 `if (v6 == 1)` 是
`v3 == 13`；`v3 == 12` 落在 `else`，呼叫具名函式 `sub_65D0EF(dword_8D606C, a2)`
（伺服器清單增量）。這個錯誤一共傳播到三個地方：

| 位置 | 錯的樣子 |
|---|---|
| `tools/vtbl_dispatch.py` `SLOT_IDS` | `12: 192` |
| `docs/02` §2.2a slot 表與 stage 表 | id 12 → `+192`、`CLobbyStage::sub_4EBA5A` |
| `server/src/protocol/stages.ts` | `STAGE_DEPENDENT` 含 12、`13` 不在表上，註解寫「id 12 在 CLoginStageChina 是 sub_4DB6BE」 |

為什麼沒被發現：**`vtbl_dispatch.py` 從來不在 `regen.sh` 裡**，而它的輸出
（`vtbl_dispatch.json`）被 `stages.test.ts` 讀去斷言。測試讀的是「上次手動跑出來的
JSON」，所以測試一直是綠的——它驗證的是自己的輸入。這正是 `verify_schema.py` 當初
被拉進 `regen.sh` 的同一個教訓，只是換了一支腳本。

修法與防呆：

1. `SLOT_IDS` 改成 `13: 192`，並在註解裡寫出減法鏈（下次有人要改，得先反駁那條鏈）。
2. `vtbl_dispatch.py` 加進 `regen.sh`（放在 `stage_dispatch.py` 之後、`incoming2.py`
   之前，因為 `incoming2.py` 會讀它判斷 `vtbl+N`）。
3. `stages.test.ts` 改成 `needsStage(13) === true` **且** `needsStage(12) === false`——
   只有正向斷言的話，把錯誤的 id 加回集合也不會失敗。
4. docs/02 §2.2a 兩張表都改，並保留「原本寫 12 是錯的」的說明，因為這個錯誤在
   docs 裡看起來完全合理（`12` 與 `13` 的鏈只差一個 `-1`）。

> 教訓：**一個工具不在 `regen.sh` 裡，它的輸出就是手寫的。** 而手寫的 JSON 一旦被
> 測試當成輸入，測試就只是在確認「我上次存了什麼」。

### 9.5 三個「手動產生的 JSON 被測試當成事實」的地方

§9.4 的 `SLOT_IDS` 不是唯一一個。把 `server/test/*.ts` 讀的每一個 `tools/*.json`
拿去對 `regen.sh` 之後，又找到兩個：

| 檔案 | 誰讀它 | 錯在哪 |
|---|---|---|
| `tools/vtbl_dispatch.json` | `stages.test.ts` | §9.4：`+192` 記成 id 12 |
| `tools/schema_audit.json` | `schema_audit.test.ts` | 仍把 id **23/24/25** 掛在 `sub_4DD3B1`，並說它們受 config key 18 閘門影響；那三個 id 已經改成 `sub_4CFFF6` / `sub_4CB8F4` / `sub_4C819D`，**這三個函式裡一個 `sub_6550AD` 都沒有** |
| `tools/incoming2.json` | 多處 | id 4 的 override 被記成 `exact: true`，但它自己的理由說「只有 status byte 是無條件的」——`exact` 與 `require: 1` 是在講反話 |

第三個不是「過期」，是**自相矛盾**：一條 `exact: true` 的紀錄說「客戶端讀的正好是
這些」，而同一列的 `require: 1` 說「只有第一個欄位是無條件的」。ids 2/3/8 同一個
handler（`sub_65D0EF`）都是 `exact: false, require: 1`，只有 4 是 `exact: true`。
已改成 `false`。

修法一致：**這三個檔案都進 `regen.sh`，而且 `schema_audit.test.ts` 現在會自己
呼叫 `schema_audit.py --json`**，不再相信磁碟上的舊檔。測試若讀的是「上次有人手動
存的檔」，它驗證的是歷史，不是現在。

另外加了一條**跨檔案的新鮮度斷言**（`docs.test.ts`）：
`incoming2.json`、`outgoing3.json`、`opcodes.ts` 的 mtime 必須不早於
`overrides.json`。理由是這三個檔案是由**兩個步驟**產生的（`incoming2.py` 重寫表格、
`apply_overrides.py` 再把人工修正疊上去），中間任何一次「只跑了前一步」都會讓
override 靜默失效，而 `opcodes.ts` 卻仍帶著修正值——兩張表各說各話，正是
docs/04 §9 開頭那個問題的第三次出現。

### 9.6 入向表從 240 列降到 189 列：42 個 carried 列是錯的

`incoming2.json` 一直是「累積」的：求解器跟不上的 id 沿用上一次的列並標 `carried`。
§9 開頭說「240 筆裡有 45 筆是 carried」，這輪把那 42 個還掛著 `carried` 的 id
全部拿去對 `tools/incoming_stage.json`（所有分派器的葉節點）逐一核對，結果：

| id | 原本記的 handler | 真相 |
|---|---|---|
| 67 / 68 / 70 / 71 | `sub_4C50F2`, `u16,u8` | **不在 `0x4E1393`**。`v12 = v3-65-1`，`if (v12 == 3)` → `v3 == 69`。這四個是舊列，被 `69..69` 那個葉節點「借」了 handler |
| 195–211, 213, 215–220, 223, 225, 231, 232, 235, 236, 239–241, 246–248（35 個） | `sub_4C811E`, `str16,u32` | **全部不在 `0x4D27EA`**。該分派器只把 226–230、233、234 收進那條鏈；`sub_4C811E` 是 **234** |
| 110 | `sub_4D6180` | 不在 `0x4D846F`（葉節點是 7、105、107–109、111–113） |

**這些不是我推錯的新值，是從頭到尾沒被刪掉的舊值。** 兩個獨立證據：

1. `client → server` 表裡，**67/68/70/71 都有寫出**（`sub_720A40` 家族），也就是它們是
   **客戶端送出**的封包。客戶端送出的 id 不會同時是「客戶端收到並讀取」的 id——
   它們本來就不該在入向表裡。這比「分派器裡找不到」更硬。
2. `tools/protocol_atlas.py` 的 `audit()` 對 `handler` 會真的去看函式本體：
   `sub_4C811E` 讀 `str16,u32`，與那 35 列寫的 `['str16','u32']` 一致。**這正是
   為什麼這批錯值能活這麼久**：欄位本身是對的（它們抄自真正的 234），錯的只有
   「是哪個 id」。

修法：`overrides.json` 的 `_removed` 區塊現在有 52 個 id（含先前的 349），
`apply_overrides.py` 會把它們從表裡刪掉；並且 **`_removed` 優先於 override**
（上一版是先套 override、刪除只在第一次生效，所以重跑一次就會「復活」並讓
`--check` 永遠紅）。`incoming2.py` 的 carry-forward 也讀 `_removed`，否則下一次
提取會把同一批舊列再撿回來——**「刪掉一列」和「不要再生出它」是兩件事**。

> 教訓：`carried` 不是「待確認」，是「從沒確認」。一支會 carry 的求解器必須同時
> 提供**撤回**的機制，否則它的輸出只會單調變大；而表格單調變大正好會讓「覆蓋率」
> 看起來變好。這輪入向表從 240 降到 189，覆蓋率從 339 降到 292——**下降才是對的**。

### 9.7 我自己也誤刪了 15 個真實的葉節點

§9.6 的撤回是用「整段區間」寫的：`195..248` 除了 233/234 全部標成刪除。
下一次 `incoming2.py` 跑完，行數從 240 掉到 189——**掉太多了**。逐一對
`incoming_stage.json` 之後，發現有 15 個 id 是**真實的葉節點**，被我一起刪掉：

| id | 真正的處理函式 | 來源 |
|---|---|---|
| 200 | `sub_59998F` / `sub_642AAA` | 兩個分派器各有一個 range 200 |
| 202 | `sub_60F3F8` | CShopStageNew |
| 214 | `sub_58991E` | CShopStageNew |
| 221 / 222 | `sub_58D3EB` / `sub_58DBB5` | 拍賣相關 |
| 224 | `sub_598B49` | — |
| 226–230 | `sub_4C801D`, `sub_4C7909`, `sub_4C7A0A`, `sub_4C7BDC`, `sub_4C7DAE` | **CChatStage 那條 `v17..v21` 鏈的五個分支** |
| 238 | `sub_58599C` | CShopStageNew |
| 242 | `sub_49C1ED` | — |
| 244 / 245 | `sub_497DFC` / `sub_497E13` | — |

我犯的錯正好是 §9.6 在罵的那個錯的鏡像：**用「id 落在某個區間」代替「handler
是那個 id 的葉節點」**。上一版把 226–230 誤判成舊值，是因為我只看了
「CChatStage 的 `sub_4C811E` 鏈只收到 226–230」，卻沒注意那五個 id **各自有
自己的 handler**（`sub_4C801D` 等），`sub_4C811E` 只是 234。

修好之後加了一條不變量（`schema_audit.test.ts`）：

> **每一列的 `handler` 必須是某個分派器 range 的葉節點，而且那個 range 必須涵蓋
> 這一列的 id。** override 固定的列與 `unproven` 的列例外。

這條檢查直接就是這次錯誤的反面，而且它抓得到（我把 15 個 id 從 `_removed`
拿掉後，它是綠的；如果再有人整段刪，它會紅）。現在入向表 **204 列**、id 聯集
**307**。

### 9.8 一個「加了又刪」的 id：349

本輪我從 `sub_59A573` 的鏈 `v30 = v - 321 - 4 - 28 - 1 - 1` 推論出 id 349 並寫進
`overrides.json`。手讀分派器原文後發現**這條鏈不存在於 `sub_59A573`**：該函式是
`v3 = u16 id`、`v8 = v3-224`、`v9 = v8-38`、`v10 = v9-91`，只有 `v10 == 0`（353）與
`v10 == 3`（356）兩支。349 從頭到尾不是它的 id，已刪除。

刪掉 override **不會**刪掉 `incoming2.json` 裡那一列——`apply_overrides.py` 原本只會
疊加。這正是 docs/04 §9 開頭那個問題的另一個面向：**「更正」和「撤回」要能表達同一件
事**。現在 `overrides.json` 有一個 `_removed` 區塊，寫上 id 與理由，`apply_overrides.py`
會把該列從表裡移除，而不是留一列「曾被相信過」的孤兒。

> 教訓：**hand-推出來的鏈，要在原文裡指出那個減法運算式的位置**。我推得出 349，
> 只證明我可以在腦中構造一條鏈，不證明 C 裡有它。

### 9.9 本體讀取、呼叫端前綴與條件格式再核對

本輪將 dispatch、handler 本體、callee 與既有 schema 交叉比對，不能將
「本體有幾個 reader 呼叫」直接當成 wire 欄位數：列表會重複、分支互斥，
而呼叫端可能已經消耗前綴。以下修正保存在 `tools/overrides.json`：

| id | 證據與修正 |
|---|---|
| 1/2/3/8 | 恢復 pin override 時遺失的 `lists`；沿用未證實 incoming 身分，不因此提高可信度。 |
| 10 | `sub_65D2A1 → sub_65CE39` 讀 u8，非零才讀 stream；取消 `exact:true`。 |
| 20 | `sub_4D91B3` 是跳至 `sub_4D1115` 的 jmp thunk；保留 thunk/dispatch_at。本體先讀 str16，僅首字串為 `//` 且尚有資料才再讀 str16，最後讀 u8；`require:1, exact:false`。 |
| 255 | `sub_58739C`：u8 後條件讀 u32、**str16、stream**，再固定四組 (u32,u32)。舊表漏掉 stream 前的字串。 |
| 266 | dispatcher 先讀 u8；非零才讀 u32 n，n>0 才呼叫 `sub_46F88D`。callee 讀一個標題 str16，再讀 min(n,1024) 個 str16。`sub_437E70` 是複製字串，不是 atoi；本輪最初將標題誤判為字串計數，經呼叫端交叉核對後已撤回。`lists.count_from=1` 註記計數來自較早的 u32，並非 title。 |
| 290 | `sub_589F59`：str16、u32 n、n 組 **(u32,u32)**；舊表每組僅記一個 u32。 |
| 291 | `sub_5DEC81`：**u32 n、n 個 u32**，沒有 str16。 |
| 292 | `sub_5AC6F9`：u16 n、n 筆既有十欄記錄，列表外還有無條件 **u32 total**；n=0 也讀。 |

61、64 的 `sub_4DB638` 雖無直接 reader，但轉呼叫 `sub_61D6AF`，確實先讀
stream；不得因 wrapper 本體沒有 reader 就改成空 payload。

**仍未完整建模，不算已解決：**

- **358** `sub_5CF44A` 的 `v10=a2`：最多兩槽，各讀 present u8，非零時再讀
  u8 與三個 u8；對話框取消可提前退出。目前 `fields:[u8]` 只是保守前綴，
  已設 `exact:false`，不是完整 wire schema。
- **359** `sub_5D0728`：既有 lists 只涵蓋 status 0 的兩槽條件資料；status 4
  另讀兩組 flag u8 + 條件 str16（經 `v42` alias）。status 1/2/3 等僅讀狀態。
  已設 `require:1, exact:false`，完整多分支表示法尚待補齊。
- `lists.count_from/max_count` 是分析中繼資料，不代表 server 已有通用 decoder
  執行這些限制；上述 flat fields 仍是路徑摘要，不可當固定長度序列直接串接。

`tools/schema_body_check.py` 僅固定核對 **255/266/290/291 四條人工審閱路徑**，
並以四個舊錯誤形狀做 mutation regression，確保不是一律放行；已接進 regen
與測試。它**不是全表、跨函式或控制流程完整性證明**。其餘未納入的 id 不因
此工具顯示零錯誤而視為已驗證。

#### 9.9.1 下游中繼資料保存檢查

後續追查發現 `gen_opcode_ts.py` 原本未輸出 `lists.count_from/max_count`，因此
266 的 JSON 雖已記錄「計數來自 field 1、上限 1024」，TypeScript 卻會遺失。
現已補上型別與輸出，測試逐筆比較全表 JSON/TypeScript 的完整 lists 物件，
並特別斷言 266 的兩個屬性。這只是保存分析資訊，不代表已實作通用解碼器。

人工路徑回歸檢查新增 292（目前共五條），以刪除尾端 u32 的舊錯誤格式驗證
檢查確實會拒絕；266 亦核對 callee 的 1024 clamp 原始碼條件。358/359 的完整
分支建模仍未完成，不能因這次測試通過而視為已解決。

另外，重複產生時查到 `schema_audit.py` 以 `max(set(args), key=args.count)`
選 packet 變數；頻次相同時會受 Python hash seed 影響。已加入固定排序打破平手，
並以不同 `PYTHONHASHSEED` 比較產物。先前兩次恰巧相同不足以證明跨程序確定性。

### 9.10 稽核 reader 漏抓，以及 163／319 的後續修正

`schema_audit.py` 原用 `sub_72(?:...|990|9F0|A50|...)` 拼位址，實際會找成
不存在的 `sub_72990/sub_729F0/sub_72A50`，漏掉 u32/u64/bytes；亦漏列
`sub_723680` 字串 reader。改成九個完整 reader 位址，並測試九個正例、錯誤
縮寫與 writer 負例，不能只靠既有基準數量維持綠燈。

修正後 config/nation 警示仍為七筆，但 textual 多變數讀取警示由三筆增為五筆：
163、164、205、319、359。新增兩筆逐一查本體後：

- **163 `sub_549345`**：先讀 u8，只有 `sub_50D35D` 回傳非空才讀 u8、u32
  （`v6=a2`）。設 `require:1, exact:false`，舊 `require:3` 不正確。最後一次
  reader 之後 a2 才被重用為其他物件，不能把後來的型別重用套回前面的讀取。
- **319 `sub_4E11B6`**：u16 經 char v2 截斷，再以 `sub_442833(v18,v2)` 包裝；
  `sub_438F32(v18)` 是後續兩個獨立迴圈的界限，每次各讀 u32。兩迴圈後還有
  一個不在迴圈內的 u32；舊 lists 錯記三個重複區塊，現改成兩個。
  `count_from:0` 僅表達計數來源；**不等於直接使用完整 u16**，char 的符號性與
  負值行為尚未完整建模，因此標為非 exact，不能視為可直接執行的完整格式。

人工回歸檢查現共七條，包含上述兩個舊錯誤的 mutation 測試。同步更正
`atlas_review.json` 的 266／358 舊說明，避免審閱紀錄仍宣稱已撤回的簡化格式。

稽核仍有明確限制：以呼叫頻次選主變數不是 alias analysis；`reads_after` 是
第一個 gate 後所有文字讀取點，並非控制流程支配分析，且可包含不同變數及互斥
分支，因此可大於 `reads`（僅最常用參數名的出現次數）。工具說明已同步釐清。

### 9.11 條件稽核的 reader 型別與證據漂移

繼續核對其他稽核器後，發現 `cond_audit.py` 把 `sub_722A50` 標為 u64，且未
列入 `sub_722A70` stream reader。前者本體呼叫 `sub_721B80` 複製 Size bytes；
205 與 332 都明確使用 Size=8，應保留為 bytes，不能僅因長度為八就宣稱為 u64。
後者會呼叫 `sub_721BE0` 讀 stream；255 的 nested 證據原先因此漏記 stream。

修正後 conditional id 集合仍是 52、loop 集合仍是 32；但 205 的 nested、255
的 nested、332 的 in_loop 證據改變。舊稽核僅比較 schema 摘要，因此這些變化
仍會顯示通過。現比較 handler/flat/nested/schema 與 loop/in_loop 證據，並對
新增、消失或內容變更的 loop 回傳失敗；先觀察到三項預期差異後才更新基準。

新增測試檢查 bytes/stream reader、呼叫邊界，及逐欄修改證據的 mutation，
確保不是只有輸出文字改了。這仍是文字與 brace-depth 啟發式，不是完整 C
控制流程分析：無大括號分支、callee、指標 alias 與不同 packet 的讀取仍有侷限。

### 9.12 全部 reader 都在巢狀區塊內的漏列清單

`cond_audit.scan()` 舊條件 `if flat and nested` 只收錄外層與內層皆有 reader
的 handler。沒有外層 reader 的 **17 筆**完全不在該條件基準內：
4、5、6、43、44、48、56、57、59、79、80、135、200、214、221、332、342。
這不是 17 筆新證實的錯誤：固定次數迴圈、UI 狀態 gate、讀取位置重設都可能
造成全部 reader 在內層，必須逐筆看控制流程，不能僅憑 brace depth 修改格式。

現保留既有 mixed-read 52 筆，另以 `cond_baseline.json.nested_only` 記錄上述
17 筆的 handler/flat/nested/schema 與審閱狀態；新增、消失或證據改變會失敗。
未審閱只報告，不偽裝成已審閱，也不以擴增綠燈基準表示協定已完整還原。

本輪已核對並處理四筆：

| id | 確認的證據與處置 |
|---|---|
| 135 | `sub_4D921F` 明確 for(i=0;i<8;++i)，每次讀兩個 u8。補 `lists.slots=8`；沒有 wire count 欄位。 |
| 5 | `sub_5CE20D` 先受 dialog pointer gate；啟用時讀 status u8，僅 status=0 再讀 u8。設 `require:1, exact:false`；此 require 指啟用路徑，不表示 inactive UI 仍消耗資料。 |
| 43 | `sub_5CE66D` 同樣有 UI gate，第二個 u8 僅 status=0 讀取。設 `require:1, exact:false`。 |
| 221 | `sub_58D3EB` 在狀態 gate 內先呼叫 `sub_4BA9D3` 才讀兩個 u32。callee 又呼叫 `sub_4B9713`，並讀 u16、u8 與兩個 u16 計數/u32 列表。現有 fields 只記到尾端，完整前段仍未還原；設 `require:0, exact:false`，不得將它當成正確的 packet prefix。 |

**另外 13 筆仍待此類別的完整審閱：**
4、6、44、48、56、57、59、79、80、200、214、332、342。
這些 id 可能已有局部審閱或已知分支，但不因此自動提升此處的證據狀態。

另有已觀察、尚未解決的高風險疑點：200 的 handler 兩次設 `a2[7]=0` 並讀
u16，可能在重讀 opcode，不能將所有 reader 呼叫直接串成 payload；80 使用
while 迴圈讀字串，現有 `scan_lists` 僅找 do/for，無法宣稱涵蓋全部列表。
這些列入下一輪優先查核，尚未據此刪除欄位或新增列表。

本輪沒有改動封包處理行為；修正的是分析表與錯誤的確定性標記。

### 9.13 while 列表與讀取位置重設的後續核對

`scan_lists` 現納入有大括號的 while，且要求迴圈條件的配對右括號後**立即**
接大括號；不再用 `find('{')` 誤抓較後方的其他 if 區塊。do-while 尾端不會
當成新 while body；無大括號迴圈仍是明確未涵蓋項，不假裝已做完整 C parser。
測試包含巢狀條件括號、do-while、無大括號後接其他 block、破損括號及註解反例。

實際新增 80、318、358 三筆候選；loop 總數由 32 變為 **35**，有 lists 註記
**34**，只有 id 4 仍保留既有例外。這是偵測覆蓋擴充，不是新增三個 packet id。

| id | 核對與處置 |
|---|---|
| 80 | `sub_4CAE54` 在狀態 gate 內讀兩個 u8，第二個為 n；while 每次讀 str16，遞增 v54 到 n，但 UI 狀態可提早 break。新增 lists，count_from=1；`require:0, exact:false`。lists 僅表示正常計數路徑，不能保證讀滿 n 筆。 |
| 318 | `sub_4DC913`：u16 經 char 與 `sub_442833` 包裝，while 讀 u32，迴圈外再讀一個 u32。舊 lists 多列了一段重複區塊；現只保留一段。計數截斷與符號語義限制同 319，維持非 exact。 |
| 358 | `sub_5CF44A`：while 讀 presence，經 break 進入條件資料，再以 goto 重入；正常最多兩槽，每個 present 非零時讀 u8 + 三個 u8。補 normal-slot lists，但取消對話框的提前退出尚未以可執行格式建模，維持非 exact。 |
| 200 | `sub_59998F` 兩次 `a2[7]=0` 後讀 u16；第二次是 fallback 重讀，不是下一欄。首次讀後交給 `sub_612C03`（v206=a2）讀 status 及大量條件尾段，fallback 又重讀 status。撤回 `[u16,u16,u8]`，只保留 `[u8]` 狀態前綴，`require:0, exact:false`；不是完整 payload 定義。 |

nested-only 中 80／200 已完成本輪疑點核對，待此類別完整審閱由 13 降至 **11**：
4、6、44、48、56、57、59、79、214、332、342。此處「已核對」包含確認不完整性，
不表示 callee 所有分支已還原。358／359 的完整互動/狀態格式、318／319 的計數
精確語義、200／221 的 callee 資料，均仍列為未完成。

### 9.14 重查已解項目：79 的條件 callee 尾段，以及互斥分支

本輪核對 nested-only 的 59、79、214、342，並回頭檢查既有「已解」敘述。
**先前對 79 宣稱 callee 不再讀 a2、收向恰好 4 bytes，是錯誤結論，已撤回。**

- **79 `sub_4DB449`**：外層狀態 byte 為 0 才讀 u32，與 `sub_65CC09` 本地值
  相等才呼叫 `sub_65D2A1(...,a1)`；後者一開始就呼叫
  `sub_65CE39(dword_8D275C,a2)`，讀 u8 flag，非零再讀 stream。舊判讀只看本體
  reader 而漏了 callee 的第一個呼叫。收向摘要改為 u32、條件 u8、條件 stream；
  送向 u16 不變。狀態／比較不成立可停止讀取，非 exact。共享 id 文件同步更正。
- **214 `sub_58991E`**：有活躍物件時轉送虛擬 +160，該路徑仍未解析；否則讀
  u32 status。status 1 再讀三個 u32，status 2 再讀兩個，其餘無直接尾段。
  六個文字讀取點不是六個連續欄位。fields 改為最長直接路徑四個 u32，非 exact，
  不代表虛擬轉送路徑已知。
- **342 `sub_5F09D7`**：狀態啟用時依序讀 u8 selector、單一 u32、u8 n；只有
  n 非零且不超過本地上限才讀 n 組四個 u8。第一個 u8 不是 u32 的計數，撤掉
  對應假列表。保留 after=2/count_from=2 的四位元組記錄列表，非 exact。
- **59 `sub_5D59B3`**：設定 11 啟用才讀 status u8，只有 status 0 再讀兩個
  str16，其他狀態沒有直接尾段。撤除 unconditional/exact 的錯誤暗示。

新增原始碼呼叫鏈／分支順序核對與舊錯誤形狀 mutation；人工路徑回歸目前
十一條，仍非全表證明。nested-only 尚待此類別完整審閱的七筆：
**4、6、44、48、56、57、332**。已核對項目的 require=0 反映可不讀資料的 gate，
並不代表伺服器可以在所有狀態合法發送空 payload。

### 9.15 nested-only 剩餘七筆審閱：記錄長度與狀態 gate

本輪逐筆核對 6、44、48、56、57、332，並將 4 的既有狀態機證據連回此分類：

| id | 證據與處置 |
|---|---|
| 6 | `sub_5CE457` 僅 dialog pointer 非零時讀一個 status u8；其餘是 UI 分支。 |
| 44 | `sub_5CE8B9` 同樣僅 dialog pointer 非零時讀 status；後來使用的字串是本地建構，不是 packet 字串。 |
| 48 | `sub_4BF108` 依 a2[7]<a2[6] 讀至結尾；每筆 u32 加固定十六個 u8，共 20 bytes，沒有 wire count。撤回只列兩個 reader site 的欄位摘要與模糊 nested lists，改為完整單筆模板及 until-end 列表。 |
| 56 | `sub_4CD513` 本地 gate 通過才依序讀 u32,u32,str16,str16，後續處理不增加直接 packet 欄位。 |
| 57 | `sub_5D2565` 的 this[1712] 非零才讀 u8,str16；else 分支不帶 packet 呼叫其他函式。 |
| 332 | `sub_5E9763` 的 this[4311] 非零才讀 u16 n，接著 n 次固定 8-byte raw block。每筆 byte read 在本地物件檢查之前，不能將物件檢查視為讀取 gate。 |
| 4 | 重核既有登入狀態機說明；fields 仍是特定路徑摘要，require=1/exact=false；保留唯一不表示成單一 lists 的例外，不宣稱完整分支建模。 |

前六筆設 `require:0, exact:false` 以明示狀態 gate／可空記錄列表；這不表示
伺服器在任意狀態發空 payload 都安全。48 的不完整最後一筆與 reader 錯誤語義
仍未建模。新增 `lists.entry_bytes` 分析註記，48=20、332=8；產生器會保留至
TypeScript，完整 lists 比對與專項斷言防止再次遺失。這不是通用 decoder 實作。

nested-only 17 筆目前皆有來源核對紀錄，**unreviewed=0 只表示疑點已審閱與
限制已記錄，不代表 17 筆都有完整格式**。200、214、221 等已知不完整項並未
消失；358/359 互動路徑、318/319 計數語義等缺口同樣仍存在。

人工來源回歸檢查現十七條，新增固定十六次迴圈、8-byte 呼叫及舊錯誤形狀
mutation，仍非全表或控制流程完整性證明。


### 9.16 覆蓋率數字的位址證據再核對

`inventory.py` 舊 site 軸只用 `bool(outgoing row)` 或 `bool(incoming.handler)`，
沒有解析函式位址。因此「307 個建構點皆解析到真實函式」的文字超出了程式證據。
現以 `tools/site_evidence.py` 實際檢查 FUNCS，並追蹤 jmp thunk；按方向輸出
function / dispatcher-only / unresolved / absent，另有 direct_site 軸。

- **294 / 307** 至少一個方向有具體函式位址。
- **13 / 307** 僅有 dispatcher 路由位址：14、18、19、31、108、162、188、257、
  260、317、322、323、381。它們的 handler 標記是 inline 或 vtbl slot，不能當成
  獨立函式已解析；例如 260 是 dispatcher 自身先讀資料再轉虛擬槽位。
- 原 site 總數仍為 307，但語義現在明確包含 dispatcher-only，而不是藉由非空字串
  推斷。若普通 sub_ 位址錯誤，不會僅因 dispatcher 存在而自動視為有效。

測試逐筆重新解析並比較 inventory，且包含假位址、假名稱、破損 dispatcher、
錯誤槽位字串反例，以及 id 20 的真實 thunk 正例。這只是位址解析證據：
**不是 id 到 handler 的 dispatch 歸屬證明，也不是 payload 完整性證明**。
即使雙向 id 一邊有具體函式，另一邊仍可能僅有路由；site_evidence 分方向保存，
不因 union 層級的 direct_site=true 而隱藏另一邊的限制。

### 9.17 執行期硬編碼與測試循環驗證盤點

完整清單見 `06-runtime-hardcoding-audit.md`，即時 mock 探測與快照由
`tools/runtime_reply_audit.py` / `.json` 提供。本輪探測 40 個已註冊 handler 的
空 decoded-fields 預設路徑，26 個 request id 有警示：19 個未經空 payload 驗證的
同 id echo、64 的 u16/stream 格式衝突，以及六個 request 使用未證實收向的
98/328/336 回覆。這些風險**尚未修正行為**；測試只固定現況，不代表批准。

同時盤點固定業務狀態、自動建帳、原值密碼儲存、部署預設與合法協定常數，
並更正來源註解中「空白代表零值」「市集回覆已驗證」「357 邀請端到端已知」等
不受證據支持的敘述。文件測試原先並未實際比對 runner 測試數，已改為誠實名稱。

### 9.18 登入觀測資料流與靜態檢查

確認並修復登入 decoded fields 進入 trace／事件緩衝、再由未授權事件 API
讀出的密碼外洩。觀測 view 遮罩 id 4 所有欄位值，不改 handler 的原始輸入；
不同排列／截斷欄位與真實 socket 登入路徑皆有測試。詳見 docs/06 §9 的明確
範圍與剩餘風險：API 未認證、帳號名／remote 資料、原值密碼儲存及部分解析
仍被 dispatch 等，並未因此解決。

新增兩項測試後為 150 通過；另實際跑過 TypeScript noEmit，修正既有測試型別
不相容。執行期測試與型別檢查應分開報告，不能互相替代。

### 9.19 未路由診斷的方向判斷

`Session.unknown` 先前把所有存在 INCOMING 的 id 都標為方向疑慮，漏看雙向 id。
改成 INCOMING 有且 OUTGOING 無才報 `server-client-id`；12 這類雙向 id 應是
缺失 handler。保留 50 的收向限定反例，並以真實 socket 驗證兩種原因分開統計。
同時移除以 client receive-stage 推斷 server handler 狀態的無證據暗示。
全表分類／去重測試新增兩項，目前共 152；詳見 docs/06 §10 的證據限制。

### 9.20 PacketSocket 的 terminal 狀態保證

修復 close 後 push 仍可能解析，以及 protocol error 依賴外部 callback 才關閉
的缺口。現 transport 自行先終止與清緩衝，再回報 CRC/header/parser 錯誤；observer
重入或拋錯不會恢復解析。新增三項生命週期測試，目前 155 項，另跑 TypeScript
noEmit。backpressure、限額、timeout 與業務 payload 驗證等限制見 docs/06 §11。

### 9.21 Session 清理與 DB 失敗

修復 close 中 DB 更新失敗會跳過 socket cleanup；先取下 row id 防止重入重複
更新，再以 finally 保證 transport close。包含資料庫與 observer 失敗的三項
測試，當前 158 項及 TypeScript noEmit 均通過。失敗 DB row 的離線對帳未實作；
重複成功登入覆寫舊 row id、失敗重登保留舊身分的政策缺口另見 docs/06 §12。


### 9.22 重登入 session row 原子替換

使用 SQLite transaction 結束連線舊 row 並建立新 row，成功提交後才切換記憶體
身分；修復重登入覆寫 row id 導致舊紀錄遺失，以及 DB 寫入失敗前先切帳號的
不一致。四項真實 SQLite／handler 測試包含 trigger 強制失敗與 rollback；共 162
項，TypeScript noEmit 通過。登入政策與未定義狀態清理仍有範圍限制，見 docs/06 §13。

### 9.23 觀測參數與快照隔離

修正 recent(0) 因 slice(-0) 回整個緩衝，及非有限／負數／小數參數的隱含行為；
並隔離 event fields 與 sent-id 的可變參照，避免呼叫端改寫留存資料與覆蓋率。
三項單元測試及既有 HTTP 路徑驗證，共 165 項，TypeScript noEmit 通過。
查詢範圍政策與未認證 API 的剩餘風險見 docs/06 §14。

### 9.24 Wire 長度的最小與最大界限

拒絕 body 0/1 的不完整 u16 opcode，避免 undefined 位元運算變成假 pid；builder
拒絕 payload>65533，避免 u16 body 長度回繞。四項新測試涵蓋八種 framing 與
transport terminal 路徑；Python reference 的 raw-framing 最大長度／超界比較亦
通過，degree-0 substitution 的方向限制見 docs/06 §15。共 169 項與 noEmit 通過。

### 9.25 Reader 計數驗證與 str16 常數交叉確認

Reader.bytes 拒絕負數、小數、NaN／Infinity 與不安全整數，避免游標倒退或污染；
當前 decoder 呼叫點未發現可傳入該類值的封包路徑。直接核對 sub_722DC0 的
0x7fff bytes／超長寫空分支，保留現有行為而非任意改限額。三項新測試、總計
172 項與 noEmit 通過；文字編碼及失敗讀取語意限制見 docs/06 §16。
