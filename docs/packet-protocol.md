# BnB TW 34：Packet 逆向筆記與相容性規格

**這是從這一份 Client 建立的協定規格，不是完整 Server 規格。** 離線證據已覆蓋握手、一般 TCP、UDP 外框與遊戲子包，並追到啟動、登入、轉服、房間、對戰與結算 schema（C01–C118）。**Server 已依需求方裁定開工**（TypeScript 7.1＋Bun 1.4.5＋SQLite，見 `server/` 專案與 [`server/src/index.ts`](../server/src/index.ts)）：封包結構與語意面達「絕大部分」；E01–E09 遊戲規則與對端權威仍屬外部證據，文件不得宣稱其已確定。仍有許多欄位只能確認寬度、讀取次序或去向，不能宣稱業務語意、官方 Server 行為或覆蓋率已確定。

- [缺口、疑點與硬編碼覆核](packet-audit.md) · [逐項總盤點與驗收條件](packet-review-register.md)
- [UDP 專項覆核：未知、疑慮、硬編碼與缺失盤點](packet-udp-review.md)
- [啟動、登入、轉服和組態封包](packet-flows.md)
- [房間、遊戲、UDP 與 typed packets](packet-gameplay.md)
- [進房後的 slot、Ready／Start、開局、結算、回房](packet-match-lifecycle.md)
- [發送建包索引](packet-send-index.md)：454 個建包／reset site，這 454 個 direct-call site 的**目標與各目標總數**均和 PE 反組譯相符；一般 TCP literal opcode（建構＋reset）聯集 228，加直接 `CSendPacketBase` 路徑為 230；`CSendPacketUDP` 的 literal opcode 聯集 10 個。這不計入所有 raw UDP sender，也不等於 Server 已知的 opcode 總數。
- [接收定位索引](packet-receive-index.md)：516 個含所列 reader 的函式；顯式 switch 是候選，不可以把其中的 status、subtype 全當 opcode。非 switch 比較鏈另外在流程／玩法文件逐段標註。

## 證據範圍與讀法

| 證據 | 本次用法 |
|---|---|
| **二進位核對** | 核過 PE vtable、RTTI、直接呼叫與關鍵 x86 指令；部分 codec 還在本機 x86 emulator 實際執行。證實的是這份 Client 的行為；不是雙端實測。 |
| **靜態核對** | 由 sender ↔ reader、opcode ↔ handler、欄位 ↔ UI／狀態消費者交叉查。沒有雙向來源時，只描述 Client 已證明的讀寫。 |
| **推定／未知** | `?` 表示語意推定；`unknown`、暫名、`+offset` 表示寬度或目的欄位已定位但業務意義未證實；不把未見到的 parser 當不存在。 |

比對基準：`CA.exe` 是 PE32 x86，image base `0x400000`；`CA.exe.c` 是 Hex-Rays 9.5 匯出，地址為 VA，使檔案行號變動時仍能定位。兩份原始檔未改動。

```text
CA.exe     f11287744a295710554eb480e221963443e6dd76002c7414a1e57d2eb7b0b14f
CA.exe.c   78786f2acc1a0fb887e5d9c229558f0257b58ead9b8fb22ffbc1c753b3eab2b3
```

`C→S`／`S→C` 是 TCP 方向，UDP 表另外標示端點。`uN` 表的是序列化寬度；需要 signed 比較時才寫 `iN`。預設多位元 scalar 是 **BE**，但 typed raw blob、UDP 位元欄位、ISmartStream 各有 **LE** 例外。`body` 含 opcode，`payload` 則指 opcode 後的欄位。`degree` 不是 opcode、也不是獨立的 wire byte。

離線再覆核另補 [Connect extension](packet-flows.md)、[S→C `78` Quest 表](packet-flows.md#channel-quest-config)、[Game `169` subtype `2`](packet-gameplay.md#game-169-subtype2) 與長度邊界。這些案例增加的是 **Client 局部** 證據；不變更本頁的 Server 實作門檻。靜態定位與連結可用 [`tools/audit_packet_inventory.py`](../tools/audit_packet_inventory.py) 重跑。

## 1. 網路分層及 TCP framing

**路徑。** TCP `CSocket::{recv,send}` 在 `0x726CA0 / 0x726DA0`；`CPacketSocket` 負責累積、長度判斷、驗證與發送 queue，`CClientSocket` 的 vtable `0x818DBC` 確認 `+52` Connect reader、`+56` Base reader、`+60` Connect queue、`+64` Base queue、`+72` flush、`+80` queue＋flush。一般 `CSendPacket::sub_5FDCA3` 經 `0x6612CC` 用目前連線 `+80`，另見 `0x6612E0 / 0x6612F4` 的其他 socket 參照；不能只靠 constructor 判定連線用途。遊戲 UDP 經 `CUDPPeerMan`／`MTUDPPeer`；[UDP CRC 涵蓋長度 byte 與段資料](packet-gameplay.md#2-udp-transport-及-peerrelay-層)，不用同一 TCP framing。`nmco3.dll`、`DWK.dll` 等匯入以及 patcher／外部元件不能直接算作遊戲 TCP/UDP opcode；尚未窮盡這些元件自己的流量。

令 `H = 1`（Connect frame，握手 reader）或 `H = 2`（Base frame，一般封包）。`length` 永遠表示 **body 的 byte 數**；不含 prefix、長度欄、CRC，也不是 opcode 後的長度。下表的 `mask` 是將 BE 欄位當整數再 XOR。

| degree | 長度從 `+H` 起 | body 起點 | body | trailer | Base overhead / Connect overhead |
|---|---|---:|---|---|---:|
| 0 | `u16be` | `H+2` | 原始序列化 bytes；部分路徑有 opcode 表轉換 | 無 | 4 / 3 |
| 1 | `u16be ^ 0xA569` | `H+2` | 滾動 XOR | `u32be CRC32` | 8 / 7 |
| 2 | `u16be ^ 0xA569` | `H+2` | 滾動 XOR | `u8 CRC8` | 5 / 4 |
| 3 | `u32be ^ 0x96CA5395` | `H+4` | 滾動 XOR | `u8 CRC8` | 7 / 6 |

- `+0` 是 socket prefix（§2）。**Base `+1` 不是已知 opcode、flag、checksum 或長度的一部分。** Base serializer 不寫這個 byte，Base parser 不讀它；向原 PE serializer 預填 `A5`，呼叫後 `+1` 仍是 `A5`。沒有擷取實線流量，不把這個 byte 抄成「官方固定 0」。Connect 沒有這個位置。
- Base constructor／reset 寫 `u16` opcode（`0x721180 → 0x720A60`）；握手 Connect sender class 寫 `u8`（`0x721CD0 / 0x721D50 → 0x720D80`）。**`0x7217C0` 在 degree 1–3 存進 packet object 的一個暫存欄位只取第一個 byte，不代表 Base opcode 是 u8。** `0x633CD2 / 0x633D0E`、`0x6341F4` 及各 stage 確實使用 `0x722920` 讀完整 `u16`；opcode 300+ 也出現在發送與接收兩邊。
- 實測的 sender / length reader / body reader 對照：Base [`0x721230`](../CA.exe.c#L710562) / `0x7219D0` / `0x7217C0`；Connect `0x721E00` / `0x722560` / `0x722370`。兩者一般 reader 的 cursor 都先歸零；早期握手由 caller 主動讀自己的 `u8` opcode。
- Degree 0 在 `a4 != 0` 時替換 opcode。`E[selector][byte]` 位於 VA `0x8CE480`（file `0x4CE480`），`D` 位於 `0x8CF480`（file `0x4CF480`）；皆為 PE `.data` 內的 16 列 × 256 bytes，每列都是 permutation，互為反函數。Connect wire opcode 是 `E[selector][op]`；Base 則按順序寫 `E[selector][op & 0xFF]`, `E[selector][op >> 8]`，接收時用 `D` 查回再還原 BE opcode。`0x725560 / 0x725580` 直接索引 `256*selector+byte`，沒有自行取模；socket 傳入的 selector 是 `s`。**只有 0–15 是已證實的表列；首包 seed 如何限制在此範圍仍等真實握手驗證。** `0x7251E0` 傳入的開關是 `R != 0`，一般新 socket `R=40` 所以會查表；所有 16 列都固定 `0` 和 `1`，因此在這些列中，握手 decoded opcode `0` 的 wire byte 也確為 `00`。
- `0x5FDB74 / 0x5FDBA7` 和兩種 `CSendPacket` reset 選 degree 2；`0x5FDB40` 可明給 degree。Receive degree 則由 socket vtable `+28 → 0x724E70` 設定（物件 `+32`；vtable `+32` 是 seed setter），不由 C→S 的 packet 物件決定。`0x66163D` 接受握手後設 receive degree 為 3；不要把兩方向硬套同一 degree。
- `0x725060` 依剩餘容量接收；`0x7250D0 / 0x7251E0` 判斷 `required`，不足時保留 buffer，完整時消耗正好一個 frame，把剩餘 bytes 移到前面。初始 receive cap `0x1FFFE`（131070 bytes）、初始 send buffer `0xC000`（49152 bytes）；前者是這個 Client 的 frame 上限，不等於 degree 3 理論欄寬。`0x7252F0 / 0x7253C0` 可擴張 send buffer；`0x7254F0` 處理部分寫出。TCP read/write 邊界不等同 frame 邊界，見[佇列生命週期](#tcp-queue-lifecycle)。

主要回傳值（不是 wire error code）：`0` 完成、`1` 未連線、`2` 尚不完整／無資料、`3` length reader 回 0 或送出長度不合法、`5` frame 超過 cap、`6` prefix 不符、`7` body decode/CRC 失敗、`8` serializer 失敗、`10` socket 結束／上層斷線、`11` 尚無就緒讀取、`12` 已讀入 buffer、`13` receive buffer 異常、`14` send buffer 失敗。接收驗證失敗不等於成功消耗 frame；前綴初次固定 state、完整驗證後進 counter 是兩個不同事件。

<a id="tcp-queue-lifecycle"></a>

### TCP 佇列生命週期：容量、短寫、回繞與新物件

下表是 **Client 本機**行為；回傳值不是 wire code。`TX +100/+104/+116` 分別是容量、資料指標、排隊 byte 數；`RX +68` 是 parser 的 frame 上限，`+80/+84/+112` 是接收記憶體容量、指標、已有 byte 數。原生建構時兩個 RX 容量值同為 `0x1FFFE`，初始 TX 容量 `0xC000`。不能從外框 length 欄寬推得這些物件的容量上限，也不能把初始 TX 容量當硬上限。

| 路徑 | PE 交叉核對與離線結果 |
|---|---|
| **組 frame 後入列** [`0x7252F0`](../CA.exe.c#L714050)／[`0x7253C0`](../CA.exe.c#L714096) | 以**佇列既有長度 + 新 frame 全長**決定是否成長。依次比較現容量、`2×`、`4×`、`8×`；找第一個夠大的容量，呼叫一次嵌入 `CMemBlock` 的 `+20`，不是連續配置三次。每次呼叫以**當下容量**為基準，`8×` 不是永久上限。對 Base／Connect 各以容量 `16` 測總長 `16/17/33/65/129`；前四種得到 `16/32/64/128`，`129` 不呼叫 allocator，回 `14`。另各測一次 `+20` 替身回 `0` 也回 `14`。這兩種拒絕均保留現有 frame、長度與 TX counter。成功成長走原生 [`CMemBlock::ReAlloc`](../CA.exe.c#L715383)，CRT `realloc` 以搬移並保留舊內容的替身模擬；`+20` 回 `0` 的測試不是在模擬真實 CRT 配置失敗的完整例外流程。 |
| **raw 入列** [`0x725490`](../CA.exe.c#L714142) | 不建 prefix／CRC、不自動成長、不進 TX counter。原生測試剛好填滿容量成功、下一 byte 回 `14` 且不改 queue。 |
| **TX 回繞與部分 flush** [`0x7254F0`](../CA.exe.c#L714160) | 三個 degree 2 Base frame 逐 byte 對照獨立參考式，入列使 TX counter `0xFFFFFFFD→0→3→6`；在 `T=0` 時這個 degree 仍使用 key `0` 的滾動 XOR／CRC。flush 測 `0/5/8/12` byte 的接受量，按實際回值移走 FIFO 前段，保留未送出的後綴；首個短寫落在 frame 內。flush 不再改 counter；佇列空時不呼叫 send。這裡的「接受」是替身的回值，不是對端收到。 |
| **RX pump 與取包** [`0x725060`](../CA.exe.c#L713944)／[`0x7250D0`](../CA.exe.c#L713970) | 以 `+80 − +112` 取得可讀空間；未就緒回 `11`、讀 callback 回 `0` 時上層回 `10`、正常有資料為 `12`，FIFO 填滿時回 `13` 而不再讀。只讀首 byte 時 parser 回 `2`，不進 RX counter；補齊後取一個 frame，把第二個完整移到 FIFO 前端。另用同一個合法 frame 設兩種合成邏輯上限：等於 `+68` 成功；超過 `+68` 一 byte 回 `5`，**不消耗 FIFO、不進 counter**。物理 buffer 在這兩組都足夠。 |
| **關閉 vs. 建新物件** [`0x726620`](../CA.exe.c#L714895)／[`0x5FB053`](../CA.exe.c#L446381) | 模擬 close 成功時，原生 `CSocket::Close` 清 handle／connected，**不清 `CPacketSocket` 的兩個 queue 長度或 counters**；後續 RX pump／入列回 `1`。另執行新 `CClientSocket` 建構，兩邊 queue、degree、latch／seed 都歸初始值，RX/TX `40/40`、步進 `3/3`，重新配置兩個 buffer。這不是同一物件原地復用，也沒有跑析構、真實重連或握手。 |

新增 **17 組離線情境**：12 組 framed TX 容量分支、2 組 RX 邏輯上限、raw、TX 回繞／短寫、RX pump／關閉／新建。測試只替代低層配置、就緒探測、讀寫與 `closesocket`；未連任何端點。保留 [E02](packet-review-register.md#external-evidence) 的外部證據門檻：不能從這些局部行為推得真實 Winsock 排程、伺服器是否收到或重連策略。

<a id="2-tcp-prefixbody-codec-和-crc"></a>

## 2. TCP prefix、body codec 和 CRC

### 每條連線獨立的 prefix state

`CClientSocket::0x5FB053` 及 `0x661453` 都用 `(102,192,231)` 和 `(40,40,3,3)` 初始化。定義 `R` 為 Client RX counter、`T` 為 Client TX counter、`s` 為 socket 的 prefix seed，算式的結果取最低 8 位：

- 第一個 S→C byte 為 `p` 時，`0x724F30` 反推出 `s = ((p XOR ((102+R) mod 256)) - 231) mod 256`，設 latch；不因讀到第一 byte 就 advance `R`。其後 `p = ((s+231) XOR (102+R)) mod 256`。
- C→S prefix 是 `((s+231) XOR (192+T)) mod 256`（`0x724FA0`）；真正寫到 wire buffer 的是這個 setter，不是 body serialize function。
- RX 每成功解封一個 frame `R += 3`，TX 於成功入列時 `T += 3`，原欄位是 32-bit；body codec 用完整 counter，CRC8 用低 8 位。握手內的 `u32` 會另外呼叫 setter `0x724E90` 覆寫 seed 並維持 latch；**這不是把 R/T 歸零，也不是 XOR body 的 rolling key**。一般新 socket 尚未用 vtable `+32` 覆寫時，才走上面的首 byte 反推。
- 合成例（假設握手 seed 反推為 `0x12`，而 handshake 欄位仍設為同一值）：第一 RX prefix `77`；消耗成功後下一 RX 為 `68`；第一、第二 TX 為 `11`、`12`。實際 handshake 可以用不同 seed，此時後續 prefix 隨覆寫後的新值計算。

### 欄位 codec（先於 frame XOR）

| 輸入型別 | 發送 wrapper／reader | degree 0 | degree 1–3（先 XOR，仍寫 BE） |
|---|---|---|---|
| 8-bit | `720A40` / `7228C0` | byte | `^ 0x5A` |
| 16-bit | `720A60` / `722920` | BE | `^ 0xA569` |
| 32-bit | `720A80` / `722990` | BE | `^ 0x96CA5395` |
| 64-bit | `720AA0` / `7229F0` | BE | 高 dword 不變、低 dword `^ 0x71B18589` |
| raw blob | `720B20` / `722A50` | byte copy | 每個 field 自成一組，依 4、2、1 bytes 切；以 native LE 讀取該 chunk，套對應 scalar codec 寫 BE；解回時寫回 LE |
| string | `720AD0` / `723680`、`7236A0` | `u16 byteLength`＋bytes | length 用欄位 codec；內容用 blob codec，無 NUL terminator |
| keyed string | `720AF0` / `723720`（Base） | `u16 byteLength`＋額外變換的 bytes | length 用欄位 codec，**內容改用 `0x720F10` 及該欄位的顯式 key**，不是 blob codec；外層 frame 仍照自己的 degree 處理 |
| ISmartStream | `720B50` / `722A70` | 直接放 SmartStream envelope | 欄位 codec `u32 envelopeSize`＋以 blob 編碼的 SmartStream envelope |

Connect 對應 sequential `722BF0/722C50/722CC0/722D20`、`723740/723760`，同一套 scalars 與一般字串；`721A80/721AC0/721B00` 為 Base 指定 offset 的 scalar readers，不移 cursor。普通字串 writer 對 `byteLength > 0x7FFF` 寫空字串；reader 依長度，不以 NUL 截斷 wire。實際字元編碼需區分欄位；已見 TW 快取非 ASCII 與 ANSI 路徑，**不能全面指定 UTF-8、Big5 或 CP950**。`0x6F2750 / 0x6F2A20` 在 PE 以 `EDX:EAX` 回傳完整 64 bit；IDA 的 `int` 標註錯。`0x6F2900 / 0x6F2AB0` 的 loop 上界在機器碼有正確載入，不採用反編譯 `v7 possibly undefined` 當作協定行為。

<a id="nested-field-verification"></a>

**字串交叉覆核。** Base keyed writer `720AF0 → 722EE0`、Connect `720E30 → 7230D0` 先寫該 degree 的 `u16` 長度；兩者即使 degree 0 仍對內容套顯式 key。一般及 keyed writer 都以 `0x7FFF` 為最大非空輸入長度；超過時只輸出編碼後的空長度，不截成 `0x7FFF`。Keyed offset readers `723300/723570` 回傳已用 bytes，未更新 cursor；PE 的 sequential wrappers `723720/7237E0` 將回傳值加到 `+28`。64 組原生測試覆蓋兩類別 × 普通／keyed × degree `0–3` × 長度 `0/7/0x7FFF/0x8000`，核對獨立 Python 預期 bytes、非零起始 offset、內嵌 NUL 與游標；keyed 案例另比對 sequential wrapper。

**路由證據與界線。** PE 的直呼叫與 C 互證 Base writer 的 7 個 sites，出自 [`5CCB9B`](../CA.exe.c#L408163)（TX `33`）、[`661531`](../CA.exe.c#L541458)（TX `31`）、[`661B90`](../CA.exe.c#L541752)（TX `2` 的非 `flag(2)` 路徑）。欄位 key 的 literal 不等於 frame counter，也不是安全認證。未在這次直呼叫掃描找到 Connect keyed writer wrapper 或兩個 keyed sequential reader wrappers 的上層 caller；因此 fixture 證實 codec，不證明有對應的實際收包 opcode，亦不排除間接或其他路徑。

### Frame XOR 與校驗（degree 1–3）

`0x720F10` 是 encoder、`0x720FB0` 是 decoder。以 32-bit modulo 運算：

1. `t0 = counter XOR 0x53351D9C`，`previousPlain = 0`；以 **LE** 看 body 的完整 4-byte words。
2. 第 `i` 個 word：`cipher[i] = plain[i] XOR previousPlain XOR ti`；解碼反向取 `plain`，再更新 `previousPlain = plain[i]`，`t(i+1) = ti - 1674226915 (mod 2^32)`。同一 frame 不以 cipher word 作 feedback。
3. 末尾 1–3 bytes 依序 XOR `previousPlain` 的低位 bytes；**沒有任何完整 word 時**改用 `t0` 的低位 bytes。
4. CRC 的輸入是 **frame XOR 之前、欄位 codec 之後**的整段 body（包括 opcode）；不是對 ciphertext、header 或未經 field XOR 的 struct 做校驗。Degree 1 用 MSB-first CRC32 `0x04C11DB7`，初值是完整 counter，無 final XOR；degree 2/3 用 MSB-first CRC8 `0x07`，初值是 `counter & 0xFF`，無 final XOR。驗證後才把 payload 提供給欄位 reader。這些是舊版協定的完整性／遮蔽機制，不應視為現代安全認證。

## 3. 巢狀 stream 與磁碟資料

`ISmartStream` envelope 為 `18 | u32le(n) | n bytes`（`18` 是十六進位的 magic）。`n=0` 表空；否則內容第一 byte 為 `0`（後續 raw）或 `1`（`u32le uncompressedLen` 後接 zlib 資料）。Stream 內部 scalar 是 **native LE**；`724C30` string 的長度是 **u32le**，絕非一般 packet 的 u16。來源 `0x724640 / 0x7238D0 / 0x7245A0 / 0x724C30`。有些封包不走 `smart` writer，而是直接造 blob；沒有比對 caller 前不能把所有 blob 一概解壓。

磁碟 `*.ssd` 的 `ssi1` 外封再包一層 `ascii[4]="ssi1" | u32le checksum | SmartStream envelope`（`0x724870`；對 envelope 用 `0x6E12D0(0, …)`，即 `zlib.adler32(envelope, 0)`，`multisvr.ssd` 儲存值與原機器碼都得 `0xCF451835`，**不同於**同資料的 zlib CRC32），並非包在每份網路 stream 上。事件快取 stamp 另對 SmartStream **五 byte 標頭後**的編碼區塊做 seed-0 Adler32，與 SSD 外封 checksum 不同；見[對戰生命週期](packet-match-lifecycle.md#三個-u32-各自的來源與用途)。手頭 `multisvr.ssd` 的有效 zlib 資料由 file offset `18` 開始、inflate 為 116 bytes；按 `0x6606F1` 可完整消耗 `groupCount:u8=0, hostCount:u16le=16, hosts[16]:(IPv4 raw[4], port:u16le, flags:u8), options:u8=0`。檔名及歷史端點只作資料來源，未連線測試。例：第一筆 bytes `D2 D0 5C 47 FE 0E 00` 的 port 為 3838；不能拿 `inet_ntoa` 的內存順序去重定義 TCP `u32`.

**巢狀長度不能互換。** 若解開後資料大小為 `p`、zlib 大小為 `z`，原生 writer [`7239D0`](../CA.exe.c#L712705) 只在 `z+4 < p` 時用 mode 1（level 9），所以 header 的 `n` 是 mode 0 的 `1+p` 或 mode 1 的 `5+z`；相等時保留 raw。空輸入 writer 產出 `18 01 00 00 00 00`、stamp `0`；不能和 reader 另接受的 `n=0` 五 byte form 混為一種輸出。以下是**有效資料**各層的計數基準：

| 層 | 計數／checksum 範圍 |
|---|---|
| 解壓內容 | `p` bytes；其中 `str32` 只對自身字串內容計數，不含自己的 `u32le` |
| 編碼區塊 | `n` bytes；含 mode、若有的解壓長度及 raw／zlib bytes；stream stamp 對這段做 seed-0 Adler32 |
| SmartStream envelope | `5+n` bytes；magic、區塊長度和編碼區塊 |
| 封包中的 SmartStream 欄 | degree 0 是 `5+n`；degree 1–3 是 `4+5+n`（額外的欄位 codec `u32` 宣告 **envelope** 的長度） |
| TCP frame | length 按整個 body 計（含 opcode 等欄位，不含 frame 外殼）；佇列容量另計，見 [TCP 佇列](#tcp-queue-lifecycle) |
| SSD | `8+5+n` bytes；外封 checksum 對完整 envelope，而非只對 `n` bytes |

40 組原生巢狀欄位測試覆蓋 Base／Connect × degree `0–3` × 五筆資料（空、短 raw、壓縮臨界相等、節省 1 byte、完整 compressed）。封裝後接哨兵，以原生 `722A70/721BE0` 驗證消耗量，並用 `724A70/724C30` 查內容與 stream 終點。另測一次五 byte 空 envelope，並用原生 `723DD0/724870` 透過記憶體檔案完成五次往返、缺檔及開檔寫入遭拒各一次；四份隨附 SSD 用原生 loader 與 Python 對照外封長度、checksum、zlib 終點、解出 bytes 與 stream stamp。這些案例未執行 Windows 檔案系統，不建立部署容量上限、不驗證所有失敗路徑，也不把 codec 回值當作欄位可省略的證據。

## 4. 分派、交叉驗證與實作門檻

`CMainWnd::0x6341F4` 從 cursor 0 先試 `GeneralServerPacket`（`0x633D0E / 0x6341C2`，registry `0x9222A8`），不接受則重設 cursor 試 `GameServerPacket`（`0x633CD2 / 0x634190`，registry `0x8D8EC8`）；最後重設再呼叫目前 stage vtable `+184`。接收分派的 globals 是 `0x92177C` 與 `0x8D8EC4`，要與上述註冊表區分。Typed parser 進入時 launcher 已消耗 `u16` opcode。Game/Prepare/Session/Chat 各自可以重設 cursor 轉交其他 handler；同一數字也可在不同方向、UDP、Connect 或不同階段重複。**索引應以 transport / direction / service / phase / opcode / subtype 為鍵，不用一張全域 enum 蓋掉上下文。**

### 已做的驗證

可重跑的 [離線驗證程式](../tools/verify_packet_codecs.py) 使用 Python 3.9+ 與 Unicorn 2.1.4：`python tools/verify_packet_codecs.py`（不要加 `-O`）。只讀取 repo 內的本機 PE／SSD／資源包，不建立連線。四份 SSD 都通過原機器碼 checksum 與壓縮前後長度核對。

- 逐一比對 9 個建包／reset 目標的 PE direct-call 次數與匯出呼叫表：`5FDBA7:349, 5FDB74:46, 5FDB40:1, 5FDBE8:31, 5FDBDA:4, 5FDC46:8, 5FDC79:3, 721180:9, 721200:3`。各命中與 C 函式位址對得上。此數不涵蓋 virtual calls、raw datagrams、編入其他 EXE 的實作，亦非逐筆核對業務欄位。
- 用 Unicorn x86 本地映射 PE，直接跑 `720F10/720FB0`、`6F2400/6F2590`、`6F2900/6F2AB0`：各 272 組（body 長 0–67 × counter `0,40,43,0x89ABCDEF`），與獨立的 byte/bit 運算比對；另核對兩個 64-bit helper 的 `EDX:EAX`。
- 用本機映射的 synthetic packet buffer 對 Base / Connect 的八種組合各跑 37 組：serializer、frame-size reader、反解、區段 offset、CRC；另對兩種 family 的 degree 1/2/3 改 1 bit CRC 共六組，都拒絕。另逐一執行兩個 degree 0 lookup、核對 16×256 組反函數，並以實際 PE 表做 32 次 Base／Connect mapped frame round-trip（每種 family × 16 列）。前綴 setter／first latch／第二包／舊 prefix 拒絕有獨立測試；沒有啟動完整 Client、連外、注入流量或使用真實帳號。
- 另跑 [Connect → Base 原生銜接](packet-audit.md#connect-seed-audit)：256 個 prefix-only 案例、16 個已知表列的完整合成 Connect `0`、兩個 signed status、Base RX 與 degree 2 TX 入列；`+1` 的不同測試填值在入列後仍保留，沒有執行 socket flush。
- [Bootstrap 首輪](packet-flows.md#bootstrap-verification)：原生 builder、opcode/尾 byte 讀取與 degree setter，8 組完整路徑、18 組逐步無回覆／錯 opcode，另驗 TX 回 `0` 後仍進輪詢；此首輪測試的輪詢與 cache handlers 為替身；[獨立原生 `1/2/67` 快取測試](packet-flows.md#bootstrap-cache-consumers)驗證清單與字串的本機更新、保存及重讀；另有[含 `192/51` 的四組原生快取串接](packet-flows.md#bootstrap-native-integration)，仍使用記憶體檔案與已解框 RX。
- [Login `4` 首輪](packet-flows.md#login-reply-first-pass)：18 組原生 dispatcher 案例，含等待 gate、cursor rewind、`status 2` 的條件式本機建包，以及 `status 4` 的 key／formatter 分派；另有 [4 組 `status=0` 人數前置檢查與兩名玩家 A/B 儲存測試](packet-flows.md#login-success-prefix)，未跑完整登入。[Square facade](packet-flows.md#redirect-facade-state) 另驗主／副 slot、端點備份／還原及不同清理範圍，未建 socket。
- [登入 `cfg(8)` 賽季階梯尾段](packet-flows.md#login-season-tail)：6 組原生 parser 案例讀回容器與字串，確認有號 count、相鄰分組及舊資料替換；`cfg(30)` 另驗兩名玩家的 setter/getter。另有 [3 組成功 handler 的原生串接](packet-flows.md#login-success-sequence)，驗玩家表與共通欄位後先建 `9`，再讀可選賽季尾段；未啟動完整 Client。
- [頻道快取更新](packet-flows.md#channel-cache-refresh)：6 組原生 `CStage` 分派／建包與 4 組 cache 輸入案例，核對 `78/79/10` 的 gate、raw SmartStream 及記憶體清單。另有 [6 次原生套用／索引重算及 3 組 S→C `12`](packet-flows.md#channel-cache-application)，驗證 selector 折疊、零基序號及 `12` 的 count gate／有號欄位；未讀寫磁碟或連線。
- [SelectServer 選頻道路徑](packet-flows.md#select-server-exchange)：3 組覆寫版 `12`、7 組選擇／C→S `5`、18 組 S→C `7`；核對等待 gate、可選尾欄、端點序號截斷與重連交接，未啟動 UI／socket。
- [轉服 C→S `6`](packet-flows.md#redirect-tx6-builders)：8 組原生 builder、6 組轉服交接；核對三種 degree 2 格式、`cfg(50)` 尾表、active slot gate 和送出返回後清 state。未連線或驗證 Server。
- [SelectServer 等待與失敗尾段](packet-flows.md#select-server-wait)：10 組 S→C `13` 分派與寫值、13 組原生等待 callback、2 組失敗清理；核對等待狀態 `2` gate、嚴格 `>` 超時、active slot 清理與 stage `1` 排程。
- [SelectServer modal → stage factory](packet-flows.md#select-server-stage-handoff)：3 組原生離線交接，核對結果 `1`、TCP frame 留在 FIFO、stage `11`／`20` 建構分支及 `cfg(36)=0` 不回退。
- [Connect／Base 輪詢](packet-audit.md#startup-and-redirect-audit)：兩條原生 loop 共驗 12 組次數、終止與 Sleep 呼叫；pump、packet reader、Sleep 為替身。
- 以 PE vtable 核對 stage 與 virtual writer，離線執行 20 條 Prepare／Game 分派路徑，停在 handler 入口檢查 opcode 後的 cursor；另測 8 組結算前綴／尾段、8 個玩法結果 vtable 項目，以及 384 組合成結果記錄（含 192 組人類／AI／空 slot 混排；6 個原生 decoder，以 stub 代替 AI 名稱查表／格式化，非完整結算 handler）。
- 執行原生 TCP drain／socket decoder，驗證同批、待切 stage、碎片接收三種情況的 buffer 與 counter；另執行四組 `156` 頻道分派。沒有使用實際網路 socket。
- 離線執行兩個 UDP 原生 framing reader、queue／dequeue、peer manager 拆封及直連／relay builder；14 組 transport RX、4 組 transport TX 與 5 組 peer RX 合成測試通過，無網路 I/O。
- 離線對 Prepare `103/105/135` 跑六種合成抵達順序，驗證 slot 身分／本機映射、三 byte 狀態、配對欄及 cursor。另測 Game `105` 的四 byte body 和 Session `136` 的獨立旗標；跳過完整 UI，不推定官方發送順序。
- 另以 9 個 `104` 合成案例執行共用移除邏輯與 Prepare wrapper 的 reset 分支入口，驗證完整 key、頻道門檻、cursor 及移除後保留的欄位；畫面、解構與整房 reset 以 stub 代替。另跑 8 組 `135` 資料的原生情侶戒指 frame selector（未繪製）。
- 原生 Prepare 第一層 `112/113/118/119` 共 24 組合成案例；在 fallback rewind 前對照 cursor 與副作用順序，另以 native scalar writers 建 `78/92` 並檢查交給 send 的 packet bytes（未送入 socket；UI、reset 與 stage 排程用 stub）。
- 離線執行 20 組 Prepare `105/107/108/109/111/114/280` 第一層接收案例，核對 pending、room slot／本機映射、地圖欄位與按鈕 callback 參數；實際繪製與 UI 更新以 stub 代替。
- 離線執行 15 組 PreparePractice `105/108/109/110` 接收案例及 7 組原生按鈕／節流案例，驗證 AI 記錄、pending、C→S `96` 的 body 與 `199/200 ms` 邊界；UI、時鐘及末端傳輸 callback 用 stub，未使用網路。
- 三份 `.idx` 的解碼與原生 helper 逐 byte 相符；將 `Fx.idd` 內的 `XML/init` 交原生解析器與 `CNewConfig`，驗證區域、版號、`cfg(0..66)` 和具名設定。見[組態覆核](packet-audit.md#bundled-tw-config)，未啟動完整 Client。
- 原生事件快取 handler 測試 raw／zlib 的 stamp 更新與相同 stamp 的略過路徑；另測地圖種子的本地消費與 RTT／遊戲計時。測試不寫 `esfn.ssd`。
- 另離線執行 Game `151` 的人類 `CUser`／`CLadderInfo` 更新與結算數值顯示分支，驗證 `value84` 的 32-bit 保存、`value88` 的段位分流，以及 `value124` 的 signed 呈現。
- 可用 `objdump -d -Mintel --start-address=0x66163d --stop-address=0x6617d9 CA.exe` 核對 handshake 欄位讀取，`objdump -s --start-address=0x818dbc --stop-address=0x818e14 CA.exe` 核對 vtable 順序，再用 `rg -n 'CPacketSocket::sub_725|sub_722920\(' CA.exe.c` 找到呼叫關係。

**可供離線回歸的合成向量**（不是實際封包擷取）：body 已做完欄位 codec 為 `A5 25 59`，`counter=40`。Frame XOR 結果 `11 38 6C`，CRC8 `FD`、CRC32 `14 39 40 A0`。長度欄：degree 1/2 `A5 6A`、degree 3 `96 CA 53 96`。Base degree 2 例：`11 A5 A5 6A 11 38 6C FD`（首 `11` 是上述 TX seed 範例、第二 `A5` 是測試填充，非保證固定值）。用 `123456789`、seed 0 時 CRC8 `F4`，CRC32 `89A1897F`，可避免誤套一般 reflected CRC32 預設。

### Server gate：目前未通過

1. 先在使用者有權操作的隔離環境取得雙向基準：初連、bootstrap、登入成功／失敗、轉服、房間、開局／結算、兩個 client 的 UDP；使用測試帳號並去識別。不把 decompile 的可識別資料或歷史服務端拿去試。
2. 用 trace 對上 degree 0 table 的 selector 範圍和連線 seed、每方向 frame 序列、TW flags、字串編碼、UDP relay 及訊息重送行為。逐條 schema 對上 sender／reader／消費者／capture，清楚區分未知欄位、條件必填與可忽略的值。
3. 建立不含 Server 的 fixtures/golden tests：握手、TCP 拆包黏包、CRC、各版本欄位分支、opcode registry、UDP 事件、失敗分支，並用實際合法樣本驗證 body 全部被正確消耗。尚無法觀察到的 server-only 驗證、權限、持久化與房間同步行為須另列，不能由 opcode 數量推定完成率。
4. **等絕大部分欄位語意和用途已釐清、上述核心流程驗證完成，才評估使用 TypeScript 7.1 + Bun 1.4.5 + SQLite 實作。** 這裡保留使用者指定技術方案，沒有驗證該版本可取得性，也沒有建專案、裝 runtime 或建立 SQLite schema。
