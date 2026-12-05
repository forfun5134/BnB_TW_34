# BnB TW 3.4 — 封包線路格式（Wire Protocol）

> 本文件只寫**已用程式碼逐行驗證過**的內容。每個結論都附函式位址。
> 參考實作：`ref/protocol.py`（四種 cipher degree 全部 round-trip 通過）。

---

## 0. 整數位元組序

**全部大端序（big-endian）**。六個讀寫器互為反函式：

| 寬度 | 寫入 | 讀取 |
|---|---|---|
| u8 | `sub_6F2610` | （直接取 byte） |
| u16 | `sub_6F2620` | `sub_6F2720` |
| u32 | `sub_6F2630` | `sub_6F2730` |
| u64 | `sub_6F2660` | `sub_6F2750` |

`sub_6F2620(0x1234)` → `12 34`（MSB 先）。這是本專案最容易踩的坑：
x86 原生是 little-endian，所有封包欄位都必須手動翻轉。

---

## 1. 封包框架

### 1.1 標頭佈局（TCP 遊戲協定）

```
byte 0        key/verify byte   ← sub_724FA0 產生，sub_724F30 驗證（見 §2）
byte 1        reserved（客戶端不讀；建議填 0）
byte 2..3     u16：長度欄位      ← 語意隨 cipher degree 改變（見下表）
byte 4..      body
```

`body` 開頭固定是 **u16 packetId**：

```
body[0..1]  = u16 packetId
body[2..]   = payload
```

**總長 = 長度欄位 + HDR[degree]**，其中：

| degree | HDR | 長度欄位語意 | 尾端額外欄位 | body 起點 |
|---|---|---|---|---|
| 0 | **4** | `bodyLen` | — | +4 |
| 1 | **8** | `bodyLen` | `u32 CRC32`（+4 bytes） | +4 |
| 2 | **5** | `bodyLen + 1` | `u8 CRC8`（+1 byte） | +4 |
| 3 | **7** | `bodyLen + 1` | `u8 CRC8`（+1 byte） | **+6**（+4,+5 保留） |

來源：`sub_7219D0`（收：算總長）、`sub_7217C0`（收：解本體）、
`sub_721230`（送：組裝）、`sub_720A00`（送：`cursor + HDR`）。

客戶端**只用 degree = 2**：`CSendPacket::possible_ctor_or_dtor_1(this, id, 2)`（`0x5FDB40`）
與 `_2` / `_3`（`0x5FDB74` / `0x5FDBA7`）都把 degree 固定成 2。
伺服器實作 degree 2 即可，其餘三種是為完整性而保留。

### 1.2 連線階段協定（connect framing）

`CReceivedPacketConnect` / `CSendPacketConnect` 用另一組標頭大小
（`sub_722560` / `sub_722370` / `sub_721E00` / `sub_720D40`）：

| degree | HDR | body 起點 |
|---|---|---|
| 0 | 3 | +3 |
| 1 | 7 | +3 |
| 2 | 4 | +3 |
| 3 | 6 | +5 |

差別只在 HDR 少 1（body 從 +3 而非 +4 開始）—— 也就是**沒有 byte 1 的保留位**。
body 內容規則（u16 id + payload + CRC）與 §1.1 完全相同。

`sub_721E00` degree 0 的 id 寫入方式很特別：
`sub_6F2610(dst+3, sub_725560(keyIdx, this->id))` —— **只替換 id 的低位元組**，
且不翻轉。這也是 §2 替換表的唯一實際使用點。

---

## 2. Packet-id 替換表（`byte_8CE480` / `byte_8CF480`）

### 2.1 表本身

| 符號 | 位址 | 檔案位移 | 大小 | 用途 |
|---|---|---|---|---|
| **S** | `0x8CE480` | `.data+0x13480` | 4096 B | `sub_725560(k,b) = S[256k+b]` — 送出 |
| **A** | `0x8CF480` | `.data+0x14480` | 4096 B | `sub_725580(k,b) = A[256k+b]` — 接收 |

* 各 16 row × 256 column。
* **每一列都是 byte permutation**（16/16 列驗證通過）。
* **A 是 S 的反函式**：`A[k][ S[k][b] ] == b`，4096 個組合 **0 例外**。
* row 0–15 互不相同；`0x8D0480` 之後已是 RTTI/字串，故 `k` 只需 0–15。
* 已抽出：`ref/tbl_8CE480.bin`、`ref/tbl_8CF480.bin`（另存一份於 `tools/`）。

> 這張表就是反編譯裡 `CPacketCipherDegreeSelector` 名稱的來源誤導 ——
> 它跟 cipher degree（0..3）無關，是**封包 id 的位元組代換表**。

### 2.2 用法

`sub_7217C0`（收）degree 0 分支：

```c
v10 = A[keyIdx][ payload[0] ];                       // 低位元組
v11 = (v10 << 8) + A[keyIdx][ payload[1] ];          // 高位元組
```

`sub_721E00`（送，connect）degree 0 分支：

```c
dst[0] = S[keyIdx][ id & 0xFF ];                     // 只換低位元組
```

其他 degree（1/2/3）**不做 id 替換**，id 以明文出現在 body[0..1]。
因此伺服器只有在選用 degree 0 時才需要這兩張表；degree 2（實務唯一使用）
可以直接送明文 id。

### 2.3 `keyIdx` 的來源

`CPacketSocket` 的欄位（`this` 為 `DWORD*`，位移 = 4×index）：

| 位移 | 欄位 | 初值 | 意義 |
|---|---|---|---|
| +36 | `this[9]` | 0 | **keyIdx**（替換表列號，同時是握手 byte0 的 salt） |
| +40 | `this[10]` | 102 | salt A |
| +44 | `this[11]` | 192 | salt B |
| +48 | `this[12]` | 231 | salt C |
| +52 | `this[13]` | 40 | **recv keyState**（CRC/XOR seed） |
| +56 | `this[14]` | 40 | **send keyState** |
| +60 | `this[15]` | 3 | recv keyState 每包增量 |
| +64 | `this[16]` | 3 | send keyState 每包增量 |
| +120 | `this[30]` | 0 | 握手完成旗標 |
| +124 | `this[31]` | −1 | 上一個收到的 header byte（統計用） |

初值由 `CClientSocket` ctor（`0x5FB053`）設定：
```c
CPacketSocket::sub_724EB0(this, 102, 192, 231);
CPacketSocket::sub_724ED0(this, 40, 40, 3, 3);
```

---

## 3. 握手：header byte 0

### 3.1 客戶端送出時（`sub_724FA0`，vtable slot 12）

```c
if (sendStep /*+64*/ != 0)
    b0 = (u8)((keyIdx + 231) ^ (192 + sendKeyState));
else
    b0 = 192;
```

### 3.2 客戶端接收時（`sub_724F30`，vtable slot 11）

```c
if (handshakeDone /*+120*/ != 0) {
    if (recvStep /*+60*/ != 0)
        expect = (u8)((keyIdx + 231) ^ (102 + recvKeyState));
    else
        expect = 102;
    return b0 == expect;
} else {
    keyIdx = (u8)((b0 ^ (102 + recvKeyState)) - 231);   // ← 從第一包反推
    handshakeDone = 1;
    return 1;                                          // 第一包無條件接受
}
```

### 3.3 兩個方向的 salt 是**交叉**的（最重要的一點）

上式有兩個不同的常數：**送出用 192、接收用 102**。所以伺服器端必須「交叉套用」：

| 動作 | 客戶端對應函式 | 伺服器要用的 salt |
|---|---|---|
| **檢查**客戶端送來的 byte 0 | `sub_724FA0`（客戶端送出） | **192** |
| **產生**自己送出的 byte 0 | `sub_724F30`（客戶端接收） | **102** |

若兩邊都用同一個常數，這套驗證就毫無意義；而若把檢查用的常數誤用成 102，
第一包仍會通過（它無條件接受），但推導出來的 `keyIdx` 是錯的，
**從第二包起全部被判為 header mismatch**。`server/src/net/packetSocket.ts` 用
`CHECK_SALT = 192` / `SEND_SALT = 102` 兩個具名常數，並有測試釘住這個不對稱性。

### 3.4 伺服器必須做的事

1. **第一包**的 byte 0 決定 `keyIdx`：
   若希望 `keyIdx = 0`，送 `b0 = (0 + 231) ^ (102 + 40) = 0xE7 ^ 0x8E = 0x69`。
   （`0xE7` 是 231；先前版本誤寫成 `0xE9`／`0x67`，已由
   `server/test/wire.test.ts` 的數值測試與端對端測試修正。）
2. 之後每一包 `n`（`n` 從 0 起算、代表客戶端已成功處理的包數）：
   `recvKeyState = (40 + 3n) & 0xFF`，`b0 = (keyIdx + 231) ^ (102 + recvKeyState)`。
3. 客戶端送來的每包 byte 0 應等於 `(keyIdx + 231) ^ (192 + 40 + 3m)`，
   `m` 為客戶端送出的包序。

> 只要 `keyState` 與 `keyIdx` 時序正確，byte 0 就自動正確；
> 這也是為什麼它是「滾動驗證」而不是固定 magic。

### 3.5 無法「重新同步」

byte 0 是從**每包前進 3** 的 `keyState` 推出來的，所以一旦漏收／重收一包，
後面的 header 全部對不上，而且**沒辦法從 header 本身救回來**（不知道差幾包）。
伺服器目前的處理是：回報錯誤並關閉該連線（錯誤訊息帶 `keyIdx`、`recvKeyState`
與包序，方便對照真實客戶端）。`BNB_STRICT_HEADER=0` 只略過 byte 0 檢查，
CRC 仍是對 `keyState` 算的，所以時序一亂照樣失敗——這個旗標其實幫不上忙，
真正的訊號是錯誤訊息裡的包序。

---

## 4. 密碼元件

### 4.1 CRC-32（poly `0x04C11DB7`，MSB-first）

`sub_6F2360` 產生 `dword_967CB0[256]`。已用 Python 重算 256 項：
**與標準非反射 CRC-32 表完全一致**（`table[1] = 0x04C11DB7`）。
注意：不是常見的反射版 `0xEDB88320`。

```c
uint32_t crc32(uint32_t seed, const uint8_t* p, int n) {   // sub_6F2400
    while (n--) seed = tbl[((seed >> 24) ^ *p++) & 0xFF] ^ (seed << 8);
    return seed;
}
```
seed 由呼叫端傳入（`keystate`），**無前置/後置補償**。

### 4.2 CRC-8（poly `0x107`，即 x⁸+x²+x+1）

`sub_6F24F0` 產生 `byte_967BB0[256]`（`table[1] = 0x07`）：

```c
uint8_t crc8(uint8_t seed, const uint8_t* p, int n) {      // sub_6F2590
    while (n--) seed = tbl8[seed ^ *p++];
    return seed;
}
```

### 4.3 位元組 XOR（僅用於替換表路徑與舊式明文）

| 寬度 | 讀取（解） | 寫入（加） | key |
|---|---|---|---|
| 1 | `sub_6F29C0` | `sub_6F2830` | `0x5A` |
| 2 | `sub_6F29D0` | `sub_6F2840` | `0xA569` |
| 4 | `sub_6F29F0` | `sub_6F2860` | `0x96CA5395` |
| 8 | `sub_6F2A20` | `sub_6F2890` | 低 32 bit `0x71B18589` |

整段版本：`sub_6F2AB0`（解）/ `sub_6F2900`（加），按 4/2/1 分塊，每塊用同一 key。

### 4.4 主 cipher：鏈式 XOR（`sub_720F10` / `sub_720FB0`）

```
k0 = keystate ^ 0x53351D9C
k(i+1) = k(i) - 0x63C63C63     (mod 2^32)

加密（sub_720F10）: out[i] = k(i) ^ in[i] ^ in[i-1]     (in[-1] = 0)
解密（sub_720FB0）: out[i] = k(i) ^ in[i] ^ out[i-1]    (out[-1] = 0)
```
尾端 1–3 bytes：以**最後一個明文 32-bit 字**的位元組（LSB 起）逐一 XOR。

**重要**：驗證順序是「先驗 CRC，再解密」——
`sub_7217C0` mode 1 先 `sub_720FB0` 解密到 buffer，但 CRC 是
`sub_6F2400(keystate, 密文)`。實測（`ref/protocol.py`）確認：
**CRC 與 CRC8 都對「密文」計算**。伺服器必須照此順序。

`ref/protocol.py` 已驗證：所有長度（含 0、1、5、9、12 bytes）加解密互為反函式。

---

## 5. 完整 degree-2 封包（伺服器實作規格）

伺服器 → 客戶端（`id` = 封包編號，`payload` = 應用層內容）：

```
off  size  value
 0    1    b0 = (keyIdx + 231) ^ (102 + recvKeyState)          §3.3
 1    1    0x00（保留）
 2    2    u16 = (2 + len(payload) + 1)                        body=id(2)+payload，+1 是 CRC
 4    2    u16 = id                                            ← 明文
 6    n    chain_xor(payload, sendKeyState)                    §4.4
 6+n  1    crc8(sendKeyState, 密文 payload)                     §4.2
```

客戶端 → 伺服器：同上，但 byte 0 用 `(keyIdx+231) ^ (192 + sendKeyState)`，
且 CRC 用**客戶端**的 sendKeyState。伺服器端要各自維護
`recvKeyState = 40 + 3×(收到的包數)`、`sendKeyState = 40 + 3×(送出的包數)`。

（`ref/protocol.py` 的 `build()` / `parse()` 已可完全互通。）

---

## 6. 錯誤碼（`CPacketSocket` 系列回傳值）

| code | 意義 | 來源 |
|---|---|---|
| 0 | OK | 全部 |
| 1 | 未連線（`this[7] == 0`） | `sub_7250D0` |
| 2 | 資料不足 / 長度不足 | `sub_7250D0` / `sub_7219D0` (−1) |
| 3 | 空封包 | `sub_7219D0` (0) |
| 5 | 超過最大封包 `0x1FFFE` | `sub_7250D0` |
| 6 | header byte 0 驗證失敗 | `sub_724F30` |
| 7 | 解碼失敗（CRC/長度） | `sub_7217C0` |
| 8 | 送出組裝失敗 | `sub_7252F0` |
| 10 | 對端關閉 | `CSocket::recv` |
| 11–14 | 緩衝區錯誤（14 = 擴張失敗） | `sub_7252F0` / `sub_7253C0` |

* 最大封包：`CPacketSocket` ctor 參數 `0x1FFFE`（131070）。
* 送出區塊：`0xC000`（49152）—— 超過時走 `sub_7252F0` 的倍增路徑，倍增 2 次仍不足則回 14。

---

## 7. 驗證狀態總表

| 項目 | 狀態 | 依據 |
|---|---|---|
| 全欄位大端序 | ✅ | 6 個讀寫器逐一確認 |
| 標頭佈局（4/8/5/7、body@+4、degree3 body@+6） | ✅ | `sub_7219D0`/`sub_7217C0`/`sub_721230` |
| connect 標頭（3/7/4/6、body@+3） | ✅ | `sub_722560`/`sub_722370`/`sub_721E00` |
| 長度欄位語意（degree2/3 = bodyLen+1） | ✅ | 同上 4 支互相對照 |
| CRC-32 表 = 標準 MSB 表 | ✅ 重算 256/256 相符 | `sub_6F2360` |
| CRC-8 poly 0x107 | ✅ | `sub_6F24F0` |
| 替換表 16×256、A = S⁻¹ | ✅ 4096/4096 相符 | `byte_8CE480` / `byte_8CF480` |
| keyState 每包 +3、初值 40 | ✅ | ctor `0x5FB053`、`sub_7250D0`、`sub_7252F0` |
| 握手 byte0 公式與 keyIdx 反推 | ✅ | `sub_724F30` / `sub_724FA0` |
| 鏈式 XOR 四種長度 round-trip | ✅ | `ref/protocol.py` |
| CRC 對密文計算 | ✅ | `ref/protocol.py` 交叉驗證 |
| 客戶端只用 degree 2 | ✅ | 所有 `CSendPacket` ctor |

---

## 5. 欄位遮罩（degree > 0）— 2026-12 修正

> 這一節是後期才補上的，修正了先前「degree 2 只有 chain XOR」的假設。
> 驗證方式：逐一比對讀寫器對，並以 `ref/protocol.py` 產生 200 組向量，
> `server/test/vectors.test.ts` 逐位元組比對通過。

### 5.1 為什麼會有這一層

`CReceivedPacketBase` / `CSendPacketBase` 的每個欄位讀寫器都有 **degree 分支**：

```c
// sub_721480（u16 寫入），這是原始碼的實際形狀
v6 = *(this + 7);                                   // degree
if (v6 != 0) {
    if ((unsigned)(v6 - 1) > 2)  sub_6F2620(p, a3); // degree >= 4（不可能）
    else                         sub_6F2840(p, a3); // degree 1/2/3 → ^0xA569
} else {
    sub_6F2620(p, a3);                              // degree 0 → 純大端
}
```

`degree == 0` 走**明文**（`sub_6F2620` 只是 `HIBYTE/LOBYTE`），
`degree == 1/2/3` 走**遮罩**（`sub_6F2840` = `^0xA569`）。
`sub_7228C0` / `sub_722920` / `sub_722990` 的讀取分支完全相同。

### 5.2 常數

| 型別 | 寫入函式 | 遮罩 | 讀取函式 |
|---|---|---|---|
| u8 | `sub_6F2830` | `b ^ 0x5A` | `sub_6F29C0` |
| u16 | `sub_6F2840` | `w ^ 0xA569` | `sub_6F29D0` |
| u32 | `sub_6F2860` | `w ^ 0x96CA5395` | `sub_6F29F0` |
| u64 | `sub_6F2890` | `hi ^ 0x71B18589`、`lo ^ 0x8589` | `sub_6F2A20` |
| str16 長度 | 同上 u16 | `len ^ 0xA569` | 同上 |
| str16 內容 / bytes | `sub_6F2900` | 見下 | `sub_6F2AB0` |

`sub_6F2900` / `sub_6F2AB0` 是**按長度分塊**的：

```
while (n >= 4) { word ^= 0x96CA5395 (大端) ; n -= 4 }
if (n == 2 or 3) { u16 ^= 0xA569 ; n -= 2 }
if (n == 1) { byte ^= 0x5A }
```

也就是說字串內容的遮罩**取決於它在封包中的起始位移與長度**，不是單純逐位元組。

### 5.3 封包 id 也是 u16 欄位

`CSendPacketBase::sub_7209C0(id)`（vtable +28）→ `(*vtable+36)()` → `sub_721480`，
所以 **wire 上的 id = `id ^ 0xA569`**；接收端在 `sub_722370` 之後才還原。
這與 degree 0 的 S 表代換是**兩套不同的機制**，不要混用。

### 5.4 CRC 的對象

`sub_721230` 的順序是：先 `sub_720F10`（chain XOR 寫進同一塊緩衝），
再對同一塊緩衝算 `sub_6F2400` / `sub_6F2590`（CRC32 / CRC8）。
因此 CRC 蓋的是**密文**，而密文的明文是**遮罩後**的欄位。
`buildPacket` 的輸入 payload 必須是「已遮罩」的形式（`new Writer(true)`）。

### 5.5 對照

| 項目 | degree 0 | degree 1/2/3 |
|---|---|---|
| 欄位 | 明文 | 遮罩 |
| 封包 id | S/A 表代換 | `^0xA569` |
| 本體 | 明文 | chain XOR |
| CRC | 無 | 有（對密文） |
| 客戶端是否使用 | 否 | **是（degree 2）** |

---

## 6. `CISmartStream`（"stream" 型別欄位）

有些 payload 欄位不是 `str16`，而是整個 `CISmartStream` 容器。客戶端讀取方式
（id 39 `sub_5CF04C`、id 11 `sub_5CF0D6`）：

```c
sub_722A70(pkt, &stream);   // 讀整段 payload 進 CISmartStream
sub_724C30(&stream, &str);  // 之後才從裡面取字串
```

### 6.1 線路格式

```
u32 bodyLen          ← 一般欄位遮罩（^0x96CA5395）
bodyLen bytes        ← 當成一段 byte run 遮罩（sub_6F2AB0）
  [0]     0x18       magic（sub_724640 檢查，錯就丟例外）
  [1..4]  u32 rest   = 旗標 bytes + data（"ssd 內部"的大端序，**不再遮罩**）
  [5]     u8 flag    0 = 原樣存放，1 = zlib（"1.1.4", windowBits 56）
  [6..]   data       flag=0：原始 bytes；flag=1：u32 原始長度 + zlib 串流
```

`rest` 的定義**隨 flag 改變**：`flag=0` 時 `rest = 1 + dataLen`（只有旗標 byte），
`flag=1` 時 `rest = 5 + compLen`（旗標 byte + u32 原始長度 + 壓縮資料）。
兩者都以 `rest` 的第一個 byte 為旗標，所以 `sub_7238D0` 的 `a3 - 1` 就是 data 長度。

要點：

* **長度與內容是兩種不同的遮罩單位**：長度是 u32 欄位（`^0x96CA5395`），
  內容是一整段 byte run（4/2/1-byte walk）。寫入時要分開處理，
  當成同一段去遮罩會讓 magic 變成 0x00（本專案就踩過這個坑）。
* body 內的整數／長度都是**大端序且不遮罩**——遮罩只存在於封包層。
* 容器內的 `u8`/`u16`/`u32`/字串讀取是 `sub_724A30` / `sub_724A50` /
  `sub_7245A0`，字串長度是 **u32**（不是 `str16` 的 u16）。
* 落盤時（`sub_723DD0`）會另外加 `"ssi1"` + u32 檢查碼，那是客戶端快取用的
  `channel2_??.ssd`，不會出現在網路上。

### 6.1.1 客戶端解壓（`sub_724640` → `sub_7238D0`）

```c
if (*buf != 0x18) throw "wrong magic number";          // 只驗 magic
if (rest != 0) sub_7238D0(this, buf + 5, rest);        // rest 已含旗標 byte
...
void sub_7238D0(int this, u8 *p, u32 n) {              // p[0] 就是旗標
  if (p[0] == 0) {                                     // 原樣
    len = n - 1; malloc(len); memcpy(dst, p + 1, len);
  } else if (p[0] == 1) {                              // zlib
    outLen = *(u32 *)(p + 1);                          // 只用來配置輸出緩衝
    inflate(dst, &n2 /* n2 初值 = outLen */, p + 5, n - 5);
  } else return p[0] - 1;                              // 其他值什麼都不做
}
```

兩個實作結論：

1. **旗標 0 不需要壓縮器**，就是 `memcpy`。伺服器送原樣資料（`notice(text)` 的預設）
   是合法的，客戶端不會嘗試 inflate。`flag=1` 只是省頻寬。
2. 容器內的 `rest` 尾巴（`p + 5 + compLen` 之後）會被 inflate 忽略，
   所以上表兩處長度的差異不會造成讀取偏移。

### 6.2 實作

* `server/src/protocol/cistream.ts` — `smartBody` / `smartBodyDeflated` /
  `smartStream` / `openSmartStream` / `SmartReader`
* id 39 的 notice 與 id 11 的 session notice 都走這個容器；
  舊版把 notice 當 `str16` 送出，客戶端會直接拋
  `[CISmartStream::SetBuffer] wrong magic number`。
