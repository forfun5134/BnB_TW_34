# BnB TW 3.4 — 封包結構：類別階層、派發架構、Opcode 全表

> 來源：`CA.exe`（VC++ 32-bit，imagebase `0x400000`）+ IDA/Hex-Rays 9.5 產出的
> `CA.exe.c`（796,228 行）。**本文件所有位址皆為 VA**，可用 `tools/pe.py` 直接讀原始位元組。
>
> 附帶產物
> * `docs/01-wire-protocol.md` — 位元組級線路格式（已用 `ref/protocol.py` round-trip 驗證）
> * `docs/00-README.md` — 全域地圖與實作決策
> * `ref/protocol.py` + `ref/tbl_8CE480.bin` / `ref/tbl_8CF480.bin` — 可執行的參考實作
> * `tools/annot.py`、`tools/pe.py` — 反編譯索引工具
> * `tools/outgoing2.json` — 205 個送出封包的欄位序列（本文件 §4 表格的機器可讀版）

---

## 0. 結論摘要

1. 遊戲協定是**自訂 TCP + 大端序 + 4/8/5/7 位元組標頭 + 自訂鏈式 XOR + CRC8/CRC32**。
2. **客戶端只使用 cipher degree 2**（標頭 5 bytes、CRC8 尾、body 從 +4 起）。
3. 封包 id 是 **u16**，在 body 的最前面；標頭內的長度欄位**不含標頭自身**。
4. Opcode 空間：**客戶端送出 205 個 id、伺服器送回 90 個 id**，全部列於 §4。
5. 客戶端→伺服器的封包**沒有型別物件**（直接 `CSendPacket` 寫欄位）；
   伺服器→客戶端才有 `CPacket<T,enGameServerPacket,Id>` 型別物件與 handler 派發。

---

## 1. 類別階層（已用 vtable + 建構子驗證）

```
CObject                        vftable 0x7FDCCC   dtor, toString
 └ CNamedObject                vftable 0x7FDCDC   + std::string name (+8)
    └ CMemBlock                vftable 0x827F10   +8 size, +12 data, +16 bufferType
       ├ CSendPacketBase       vftable 0x8279B4   +20 id, +24 cursor, +28 degree
       │  ├ CSendPacket        vftable 0x818EB4   (TCP)
       │  └ CSendPacketUDP     vftable 0x818F24   (UDP)
       └ CReceivedPacketBase   vftable 0x827A18   +20 id, +24 len, +28 cursor, +32 degree
          └ CReceivedPacketConnect  (connect framing, 少 1 byte 標頭)

CPacketSocket : CSocket, CObject            vftable 0x827BF4   (byte-level socket + framing)
 └ CClientSocket                            vftable 0x818DBC   +128 owner(CPacketStat)

CPacketCipherDegreeSelectorBase             vftable 0x7F97AC   +8 degree
 └ CPacketCipherDegreeSelector<enGameServerPacket..>  0x7F97BC  (degree = 3)
    └ CTypedPacket<enGameServerPacket>       vftable 0x7F97CC   +12 typeId, +16 payload …
       └ CPacket<T,enGameServerPacket,Id>   e.g. 0x7F97E0 (Id 73), 0x7F98BC (Id 186)

CPacketHandler<T,enum>                      vftable 0x8088BC
 └ CServerPacketHandler<T,enum>             vftable 0x8089AC
    └ CGameServerPacketHandler<T>           vftable 0x8089C0

CPacketDispatcher<enum enGameServerPacket>  vftable 0x81A768  → global `dword_8D8EC4`
CPacketFactory<enum enGameServerPacket>     vftable 0x81A630
CPacketFactory<enum enGeneralServerPacket>  vftable 0x81A620
```

### 1.1 `CMemBlock` 佈局（`this` = `DWORD*`）

| 位移 | 欄位 | 說明 |
|---|---|---|
| +0 | vptr | |
| +8 | size | 已配置容量 |
| +12 | data | 資料指標 |
| +16 | bufferType | 0 = `free/malloc`，1 = 記憶體池 `sub_72AAC0` |

`Alloc`(`sub_7270F0`) / `Free`(`sub_727060`) / `ReAlloc`(`sub_727200`)；
錯誤 bufferType 會印 `"Wrong BufferType. …"`。

### 1.2 `CSendPacketBase` 的寫入介面（vtable slot = 位移/4）

| slot | 位移 | 函式 | 寫入型別 |
|---|---|---|---|
| 7 | +28 | `sub_7209C0` | 設定 id（並清 cursor） |
| 8 | +32 | `sub_720A40` | u8 |
| 9 | +36 | `sub_720A60` | u16 |
| 10 | +40 | `sub_720A80` | u32 |
| 11 | +44 | `sub_720AA0` | u32 ×2 |
| 12 | +48 | `sub_720AD0` | u64 |
| 13 | +52 | `sub_720AF0` | u32,u32 |
| 14 | +56 | `sub_720B20` | bytes（長度由呼叫端給） |
| 15 | +60 | `sub_720B50` | ? |
| 16 | +64 | `sub_7213F0` | u8（會擴張緩衝區） |
| 17 | +68 | `sub_721480` | u16 |
| 18 | +72 | `sub_721510` | u32 |
| 19 | +76 | `sub_7215A0` | u64 |
| 20 | +80 | `sub_722DC0` | `str16`（u16 長度 + bytes，>0x7FFF 視為空） |
| 21 | +84 | `sub_722EE0` | `blob16`（同上，但用 `sub_720F10` 加密） |
| 22 | +88 | `sub_721620` | bytes |
| 23 | +92 | `sub_7216B0` | blob（有 4-byte 長度前綴的 variant） |

→ **這就是所有「客戶端送出封包」欄位型別的判讀依據**（§4 表格用同一個對照）。

### 1.3 `CReceivedPacketBase` 的讀取介面（所有 handler 共用）

| 函式 | 讀取 | 說明 |
|---|---|---|
| `sub_7228C0` | u8 | |
| `sub_722920` | u16 | **也是 opcode 讀取器** |
| `sub_722990` | u32 | |
| `sub_7229F0` | u64 | |
| `sub_722A50(pkt, dst, n)` | n bytes | |
| `sub_722A70` | CISmartStream | |
| `sub_722A90` | 8×u16 | |
| `sub_722B00` | 6×u16 + u32 | |
| `sub_721B80` | raw copy | |
| `sub_721BE0` | blob（4-byte 長度前綴） | |

**每個 handler 內「讀取呼叫的出現順序」就是線路上的欄位順序** —— 這是本文件
§4-B 欄位表格的推導方法（腳本 `tools/outgoing2.py` 自動化）。

---

## 2. 封包派發架構（伺服器 → 客戶端）

```
CClientSocket::sub_5FB141  (vtable slot 14)
  └ CPacketSocket::sub_7251E0   → 取出一個完整封包
      └ CReceivedPacketConnect / CReceivedPacketBase::sub_7217C0  → 解出 id + payload
          └ CMainWnd::sub_6341F4 (dispatch entry, vtable slot …)
              ├ sub_6341C2(dword_92177C)   → general-server dispatcher
              ├ sub_634190(dword_8D8EC4)   → game-server dispatcher
              └ *(this+45) → vtable+184    → 目前 stage 的 handler
```

### 2.1 兩個 dispatcher 與 73 / 186 兩個型別封包

`CPacketDispatcher`（`dword_8D8EC4`，ctor `0x6287D2`，28 B）內含
`CPacketFactory`（+32/+40，vftable `0x81A630` 遊戲 / `0x81A620` 一般）。

只有**兩個** id 有「型別化封包」：

| id | 型別 | 讀取函式 | 註冊點 |
|---|---|---|---|
| **73** | `CPacket<PUserInfoResult,enGameServerPacket,73>` | `sub_4374A5`（vtable slot +52） | `sub_4E0C46(dword_8D8EC4, this, 73, sub_4DB0BC)` @`0x4E0CBB` |
| **186** | `CPacket<PTimebombServer,enGameServerPacket,186>` | `sub_43852F` | `sub_4E0C46(…, 186, sub_542762)` @`0x542A80` |

兩者的 handler 都是 `(*(vtable+12))(this, packet)`（`sub_4DB0BC` / `sub_542762`），
即 `CServerPacketHandler` 的 slot 3。**其餘 88 個 id 全走 `CStage::sub_4E1393` 的
手工 if/switch 派發**（§2.2）。

> 換句話說：不要去找「opcode 註冊表」——客戶端只有 2 筆註冊，
> 真正的 dispatch table 是 `CStage::sub_4E1393` 這支 605 行的函式。

### 2.2 `CStage::sub_4E1393`（vtable slot +204）的派發表

完整還原見 §4-A。實作要點：

* 進入點讀 `id = (u16)sub_722920(pkt)`（消耗 2 bytes）。
* 分支是**手工的二分 if 鏈 + switch**，id 對應的處理函式是**靜態綁定**。
* 未命中的 id 會落到 `LABEL_152`：依序把封包交給
  `dword_8D2768+8`、`dword_8D89E8`、`dword_8D89EC`、`dword_8D29F8`、`dword_8D8EB0`
  這 5 個「旁聽者」（component/子視窗）繼續嘗試處理。
* 有 6 個 id 走 **vtable 虛擬呼叫**（給各 stage 覆寫）：
  `13→+192`、`14→+200`、`19→+220`、`21→+212`、`31→+224`、`188→+304`、
  `213→+236`、`232→+244`、`260→+324`。

---

## 3. 應用層封包內容（特殊 id）

### 3.1 id 73 — `PUserInfoResult`（size `0x25C` = 604 bytes）

最複雜的封包：讀 `u32 count`，`count != 0` 時讀一長串固定欄位，
並受到版本閘門（`sub_6550AD(ver)`）控制：

| 讀取 | 型別 |
|---|---|
| `sub_43732D` ×N | 依 `*(this+24)`（degree）決定來源；u32/u16/u8/str 混用 |
| `sub_6550AD(8)` | 版本 ≥ 8 → 10 次 × 3 欄位 |
| `sub_655101(4, …)` | 版本旗標 |
| `sub_6550AD(30)` | 版本 ≥ 30 → 尾端 2×u32 |

`PUserInfoResult` ctor = `sub_4DC14E` 的 `malloc(0x25C)`。

### 3.2 id 186 — `PTimebombServer`（size `0x24`）

`PTimebombServer::possible_ctor_or_dtor`（`malloc(0x24)`）+ `sub_43852F` 讀取。

### 3.3 版本閘門 `sub_6550AD(n)`

回傳「目前資料版本 ≥ n」。伺服器必須知道客戶端版本，否則 73 號封包會讀錯長度
→ 直接斷線。**這是實作時最容易出錯的一點**，建議先只實作 73 號的
「count = 0」路徑（即只送空的使用者資訊）以確保連線。

---

## 4. Opcode 完整清單

### 4-A. 伺服器 → 客戶端（incoming）

由 `CStage::sub_4E1393`（vtable +204）派發。`vtable+N` 表示走 stage 虛擬函式，
由各 stage（Lobby/Game/Chat/Session…）覆寫。

| id | 處理函式 | 備註 |
|---|---|---|
| 9 | `sub_4DAA8D` |  |
| 10 | `sub_65D2A1` |  |
| 12 | `sub_65D0EF` |  |
| 13 | `vtable+192` |  |
| 14 | `vtable+200` |  |
| 16 | `sub_4DD3B1` |  |
| 18 | `vtable+196` |  |
| 19 | `vtable+220` |  |
| 21 | `vtable+212` |  |
| 31 | `vtable+224` |  |
| 48 | `sub_4BF108` |  |
| 53 | `noop（只清 cursor）` |  |
| 58 | `sub_6631B1` |  |
| 61 | `sub_4DB638` | 兩個 id 共用同一個 handler |
| 64 | `sub_4DB638` | 兩個 id 共用同一個 handler |
| 65 | `sub_4DB594` |  |
| 66 | `sub_4DB677` |  |
| 68 | `sub_4C50F2` |  |
| 72 | `sub_4C5051` |  |
| 73 | `CPacket<PUserInfoResult,73>::Read` | **型別化封包、最複雜**（§3.1） |
| 78 | `sub_4DB48D` |  |
| 79 | `sub_4DB449` |  |
| 81 | `sub_4DB987` |  |
| 91 | `sub_4DB9A9` |  |
| 100 | `sub_4DBE0A` |  |
| 124 | `sub_4DCE4B` |  |
| 125 | `sub_4DB54F` |  |
| 186 | `CPacket<PTimebombServer,186>::Read` | **型別化封包**（§3.2） |
| 188 | `vtable+304` |  |
| 189 | `sub_4DB3E7` |  |
| 191 | `sub_4DBE57` |  |
| 192 | `sub_4BBE30` |  |
| 196 | `sub_4DB622` |  |
| 198 | `sub_4DB62D` |  |
| 201 | `sub_4DB5DB` |  |
| 204 | `sub_4DB643` |  |
| 206 | `sub_50BED9` |  |
| 207 | `sub_5515D9` |  |
| 208 | `sub_4DEF00` |  |
| 211 | `sub_4DB8F5` |  |
| 213 | `vtable+236` |  |
| 224 | `sub_4DB992` |  |
| 232 | `vtable+244` |  |
| 235 | `sub_4DBDE4` |  |
| 237 | `sub_4DC567` |  |
| 240 | `sub_4C5168` |  |
| 248 | `sub_4DBE62` |  |
| 250 | `sub_63FA88` |  |
| 251 | `sub_63DD3F` |  |
| 252 | `sub_63FD1D` |  |
| 253 | `sub_63FC3C` |  |
| 254 | `sub_63FCE9` |  |
| 256 | `sub_4DB778` |  |
| 260 | `vtable+324` |  |
| 263 | `inline（寫 dword_8D1AC0+156）` |  |
| 267 | `sub_4DBF1D` |  |
| 268 | `sub_4DD5B0` |  |
| 269 | `sub_4DAAA7` |  |
| 280 | `sub_4DE88D` |  |
| 294 | `sub_5B735C` |  |
| 295 | `sub_5BDDF3` |  |
| 297 | `sub_5BBBC3` |  |
| 298 | `sub_4DFC86` |  |
| 299 | `sub_5BC339` |  |
| 300 | `sub_5BBBB8` |  |
| 301 | `sub_5BBC12` |  |
| 302 | `sub_5B5A54` |  |
| 303 | `sub_5B5A5F` |  |
| 305 | `sub_5BE8B7` |  |
| 306 | `sub_5B78E7` |  |
| 309 | `sub_5BC7C1` |  |
| 311 | `sub_4E0571` |  |
| 312 | `sub_5BD11B` |  |
| 314 | `sub_5AF54A` |  |
| 315 | `sub_4E092D` |  |
| 316 | `inline（guild 封鎖）` |  |
| 317 | `sub_4DBF28` |  |
| 318 | `sub_4DC913` |  |
| 319 | `sub_4E11B6` |  |
| 320 | `sub_4DC9E8` |  |
| 322 | `inline（echo 363）` |  |
| 326 | `inline（echo 363）` |  |
| 362 | `inline（TimeGift 選人）` |  |
| 363 | `sub_4DBFD2` |  |
| 364 | `sub_4DF80E` |  |
| 365 | `sub_4DC058` |  |
| 366 | `sub_4DC046` |  |
| 367 | `sub_4DC06A` |  |
| 374 | `vtable+216` |  |
| 381 | `sub_630792` |  |

### 4-B. 客戶端 → 伺服器（outgoing）

`payload 欄位序列` = 依 `CSendPacketBase` 寫入呼叫順序還原的線路欄位型別。
`u8/u16/u32/u64` 皆為大端序；`str16`/`blob16` = u16 長度 + bytes。

| id | 建構點 | payload 欄位序列 |
|---|---|---|
| 3 | `0x4b1a3f` | `u64 u8` |
| 4 | `0x4b1cae` | `u8 u64 u64 u8 u64 u64 u8 u8 u64 u8 u64 u64 u8 u64 u8 u64 u8 u64` |
| 5 | `0x4c1124` | `u8 u32 u16 u16` |
| 6 | `0x4e75e8` | `u8 u64 u32` |
| 7 | `0x62d843` | `u64` |
| 8 | `0x65879d` | `u8 u32 bytes` |
| 9 | `0x4db48d` | `u32` |
| 10 | `0x5cfa34` | `u64 u32` |
| 11 | `0x4e7e6a` | `u8 u64 u64 u64 u64 u64 u32 u32 u8` |
| 12 | `0x4ce82e` | `—` |
| 13 | `0x62f4f7` | `u32 u32 u32 u32` |
| 20 | `0x4cf61d` | `u64 u64 u64 u32 u8 u64` |
| 21 | `0x4d6f47` | `u16 u32 u64 u8 u64` |
| 22 | `0x453f3b` | `u8 u16 u16 u8 u32 u8 u64` |
| 29 | `0x4778c7` | `u64 u64 u64` |
| 32 | `0x5cb203` | `u8 u64 u64 u8 u32` |
| 34 | `0x4b7eb9` | `u8 u64` |
| 35 | `0x4b83f6` | `u64 u64 u64 u64 u64 u8 u64 u64` |
| 36 | `0x4b8fd3` | `u64 u64 u8` |
| 37 | `0x577b7d` | `u8 u8 u64 u32 u8 u32` |
| 43 | `0x5a3b6a` | `u8 u32 u32` |
| 44 | `0x59f41b` | `u8 u32 u32` |
| 45 | `0x4b0bcb` | `u64 u64 u64 u64` |
| 64 | `0x4c4798` | `u16` |
| 65 | `0x598bb3` | `u8 u64 u64 u8 u64 u8 u64 u64 u8 u8 u64` |
| 66 | `0x5b9eb6` | `u64 u8 u64 u8` |
| 67 | `0x4e3eeb` | `u16 u32` |
| 68 | `0x4cc4b0` | `u64` |
| 70 | `0x4d185e` | `u8 u64 u8 u64 u8 u64 u8 u64` |
| 71 | `0x4c6177` | `u8` |
| 72 | `0x4c2765` | `u8 u8 u8 u64 u8 u64` |
| 73 | `0x4dbd68` | `u8 u8` |
| 74 | `0x67698a` | `u8 u8` |
| 75 | `0x4f0d01` | `u8 u64 u64 u8 u8 u8 u8 u8 u64 u8 u8 u8` |
| 76 | `0x5ec6b5` | `u16 u32 u8 u64 u8 u8 u8` |
| 77 | `0x4e86e4` | `u8 u8 u8` |
| 78 | `0x62f476` | `—` |
| 79 | `0x4c4815` | `u16` |
| 80 | `0x4f2d3a` | `u8 u8 u8 u32` |
| 81 | `0x584602` | `u16 u32` |
| 82 | `0x4db48d` | `u32` |
| 83 | `0x4fdddb` | `u64 u64 u8 u8` |
| 85 | `0x4fcf18` | `u8 u32` |
| 86 | `0x4f9562` | `u16 u32` |
| 87 | `0x4d9fbe` | `u8` |
| 88 | `0x4da048` | `u8 u8` |
| 89 | `0x505bd7` | `u8 u8 u8 u8` |
| 90 | `0x4da0c5` | `u8` |
| 91 | `0x4d69c8` | `u32 u8` |
| 92 | `0x4d6180` | `u32 u8` |
| 93 | `0x4fd1c5` | `u32` |
| 94 | `0x4d6f47` | `u16 u32 u64 u8 u64` |
| 95 | `0x51cb58` | `u8 u8 u8 u16 u8 u64` |
| 96 | `0x4f7858` | `u8 u8` |
| 97 | `0x4cf61d` | `u64 u64 u64 u32 u8 u64` |
| 98 | `0x4dab2e` | `u8` |
| 99 | `0x4d4213` | `u8 u16 u32 u32 u32` |
| 100 | `0x5c37ad` | `u8` |
| 101 | `0x5c42f1` | `u64` |
| 103 | `0x593dfd` | `u8 u8 u8 u8 u8 u8` |
| 104 | `0x4e1d7c` | `u16 u32 u8` |
| 105 | `0x488713` | `u64 u16 u8 u64 u8 u64 u64` |
| 106 | `0x4bb968` | `—` |
| 109 | `0x459d15` | `u16 u8 u8 u16 u16 u16 u32` |
| 113 | `0x51a1a2` | `u8 u16 u16 u8 u16 u16 u32 u32 u8 u16 u16 u32 u32` |
| 114 | `0x548d82` | `u16 u16 u16 u8 u8` |
| 115 | `0x552f46` | `u16 u16` |
| 116 | `0x55217b` | `u16 u16` |
| 117 | `0x559be5` | `u16 u16 u8 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u8 u8 u16 u16 u16 u16 u16 u16 u16 u8 u16 u16 u16 u16 u8 u16 u16 u16 u16` |
| 118 | `0x516b45` | `u16 u8 u8 u8 u8 u8 u16 u8 u8` |
| 122 | `0x518caa` | `u8 u8 u8 u8` |
| 123 | `0x452b11` | `u8 u64` |
| 124 | `0x452fc9` | `u8 u8 u8` |
| 126 | `0x51a70f` | `u8 u8 u8 u8` |
| 127 | `0x548bf5` | `u8` |
| 128 | `0x516906` | `u8` |
| 129 | `0x450204` | `u8 u8 u8 u8 u8 u8` |
| 130 | `0x51a93e` | `u8` |
| 131 | `0x51a83a` | `u8` |
| 132 | `0x520b4f` | `u16 u16 u8 u8 u8 u8` |
| 133 | `0x51d530` | `u8 u16 u16 u8 u16 u8 u8` |
| 134 | `0x546dff` | `u8 u32 u32 u8 u8` |
| 136 | `0x5176ea` | `u32 u32 u32 u32 u32` |
| 137 | `0x5fb44c` | `u16 bytes` |
| 138 | `0x5fc494` | `u16 u32` |
| 139 | `0x514bc6` | `u8 u8 u8 u8` |
| 140 | `0x533807` | `u8 u8 u8 u8 u8 u8 u8 u8` |
| 141 | `0x53401d` | `u8` |
| 142 | `0x608911` | `u8 u8 u8` |
| 144 | `0x60a86f` | `u64 u8 u8` |
| 145 | `0x53b635` | `u8` |
| 146 | `0x5167ab` | `u8` |
| 147 | `0x542671` | `u8 u8` |
| 148 | `0x5fe581` | `u8 u32 u8 u8` |
| 149 | `0x439531` | `u8 u8 u32 u8 u32` |
| 150 | `0x5fe581` | `u8 u32 u8 u8` |
| 151 | `0x4f8958` | `—` |
| 154 | `0x45a05e` | `u16 u16` |
| 155 | `0x55868c` | `u16 u16 u32 u16 u16 u16 u16 u8 u8 u8 u8 u8 u8 u8 u8 u32` |
| 156 | `0x561c45` | `u16 u16 u16 u16 u16 u16` |
| 157 | `0x50f769` | `u16 u16 u16 u16 u16 u16` |
| 158 | `0x4f89af` | `—` |
| 159 | `0x561b10` | `u8 u16 u16` |
| 258 | `0x6186bd` | `—` |
| 264 | `0x4ef2d0` | `—` |
| 272 | `0x5844f1` | `u8` |
| 274 | `0x602373` | `u32 u64 u32` |
| 275 | `0x619d29` | `u8 u16 u32 u32` |
| 277 | `0x593dfd` | `u8 u8 u8 u8 u8 u8` |
| 278 | `0x63e8ac` | `u8 u8 u8 u32 u64` |
| 279 | `0x4a77dc` | `u8 u8 u32 u64` |
| 280 | `0x618615` | `—` |
| 281 | `0x60cf5b` | `—` |
| 282 | `0x61875c` | `—` |
| 283 | `0x57a0bb` | `u32 u64 u64 u64 u64 u8` |
| 284 | `0x4aa48d` | `u64 u64` |
| 285 | `0x50903b` | `—` |
| 286 | `0x610886` | `u32 u32` |
| 287 | `0x4df000` | `u8 u64 u64 u8 u64 u64 u8 u64 u64` |
| 288 | `0x63affb` | `—` |
| 289 | `0x639d3a` | `u32` |
| 291 | `0x585efa` | `u32 u32 u32 u32 u32 u64 u64` |
| 292 | `0x598df5` | `u64` |
| 293 | `0x58d1eb` | `u64 u64 u64` |
| 297 | `0x4e2c22` | `—` |
| 299 | `0x4c487e` | `—` |
| 300 | `0x499935` | `u64 u64 u64` |
| 301 | `0x66d3f8` | `u64 u8 u64 u8` |
| 302 | `0x498569` | `u64 u32` |
| 303 | `0x497da0` | `u64` |
| 304 | `0x4ef2d0` | `—` |
| 305 | `0x4de3f0` | `u64 u8 u8` |
| 306 | `0x4dcd28` | `u8` |
| 307 | `0x63dcd3` | `u8 u64 u64` |
| 308 | `0x63da1c` | `u8 u8` |
| 309 | `0x63e8ac` | `u8 u8 u8 u32 u64` |
| 310 | `0x647dc8` | `u32` |
| 311 | `0x643199` | `—` |
| 313 | `0x612c03` | `u32 u64 u64 u64 u8 u8` |
| 314 | `0x4c48b5` | `—` |
| 315 | `0x646201` | `u8 u32 u32 u32 u32` |
| 316 | `0x6451e1` | `u8` |
| 318 | `0x643138` | `u32 u8` |
| 320 | `0x57780c` | `u8` |
| 321 | `0x577b7d` | `u8 u8 u64 u32 u8 u32` |
| 324 | `0x5dee00` | `u8 u8` |
| 325 | `0x4d27ea` | `u64 u64` |
| 326 | `0x4de6c3` | `u8 u8` |
| 327 | `0x5decbd` | `u8` |
| 328 | `0x5dd664` | `u8 u8 u16 u8` |
| 329 | `0x5e2669` | `u32 u32` |
| 330 | `0x5db948` | `u32` |
| 331 | `0x5dba7a` | `u64 u16 u8` |
| 332 | `0x5df3ea` | `u8 u32` |
| 333 | `0x5e491f` | `u32` |
| 335 | `0x5bccd0` | `u8 u32` |
| 336 | `0x5aa269` | `u64 u32 u8 u8` |
| 337 | `0x5b5b42` | `u32 u16` |
| 338 | `0x5b8c89` | `u8 u32 u32 u8 u32 u64 u64` |
| 339 | `0x5b4334` | `u8 u32 u64 u8 u32 u64 u16` |
| 340 | `0x5b882f` | `u64 u32` |
| 341 | `0x5ba0e0` | `u64 u32` |
| 342 | `0x5adb8b` | `u64 u64 u64 u64 u64 u32` |
| 343 | `0x5aa412` | `u64 u64` |
| 344 | `0x5b9fce` | `u32 u64` |
| 345 | `0x5b9dd6` | `u32 u32 u32` |
| 346 | `0x5af6c2` | `u32 u32 u32` |
| 347 | `0x5b0e34` | `u64 u32 u32` |
| 348 | `0x5bc7c1` | `u64 u32` |
| 349 | `0x5acdc9` | `u64 u64` |
| 350 | `0x5c1ae2` | `u64 u64 u64 u32` |
| 352 | `0x5b0968` | `u32 u8 u64 u32 u64` |
| 353 | `0x5c1ae2` | `u64 u64 u64 u32` |
| 354 | `0x5c173b` | `u64 u64 u32 u32` |
| 355 | `0x5bfed0` | `u64` |
| 356 | `0x5b1fcb` | `u32 u64 u32 u32` |
| 357 | `0x4e0571` | `u8 u64 u64 u8 u64 u64 u8 u64 u64 u8 u64 u64` |
| 358 | `0x4dbf28` | `u32` |
| 359 | `0x4dc9e8` | `u32` |
| 363 | `0x4e1393` | `u32 bytes` |
| 364 | `0x488713` | `u64 u16 u8 u64 u8 u64 u64` |
| 365 | `0x4db48d` | `u32` |
| 366 | `0x5ee8b4` | `—` |
| 367 | `0x5f08bf` | `—` |
| 368 | `0x5e9ba6` | `—` |
| 371 | `0x5e6595` | `u8 u64` |
| 373 | `0x5ea44f` | `u16 u8 u16 u8 u64` |
| 374 | `0x5e9547` | `u16 u8` |
| 375 | `0x5ebb42` | `u16 u8 u8` |
| 376 | `0x5e632c` | `u16 u32 u8 u8` |
| 377 | `0x60278f` | `u32 u32` |
| 378 | `0x5ee11e` | `u16` |
| 379 | `0x5eba2c` | `u16 u16` |
| 380 | `0x5ef20b` | `u16 u16 u8` |
| 382 | `0x5eb200` | `u8 u8 u16 u8 u8` |
| 383 | `0x60278f` | `u32 u32` |
| 384 | `0x436d08` | `u8 u32 u32 u64 u64` |
| 385 | `0x5cf2cd` | `u8` |
| 386 | `0x5cf44a` | `u8 u8 u8` |
| 387 | `0x5d0728` | `u8 u8 u64` |
| 388 | `0x4e4e45` | `—` |
| 389 | `0x630792` | `u32` |
| 391 | `0x5e9a2e` | `u8` |
| 392 | `0x5fa01b` | `u16 u8` |
| 394 | `0x473b9d` | `u16` |
