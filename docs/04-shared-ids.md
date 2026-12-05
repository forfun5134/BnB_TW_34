# 共享 id 的兩個方向：68 個 id 的欄位不同（未驗證假設的公開清單）

## 這是什麼問題

「id」不是方向性的。同一個 id 可以有兩種不同的封包：客戶端送出的，和伺服器送出的。
伺服器若把一個 id 的 *單一* schema 當成雙向通用，就會在另一個方向錯位。

這個專案原本就是這樣做的——`server/src/protocol/opcodes.ts` 有 `OUTGOING` 與
`INCOMING` 兩張表，但它們都是「每個 id 一筆」。文件從未把「同 id 雙向」列出來，
所以沒人檢查過兩邊是否一致。

## 機器算出來的現況

`tools/direction_diff.json`（由 `tools/direction_diff.py` 產生，屬於 `regen.sh`）：

* 兩個方向都有記錄的 id：**107**
* 其中兩邊欄位序列**不同**的：**68**

清單（`id`: 客戶端→伺服器 / 伺服器→客戶端）：

| id | 客戶端 → 伺服器 | 伺服器 → 客戶端 |
|---|---|---|
| 3 | `str16 u8` | `u16 u16` |
| 4 | `u8 str16 str16 u8 str16 str16 u8 u8 str16 u8 str16 str16 u8 str16 u8 str16 u8 str16` | `u8 u8 u8 u8 u16 u16 u8 u8 u8 u16 str16 u8 u32 u32 str16 str16 str16 u8 str16 u32 u8 u16 u8 u16 u16 u32 u8 u8 u16` |
| 5 | `u8 u32 u16 u16` | `u8 u8` |
| 6 | `u8 str16 u32` | `u8` |
| 7 | `str16` | `u8 str16 u8 u32 u32 u16` |
| 8 | `u8 u32 bytes` | `u16 u16` |
| 11 | `u8 str16 str16 str16 str16 str16 u32 u32 u8` | `stream` |
| 20 | `str16 str16` | `str16 str16 u8` |
| 22 | `u8 str16` | `str16` |
| 29 | `str16 str16 str16` | `u8 u8 u32 u32 u32 u32 u32 str16 u8` |
| 43 | `u8 u32 u32` | `u8 u8` |
| 44 | `u8 u32 u32` | `u8` |
| 45 | `str16 str16 str16 str16` | `u8 str16 str16 str16` |
| 65 | `u8 str16 str16 u8 str16 u8 str16 str16 u8 u8 str16` | `stream` |
| 66 | `str16 u8` | `stream` |
| 67 | `u16 u32` | `u16 u8` |
| 68 | `str16` | `u16 u8` |
| 70 | `u8 str16` | `u16 u8` |
| 71 | `u8` | `u16 u8` |
| 72 | `u8 u8 u8 str16 u8 str16` | `u16 u8` |
| 74 | `u8 u8` | `u8 str16 u8 u32 str16 u16 str16 u8` |
| 79 | `u16` | `u32` |
| 80 | `u8 u8 u8 u32` | `u8 u8 str16` |
| 91 | `u32 u8` | `u8 u32` |
| 100 | `u8` | `u16` |
| 104 | `u16 u32 u8` | `u8 u32` |
| 109 | `u16 u8 u8 u16` | `u8` |
| 113 | `u8 u16 u16` | `u8 str16 str16 str16` |
| 116 | `u16 u16` | `str16` |
| 117 | `u16 u16 str16` | `u8 u8 u8 u8 u16` |
| 118 | `u16 u8 u8 u8 u8 u8` | `u8 u16 u16` |
| 122 | `u8 u8 u8 u8` | `u8 str16 u16 u16 u8` |
| 123 | `u8 str16` | `u8` |
| 124 | `u8 u8 u8` | `u8 u32 str16` |
| 139 | `u8 u8 u8 u8` | `u8 u16 u8 u32` |
| 140 | `u8 u8 u8 u8 u8 u8 u8 u8` | `u16 u8 u32 u32 u32 u8 u8 u8 u8 u8 u8 u8 u16` |
| 142 | `u8 u8 u8` | `u8 u16 u8 u8 u8 u8` |
| 144 | `str16 u8 u8` | `u8 u8 u8 u8 u8` |
| 145 | `u8` | `u8 u8 u8` |
| 272 | `u8` | `u16 u16 u16` |
| 274 | `u32 str16 u32` | `str16 u8 u8` |
| 275 | `u8 u16 u32 u32` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 277 | `u8 u8` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 278 | `u8 u8 u32 str16` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 279 | `u8 u8 u32 str16` | `u8 u8 u16 u16 u32 u32 u32 str16` |
| 284 | `str16 str16` | `u16 u32` |
| 287 | `u8 str16 str16` | `u16 u32 u32` |
| 289 | `u32` | `str16 u32 u32` |
| 291 | `u32 u32 u32 u32 u32` | `u32 u32` |
| 292 | `str16` | `u16 u32 str16 str16 u8 u16 u32 str16 u32 u32 u16 u32` |
| 293 | `str16 str16 str16` | `u16 u32 str16 str16 u8 u16 u32 str16 u32 u32 u16` |
| 301 | `str16 u8` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 302 | `str16 u32` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 303 | `str16` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 306 | `u8` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 307 | `u8 str16 str16` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 308 | `u8 u8` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 309 | `u8` | `u32 str16 str16 str16 u8 u32 u16 str16 u32 u16 u32 u32` |
| 310 | `u32` | `str16 str16 u32` |
| 318 | `u32 u8` | `u16 u32 u32` |
| 332 | `u8 u32` | `u16 bytes` |
| 342 | `str16 str16 str16 str16 str16 u32` | `u8 u32 u8 u8 u8 u8 u8` |
| 353 | `str16 str16` | `u8 u32 u8` |
| 356 | `u32 str16 u32 u32` | `u8 u32 u8` |
| 357 | `u8 str16 str16` | `u8 u8` |
| 358 | `u32` | `u8 u8 u8` |
| 359 | `u32` | `u8 u8 str16 u32 u8 u8 str16` |
| 364 | `str16 str16` | `u8 u8 u8 u32 u16 u32 u32` |

## 已逐一讀 C 驗證的例子

這些不是猜的，是讀出來的，而且**兩邊都讀**：

**id 5**
```
客戶端 sub_4C1124: u8, u32, u16, u16         (送)
伺服器 sub_5CE20D: u8 狀態碼                  (收)
```
`sub_5CE20D` 第二個 `sub_7228C0` 在 `v2 != 0 && v2 != 1` 的分支裡，不是無條件讀取，
所以無條件欄位只有 1 個 `u8`。兩邊都是真的，只是不同封包。

**id 64 與 79**（兩個 id 都同時有送與收，而且都不對稱）
```
64  送: sub_4C4798(this, ±1) -> u16(*(this+1047) + a2)，*(this+1049)=1 只送一次
    收: CStage `v3 == 64` -> sub_4DB638 -> sub_61D6AF -> sub_722A70(a2, stream) + 項目迴圈
79  送: sub_4C4815(this, ±1) -> u16(*(this+2095) + a2)，*(this+2096)=1 只送一次
    收: sub_4DB449 讀一個 u32，與本地值 sub_65CC09(dword_8D275C) 比較，相等才呼叫
        sub_65D2A1 + sub_661200
```
> 這裡有**兩個**未解的矛盾，都還沒有封包可以裁決：
>
> 1. **79 的寬度**：送的端寫 `u16`，收的端讀 `u32`。可能的解釋是：(a) `sub_722990`
>    在 `sub_4DB449` 裡取的其實不是同一個欄位，(b) 79 還有別的寫入點沒被
>    `outgoing3.py` 找到，(c) 兩個 79 是不同的封包。
> 2. **64 到底是不是「上傳」**：`sub_4C4798` 的 `a2` 是 `±1` 常數，被加上的
>    `*(this+1047)` 才是真正的數值；`*(this+1049)=1` 是一次性旗標。所以它更像
>    「回報一次超時狀態」而不是心跳。伺服器目前把收到的 `u16` 原樣回傳 64，
>    這只是一個**佔位行為**——它不會假裝知道更多，但也不是從 C 推出來的正確答案。
>
> 本輪曾經把 `on(64)` 改成回 79（理由是「79 是回覆」），**已撤回**：79 自己也由
> 客戶端 `sub_4C4815` 建構，所以它不是伺服器專用的回覆。這正是「先查清楚再改」
> 的反例，e2e 測試（期待 64 回 64）把它擋下來了。

## 為什麼這很重要

`server/src/handlers/*.ts` 送出的每個封包都用 `OUTGOING`/`INCOMING` 的 schema 組裝。
如果某個 id 的入向 schema 被當成出向用（或反之），長度就錯了，客戶端會讀到垃圾後
靜默斷線——正是這一輪在 id 64 上差點發生的錯。

## 待辦

1. 68 個 id 全部逐一確認「差異是真的雙向不同」，而不是其中一邊抽錯。
2. 把結果寫成第三張表（client→server / server→client 分開），而不是兩張同 id 的表。
3. 找出 id 79 的 `u16` vs `u32` 矛盾。
