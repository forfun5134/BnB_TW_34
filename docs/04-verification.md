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

輸出範例（測試資料）：

```
=== connection 10.0.0.5:40000 ===
  client -> server  id=4 len=12 u8=0 [schema ran out]
  server -> client  id=30 len=9 [CChatStage sub_4CBCAD] u16=1 raw=a56896cf3bf0c90535
```

* 兩個方向都會**解欄位**：`client -> server` 用 `OUTGOING`（寫入順序），
  `server -> client` 用 `INCOMING`（客戶端 handler 的讀取順序），
  並且都會印出 stage / handler 名稱。
* `server -> client` 的 `<handler>` 後面若有 `✱`，代表那個 id 的讀取序列是
  由條件域推定的，不是精確命中；對不上時先懷疑這裡。
* 兩個方向都會附 `raw=`（原始 hex），方便手工比對。
* `[schema ran out]` = `tools/outgoing3.json` 的欄位序列比實際 payload 短，
  通常是該 id 在舊版客戶端多了欄位，或是我們的 attribution 沾到了別的封包。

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
