# 執行期硬編碼、缺失與疑點盤點

本文件區分**協定常數**、**開發預設**與**尚無證據的 stub 政策**，不是以刪除所有
數字作為目標。本輪只修正盤點工具、測試與誤導註解，**不改回覆行為**：格式未知
時，不能再猜另一組回覆就宣稱修好了。以下高風險政策仍存在，不能投入真實服務。

## 1. 可重跑的預設回覆探測

```sh
python3 tools/runtime_reply_audit.py          # 即時重跑
python3 tools/runtime_reply_audit.py --check  # 比較快照；不是安全性通過
```

來源為真實 handler registry，匯入 login/misc/market/guild，再以模擬 Session、
空 decoded fields 呼叫 **40 個 handler**，記錄回覆 id、長度、hex、close 與例外。
不開 socket、不開資料庫、不使用真實帳號。快照：`tools/runtime_reply_audit.json`。

目前 **26 個 request id** 的預設路徑有風險旗標。這不是實際流量錯誤率，也不是
完整輸入測試；例如登入成功、非空參數、所有 client UI state 都未被探測。零例外
只代表 mock 執行未拋錯，不代表 retail client 能正確解析。

## 2. 高優先級：空白 ACK 繞過安全檢查

位置：`server/src/handlers/misc.ts` 的 `SILENT_ACK`、`Session.send()` 預設空陣列。

- 共 21 個硬編碼 id，只有 **320、363** 在既有 `SIGNAL_ONLY` 清單中；另外
  **19 個**沒有空 payload 已驗證證據。
- 65／66 明確讀 CISmartStream，空 payload 並不等於一個空 stream。
- 72／74／79／81／91／100／124 等有欄位或 callee 讀取；不能將讀取越界當作
  「讀到零，自然走失敗分支」。client 狀態 gate 可能不讀，也不保證空回覆安全。
- 67／68／326 目前沒有 recovered incoming row；不能只因 client 會送同 id，
  就推論 server 應同 id 回覆。
- 300 是 inline；316／374 是虛擬槽位，不等於讀取已證實為空。
- 301／302／303／309 有長欄位路徑，固定空白回覆無法代表這些格式。

既有 `signal(pid)` 會拒絕未證實空封包，但此 loop 直接 `s.send(pid)`，繞過檢查。
**即使 320／363 的空 payload 形狀成立，也不證明 request→same-id reply 的時序與
語義成立。** 建議逐 id 停用或實作經證實的回覆，但應連同連線流程／真實 capture
驗證，不在這輪把所有 id 一律換成另一個猜測。

## 3. 高優先級：64 的方向格式衝突

位置：`server/src/handlers/login.ts`。

client→server 是 u16；server→client 的 `sub_4DB638 → sub_61D6AF` 讀 stream。
現行政策卻原樣回傳兩個 u16 bytes。有效 stored stream 最少需要 4-byte 長度加
6-byte 容器 header，因此兩 bytes 不足。這是**已知格式衝突**，不是「佔位但安全」。
多個 e2e 測試把「64 有回覆」當作連線仍活著的 barrier；它們測出的是現有 server
政策，不是實體 client 能處理這份 payload。不得用這些測試反過來證明 u16 echo。
也不能未經證實就改回 79：79 是另一個雙向 id，且有自己的條件 stream 尾段。

## 4. 高優先級：市集回覆使用了 client sender 的形狀

位置：`server/src/handlers/market.ts`、`protocol/outgoing.ts`。

| request | 現行硬編碼 response | 現有證據／缺失 |
|---|---|---|
| 280 | 98，固定狀態 0 | 98 只在 outgoing3 有 client sender，沒有 recovered incoming handler。 |
| 284/285/286/288 | 328，固定 (1,0,0,0) | 328 的 u8,u8,u16,u8 是 client sender 的形狀，不能拿來證明 server result。 |
| 293 | 336，六個原始零 bytes | 336 也只有 client sender；該 sender 寫 str16,u32,u8,u8，即使空字串亦至少八 bytes；現有六 bytes 連那個方向都不吻合。 |

六個原始零也不是 masked `str16 ""` 的正確長度編碼；不要把「全零」當通用空結構。
現有 `robust.test.ts` allowlist 與 e2e 的回覆預期，把上述固定政策當成了真相，
是循環驗證。已改註解與測試名稱，另接上即時風險快照；**原行為未改，關係仍未證實**。
狀態 1 是否表示某項操作成功，不能只從其他 packet 的 UI 字串推斷。

## 5. 其他業務 stub 與敘述疑點

- 43 永遠回「不可用」，44 回傳輸入第一欄或預設值，45 固定 0：無真實帳號註冊
  流程，slot／account id 的命名與語義仍須 capture。固定回覆不是查詢實作。
- 353／356 固定 `guildResult(1,0,0)`：沒有公會資料與操作；即使欄位可解析，也
  不證明狀態 1 是各路徑通用失敗，不能宣稱正式業務已支援。
- `guild.ts` 將 `sub_4E0571` 說成 server id 357 邀請，但該函式是建構 client 357
  回答的 sender site；現有 incoming 357 是 `sub_5CF2CD` 的 u8,u8。邀請可能由
  另一個 dispatch id 觸發，不能混同「函式內送出的 id」與「進入函式的 id」。
- 歡迎訊息、session mode=0、選用第一個角色、空清單等是 demo 政策，應和協定
  常數分開；不因測試固定接受它們而變成完整的選角／session 流程。

## 6. 開發預設與安全限制

- `config.ts` 預設綁定 0.0.0.0:7000，可用環境變數覆寫；這是部署預設，不是協定
  硬常數。暴露服務前需要明確網路存取政策。
- `BNB_AUTOCREATE !== '0'` 預設開啟自動建帳；`db/store.ts` 將 password 原值寫入
  SQLite，login 直接比較字串。**不是正式認證設計**，不要使用真實或重複使用的密碼。
  雜湊遷移、限流、認證與授權均不在這次 mock 探測的驗證範圍。
- `strictHeader`／trace 預設開啟是可配置政策；程度 2 與 mask、CRC、wire salt 等
  則是版本相關協定常數，應依 binary/reference vector 核對，而非任意參數化。

## 7. 測試／盤點自身的硬編碼限制

- 148、40、固定 id 集合與 schema fixture 是**基準線**，不是支援度或正確率目標。
- `docs.test.ts` 原名「test count matches actual suite」，實際只驗證數字 >50，
  不會發現 README 過期；現已更正測試名稱，README 的 147 已更新為 148，但精確數量仍須完整 runner
  結果佐證。此項不能再當作「自動比對實際測試數」的證據。
- inventory 的 handled=40 代表 registry 有註冊，不代表 40 個功能有真實業務或安全
  回覆。本輪 26 個預設路徑警示正好說明兩者不同。
- 目前風險 snapshot gate 只攔截預設路徑變動；舊風險仍會在 `--check` 通過時存在。
  更新快照必須附來源核對，不能單純重錄以維持綠燈。

## 8. 尚未完成的協定缺口

200／214／221 的 callee 或間接路徑、358／359 的互動分支、318／319 的計數截斷
語義仍未完整建模。無大括號迴圈、完整 alias／控制流程分析、各 stage 真實狀態
及真實 client capture 均不在現有文字稽核完整覆蓋範圍內。相關來源證據見
`04-verification.md` §9.9–9.16；「已審閱」不能替代這些缺口。

## 9. 後續資料流核對：登入欄位外洩已修復，其他風險仍在

已確認原本 `Session.onPacket` 同時把解碼後登入欄位交給 `formatFields` trace
與 `obs.record`，包含 password；關閉 BNB_TRACE 也無法阻止事件緩衝保存欄位，
而 `/api/events` 未授權即可讀取。這不是純理論風險，是可直接追蹤的資料流。

現加入 `obs/packetFields.ts` 的觀測專用 view：client id 4 的**所有欄位值**均遮罩，
不猜密碼欄位索引；trace 與事件共用此 view。實際 handler 仍收到原始欄位，
沒有改動封包格式、登入密碼比較或資料庫。測試涵蓋不同排列、部分解碼與 bytes
欄位、輸入未被修改，以及真實 socket 登入成功後的事件 API 與 trace 不含測試密碼。

**尚未修復／本輪未涵蓋：**

- `/api/events`、`/api/stats` 未認證，且 HTTP 預設與 TCP 一樣綁 0.0.0.0。
  帳號名、遠端位址及其他事件仍可能被讀取；目前不應公開部署。
- 遮罩只處理 id 4 的 decoded fields，不保證其他 packet、自由文字、handler
  自行寫出的訊息不含敏感資料。自動建帳訊息仍會包含帳號名，不能宣稱全域匿名化。
- 密碼原值儲存仍未改為雜湊；自動建帳預設開啟、限流／授權與狀態限制仍未補齊。
- `onPacket` 會把 `ran-out` 等不完整解析結果繼續 dispatch，handler 又使用預設值。
  現有 schema 尚不完整，不能草率將所有非 exact 封包一律拒絕，但需要逐 handler
  定義最低輸入要求與錯誤行為；目前「不拋錯」測試不等於安全拒絕。

另實際執行 `server/node_modules/.bin/tsc --noEmit`，找出既有 schema 測試的
unknown[] 型別不相容；已改用產生表的 list 型別。這說明 `bun test` 綠燈並不
代表已通過 TypeScript 靜態檢查。當前 150 項測試與 noEmit 檢查均已跑過。

## 10. 後續診斷核對：雙向 id 不等於反向流量

`Session.unknown` 原本只要 id 存在 INCOMING 就報 `server-client-id`，忽略同 id
可能也存在 OUTGOING；例如 12 有真實 client sender，沒有 server handler 應報
`no-handler`，不能誤導操作者去查方向矛盾。現僅 INCOMING 存在且 OUTGOING 不存在
才報方向警示。50 確實是收向限定，既有測試保留，新增 12 的真實 socket 反例。

亦撤除以 client receive-stage 依賴推斷 server handler 不存在屬正常的註解／分支；
client 如何接收推送，不足以推論 server 如何處理 client request。報告一次/每 id/
每 session 的去重行為不變。單元測試遍歷全表 id 分類，另驗證重複報告去重。

這仍依賴 recovered tables：沒有 client sender **不代表已證明客戶端不可能發送**，
只能表達目前缺乏該方向證據。分類不會封鎖、回覆或改寫封包。空 ACK、未證實市集
回覆與前節的認證安全缺口，均未因診斷修正而解決。

## 11. 後續生命週期核對：錯誤狀態必須由 transport 自行終止

`PacketSocket.push` 原本未在入口檢查 closed；close 後再次餵資料仍可能解析及
呼叫 handler。CRC/parser 與 rolling header 失敗則僅通知 onError，依賴外部
callback 關閉連線；若 callback 只記錄、重入或拋錯，類別本身沒有 terminal
保證。正式 Session 先前會關閉，但這是呼叫端慣例，不是 transport 不變條件。

現由 PacketSocket 在 protocol error 時先 close、釋放未處理緩衝，再通知 observer；
關閉後 push/send 忽略資料，重複 close 不重複 end。驗證涵蓋半包後 close、CRC
錯誤 callback 重入與拋錯、壞 rolling header 與後續合併／再次輸入封包。

這不代表完整網路強健性：輸出 write 的部分接受／backpressure、流量與連線限額、
閒置逾時、認證授權及合法 CRC 但業務 payload 不完整等仍需獨立處理。此次未改
封包常數、成功解析流程或既有 stub 回覆政策；已知 26 個預設回覆風險仍存在。

## 12. 後續 Session 清理核對：DB 失敗不能阻止斷線

原 `Session.close` 先寫 DB、再清 row id、最後關 socket；`store.closeSession`
若拋錯就會跳過 transport cleanup。現先取下 row id，再嘗試結束持久化紀錄，
失敗時記錄診斷，最後以 finally 關 socket。重入／重複 close 不會對同 row 重試；
即使 error observer 拋錯，transport cleanup 仍會執行。新增三個測試，當前共 158。

**限制：**此修復保證連線清理，不保證失敗的 DB 更新最終成功；資料庫 sessions
表可能仍留下 ended_at=NULL，沒有自動重試／離線對帳。DB 不可用時不能用 socket
未關閉來補償資料一致性，兩者必須分開處理。

沿登入流程另確認兩項尚未修改的政策缺口：

- （已由 §13 修正資料一致性）先前已登入連線再次成功登入，會直接以新 `openSession` row id 覆蓋舊 id；舊 row
  不會由目前 close 流程結束。需要明確選擇拒絕重登或原子替換並清舊紀錄。
- 已登入連線再次送錯誤憑證，會送登入失敗但保留原 account/state/session row。
  這可能是「失敗不撤銷舊登入」政策，也可能不符合 client 狀態機；目前未證實，
  不能把失敗回覆視為已登出。尚未擅自改變該行為。

上述和跨連線多重登入限制、session 替換交易、認證授權設計均未因本次清理修正
而解決。先前 26 個預設回覆風險仍不變。


## 13. 後續重登入一致性：原子替換已完成

保留既有「成功重登入可以切換身分」政策，只修正其持久化一致性：新增
`Store.replaceSession(previousId,accountId,remote)`，於同一 SQLite transaction
結束該連線舊紀錄並建立新紀錄。登入 handler 先完成交易，再切換記憶體中的
accountId/accountName/sessionRowId/state；失敗時不會先切身分或發成功回覆。

四項新增測試使用實際記憶體 SQLite 與登入 handler，包含正常替換、不影響其他
連線的 session、以 SQLite trigger 強制 INSERT 失敗後回滾舊 row、handler
記憶體身分不變。成功重登與錯誤憑證後仍保留現有身分也有回歸測試；當前共 162。

**未宣稱解決：**此變更不是多重登入限制、踢舊連線政策或 client 狀態機的證明。
失敗重登保留舊身分仍只是原政策；角色／房間等其他狀態在切換帳號時應如何清理
尚未定義。建立帳號與 session 替換不是同一交易；若開啟 auto-create，後續 session
寫入失敗仍可能留下新帳號。普通 close 的 DB 失敗對帳亦未實作。資料庫異常目前
由既有 Session handler-error 路徑記錄，未新增猜測的登入狀態碼。

## 14. 後續觀測邊界：零筆查詢與可變參照已修復

`Observers.recent(0)` 原本使用 `slice(-0)`，實際回傳整個事件緩衝；NaN 等參數
亦可能回全部。現在統一正規化：有限數值截斷小數，負數與 0 回空清單，最多
MAX_EVENTS=500；非有限數值回預設 100。HTTP `n` 先轉 number，因此空字串視為
0、非數字字串視為 NaN。500 是既有保留上限，100 是既有查詢預設，不是協定常數。

另外，record 的 fields 陣列、recent 回傳事件物件／fields 與 sentIdSet 原本
與內部狀態共享參照。現對可變欄位複製，sent-id 回傳獨立 Set，避免呼叫端修改
資料造成歷史或 pushGaps 覆蓋率失真。這不是 HTTP client 可以直接修改 server
記憶體的漏洞，而是程式內 API 的封裝缺口。

新增三項單元測試涵蓋參數邊界、輸入與回傳快照修改、sent-id 統計隔離，既有
socket 登入測試亦透過 HTTP 驗證 n=0/-1 都不回事件。當前 165 項測試與 noEmit
檢查通過。API 本身仍未認證；正規化參數不能防止他人主動查詢允許範圍的事件。

## 15. 後續 wire 邊界：短 opcode 與長度回繞已修復

`parsePacket` 原本允許 body length=0/1，取不存在的 opcode bytes 時，JavaScript
位元運算會將 undefined 轉成數值，可能產生假的 pid。現在 body 小於 u16 opcode
的兩 bytes 即拒絕，不再交給業務 handler；PacketSocket 依既有 terminal error
路徑關閉，且不前進成功接收計數。

`buildPacket` 原本把任意 body 長度直接寫入兩 bytes，超過 65535 會悄悄回繞。
現限制這個 framing 的 body<=0xffff，包含兩 bytes opcode，所以 payload 最多
65533；超界在配置／加密前拋錯。這是**目前 u16 長度格式的可表示界限**，不是
宣稱所有 client 內部緩衝或其他傳輸格式的極限相同。

新增四項測試：四種 degree × game/connect 的 body 0/1（含有效 CRC）、最大合法
長度 round-trip 與截斷等待、超界拒絕，以及 transport 不 dispatch 短 opcode。
另以 Python reference 核對八種格式的最大長度與超界拒絕。比較明確關閉 reference
的 degree-0 server-side id substitution，只比較 raw framing；reference 的 parser
是 client→server，不會反解該 server→client substitution，不能把兩方向硬做往返。

當前 169 項測試及 noEmit 通過。尚未解決：輸出 backpressure、輸入緩衝／連線
限額、未知業務 payload、未證實回覆方向及認證／API 授權等，不因 wire 邊界檢查
而視為完整安全。

## 16. 後續欄位邊界：Reader 計數與 str16 常數核實

`Reader.bytes(n)` 先前只有上界檢查，負數可使 off 倒退，小數使 off 非整數，
NaN 則污染游標；subarray 的隱含轉換不會保護獨立更新的 off。現於任何讀取與
游標修改前要求非負 safe integer。超過剩餘 bytes 的合法整數仍以原 read-past-end
路徑拒絕，零長度仍合法。此為本機 reader API 的防禦性修復；目前 decodePayload
呼叫點使用 remaining 或已讀出的 u32，未證實外部封包可傳入負數／NaN。

重新直接核對 `CA.exe.c` lines 712044–712109 的 `CSendPacketBase::sub_722DC0`：
以 bytes 差值算長度，<=0x7fff 寫 u16 長度與資料，超界則寫零長度並回傳 2。
因此 Writer.str 的 0x7fff 與超長變空是已恢復的 writer 行為，不改為猜測的截斷
或拋錯。這不是字串業務上限、字元數限制，也不證明 UTF-8 就是 retail 文字編碼；
目前 JS 字串的 UTF-8 轉碼只是 server 實作選擇。

新增三項測試覆蓋 masked/plain reader 無效計數與游標保全、合法邊界、str16
0x7fff/0x8000 bytes 及多位元組字串。當前共 172 項與 noEmit 通過。
Reader.str 截斷失敗會已消耗長度前綴，未新增恢復語意；decodePayload 的 incomplete
業務派送問題亦未在本輪改動。
