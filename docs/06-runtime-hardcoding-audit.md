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
