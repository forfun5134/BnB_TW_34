# C→S / UDP 發送建包索引

此表是 [主規格](packet-protocol.md) 的靜態掃描附錄，不是完整 wire schema。以 **建包或 reset site** 為單位：沿同一函式文字順序尋找同 packet 變數的 writer，到下一次同變數建包、解構、或辨識出發送為止。條件、迴圈、實際 signedness、未展開的 helper／virtual call 和所有送出端點不會由這欄推得。`—` 表示沒有抓到同變數的顯式 writer/發送，不代表零欄位；重複列含不同分支／呼叫點，不能自行合併。`TCP` 代表 `CSendPacket`（預設 degree 2），不是已證明特定遠端服務；`Base` 表示直接建 `CSendPacketBase`，`UDP reset` 代表同一物件改換 opcode。`send?` 是另一 wrapper，不當成確認送達。`bin` 的 `✓` 表示同一 IDA 函式位址範圍在 PE 有對該建構／reset 函式的 direct `call`，不表示欄位或 opcode 的 immediate 已逐筆驗證。已選建包目標可用 [`audit_packet_inventory.py`](../tools/audit_packet_inventory.py) 重掃，比對相同函式範圍的 C 與 PE call-site 計數。

`u8/u16/u32/u64` 為欄位寬度、不保證業務型別；`str` 為長度前綴位元組字串，`keyStr` 為另外的 keyed 字串，`blob` 為顯式長度 raw blob，`smart` 為巢狀 stream。ARG 欄為去掉接收變數後的 IDA 運算式。名稱為 IDA 輸出的函式名，不是官方封包 enum 名。

Prepare 的 C→S `83` 兩個 builder 有[欄位語意與原生交叉驗證](packet-match-lifecycle.md#prepare-room-info-83-94)。

## TCP

396 個 site；207 個不同 literal opcode；8 個非 literal。

| opcode 十進位 / hex 或運算式 | 建包 VA / C 行 | 函式 | 額外 ctor 參數 | 顯式 writer／發送（線性） | bin |
|---|---|---|---|---|---|
| 0 / `0x0000` | [`0x626F1D`](../CA.exe.c#L488104) | `int sub_626F1D` | — | `u32(*(_DWORD *)(dword_8D2A28 + 8))`, `u32(*(_DWORD *)(dword_8D1928 + 88))`, `u32(*(_DWORD *)(dword_8D89F4 + 88))`, `u32(*(_DWORD *)(dword_8D5E64 + 108))`, `u32(v0)`, `u32(*(_DWORD *)(dword_8D5E64 + 112))`, `send` | ✓ |
| 3 / `0x0003` | [`0x4B1A3F`](../CA.exe.c#L158981) | `sub_4B1A3F` | — | `str((int)Str)`, `u8(v16)`, `send` | ✓ |
| 3 / `0x0003` | [`0x4B334B`](../CA.exe.c#L160121) | `sub_4B334B` | — | `str(v13)`, `send` | ✓ |
| 4 / `0x0004` | [`0x4B1CAE`](../CA.exe.c#L159101) | `sub_4B1CAE` | — | `u8(2)`, `str(v11)`, `str((int)v28)`, `u8(v13)`, `str(v14)`, `str((int)v28)`, `u8(v16)`, `send` | ✓ |
| 4 / `0x0004` | [`0x4B35B1`](../CA.exe.c#L160251) | `sub_4B35B1` | — | `str(v15)`, `str(v16)`, `str(v17)`, `str(v18)`, `str((int)(this + 1179))`, `u8(v19)`, `send` | ✓ |
| 5 / `0x0005` | [`0x4C1124`](../CA.exe.c#L172184) | `sub_4C1124` | — | `u8(v2)`, `u32(v3)`, `u16(v4)`, `u16(0)`, `send`（兩處 `u16` 互斥；[原生覆核](packet-flows.md#select-server-exchange)） | ✓ |
| 6 / `0x0006` | [`0x4E75E8`](../CA.exe.c#L205663) | `sub_4E75E8` | — | `u8(v10)`, `str((int)v18)`, `u32(v12)`, `send` | ✓ |
| 7 / `0x0007` | [`0x62D843`](../CA.exe.c#L494271) | `void sub_62D843` | — | `str((int)v2)`, `send` | ✓ |
| 7 / `0x0007` | [`0x6589AD`](../CA.exe.c#L533856) | `void sub_6589AD` | — | `str((int)v1)`, `send` | ✓ |
| 8 / `0x0008` | [`0x65879D`](../CA.exe.c#L533767) | `sub_65879D` | — | `u8(1)`, `u32(NumberOfBytesRead)`, `blob((int)v9, NumberOfBytesRead)`, `send` | ✓ |
| 8 / `0x0008` | [`0x65941E`](../CA.exe.c#L534346) | `void sub_65941E` | — | `u8(0)`, `u32(v6)`, `send` | ✓ |
| 9 / `0x0009` | [`0x4DB48D`](../CA.exe.c#L194810) | `sub_4DB48D` | — | `u32(v1)`, `send` | ✓ |
| 9 / `0x0009` | [`0x5D346B`](../CA.exe.c#L413563) | `sub_5D346B` | — | `u32(v53)`, `send` | ✓ |
| 10 / `0x000A` | [`0x5CFA34`](../CA.exe.c#L410828) | `sub_5CFA34` | — | `str((int)v74)`, `send` | ✓ |
| 10 / `0x000A` | [`0x5D5042`](../CA.exe.c#L415069) | `sub_5D5042` | — | `send` | ✓ |
| 11 / `0x000B` | [`0x4E7E6A`](../CA.exe.c#L206027) | `void sub_4E7E6A` | — | `u8(1)`, `str((int)v14)`, `str((int)v19)`, `str((int)v20)`, `str((int)v18)`, `str((int)v17)`, `u32(v5)`, `u32(v2)`, `u8(0)`, `send` | ✓ |
| 12 / `0x000C` | [`0x4CE82E`](../CA.exe.c#L183935) | `sub_4CE82E` | — | `send` | ✓ |
| 12 / `0x000C` | [`0x4E325D`](../CA.exe.c#L201960) | `void CLobbyStage::sub_4E325D` | — | `send` | ✓ |
| 12 / `0x000C` | [`0x5EA1E7`](../CA.exe.c#L431890) | `sub_5EA1E7` | — | `send` | ✓ |
| 13 / `0x000D` | [`0x62F4F7`](../CA.exe.c#L495937) | `sub_62F4F7` | — | `u32(Time)`, `u32(v2)`, `u32(v3)`, `u32(*(this + 58))`, `send` | ✓ |
| 20 / `0x0014` | [`0x4CF61D`](../CA.exe.c#L184627) | `sub_4CF61D` | — | `str((int)(v14 + 2517))`, `str((int)&Src)` | ✓ |
| 21 / `0x0015` | [`0x4D6F47`](../CA.exe.c#L190855) | `CChattingStage::sub_4D6F47` | — | `u16(v31)`, `u32(v32)`, `str((int)Str1)`, `u8(1)` | ✓ |
| 21 / `0x0015` | [`0x5034D7`](../CA.exe.c#L227619) | `CPrepareStage::sub_5034D7` | — | `u16(v27)`, `u32(v28)`, `str((int)Str1)` | ✓ |
| 21 / `0x0015` | [`0x5C779E`](../CA.exe.c#L403772) | `CExchangeStage::sub_5C779E` | — | `u16(v17)`, `u32(v18)`, `str((int)Str1)`, `u8(0)` | ✓ |
| 21 / `0x0015` | [`0x6747FF`](../CA.exe.c#L558625) | `sub_6747FF` | — | `u16(v10)`, `u32(v11)`, `str((int)v50)` | ✓ |
| 22 / `0x0016` | [`0x453F3B`](../CA.exe.c#L81421) | `sub_453F3B` | — | `u8(v22)`, `str((int)v26)`, `send` | ✓ |
| 22 / `0x0016` | [`0x4D45BD`](../CA.exe.c#L188684) | `sub_4D45BD` | — | `u8(a2)`, `str((int)v13)`, `send` | ✓ |
| 22 / `0x0016` | [`0x4D55D0`](../CA.exe.c#L189535) | `CChattingStage::sub_4D55D0` | — | `u8(v7)`, `str((int)Buf1)`, `send` | ✓ |
| 22 / `0x0016` | [`0x4FB92C`](../CA.exe.c#L221750) | `sub_4FB92C` | — | `u8(a2)`, `str((int)v13)`, `send` | ✓ |
| 22 / `0x0016` | [`0x500FC8`](../CA.exe.c#L225859) | `CPrepareStage::sub_500FC8` | — | `u8(v8)`, `str((int)Buf1)`, `send` | ✓ |
| 22 / `0x0016` | [`0x51CB58`](../CA.exe.c#L252104) | `CItemBoxOwner::sub_51CB58` | — | `u8(a2)`, `str((int)v23)`, `send` | ✓ |
| 22 / `0x0016` | [`0x51D674`](../CA.exe.c#L252603) | `sub_51D674` | — | `u8(v24)`, `str((int)v23)`, `send` | ✓ |
| 22 / `0x0016` | [`0x5EA44F`](../CA.exe.c#L431968) | `CItemBoxOwner::sub_5EA44F` | — | `u8(a1)`, `str((int)v18)`, `send` | ✓ |
| 22 / `0x0016` | [`0x5EA5F6`](../CA.exe.c#L432042) | `CItemBoxOwner::sub_5EA5F6` | — | `u8(a2)`, `str((int)v15)`, `send` | ✓ |
| 29 / `0x001D` | [`0x4778C7`](../CA.exe.c#L113398) | `sub_4778C7` | — | `str(v2)`, `str((int)v8)`, `str(v4)`, `send` | ✓ |
| 32 / `0x0020` | [`0x5CB203`](../CA.exe.c#L406809) | `sub_5CB203` | — | `u8(v3)`, `str(v8)`, `str((int)v9)`, `u8((unsigned __int8)v14[v5])`, `u32(v12[v5++])`, `send` | ✓ |
| 33 / `0x0021` | [`0x5CCB9B`](../CA.exe.c#L408246) | `sub_5CCB9B` | `2u` | `u8(v2)`, `u8(v22)`, `keyStr((int)v15, 287454020)`, `keyStr((int)v12, 1144201745)`, `str((int)v13)`, `str((int)v14)`, `u8(*(_DWORD *)(v7 + dword_8D1810))`, `send` | ✓ |
| 34 / `0x0022` | [`0x4B7EB9`](../CA.exe.c#L163548) | `sub_4B7EB9` | — | `u8(0)`, `str((int)Str)`, `send` | ✓ |
| 34 / `0x0022` | [`0x4B80E3`](../CA.exe.c#L163663) | `sub_4B80E3` | — | `u8(1)`, `str((int)Str)`, `send` | ✓ |
| 35 / `0x0023` | [`0x4B83F6`](../CA.exe.c#L163788) | `sub_4B83F6` | — | `str(v14)`, `str(v15)`, `str(v16)`, `str((int)&a2)`, `str((int)&a8)`, `u8(v17)`, `str((int)v20)`, `str((int)v21)`, `send` | ✓ |
| 36 / `0x0024` | [`0x4B8FD3`](../CA.exe.c#L164195) | `sub_4B8FD3` | — | `str(v19)`, `str(v20)`, `u8(v21)`, `send` | ✓ |
| 37 / `0x0025` | [`0x577B7D`](../CA.exe.c#L340061) | `sub_577B7D` | — | `u8(*(this + 8))`, `u8(v2)`, `str((int)v9)`, `u32(v5)`, `u8(*(this + 28))`, `u32(*(_DWORD *)(dword_8D2A24 + 8))` | ✓ |
| 43 / `0x002B` | [`0x5A3B6A`](../CA.exe.c#L375246) | `CQuestWnd::sub_5A3B6A` | — | `u8(*((unsigned __int8 *)this + 304))`, `u32((int)a2)`, `u32(v8)`, `send` | ✓ |
| 44 / `0x002C` | [`0x59F41B`](../CA.exe.c#L371831) | `sub_59F41B` | — | `u8(*((unsigned __int8 *)this + 304))`, `u32(a2)`, `u32(a3)`, `send` | ✓ |
| 45 / `0x002D` | [`0x4B0BCB`](../CA.exe.c#L158229) | `sub_4B0BCB` | — | `str(v3)`, `str((int)v10)`, `str(v5)`, `str(v6)`, `send` | ✓ |
| 64 / `0x0040` | [`0x4C4798`](../CA.exe.c#L175090) | `sub_4C4798` | — | `u16(v3)`, `send` | ✓ |
| 65 / `0x0041` | [`0x598BB3`](../CA.exe.c#L366732) | `sub_598BB3` | — | `u8(*(unsigned __int8 *)(this + 123968))`, `str((int)v16)`, `str(v7)`, `u8(v8)`, `str(v9)`, `u8(*(unsigned __int8 *)(this + 4144))`, `str(v10)`, `str(v11)`, `u8(v12)`, `send` | ✓ |
| 66 / `0x0042` | [`0x46F6DF`](../CA.exe.c#L107346) | `CGameIdListDlg::sub_46F6DF` | — | `str((int)v7)`, `u8(0)`, `send` | ✓ |
| 66 / `0x0042` | [`0x49473C`](../CA.exe.c#L136098) | `CRoomDetailInfoDialog::sub_49473C` | — | `str((int)v7)`, `u8(0)`, `send` | ✓ |
| 66 / `0x0042` | [`0x4DC8B4`](../CA.exe.c#L196184) | `CStage::sub_4DC8B4` | — | `str((int)a1)`, `u8(a2)`, `send` | ✓ |
| 66 / `0x0042` | [`0x4DE34D`](../CA.exe.c#L197512) | `void CStage::sub_4DE34D` | — | `str((int)v3)`, `u8(1)`, `u8(v0)`, `send` | ✓ |
| 66 / `0x0042` | [`0x4DE3F0`](../CA.exe.c#L197564) | `CStage::sub_4DE3F0` | — | `str((int)v8)`, `u8(1)`, `u8(v4)`, `send` | ✓ |
| 66 / `0x0042` | [`0x5AFB70`](../CA.exe.c#L385624) | `sub_5AFB70` | — | `str(v8)`, `u8(0)`, `send` | ✓ |
| 66 / `0x0042` | [`0x5B9EB6`](../CA.exe.c#L393412) | `sub_5B9EB6` | — | `str(v8)`, `u8(0)`, `send` | ✓ |
| 66 / `0x0042` | [`0x5B9EB6`](../CA.exe.c#L393426) | `sub_5B9EB6` | — | `str(v10)`, `u8(0)`, `send` | ✓ |
| 66 / `0x0042` | [`0x6418E4`](../CA.exe.c#L512523) | `CCoupleProposeMsgDlg::sub_6418E4` | — | `str(*(_DWORD *)(this + 2860) + 8)`, `u8(0)`, `send` | ✓ |
| 67 / `0x0043` | [`0x4E3EEB`](../CA.exe.c#L202648) | `sub_4E3EEB` | — | `u16(v5)`, `u32(*(_DWORD *)(v4 + 68))`, `send` | ✓ |
| 67 / `0x0043` | [`0x4E70F2`](../CA.exe.c#L205509) | `CLobbyStage::sub_4E70F2` | — | `u16(v9)`, `u32(*(_DWORD *)(v8 + 68))`, `send` | ✓ |
| 68 / `0x0044` | [`0x4CC4B0`](../CA.exe.c#L182085) | `CChatStage::sub_4CC4B0` | — | `str(a2)`, `send` | ✓ |
| 68 / `0x0044` | [`0x4DCF57`](../CA.exe.c#L196565) | `sub_4DCF57` | — | `str((int)&a2)`, `send` | ✓ |
| 68 / `0x0044` | [`0x58D287`](../CA.exe.c#L357938) | `sub_58D287` | — | `str((int)(this + 3069))`, `send` | ✓ |
| 68 / `0x0044` | [`0x59B61E`](../CA.exe.c#L368766) | `sub_59B61E` | — | `str((int)(this + 1561))`, `send` | ✓ |
| 70 / `0x0046` | [`0x4D036A`](../CA.exe.c#L185127) | `CChatStage::sub_4D036A` | — | `u8(0)`, `str((int)a2)` | ✓ |
| 70 / `0x0046` | [`0x4D185E`](../CA.exe.c#L186326) | `CChatStage::sub_4D185E` | — | `u8(2)`, `str((int)v67)`, `send` | ✓ |
| 70 / `0x0046` | [`0x4D185E`](../CA.exe.c#L186416) | `CChatStage::sub_4D185E` | — | `u8(1)`, `str((int)v61)`, `send` | ✓ |
| 71 / `0x0047` | [`0x4C6177`](../CA.exe.c#L176824) | `sub_4C6177` | — | `u8(a1)`, `send` | ✓ |
| 72 / `0x0048` | [`0x4C2765`](../CA.exe.c#L173288) | `sub_4C2765` | — | `u8(a1)`, `u8(a3)`, `u8(v5)`, `str(v17)` | ✓ |
| 73 / `0x0049` | [`0x4DBD68`](../CA.exe.c#L195332) | `void sub_4DBD68` | — | `u8(v0)`, `u8(v2)`, `send` | ✓ |
| 73 / `0x0049` | [`0x59601C`](../CA.exe.c#L364650) | `sub_59601C` | — | `u8(v4)`, `u8(v6)`, `send` | ✓ |
| 74 / `0x004A` | [`0x67698A`](../CA.exe.c#L560413) | `sub_67698A` | — | `u8(a1)`, `u8(a2)`, `send` | ✓ |
| 75 / `0x004B` | [`0x4F0D01`](../CA.exe.c#L212812) | `sub_4F0D01` | — | `u8(a4)`, `str((int)v13)`, `str((int)a3)`, `u8(v6)`, `u8(12)`, `u8(v10)`, `u8(*(unsigned __int8 *)(this + 12))` | ✓ |
| 75 / `0x004B` | [`0x4F0D01`](../CA.exe.c#L212834) | `sub_4F0D01` | — | `u8(0)`, `str((int)v13)`, `u8(v8)`, `u8(12)`, `u8(v11)`, `send` | ✓ |
| 75 / `0x004B` | [`0x4F165D`](../CA.exe.c#L213277) | `sub_4F165D` | — | `str((int)v12)`, `str((int)a3)`, `u8(a4)`, `u8(v6)`, `u8(12)`, `u8(v9)`, `u32(v8)`, `send` | ✓ |
| 75 / `0x004B` | [`0x4F22C1`](../CA.exe.c#L213894) | `sub_4F22C1` | — | `str((int)v10)`, `str((int)a3)`, `u8(a4)`, `u8(v6)`, `u8(12)`, `u8(v7)`, `u8(0)`, `u32(0)`, `send` | ✓ |
| 75 / `0x004B` | [`0x4F3409`](../CA.exe.c#L214717) | `sub_4F3409` | — | `str((int)v14)`, `str((int)a3)`, `u8(a4)`, `u8(v7)`, `u8(*(unsigned __int8 *)(v12 + i))`, `u8(a5)`, `u32(v9)`, `send` | ✓ |
| 75 / `0x004B` | [`0x4F3F60`](../CA.exe.c#L215293) | `sub_4F3F60` | — | `str((int)v11)`, `str((int)Src)`, `u8(1)`, `u8(v4)`, `u8(12)`, `u8(v5)`, `u32(0)`, `send` | ✓ |
| 75 / `0x004B` | [`0x5EE727`](../CA.exe.c#L435194) | `void sub_5EE727` | — | `str((int)v10)`, `str((int)v4)`, `u8(1)`, `u8(v1)`, `u8(*(unsigned __int8 *)(v7 + i))`, `u8(0)`, `u32(v3)`, `send` | ✓ |
| 76 / `0x004C` | [`0x4E6C69`](../CA.exe.c#L205152) | `sub_4E6C69` | — | `u16(v12)`, `u32(*(_DWORD *)(v6 + 68))`, `u8(1)`, `str((int)v16)`, `u8(v11)`, `u8(v15)`, `send` | ✓ |
| 76 / `0x004C` | [`0x4EA384`](../CA.exe.c#L208003) | `sub_4EA384` | — | `u16(v26)`, `u32(v27)`, `u8(0)`, `u8(v25)`, `u8(v32)`, `send` | ✓ |
| 76 / `0x004C` | [`0x5EC6B5`](../CA.exe.c#L433690) | `sub_5EC6B5` | — | `u16(v1)`, `u32(v2)`, `u8(1)`, `str((int)v7)`, `u8(v3)`, `u8(12)`, `u8(v5)`, `send` | ✓ |
| 77 / `0x004D` | [`0x4E86E4`](../CA.exe.c#L206464) | `sub_4E86E4` | — | `u8(v13)`, `u8(*(unsigned __int8 *)(v11 + v3++))`, `u8(v7)`, `send` | ✓ |
| 78 / `0x004E` | [`0x62F476`](../CA.exe.c#L495902) | `void sub_62F476` | — | `send` | ✓ |
| 79 / `0x004F` | [`0x4C4815`](../CA.exe.c#L175116) | `sub_4C4815` | — | `u16(v3)`, `send` | ✓ |
| 80 / `0x0050` | [`0x4F2D3A`](../CA.exe.c#L214411) | `CNormalLobbyStrategy::sub_4F2D3A` | — | `u8(v3)`, `u8(12)`, `u8(v6)`, `u32(v5)`, `send` | ✓ |
| 81 / `0x0051` | [`0x584602`](../CA.exe.c#L350898) | `sub_584602` | — | `u16(v2)`, `u32(v3)`, `send` | ✓ |
| 81 / `0x0051` | [`0x5DEEF0`](../CA.exe.c#L422698) | `sub_5DEEF0` | — | `u16(v2)`, `u32(v3)`, `send` | ✓ |
| 82 / `0x0052` | [`0x4DB48D`](../CA.exe.c#L194818) | `sub_4DB48D` | — | `send` | ✓ |
| 83 / `0x0053` | [`0x4FDDDB`](../CA.exe.c#L223732) | `sub_4FDDDB` | — | `str((int)v8)`, `str(a2)`, `u8(a3)`, `u8(a4)`, `send` | ✓ |
| 83 / `0x0053` | [`0x4FDEBA`](../CA.exe.c#L223777) | `sub_4FDEBA` | — | `str((int)v6)`, `str(a2)`, `send` | ✓ |
| 85 / `0x0055` | [`0x4D3A76`](../CA.exe.c#L188103) | `sub_4D3A76` | — | `u8(v9)` | ✓ |
| 85 / `0x0055` | [`0x4FCF18`](../CA.exe.c#L222902) | `sub_4FCF18` | — | `u8(v14)`, `u32(*(_DWORD *)(dword_9192AC + 136))` | ✓ |
| 86 / `0x0056` | [`0x4D3BA3`](../CA.exe.c#L188130) | `sub_4D3BA3` | — | `u16(a2)` | ✓ |
| 86 / `0x0056` | [`0x4F9562`](../CA.exe.c#L219892) | `sub_4F9562` | — | `u16(a2)`, `u32(v3)` | ✓ |
| 87 / `0x0057` | [`0x4D9FBE`](../CA.exe.c#L193348) | `sub_4D9FBE` | — | `u8(a3 & 0xF \| (unsigned __int8)(16 * a2))` | ✓ |
| 87 / `0x0057` | [`0x4F95F2`](../CA.exe.c#L219921) | `sub_4F95F2` | — | `u8(a3 & 0xF \| (unsigned __int8)(16 * a2))` | ✓ |
| 88 / `0x0058` | [`0x4DA048`](../CA.exe.c#L193372) | `sub_4DA048` | — | `u8(a2)`, `u8(a3)` | ✓ |
| 88 / `0x0058` | [`0x4F7327`](../CA.exe.c#L217991) | `sub_4F7327` | — | `u8(a2)`, `u8(a3)` | ✓ |
| 88 / `0x0058` | [`0x4F9697`](../CA.exe.c#L219955) | `sub_4F9697` | — | `u8(v4)`, `u8(a3)` | ✓ |
| 89 / `0x0059` | [`0x505BD7`](../CA.exe.c#L229451) | `sub_505BD7` | — | `u8(v4)`, `u8(a2)`, `u8(a3)`, `u8(v5)` | ✓ |
| 89 / `0x0059` | [`0x506254`](../CA.exe.c#L229885) | `sub_506254` | — | `u8(v5)`, `u8(a2)`, `u8(v6)`, `u8(v8)` | ✓ |
| 89 / `0x0059` | [`0x507D72`](../CA.exe.c#L231389) | `sub_507D72` | — | `u8(v10)`, `u8(a2)`, `u8(v11)`, `u8(v7)` | ✓ |
| 89 / `0x0059` | [`0x50803B`](../CA.exe.c#L231515) | `sub_50803B` | — | `u8(v8)`, `u8(v3)`, `u8(v5)`, `u8(v7)`, `send` | ✓ |
| 90 / `0x005A` | [`0x4DA0C5`](../CA.exe.c#L193396) | `sub_4DA0C5` | — | `u8(a3 & 0xF \| (unsigned __int8)(16 * a2))` | ✓ |
| 90 / `0x005A` | [`0x4F975D`](../CA.exe.c#L219987) | `sub_4F975D` | — | `u8(a3 & 0xF \| (unsigned __int8)(16 * a2))` | ✓ |
| 91 / `0x005B` | [`0x4D69C8`](../CA.exe.c#L190525) | `sub_4D69C8` | — | `u32(v15)`, `u8(v16)` | ✓ |
| 91 / `0x005B` | [`0x5031B5`](../CA.exe.c#L227419) | `sub_5031B5` | — | `u32(v15)`, `u8(v16)` | ✓ |
| 92 / `0x005C` | [`0x4D6180`](../CA.exe.c#L190105) | `sub_4D6180` | — | `u32(v1)`, `u8(v6)`, `send` | ✓ |
| 92 / `0x005C` | [`0x502AE6`](../CA.exe.c#L227080) | `sub_502AE6` | — | `u32(v1)`, `u8(v6)`, `send` | ✓ |
| 93 / `0x005D` | [`0x4FD1C5`](../CA.exe.c#L223027) | `sub_4FD1C5` | — | `u32(*(_DWORD *)(dword_9192AC + 136))` | ✓ |
| 94 / `0x005E` | [`0x4D6F47`](../CA.exe.c#L191182) | `CChattingStage::sub_4D6F47` | — | `str((int)Str1)` | ✓ |
| 94 / `0x005E` | [`0x5034D7`](../CA.exe.c#L227949) | `CPrepareStage::sub_5034D7` | — | `str((int)Str1)` | ✓ |
| 94 / `0x005E` | [`0x5C779E`](../CA.exe.c#L403940) | `CExchangeStage::sub_5C779E` | — | `str((int)Str1)` | ✓ |
| 95 / `0x005F` | [`0x4D36EE`](../CA.exe.c#L187933) | `sub_4D36EE` | — | `u8(v7)`, `u8(a3)`, `u8(a4)`, `u16(a5)`, `send` | ✓ |
| 95 / `0x005F` | [`0x4FA218`](../CA.exe.c#L220676) | `sub_4FA218` | — | `u8(v7)`, `u8(a3)`, `u8(a4)`, `u16(a5)`, `send` | ✓ |
| 95 / `0x005F` | [`0x5196EB`](../CA.exe.c#L249545) | `CItemBoxOwner::sub_5196EB` | — | `u8(v25)`, `u8(v16)`, `u8(v17)`, `u16(v18)`, `send` | ✓ |
| 95 / `0x005F` | [`0x51CB58`](../CA.exe.c#L252082) | `CItemBoxOwner::sub_51CB58` | — | `u8(a3)`, `u8(v12)`, `u8(v13)`, `u16(v14)`, `send` | ✓ |
| 95 / `0x005F` | [`0x51D674`](../CA.exe.c#L252586) | `sub_51D674` | — | `u8(a2)`, `u8(v16)`, `u8(v17)`, `u16(v18)`, `send` | ✓ |
| 95 / `0x005F` | [`0x5C3261`](../CA.exe.c#L400352) | `CItemBoxOwner::sub_5C3261` | — | `u8(v21)`, `u8(v12)`, `u8(v13)`, `u16(v14)`, `send` | ✓ |
| 96 / `0x0060` | [`0x4F7858`](../CA.exe.c#L218213) | `sub_4F7858` | — | `u8(a2)`, `u8(a3)` | ✓ |
| 97 / `0x0061` | [`0x4CF61D`](../CA.exe.c#L184649) | `sub_4CF61D` | — | `str((int)&Src)` | ✓ |
| 98 / `0x0062` | [`0x4DAB2E`](../CA.exe.c#L193982) | `sub_4DAB2E` | — | `u8(a1)`, `send` | ✓ |
| 99 / `0x0063` | [`0x4D4213`](../CA.exe.c#L188504) | `sub_4D4213` | — | `u8(v15)`, `u16((int)(v14 - (_DWORD)v13) / 12)`, `u32(*i)`, `u32(i[1])`, `u32(i[2])`, `send` | ✓ |
| 100 / `0x0064` | [`0x5C37AD`](../CA.exe.c#L400601) | `sub_5C37AD` | — | `u8(a2)`, `send` | ✓ |
| 101 / `0x0065` | [`0x5C42F1`](../CA.exe.c#L401140) | `sub_5C42F1` | — | `str((int)v2)`, `send` | ✓ |
| 103 / `0x0067` | [`0x593DFD`](../CA.exe.c#L363262) | `CMyPageDialog::sub_593DFD` | — | `u8(*((unsigned __int8 *)this + 123968))`, `u8(v4)`, `send` | ✓ |
| 104 / `0x0068` | [`0x4E1D7C`](../CA.exe.c#L200517) | `sub_4E1D7C` | — | `u16(*(unsigned __int16 *)(this + 528))`, `u32(*(_DWORD *)(this + 532))`, `u8(a2)`, `send` | ✓ |
| 105 / `0x0069` | [`0x488713`](../CA.exe.c#L127223) | `sub_488713` | — | `str(this + 7652)`, `u16(v25)`, `u8(v24)`, `str(v18)`, `u8(v19)`, `send` | ✓ |
| 106 / `0x006A` | [`0x4BB968`](../CA.exe.c#L166569) | `void sub_4BB968` | — | `send` | ✓ |
| 109 / `0x006D` | [`0x44BDB6`](../CA.exe.c#L75382) | `sub_44BDB6` | — | `u16(v6)`, `u8(v7)`, `u8(v8)`, `u16(v5)`, `send` | ✓ |
| 109 / `0x006D` | [`0x452B96`](../CA.exe.c#L80401) | `sub_452B96` | — | `u16(v12)`, `u8(v5)`, `u8(v4)`, `u16(v11)`, `send` | ✓ |
| 109 / `0x006D` | [`0x459D15`](../CA.exe.c#L86376) | `CGOGameBomb::sub_459D15` | — | `u16(v2)`, `u8(v3)`, `u8(v4)`, `u16(0)`, `send?` | ✓ |
| 109 / `0x006D` | [`0x45A4E9`](../CA.exe.c#L87062) | `CGOGameBomber::sub_45A4E9` | — | `u16(v18)`, `u8(v19)`, `u8(v20)`, `u16(0)`, `send` | ✓ |
| 109 / `0x006D` | [`0x51A58A`](../CA.exe.c#L250182) | `sub_51A58A` | — | `u16(v10)`, `u8(a4)`, `u8(a5)`, `u16(300)`, `send` | ✓ |
| 113 / `0x0071` | [`0x44D5A7`](../CA.exe.c#L76507) | `sub_44D5A7` | — | `u8(v3 & 0xFFFFFF0F \| 0x70)`, `u16(v4)`, `u16(v5)`, `send` | ✓ |
| 113 / `0x0071` | [`0x44E3EC`](../CA.exe.c#L77267) | `CGOBomber::sub_44E3EC` | — | `u8(v19 & 0xFFFFFF0F)`, `u16(v20)`, `u16(v21)`, `u8(v29)`, `u8(a2)`, `u8(v16)`, `u32(v22)`, `send` | ✓ |
| 113 / `0x0071` | [`0x44F6C0`](../CA.exe.c#L78048) | `sub_44F6C0` | — | `u8(v4 & 0xFFFFFF0F \| 0xD0)`, `u16(v5)`, `u16(v6)`, `u8(v7)`, `u8(1)`, `send` | ✓ |
| 113 / `0x0071` | [`0x452DB5`](../CA.exe.c#L80476) | `sub_452DB5` | — | `u8(v11 & 0xFFFFFF0F \| 0x80)`, `u16(v12)`, `u16(v13)`, `u8(v6)`, `u8(v7)`, `u8(v14)`, `send` | ✓ |
| 113 / `0x0071` | [`0x453F3B`](../CA.exe.c#L81402) | `sub_453F3B` | — | `u8(v13 & 0xFFFFFF0F \| 0xB0)`, `u16(v14)`, `u16(v15)`, `u8(i)`, `u32(v17)`, `send` | ✓ |
| 113 / `0x0071` | [`0x4541DC`](../CA.exe.c#L81516) | `sub_4541DC` | — | `u8(v12 & 0xFFFFFF0F \| 0xE0)`, `u16(v13)`, `u16(v14)`, `u8(v25)`, `u8(a2)`, `u8(v11)`, `u32(v16)`, `u8(v22)`, `str((int)v24)`, `u8(255)`, `send` | ✓ |
| 113 / `0x0071` | [`0x518A6A`](../CA.exe.c#L248752) | `sub_518A6A` | — | `u8(v8 & 0xFFFFFF0F \| 0x60)`, `u16(v9)`, `u16(v10)`, `send` | ✓ |
| 113 / `0x0071` | [`0x51A1A2`](../CA.exe.c#L250005) | `sub_51A1A2` | — | `u8(v5 & 0xFFFFFF0F \| 0xA0)`, `u16(v6)`, `u16(v7)`, `send` | ✓ |
| 113 / `0x0071` | [`0x51A1A2`](../CA.exe.c#L250022) | `sub_51A1A2` | — | `u8(v5 & 0xFFFFFF0F \| 0x10)`, `u16(v8)`, `u16(v9)`, `u32(a2)`, `u32(v10)`, `send` | ✓ |
| 113 / `0x0071` | [`0x51A1A2`](../CA.exe.c#L250036) | `sub_51A1A2` | — | `u8(v5 & 0xF \| 0x20)`, `u16(v11)`, `u16(v12)`, `u32(a2)`, `u32(v13)`, `send` | ✓ |
| 113 / `0x0071` | [`0x51AE28`](../CA.exe.c#L250579) | `sub_51AE28` | — | `u8(a2 & 0xF \| 0x40)`, `u16(v4)`, `u16(v5)`, `u8(255)`, `u8(0)`, `send` | ✓ |
| 113 / `0x0071` | [`0x520077`](../CA.exe.c#L254664) | `sub_520077` | — | `u8(v5 & 0xFFFFFF0F \| 0x30)`, `u16(v6)`, `u16(v7)`, `u8(255)`, `u8(1)`, `send` | ✓ |
| 113 / `0x0071` | [`0x52011D`](../CA.exe.c#L254830) | `sub_52011D` | — | `u8(*(_DWORD *)(a2 + 80) & 0xFFFFFF0F \| 0x20)`, `u16(v23)`, `u16(v24)`, `u32(*(_DWORD *)(a2 + 108))`, `u32(v25)`, `send` | ✓ |
| 113 / `0x0071` | [`0x52011D`](../CA.exe.c#L254958) | `sub_52011D` | — | `u8(v7 & 0xF \| 0x40)`, `u16(v41)`, `u16(v42)`, `u8(*(_DWORD *)(a2 + 92))`, `send` | ✓ |
| 113 / `0x0071` | [`0x52011D`](../CA.exe.c#L254979) | `sub_52011D` | — | `u8(v7 & 0xFFFFFF0F \| 0x30)`, `u16(v43)`, `u16(v44)`, `u8(*(_DWORD *)(a2 + 28))`, `u8(0)`, `send` | ✓ |
| 113 / `0x0071` | [`0x5FEBFE`](../CA.exe.c#L450691) | `CGameItemMan::sub_5FEBFE` | — | `u8(v2 & 0xFFFFFF0F \| 0x20)`, `u16(v3)`, `u16(v4)`, `u32(0)`, `u32(v1)`, `send` | ✓ |
| 114 / `0x0072` | [`0x548D82`](../CA.exe.c#L292151) | `sub_548D82` | — | `u16(*(this + 186))`, `u16(*(this + 188))`, `u16(((char *)v7 - (char *)v6) >> 3)`, `u8(*v3)`, `u8(v4)`, `send` | ✓ |
| 115 / `0x0073` | [`0x552F46`](../CA.exe.c#L301857) | `CGONpcAttackMon::sub_552F46` | — | `u16(v3)`, `u16(a2)`, `send` | ✓ |
| 115 / `0x0073` | [`0x553F3D`](../CA.exe.c#L302854) | `CGONpcBasicMon::sub_553F3D` | — | `u16(v3)`, `u16(a2)`, `send` | ✓ |
| 115 / `0x0073` | [`0x555340`](../CA.exe.c#L304085) | `sub_555340` | — | `u16(v3)`, `u16(a2)`, `send` | ✓ |
| 115 / `0x0073` | [`0x556322`](../CA.exe.c#L305064) | `sub_556322` | — | `u16(v3)`, `u16(a2)`, `send` | ✓ |
| 115 / `0x0073` | [`0x557217`](../CA.exe.c#L306035) | `sub_557217` | — | `u16(v3)`, `u16(a2)`, `send` | ✓ |
| 116 / `0x0074` | [`0x55217B`](../CA.exe.c#L300890) | `CGONpcAttackMon::sub_55217B` | — | `u16(v3)`, `u16(a2)`, `send` | ✓ |
| 117 / `0x0075` | [`0x462DCB`](../CA.exe.c#L94351) | `CScriptObject::sub_462DCB` | — | `u16(v5)`, `u16(0)`, `str((int)v7)`, `send` | ✓ |
| 117 / `0x0075` | [`0x555817`](../CA.exe.c#L304396) | `sub_555817` | — | `u16(a1)`, `u16(v1)`, `send` | ✓ |
| 117 / `0x0075` | [`0x555AD1`](../CA.exe.c#L304537) | `CGONpcIceMon::sub_555AD1` | — | `u16(v3)`, `u16(v4)`, `send` | ✓ |
| 117 / `0x0075` | [`0x556524`](../CA.exe.c#L305195) | `sub_556524` | — | `u16(v2)`, `u16(v3)`, `send` | ✓ |
| 117 / `0x0075` | [`0x5565B7`](../CA.exe.c#L305226) | `sub_5565B7` | — | `u16(v2)`, `u16(v3)`, `send` | ✓ |
| 117 / `0x0075` | [`0x55868C`](../CA.exe.c#L307325) | `sub_55868C` | — | `u16(v20)`, `u16(2)`, `u32(dword_91B538)`, `u16(*(unsigned __int16 *)(this + 16))`, `u16(*(unsigned __int16 *)(this + 60))`, `u16(*(unsigned __int16 *)(this + 76))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308449) | `CMapActionObjState::sub_559BE5` | — | `u16(v4)`, `u16(1)`, `u8(*(unsigned __int8 *)(this + 20))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308485) | `CMapActionObjState::sub_559BE5` | — | `u16(v10)`, `u16(9)`, `u16(*(unsigned __int16 *)(this + 36))`, `u16(*(unsigned __int16 *)(this + 40))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308500) | `CMapActionObjState::sub_559BE5` | — | `u16(v11)`, `u16(8)`, `u16(*(unsigned __int16 *)(this + 44))`, `u16(*(unsigned __int16 *)(this + 48))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308515) | `CMapActionObjState::sub_559BE5` | — | `u16(v12)`, `u16(10)`, `u16(*(unsigned __int16 *)(this + 52))`, `u16(*(unsigned __int16 *)(this + 56))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308528) | `CMapActionObjState::sub_559BE5` | — | `u16(v13)`, `u16(11)`, `u8(0)`, `u8(*(unsigned __int8 *)(this + 60))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308541) | `CMapActionObjState::sub_559BE5` | — | `u16(v14)`, `u16(11)`, `u8(1)`, `u8(*(unsigned __int8 *)(this + 64))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308554) | `CMapActionObjState::sub_559BE5` | — | `u16(v15)`, `u16(11)`, `u8(2)`, `u8(*(unsigned __int8 *)(this + 68))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308567) | `CMapActionObjState::sub_559BE5` | — | `u16(v16)`, `u16(12)`, `u16(v17)`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308580) | `CMapActionObjState::sub_559BE5` | — | `u16(v18)`, `u16(13)`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308591) | `CMapActionObjState::sub_559BE5` | — | `u16(v19)`, `u16(14)`, `u8(*(unsigned __int8 *)(this + 76))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308603) | `CMapActionObjState::sub_559BE5` | — | `u16(v20)`, `u16(15)`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308614) | `CMapActionObjState::sub_559BE5` | — | `u16(v21)`, `u16(16)`, `u8(*(unsigned __int8 *)(this + 84))`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308626) | `CMapActionObjState::sub_559BE5` | — | `u16(v22)`, `u16(17)`, `send` | ✓ |
| 117 / `0x0075` | [`0x559BE5`](../CA.exe.c#L308637) | `CMapActionObjState::sub_559BE5` | — | `u16(v23)`, `u16(18)`, `send` | ✓ |
| 117 / `0x0075` | [`0x55ABA9`](../CA.exe.c#L309306) | `CMapActionSay::sub_55ABA9` | — | `u16(v6)`, `u16(0)`, `str(*(_DWORD *)(this + 16) + v5)`, `send` | ✓ |
| 118 / `0x0076` | [`0x5169B1`](../CA.exe.c#L246549) | `sub_5169B1` | — | `u16(a2)`, `u8(1)`, `u8(a3)`, `u8(a6)`, `u8(a5)`, `u8(a4)`, `send` | ✓ |
| 118 / `0x0076` | [`0x516A31`](../CA.exe.c#L246571) | `sub_516A31` | — | `u16(a2)`, `u8(4)`, `u8(a5)`, `u8(a4)`, `u8(a3)`, `send` | ✓ |
| 118 / `0x0076` | [`0x516ABB`](../CA.exe.c#L246592) | `sub_516ABB` | — | `u16(a2)`, `u8(2)`, `u8(a5)`, `u8(a4)`, `u8(a3)`, `send` | ✓ |
| 118 / `0x0076` | [`0x516B45`](../CA.exe.c#L246614) | `sub_516B45` | — | `u16(a2)`, `u8(3)`, `u8(v9 \| 0x20)`, `u8(a6)`, `u8(a7)`, `u8(a8)`, `u16(a9)`, `u8(a4)`, `u8(a3)`, `send` | ✓ |
| 118 / `0x0076` | [`0x554DB5`](../CA.exe.c#L303743) | `CGONpcBombMissile::sub_554DB5` | — | `u16(v6)`, `u8(6)`, `u8(1)`, `u8(v3)`, `u8(v5)`, `send` | ✓ |
| 122 / `0x007A` | [`0x518CAA`](../CA.exe.c#L248880) | `sub_518CAA` | — | `u8(a2)`, `u8(a3)`, `u8(a4)`, `u8(a5)`, `send` | ✓ |
| 123 / `0x007B` | [`0x452B11`](../CA.exe.c#L80308) | `CGOBomber::sub_452B11` | — | `u8(v3)`, `str((int)v6)`, `send` | ✓ |
| 124 / `0x007C` | [`0x452FC9`](../CA.exe.c#L80533) | `sub_452FC9` | — | `u8(v9[0])`, `u8(v8)`, `u8(v4)`, `send` | ✓ |
| 126 / `0x007E` | [`0x51A70F`](../CA.exe.c#L250235) | `sub_51A70F` | — | `u8(a2)`, `u8(a3)`, `u8(v4)`, `u8(a4)`, `send` | ✓ |
| 127 / `0x007F` | [`0x52011D`](../CA.exe.c#L254815) | `sub_52011D` | — | `u8(*(_DWORD *)(a2 + 108))`, `send` | ✓ |
| 127 / `0x007F` | [`0x548BF5`](../CA.exe.c#L292059) | `CStageClearComponent::sub_548BF5` | — | `u8(v2)`, `send` | ✓ |
| 128 / `0x0080` | [`0x516906`](../CA.exe.c#L246483) | `sub_516906` | — | `u8(a1)`, `send` | ✓ |
| 129 / `0x0081` | [`0x450204`](../CA.exe.c#L78492) | `sub_450204` | — | `u8(v16)`, `u8(*((unsigned __int8 *)this + 9016))`, `u8((unsigned __int8)(*((_BYTE *)this + 9020) + 1))`, `send` | ✓ |
| 129 / `0x0081` | [`0x450204`](../CA.exe.c#L78505) | `sub_450204` | — | `u8(v12)`, `u8(*((unsigned __int8 *)this + 9016))`, `u8((unsigned __int8)(*((_BYTE *)this + 9020) + 1))`, `send` | ✓ |
| 129 / `0x0081` | [`0x453DDB`](../CA.exe.c#L81303) | `sub_453DDB` | — | `u8(v12)`, `u8(*((unsigned __int8 *)this + 9016))`, `u8((unsigned __int8)(*((_BYTE *)this + 9020) + 1))`, `send` | ✓ |
| 130 / `0x0082` | [`0x51A93E`](../CA.exe.c#L250351) | `sub_51A93E` | — | `u8(1)`, `send` | ✓ |
| 131 / `0x0083` | [`0x51A83A`](../CA.exe.c#L250309) | `sub_51A83A` | — | `u8(1)`, `send` | ✓ |
| 132 / `0x0084` | [`0x520B4F`](../CA.exe.c#L255182) | `sub_520B4F` | — | `u16(v8)`, `u16(v9)`, `u8(v7)`, `u8((unsigned __int8)v13[0][4 * i])`, `u8(*(unsigned __int8 *)(v14[0] + 8 * i + 4))`, `u8(*(unsigned __int8 *)(v14[0] + 8 * i))`, `send` | ✓ |
| 132 / `0x0084` | [`0x520CD3`](../CA.exe.c#L255258) | `sub_520CD3` | — | `u16(v8)`, `u16(v9)`, `u8(v7)`, `u8((unsigned __int8)v13[0][4 * i])`, `u8(*(unsigned __int8 *)(v14[0] + 8 * i + 4))`, `u8(*(unsigned __int8 *)(v14[0] + 8 * i))`, `send` | ✓ |
| 133 / `0x0085` | [`0x51D530`](../CA.exe.c#L252501) | `sub_51D530` | — | `u8(v10)`, `u16(a5)`, `u16(a4)`, `u8(a2)`, `u16(a9)`, `u8(*(unsigned __int8 *)(v14[0] + 8 * i + 4))`, `u8(*(unsigned __int8 *)(v14[0] + 8 * i))`, `send` | ✓ |
| 134 / `0x0086` | [`0x546DFF`](../CA.exe.c#L290121) | `CGOTileStaticLucci::sub_546DFF` | — | `u8(v12)`, `u32(v6)`, `u32(v7)`, `u8(*(unsigned __int8 *)(v11[0] + 8 * i + 4))`, `u8(*(unsigned __int8 *)(v11[0] + 8 * i))`, `send` | ✓ |
| 136 / `0x0088` | [`0x5176EA`](../CA.exe.c#L247534) | `void sub_5176EA` | — | `u32((unsigned __int64)(*(double *)(dword_8D1814 + 288) * 10000.0))`, `u32((unsigned __int64)(*(double *)(dword_8D1814 + 296) * 10000.0))`, `u32((unsigned __int64)(*(double *)(dword_8D1814 + 304) * 10000.0))`, `u32((unsigned __int64)(*(double *)(dword_8D1814 + 312) * 10000.0))`, `u32((unsigned __int64)(*(double *)(dword_8D1814 + 320) * 10000.0))`, `send` | ✓ |
| 137 / `0x0089` | [`0x5FB44C`](../CA.exe.c#L446669) | `sub_5FB44C` | — | `u16(a1)`, `blob(a2, 24)`, `send` | ✓ |
| 138 / `0x008A` | [`0x5FC494`](../CA.exe.c#L448168) | `sub_5FC494` | — | `u16(ArgList)`, `u32(a3)`, `send` | ✓ |
| 139 / `0x008B` | [`0x514BC6`](../CA.exe.c#L244629) | `sub_514BC6` | — | `u8(a2)`, `u8(v6)`, `u8(*(unsigned __int8 *)(v4 + *(_DWORD *)(v3 + *(this + 40)) + 4))`, `u8(*(unsigned __int8 *)(v4 + *(_DWORD *)(v3 + *(this + 40)) + 8))`, `send` | ✓ |
| 140 / `0x008C` | [`0x533807`](../CA.exe.c#L272997) | `sub_533807` | — | `u8(a6)`, `u8(v20)`, `u8(*(unsigned __int8 *)(v24 + 8 * v7 + 4))`, `u8(*(unsigned __int8 *)(v24 + 8 * v7++))`, `u8((v27[0] - (int)v26) >> 4)`, `u8(j[8])`, `u8(*j)`, `u8(j[4])`, `send` | ✓ |
| 141 / `0x008D` | [`0x53401D`](../CA.exe.c#L273339) | `sub_53401D` | — | `u8(0)`, `send` | ✓ |
| 142 / `0x008E` | [`0x608911`](../CA.exe.c#L460235) | `sub_608911` | — | `u8(a1)`, `u8(a2)`, `u8(a3)`, `send` | ✓ |
| 144 / `0x0090` | [`0x60A86F`](../CA.exe.c#L461831) | `sub_60A86F` | — | `str((int)v3)`, `u8(a1)`, `u8(a2)`, `send` | ✓ |
| 145 / `0x0091` | [`0x53B635`](../CA.exe.c#L279837) | `sub_53B635` | — | `u8(a2)`, `send` | ✓ |
| 145 / `0x0091` | [`0x5406F8`](../CA.exe.c#L283918) | `sub_5406F8` | — | `u8(a2)`, `send` | ✓ |
| 145 / `0x0091` | [`0x548A16`](../CA.exe.c#L291959) | `sub_548A16` | — | `u8(a2)`, `send` | ✓ |
| 146 / `0x0092` | [`0x5167AB`](../CA.exe.c#L246388) | `sub_5167AB` | — | `u8(1)`, `send` | ✓ |
| 147 / `0x0093` | [`0x542671`](../CA.exe.c#L285423) | `sub_542671` | — | `u8(3)`, `u8(a1)`, `send` | ✓ |
| 147 / `0x0093` | [`0x542714`](../CA.exe.c#L285464) | `sub_542714` | — | `u8(6)`, `str(a1)`, `send` | ✓ |
| 147 / `0x0093` | [`0x5438E1`](../CA.exe.c#L286582) | `sub_5438E1` | — | `u8(4)`, `send` | ✓ |
| 147 / `0x0093` | [`0x5445A2`](../CA.exe.c#L287284) | `sub_5445A2` | — | `u8(4)`, `send` | ✓ |
| 147 / `0x0093` | [`0x544688`](../CA.exe.c#L287362) | `sub_544688` | — | `u8(5)`, `u32(*(this + 5))`, `send` | ✓ |
| 147 / `0x0093` | [`0x5448E6`](../CA.exe.c#L287525) | `CTimebombDetermining::sub_5448E6` | — | `u8(2)`, `send` | ✓ |
| 147 / `0x0093` | [`0x544AA7`](../CA.exe.c#L287636) | `CTimebombNondetermined::sub_544AA7` | — | `u8(1)`, `send` | ✓ |
| 148 / `0x0094` | [`0x5FE581`](../CA.exe.c#L450250) | `CUDPPeerMan::sub_5FE581` | — | `u8(a3)`, `u32(Time - *(_DWORD *)(this + 1956))`, `u8(*(unsigned __int8 *)(this + 1948))`, `send` | ✓ |
| 149 / `0x0095` | [`0x439531`](../CA.exe.c#L58007) | `CBombOwner::sub_439531` | — | `u8(v7)` | ✓ |
| 149 / `0x0095` | [`0x439531`](../CA.exe.c#L58054) | `CBombOwner::sub_439531` | — | `u8(v7)`, `u32(v8)`, `u8(0)`, `u32(-1)`, `send` | ✓ |
| 149 / `0x0095` | [`0x517D8C`](../CA.exe.c#L247895) | `sub_517D8C` | — | `u8(a1)`, `u32(v3)`, `u8(a2)`, `u32(a3)`, `send` | ✓ |
| 150 / `0x0096` | [`0x5FE581`](../CA.exe.c#L450260) | `CUDPPeerMan::sub_5FE581` | — | `u8(a3)`, `send` | ✓ |
| 151 / `0x0097` | [`0x4F8958`](../CA.exe.c#L219071) | `void sub_4F8958` | — | `send` | ✓ |
| 154 / `0x009A` | [`0x45A05E`](../CA.exe.c#L86615) | `CGOGameBomber::sub_45A05E` | — | `u16(v2)`, `u16(2)`, `send` | ✓ |
| 154 / `0x009A` | [`0x45A0D0`](../CA.exe.c#L86638) | `CGOGameBomber::sub_45A0D0` | — | `u16(v2)`, `u16(3)`, `send` | ✓ |
| 155 / `0x009B` | [`0x55868C`](../CA.exe.c#L307348) | `sub_55868C` | — | `u16(v17)`, `u8(v18 / 40)`, `u8(v19 / 40)`, `u8(9)`, `u8(*(unsigned __int8 *)(this + 128))`, `u8(*(unsigned __int8 *)(this + 132))`, `u8(*(unsigned __int8 *)(this + 136))`, `u8(*(unsigned __int8 *)(this + 140))`, `u8(*(unsigned __int8 *)(this + 144))`, `u32(*(_DWORD *)(this + 148))`, `send` | ✓ |
| 156 / `0x009C` | [`0x507A86`](../CA.exe.c#L231260) | `CPrepareStrategyAIBattle::sub_507A86` | — | `u16(v6)`, `u16(8)`, `u16(v7)`, `send` | ✓ |
| 156 / `0x009C` | [`0x561C45`](../CA.exe.c#L316324) | `CAIBattleComponent::sub_561C45` | — | `u16(a2)`, `u16(0)`, `u16(v11)`, `send` | ✓ |
| 156 / `0x009C` | [`0x561C45`](../CA.exe.c#L316349) | `CAIBattleComponent::sub_561C45` | — | `u16(v14)`, `u16(1)`, `u16(v9)`, `send` | ✓ |
| 156 / `0x009C` | [`0x561ED6`](../CA.exe.c#L316458) | `CAIBattleComponent::sub_561ED6` | — | `u16(v8)`, `u16(v6)`, `u16(v14)`, `send` | ✓ |
| 157 / `0x009D` | [`0x50D681`](../CA.exe.c#L236878) | `sub_50D681` | — | `u16(0)`, `u16(v8)`, `u16(v13)`, `send` | ✓ |
| 157 / `0x009D` | [`0x50F769`](../CA.exe.c#L238857) | `sub_50F769` | — | `u16(1)`, `u16(v12)`, `u16(v26)`, `u16(v11[4])`, `u16(*((unsigned __int16 *)i + 8))`, `u16(*((unsigned __int16 *)i + 10))`, `send` | ✓ |
| 158 / `0x009E` | [`0x4F89AF`](../CA.exe.c#L219097) | `sub_4F89AF` | — | `send` | ✓ |
| 159 / `0x009F` | [`0x561B10`](../CA.exe.c#L316272) | `sub_561B10` | — | `u8(v4)`, `u16(v13)`, `u16(v11)`, `send` | ✓ |
| 258 / `0x0102` | [`0x6186BD`](../CA.exe.c#L474697) | `sub_6186BD` | — | — | ✓ |
| 264 / `0x0108` | [`0x4EF2D0`](../CA.exe.c#L212243) | `CLobbyStage::sub_4EF2D0` | — | `send` | ✓ |
| 272 / `0x0110` | [`0x5844F1`](../CA.exe.c#L350836) | `CShopStageNew::sub_5844F1` | — | `u8(1)` | ✓ |
| 272 / `0x0110` | [`0x586535`](../CA.exe.c#L352724) | `sub_586535` | — | `u8(1)` | ✓ |
| 272 / `0x0110` | [`0x60CF9C`](../CA.exe.c#L464855) | `int sub_60CF9C` | — | `u8(0)` | ✓ |
| 274 / `0x0112` | [`0x602373`](../CA.exe.c#L453891) | `sub_602373` | — | `u32(v19)`, `str((int)v31)`, `u32(a2)` | ✓ |
| 275 / `0x0113` | [`0x619D29`](../CA.exe.c#L477382) | `sub_619D29` | — | `u8(v184)`, `u16(v111)`, `u32(*((_DWORD *)i + 4))`, `u32(*((_DWORD *)i + 5))`, `send` | ✓ |
| 277 / `0x0115` | [`0x474790`](../CA.exe.c#L111024) | `sub_474790` | — | `u8(0)`, `u8(v1)`, `send` | ✓ |
| 277 / `0x0115` | [`0x5840BC`](../CA.exe.c#L350672) | `sub_5840BC` | — | `u8(0)`, `u8(*(unsigned __int8 *)(a1 + 69484))`, `send` | ✓ |
| 277 / `0x0115` | [`0x5841E3`](../CA.exe.c#L350704) | `sub_5841E3` | — | `u8(0)`, `u8(*(unsigned __int8 *)(this + 69484))`, `send` | ✓ |
| 277 / `0x0115` | [`0x584313`](../CA.exe.c#L350733) | `CShopStageNew::sub_584313` | — | `u8(1)`, `u8(*(this + 69484))`, `u8(v2)`, `u8(1)`, `send` | ✓ |
| 277 / `0x0115` | [`0x58BD9E`](../CA.exe.c#L356878) | `CShopStageNew::sub_58BD9E` | — | `u8(2)`, `u8(*(unsigned __int8 *)(this + 69484))`, `send` | ✓ |
| 277 / `0x0115` | [`0x593DFD`](../CA.exe.c#L363271) | `CMyPageDialog::sub_593DFD` | — | `u8(3)`, `u8(*((unsigned __int8 *)this + 123968))`, `u8(v5)`, `u8(0)`, `send` | ✓ |
| 278 / `0x0116` | [`0x590677`](../CA.exe.c#L360466) | `sub_590677` | — | `u8((unsigned __int8)*(this + 3316))`, `u8((unsigned __int8)*(this + 3312))`, `u32(*((_DWORD *)this + 831))`, `str((int)v13)`, `send` | ✓ |
| 278 / `0x0116` | [`0x6191B0`](../CA.exe.c#L475411) | `sub_6191B0` | — | `u8(a2)`, `u8(v3)`, `u32(0)`, `str((int)(v4 + 6))`, `send` | ✓ |
| 278 / `0x0116` | [`0x63E8AC`](../CA.exe.c#L510231) | `sub_63E8AC` | — | `u8(a2)`, `u8(7)`, `u32(0)`, `str((int)v12)`, `send` | ✓ |
| 278 / `0x0116` | [`0x63EAD7`](../CA.exe.c#L510330) | `sub_63EAD7` | — | `u8(a2)`, `u8(7)`, `u32(0)`, `str((int)v12)`, `send` | ✓ |
| 279 / `0x0117` | [`0x4A77DC`](../CA.exe.c#L151457) | `CShopTextDlg::sub_4A77DC` | — | `u8(v2)`, `u8((int)v18)`, `u32(v9)`, `str(v10)`, `send` | ✓ |
| 280 / `0x0118` | [`0x618615`](../CA.exe.c#L474667) | `sub_618615` | — | — | ✓ |
| 281 / `0x0119` | [`0x60CF5B`](../CA.exe.c#L464840) | `int sub_60CF5B` | — | — | ✓ |
| 282 / `0x011A` | [`0x61875C`](../CA.exe.c#L474727) | `sub_61875C` | — | — | ✓ |
| 283 / `0x011B` | [`0x57A0BB`](../CA.exe.c#L342727) | `sub_57A0BB` | — | `u32(v21)`, `str((int)v22)`, `str((int)v23)`, `str((int)v24)`, `str((int)v45)`, `u8(0)` | ✓ |
| 283 / `0x011B` | [`0x612C03`](../CA.exe.c#L470646) | `sub_612C03` | — | `u32(v20)`, `str((int)Src)`, `str((int)Src)`, `str((int)Src)`, `u8(1)` | ✓ |
| 284 / `0x011C` | [`0x4AA48D`](../CA.exe.c#L153618) | `sub_4AA48D` | — | `str((int)v7)`, `str((int)v10)` | ✓ |
| 284 / `0x011C` | [`0x4AEF28`](../CA.exe.c#L156909) | `sub_4AEF28` | — | `str((int)v10)`, `str((int)v11)` | ✓ |
| 285 / `0x011D` | [`0x50903B`](../CA.exe.c#L232279) | `void sub_50903B` | — | `send` | ✓ |
| 286 / `0x011E` | [`0x610886`](../CA.exe.c#L468604) | `sub_610886` | — | `u32(v16)`, `u32(a2)` | ✓ |
| 287 / `0x011F` | [`0x4DF000`](../CA.exe.c#L198263) | `sub_4DF000` | — | `u8(a3)`, `str((int)v64)`, `str((int)v64)`, `send` | ✓ |
| 287 / `0x011F` | [`0x4DF000`](../CA.exe.c#L198386) | `sub_4DF000` | — | `u8(a3)`, `str((int)v61)`, `str((int)v61)`, `send` | ✓ |
| 287 / `0x011F` | [`0x4DF000`](../CA.exe.c#L198431) | `sub_4DF000` | — | `u8(a3)`, `str((int)v64)`, `str((int)v64)`, `send` | ✓ |
| 288 / `0x0120` | [`0x63AFFB`](../CA.exe.c#L507075) | `sub_63AFFB` | — | — | ✓ |
| 289 / `0x0121` | [`0x639D3A`](../CA.exe.c#L506249) | `sub_639D3A` | — | `u32(v18)` | ✓ |
| 291 / `0x0123` | [`0x585EFA`](../CA.exe.c#L352438) | `sub_585EFA` | — | `u32(*(this + 17371))`, `u32((v11 - v10) >> 2)`, `u32(v4)`, `u32(v5)`, `u32(v6)` | ✓ |
| 292 / `0x0124` | [`0x598DF5`](../CA.exe.c#L366991) | `sub_598DF5` | — | `str((int)v28)`, `send` | ✓ |
| 293 / `0x0125` | [`0x58D1EB`](../CA.exe.c#L357912) | `sub_58D1EB` | — | `str((int)(this + 3069))`, `send` | ✓ |
| 297 / `0x0129` | [`0x4E2C22`](../CA.exe.c#L201492) | `void sub_4E2C22` | — | `send` | ✓ |
| 299 / `0x012B` | [`0x4C487E`](../CA.exe.c#L175132) | `void sub_4C487E` | — | `send` | ✓ |
| 300 / `0x012C` | [`0x499935`](../CA.exe.c#L140519) | `sub_499935` | — | `str(this + 9524)`, `str((int)Buf2)`, `str((int)Src)`, `send` | ✓ |
| 301 / `0x012D` | [`0x497D38`](../CA.exe.c#L138773) | `sub_497D38` | — | `str((int)this + 9524)`, `u8(0)`, `send` | ✓ |
| 301 / `0x012D` | [`0x66D3F8`](../CA.exe.c#L552683) | `void sub_66D3F8` | — | `str((int)v5)`, `u8(1)`, `send` | ✓ |
| 301 / `0x012D` | [`0x66D3F8`](../CA.exe.c#L552701) | `void sub_66D3F8` | — | `str((int)v5)`, `u8(1)`, `send` | ✓ |
| 302 / `0x012E` | [`0x498569`](../CA.exe.c#L139287) | `sub_498569` | — | `str((int)(this + 2381))`, `u32(*(_DWORD *)(80 * v5 + *(this + 2378)))`, `send` | ✓ |
| 303 / `0x012F` | [`0x497DA0`](../CA.exe.c#L138788) | `sub_497DA0` | — | `str((int)(this + 2381))`, `send` | ✓ |
| 304 / `0x0130` | [`0x4EF2D0`](../CA.exe.c#L212387) | `CLobbyStage::sub_4EF2D0` | — | `send` | ✓ |
| 305 / `0x0131` | [`0x4DE3F0`](../CA.exe.c#L197557) | `CStage::sub_4DE3F0` | — | `send` | ✓ |
| 306 / `0x0132` | [`0x4DCD28`](../CA.exe.c#L196473) | `CStage::sub_4DCD28` | — | `u8(0)`, `send` | ✓ |
| 306 / `0x0132` | [`0x587D68`](../CA.exe.c#L354141) | `_DWORD *__thiscall sub_587D68` | — | `u8(0)` | ✓ |
| 306 / `0x0132` | [`0x5A3A11`](../CA.exe.c#L375138) | `sub_5A3A11` | — | `u8(0)`, `send` | ✓ |
| 307 / `0x0133` | [`0x63DCD3`](../CA.exe.c#L509549) | `sub_63DCD3` | — | `u8(a2)`, `str((int)Src)`, `str(a4)`, `send` | ✓ |
| 308 / `0x0134` | [`0x63DA1C`](../CA.exe.c#L509435) | `sub_63DA1C` | — | `u8(a2)`, `u8(a3)`, `send` | ✓ |
| 309 / `0x0135` | [`0x63E8AC`](../CA.exe.c#L510179) | `sub_63E8AC` | — | `u8(a2)`, `send` | ✓ |
| 310 / `0x0136` | [`0x647DC8`](../CA.exe.c#L518243) | `CGachaponDlg::sub_647DC8` | — | `u32(v10)` | ✓ |
| 311 / `0x0137` | [`0x643199`](../CA.exe.c#L514170) | `sub_643199` | — | — | ✓ |
| 311 / `0x0137` | [`0x6471C1`](../CA.exe.c#L517556) | `CGachaponDlg::sub_6471C1` | — | — | ✓ |
| 313 / `0x0139` | [`0x612C03`](../CA.exe.c#L471701) | `sub_612C03` | — | `u8(a4)`, `send` | ✓ |
| 314 / `0x013A` | [`0x4C48B5`](../CA.exe.c#L175147) | `sub_4C48B5` | — | `send` | ✓ |
| 314 / `0x013A` | [`0x596A60`](../CA.exe.c#L365330) | `sub_596A60` | — | `send` | ✓ |
| 314 / `0x013A` | [`0x596D8D`](../CA.exe.c#L365488) | `sub_596D8D` | — | `send` | ✓ |
| 315 / `0x013B` | [`0x646201`](../CA.exe.c#L516785) | `sub_646201` | — | `u8(*(unsigned __int8 *)(this + 180))`, `u32(*(_DWORD *)(v14 + 8))`, `u32(*(_DWORD *)(v15 + 4))`, `u32(*v16)`, `u32(5 - v17)` | ✓ |
| 316 / `0x013C` | [`0x6451E1`](../CA.exe.c#L516127) | `CBasketDlg::sub_6451E1` | — | — | ✓ |
| 318 / `0x013E` | [`0x643138`](../CA.exe.c#L514150) | `sub_643138` | — | `u32(*v2)`, `u8(*(unsigned __int8 *)(this + 180))` | ✓ |
| 320 / `0x0140` | [`0x57780C`](../CA.exe.c#L339792) | `sub_57780C` | — | `u8(a1)`, `send` | ✓ |
| 321 / `0x0141` | [`0x577B7D`](../CA.exe.c#L340087) | `sub_577B7D` | — | `send` | ✓ |
| 324 / `0x0144` | [`0x5DEE00`](../CA.exe.c#L422656) | `CUserMarketStage::sub_5DEE00` | — | `u8(v2)`, `u8(*((unsigned __int8 *)this + 69484))`, `send` | ✓ |
| 325 / `0x0145` | [`0x4D27EA`](../CA.exe.c#L187036) | `CChatStage::sub_4D27EA` | — | `str((int)v48)`, `str((int)Str)`, `send` | ✓ |
| 326 / `0x0146` | [`0x4DE6C3`](../CA.exe.c#L197756) | `CStage::sub_4DE6C3` | — | `u8(v9)`, `u8(*(_DWORD *)(dword_8D1930 + 8))`, `send` | ✓ |
| 327 / `0x0147` | [`0x5DECBD`](../CA.exe.c#L422599) | `CUserMarketStage::sub_5DECBD` | — | `u8(*((unsigned __int8 *)this + 69484))`, `send` | ✓ |
| 328 / `0x0148` | [`0x5DD664`](../CA.exe.c#L421575) | `sub_5DD664` | — | `u8(v3)`, `u8(a2)`, `u16(*(unsigned __int16 *)(this + 23292))`, `u8(*(unsigned __int8 *)(this + 23296))`, `send` | ✓ |
| 329 / `0x0149` | [`0x5E2669`](../CA.exe.c#L425490) | `sub_5E2669` | — | `u32(v8)`, `u32((int)v24)`, `send` | ✓ |
| 330 / `0x014A` | [`0x5DB948`](../CA.exe.c#L420108) | `sub_5DB948` | — | `u32((int)v13[0])`, `send` | ✓ |
| 331 / `0x014B` | [`0x5DBA7A`](../CA.exe.c#L420132) | `sub_5DBA7A` | — | `str((int)v3)`, `u16(*(unsigned __int16 *)(this + 23292))`, `u8(*(unsigned __int8 *)(this + 23296))`, `send` | ✓ |
| 332 / `0x014C` | [`0x5DF3EA`](../CA.exe.c#L422964) | `sub_5DF3EA` | — | `u8(*((unsigned __int8 *)this + 69484))`, `u32(v6)`, `send` | ✓ |
| 333 / `0x014D` | [`0x5E491F`](../CA.exe.c#L427097) | `sub_5E491F` | — | `u32(*(this + 555))`, `send` | ✓ |
| 335 / `0x014F` | [`0x5B1317`](../CA.exe.c#L386761) | `sub_5B1317` | — | `u8(*((unsigned __int8 *)a1 + 4024))`, `u32(a1[1007])`, `send` | ✓ |
| 335 / `0x014F` | [`0x5BCCD0`](../CA.exe.c#L395650) | `sub_5BCCD0` | — | `u8(a2)`, `u32(*(this + 11337))`, `send` | ✓ |
| 336 / `0x0150` | [`0x5AA269`](../CA.exe.c#L381216) | `sub_5AA269` | — | `str((int)v16)`, `u32(*(_DWORD *)(this + 12916))`, `u8(*(unsigned __int8 *)(this + 12932))`, `u8(0)`, `send` | ✓ |
| 337 / `0x0151` | [`0x5B5B42`](../CA.exe.c#L390149) | `sub_5B5B42` | — | `u32(v2)`, `u16(*(unsigned __int16 *)(this + 12628))`, `send` | ✓ |
| 338 / `0x0152` | [`0x5B62E8`](../CA.exe.c#L390631) | `sub_5B62E8` | — | `u8(0)`, `u32(*(_DWORD *)(this + 12620))`, `str((int)Src)`, `send` | ✓ |
| 338 / `0x0152` | [`0x5B64EA`](../CA.exe.c#L390754) | `sub_5B64EA` | — | `u8(1)`, `u32(v10[3155])`, `u32(*(_DWORD *)(100 * a2 + v6[4]))`, `send` | ✓ |
| 338 / `0x0152` | [`0x5B8C89`](../CA.exe.c#L392538) | `sub_5B8C89` | — | `u8(4)`, `u32(*(this + 46))`, `u32(*(this + 1086))`, `u8(2)`, `u32(*(this + 46))`, `str(v2)`, `str(v3)`, `send` | ✓ |
| 338 / `0x0152` | [`0x5B8E87`](../CA.exe.c#L392655) | `sub_5B8E87` | — | `u8(3)`, `u32(v10[46])`, `u32(v5[1086])`, `send` | ✓ |
| 339 / `0x0153` | [`0x5B24D4`](../CA.exe.c#L387513) | `sub_5B24D4` | — | `u8(0)`, `u32(v3)`, `u16((v7 - v6) >> 2)`, `str(*(this + 3146) + 76 * *(_DWORD *)j)`, `send` | ✓ |
| 339 / `0x0153` | [`0x5B25B5`](../CA.exe.c#L387550) | `sub_5B25B5` | — | `u8(1)`, `u32(v3)`, `u16((v7 - v6) >> 2)`, `str(*(this + 3146) + 76 * *(_DWORD *)j)`, `send` | ✓ |
| 339 / `0x0153` | [`0x5B4334`](../CA.exe.c#L389102) | `sub_5B4334` | — | `u8(3)`, `u32(v29[1007])`, `str(v32)`, `send` | ✓ |
| 339 / `0x0153` | [`0x5B4334`](../CA.exe.c#L389175) | `sub_5B4334` | — | `u8(2)`, `u32(v29[1007])`, `str(v13)`, `u16(LOWORD(dword_8C59D8[v30]))` | ✓ |
| 340 / `0x0154` | [`0x5B882F`](../CA.exe.c#L392452) | `sub_5B882F` | — | `str((int)v19)`, `u32(*(this + 561))`, `send` | ✓ |
| 340 / `0x0154` | [`0x5C24AA`](../CA.exe.c#L399730) | `sub_5C24AA` | — | `str((int)v19)`, `u32(*(this + 2155))`, `send` | ✓ |
| 341 / `0x0155` | [`0x5BA0E0`](../CA.exe.c#L393628) | `sub_5BA0E0` | — | `str((int)v15)`, `u32(v8[1611])`, `send` | ✓ |
| 342 / `0x0156` | [`0x5ADB8B`](../CA.exe.c#L384356) | `sub_5ADB8B` | — | `str((int)v48)`, `str((int)v57)`, `str((int)v55)`, `str((int)v54)`, `str((int)v56)`, `u32((int)String)`, `send` | ✓ |
| 343 / `0x0157` | [`0x5AA412`](../CA.exe.c#L381287) | `sub_5AA412` | — | `str((int)v9)`, `str(v6)`, `send` | ✓ |
| 343 / `0x0157` | [`0x5BC5BF`](../CA.exe.c#L395294) | `sub_5BC5BF` | — | `str(v5)`, `send` | ✓ |
| 344 / `0x0158` | [`0x5B9FCE`](../CA.exe.c#L393465) | `sub_5B9FCE` | — | `u32(*(_DWORD *)(this + 6444))`, `str(v6)`, `send` | ✓ |
| 345 / `0x0159` | [`0x5B9DD6`](../CA.exe.c#L393358) | `sub_5B9DD6` | — | `u32(*(this + 1611))`, `u32(*(this + 1609))`, `u32(10)`, `send` | ✓ |
| 345 / `0x0159` | [`0x5BA3B7`](../CA.exe.c#L393806) | `sub_5BA3B7` | — | `u32(a3)`, `u32(*(_DWORD *)(this + 6436))`, `u32(10)`, `send` | ✓ |
| 346 / `0x015A` | [`0x5AF6C2`](../CA.exe.c#L385316) | `sub_5AF6C2` | — | `u32(*(this + 1007))`, `u32(*(this + 1009))`, `u32(12)`, `send` | ✓ |
| 346 / `0x015A` | [`0x5B1317`](../CA.exe.c#L386755) | `sub_5B1317` | — | `u32(a1[1007])`, `u32(a1[1009])`, `u32(12)`, `send` | ✓ |
| 346 / `0x015A` | [`0x5B2699`](../CA.exe.c#L387681) | `sub_5B2699` | — | `u32(*(_DWORD *)(this + 4028))`, `u32(*(_DWORD *)(this + 4036))`, `u32(12)`, `send` | ✓ |
| 347 / `0x015B` | [`0x5B0E34`](../CA.exe.c#L386480) | `sub_5B0E34` | — | `str((int)v11)`, `u32(v9)`, `u32(*(this + 3143))`, `send` | ✓ |
| 348 / `0x015C` | [`0x5BC7C1`](../CA.exe.c#L395401) | `sub_5BC7C1` | — | `str((int)v7)`, `u32(v5)`, `send` | ✓ |
| 348 / `0x015C` | [`0x5BCA52`](../CA.exe.c#L395578) | `sub_5BCA52` | — | `str((int)v9)`, `u32(a3)`, `send` | ✓ |
| 349 / `0x015D` | [`0x5ACDC9`](../CA.exe.c#L383313) | `sub_5ACDC9` | — | `str((int)v20)`, `str(v17)`, `send` | ✓ |
| 350 / `0x015E` | [`0x5B7637`](../CA.exe.c#L391555) | `sub_5B7637` | — | `str((int)v9)`, `u32(v5)`, `send` | ✓ |
| 350 / `0x015E` | [`0x5C1AE2`](../CA.exe.c#L399549) | `sub_5C1AE2` | — | `str((int)v32)`, `u32(*(this + 2153))` | ✓ |
| 350 / `0x015E` | [`0x5C28D0`](../CA.exe.c#L399821) | `sub_5C28D0` | — | `str((int)v12)`, `u32(*(this + 2153))`, `send` | ✓ |
| 352 / `0x0160` | [`0x5B0968`](../CA.exe.c#L386348) | `sub_5B0968` | — | `u32(v22)`, `u8(v33)`, `str(v23)`, `u32(v25)`, `str(v26)`, `send` | ✓ |
| 353 / `0x0161` | [`0x5C1AE2`](../CA.exe.c#L399525) | `sub_5C1AE2` | — | `str((int)v30)`, `str((int)(this + 2133))`, `send` | ✓ |
| 354 / `0x0162` | [`0x5C173B`](../CA.exe.c#L399116) | `sub_5C173B` | — | `str((int)v20)`, `str((int)(this + 2133))`, `u32(v10)`, `u32(v11)`, `send` | ✓ |
| 355 / `0x0163` | [`0x5BFED0`](../CA.exe.c#L397994) | `sub_5BFED0` | — | `str((int)v9)`, `send` | ✓ |
| 356 / `0x0164` | [`0x5B1317`](../CA.exe.c#L386733) | `sub_5B1317` | — | `u32(v17)`, `send` | ✓ |
| 356 / `0x0164` | [`0x5B1FCB`](../CA.exe.c#L387467) | `sub_5B1FCB` | — | `u32(v10)`, `send` | ✓ |
| 357 / `0x0165` | [`0x4E0571`](../CA.exe.c#L199228) | `sub_4E0571` | — | `u8(2)`, `str((int)Str1)`, `str((int)v28)` | ✓ |
| 357 / `0x0165` | [`0x4E0571`](../CA.exe.c#L199290) | `sub_4E0571` | — | `u8(1)`, `str((int)Str1)`, `str((int)v28)`, `send` | ✓ |
| 357 / `0x0165` | [`0x4E0571`](../CA.exe.c#L199304) | `sub_4E0571` | — | `u8(1)`, `str((int)Str1)`, `str((int)v28)`, `send` | ✓ |
| 357 / `0x0165` | [`0x4E0571`](../CA.exe.c#L199317) | `sub_4E0571` | — | `u8(0)`, `str((int)Str1)`, `str((int)v28)`, `send` | ✓ |
| 358 / `0x0166` | [`0x4DBF28`](../CA.exe.c#L195462) | `void sub_4DBF28` | — | `u32(v0)` | ✓ |
| 359 / `0x0167` | [`0x4DC9E8`](../CA.exe.c#L196248) | `sub_4DC9E8` | — | `u32(v1)` | ✓ |
| 363 / `0x016B` | [`0x4E1393`](../CA.exe.c#L200171) | `CStage::sub_4E1393` | — | `u32(v55)`, `blob((int)v56, v55)` | ✓ |
| 364 / `0x016C` | [`0x488713`](../CA.exe.c#L127239) | `sub_488713` | — | `str((int)v23)`, `str(this + 7652)`, `send` | ✓ |
| 364 / `0x016C` | [`0x4D2F23`](../CA.exe.c#L187440) | `CChatStage::sub_4D2F23` | — | `str((int)Src)`, `str((int)Str)`, `send` | ✓ |
| 364 / `0x016C` | [`0x585EFA`](../CA.exe.c#L352466) | `sub_585EFA` | — | `str((int)v9)`, `str((int)v9)`, `send` | ✓ |
| 365 / `0x016D` | [`0x4DB48D`](../CA.exe.c#L194823) | `sub_4DB48D` | — | `send` | ✓ |
| 366 / `0x016E` | [`0x5EE8B4`](../CA.exe.c#L435260) | `CSquareStage::sub_5EE8B4` | — | `send` | ✓ |
| 367 / `0x016F` | [`0x5F08BF`](../CA.exe.c#L436885) | `sub_5F08BF` | — | `send` | ✓ |
| 368 / `0x0170` | [`0x5E9BA6`](../CA.exe.c#L431499) | `sub_5E9BA6` | — | — | ✓ |
| 368 / `0x0170` | [`0x5E9BA6`](../CA.exe.c#L431507) | `sub_5E9BA6` | — | `send` | ✓ |
| 368 / `0x0170` | [`0x5E9BA6`](../CA.exe.c#L431526) | `sub_5E9BA6` | — | `send` | ✓ |
| 368 / `0x0170` | [`0x5E9BA6`](../CA.exe.c#L431536) | `sub_5E9BA6` | — | `send` | ✓ |
| 368 / `0x0170` | [`0x62F4B5`](../CA.exe.c#L495916) | `void sub_62F4B5` | — | `send` | ✓ |
| 371 / `0x0173` | [`0x5E6595`](../CA.exe.c#L428535) | `CGOSquareBomber::sub_5E6595` | — | `u8(v3)`, `str((int)v6)`, `send` | ✓ |
| 373 / `0x0175` | [`0x5EA44F`](../CA.exe.c#L431955) | `CItemBoxOwner::sub_5EA44F` | — | `u16(v19)`, `u8(v11)`, `u16(v12)`, `send` | ✓ |
| 373 / `0x0175` | [`0x5EA5F6`](../CA.exe.c#L432029) | `CItemBoxOwner::sub_5EA5F6` | — | `u16(v16)`, `u8(v7)`, `u16(v8)`, `send` | ✓ |
| 374 / `0x0176` | [`0x5E9547`](../CA.exe.c#L431145) | `sub_5E9547` | — | `u16(v5)`, `u8(v3)`, `send` | ✓ |
| 375 / `0x0177` | [`0x5EBB42`](../CA.exe.c#L433216) | `sub_5EBB42` | — | `u16(v13)`, `u8(v15)`, `u8(v5)`, `send` | ✓ |
| 376 / `0x0178` | [`0x5E632C`](../CA.exe.c#L428445) | `CGOSquareBomber::sub_5E632C` | — | `u16(v22)`, `u32(v21)`, `u8(v19)`, `u8(v20)`, `send` | ✓ |
| 377 / `0x0179` | [`0x60278F`](../CA.exe.c#L454071) | `CInventoryWndStrategyMyInfo::sub_60278F` | — | `u32(v21)` | ✓ |
| 377 / `0x0179` | [`0x602B74`](../CA.exe.c#L454281) | `CInventoryWndStrategyMyInfo::sub_602B74` | — | `u32(v15)` | ✓ |
| 378 / `0x017A` | [`0x5EE11E`](../CA.exe.c#L434885) | `sub_5EE11E` | — | `u16(a1)`, `send` | ✓ |
| 379 / `0x017B` | [`0x5EBA2C`](../CA.exe.c#L433115) | `sub_5EBA2C` | — | `u16(v2)`, `u16((int)a2)`, `send` | ✓ |
| 380 / `0x017C` | [`0x5EF20B`](../CA.exe.c#L435767) | `sub_5EF20B` | — | `u16(v7)`, `u16(v16)`, `u8(v6)`, `send` | ✓ |
| 382 / `0x017E` | [`0x5EB200`](../CA.exe.c#L432629) | `sub_5EB200` | — | `u8(v6)`, `u8(v7)`, `u16(v4)`, `u8(*(unsigned __int8 *)(v11[0] + 8 * i + 4))`, `u8(*(unsigned __int8 *)(v11[0] + 8 * i))`, `send` | ✓ |
| 383 / `0x017F` | [`0x60278F`](../CA.exe.c#L454064) | `CInventoryWndStrategyMyInfo::sub_60278F` | — | `u32(v20)` | ✓ |
| 383 / `0x017F` | [`0x602B74`](../CA.exe.c#L454274) | `CInventoryWndStrategyMyInfo::sub_602B74` | — | `u32(v14)` | ✓ |
| 384 / `0x0180` | [`0x436D08`](../CA.exe.c#L55561) | `sub_436D08` | — | `u8(0)`, `u32(a2)`, `u32((v4 - 1) / 30 + 1)`, `str((int)v10)`, `str((int)v10)`, `send` | ✓ |
| 384 / `0x0180` | [`0x436E77`](../CA.exe.c#L55631) | `sub_436E77` | — | `u8(1)`, `u32(a2)`, `u32((v4 - 1) / 30 + 1)`, `str((int)v10)`, `str((int)v10)`, `send` | ✓ |
| 384 / `0x0180` | [`0x436FC9`](../CA.exe.c#L55690) | `sub_436FC9` | — | `u8(2)`, `u32(a2)`, `u32((v4 - 1) / 3 + 1)`, `str((int)v11)`, `str((int)v11)`, `send` | ✓ |
| 385 / `0x0181` | [`0x5CF2CD`](../CA.exe.c#L410169) | `sub_5CF2CD` | — | `u8(*v5)`, `send` | ✓ |
| 386 / `0x0182` | [`0x5CF44A`](../CA.exe.c#L410215) | `sub_5CF44A` | — | `u8(0)`, `send` | ✓ |
| 387 / `0x0183` | [`0x5D0728`](../CA.exe.c#L411381) | `sub_5D0728` | — | `u8(0)`, `u8(1)`, `str(v16)`, `send` | ✓ |
| 388 / `0x0184` | [`0x4E4E45`](../CA.exe.c#L203542) | `CLobbyStage::sub_4E4E45` | — | `send` | ✓ |
| 389 / `0x0185` | [`0x630792`](../CA.exe.c#L496908) | `sub_630792` | — | `u32(v3)`, `send` | ✓ |
| 391 / `0x0187` | [`0x5E9A2E`](../CA.exe.c#L431392) | `sub_5E9A2E` | — | `u8(v1)` | ✓ |
| 392 / `0x0188` | [`0x5FA01B`](../CA.exe.c#L445721) | `sub_5FA01B` | — | `u16(v21)`, `u8(*(_DWORD *)(v38 + 212))` | ✓ |
| 394 / `0x018A` | [`0x473B9D`](../CA.exe.c#L110250) | `void sub_473B9D` | — | `u16(0xFFFF)`, `send` | ✓ |
| 394 / `0x018A` | [`0x482D39`](../CA.exe.c#L122677) | `sub_482D39` | — | `u16(*(this + 90))`, `send` | ✓ |
| `v65` | [`0x499D7D`](../CA.exe.c#L140897) | `sub_499D7D` | — | `str((int)(this + 2381))`, `u32(*(_DWORD *)(v24 + *(this + 2378)))`, `send` | ✓ |
| `v14` | [`0x4AF885`](../CA.exe.c#L157333) | `sub_4AF885` | — | `str((int)v19)`, `str((int)v20)`, `send` | ✓ |
| `v47` | [`0x4D185E`](../CA.exe.c#L186461) | `CChatStage::sub_4D185E` | — | `u8(2)`, `str((int)v71)`, `send` | ✓ |
| `v47` | [`0x4D185E`](../CA.exe.c#L186503) | `CChatStage::sub_4D185E` | — | `u8(2)`, `str((int)v53)`, `send` | ✓ |
| `v10` | [`0x577A6C`](../CA.exe.c#L340005) | `sub_577A6C` | — | `u8(*(unsigned __int8 *)(this + 28))`, `send` | ✓ |
| `v24` | [`0x5AA8F7`](../CA.exe.c#L381865) | `CFindGuildDlg::sub_5AA8F7` | — | `str((int)Src)`, `u32(*(_DWORD *)(this + 12916))`, `u8(*(unsigned __int8 *)(this + 12932))`, `u8(*(_DWORD *)(this + 12968) != 0)`, `send` | ✓ |
| `v65` | [`0x5CFA34`](../CA.exe.c#L411044) | `sub_5CFA34` | — | `u32(v61)`, `send` | ✓ |
| `v13` | [`0x5ED03F`](../CA.exe.c#L434214) | `sub_5ED03F` | — | `u8(v21)` | ✓ |

## TCP reset

35 個 site；26 個不同 literal opcode；0 個非 literal。

| opcode 十進位 / hex 或運算式 | 建包 VA / C 行 | 函式 | 額外 ctor 參數 | 顯式 writer／發送（線性） | bin |
|---|---|---|---|---|---|
| 16 / `0x0010` | [`0x4C2765`](../CA.exe.c#L173300) | `sub_4C2765` | — | `u8(v5)`, `str(v19)`, `send` | ✓ |
| 16 / `0x0010` | [`0x4CF61D`](../CA.exe.c#L184831) | `sub_4CF61D` | — | `u8(1)`, `str((int)v53)` | ✓ |
| 39 / `0x0027` | [`0x4BF2DE`](../CA.exe.c#L170082) | `sub_4BF2DE` | — | `u8(0)`, `send` | ✓ |
| 47 / `0x002F` | [`0x4CF61D`](../CA.exe.c#L184825) | `sub_4CF61D` | — | `u32(v20)` | ✓ |
| 68 / `0x0044` | [`0x58D1EB`](../CA.exe.c#L357916) | `sub_58D1EB` | — | `str((int)(this + 3069))`, `send` | ✓ |
| 107 / `0x006B` | [`0x5121C7`](../CA.exe.c#L242189) | `int *__userpurge CGameMsgCache::sub_5121C7` | — | `u16(rec+4)`, `u8(slot)`, `u32(rec+8)`, `u8(rec+12)`, `u8(rec+16)`, `u8(rec+36)`, `u8(flags=rec+20\|0x80·rec+24≠0\|0x40·rec+28≠0\|0x20·rec+32≠0)`（0x20 時加 `u8(rec+40)`,`u8(rec+44)`,`u8(rec+48)`,`u16(rec+52)`）, `send`（56-byte 記錄重建；[C44](packet-review-register.md)） | ✓ |
| 108 / `0x006C` | [`0x512568`](../CA.exe.c#L242384) | `sub_512568` | — | `u8(slot&0xF\|16*rec+4)`, `u16(rec+8)`, …, `u8(rec+20)`（同族重建，C44） | ✓ |
| 110 / `0x006E` | [`0x5124DA`](../CA.exe.c#L242356) | `sub_5124DA` | — | `u8(rec+4)`, `u8(rec+8)`, …, `u8(rec+20)`（同族重建，C44） | ✓ |
| 111 / `0x006F` | [`0x5122EB`](../CA.exe.c#L242258) | `CGameMsgCache::sub_5122EB` | — | `u8(slot)`, `u8(rec+8)`, `u8(rec+12)`, `u8(rec+4)`, `u8(rec+16)`, `u32(rec+24)`, `u32(rec+28)`, `u32(rec+32)`, `blob(rec+36)`, `send`（60-byte×10 記錄；送出後 `rec+20=1` 只送一次；[C44](packet-review-register.md)） | ✓ |
| 112 / `0x0070` | [`0x5123CA`](../CA.exe.c#L242299) | `sub_5123CA` | — | `u8(rec+4)`, `u8(rec+8)`, …（10 筆/slot 同族重建，C44） | ✓ |
| 120 / `0x0078` | [`0x55C9ED`](../CA.exe.c#L311150) | `sub_55C9ED` | — | — | ✓ |
| 120 / `0x0078` | [`0x55CB3B`](../CA.exe.c#L311241) | `sub_55CB3B` | — | — | ✓ |
| 120 / `0x0078` | [`0x55CB9E`](../CA.exe.c#L311262) | `sub_55CB9E` | — | — | ✓ |
| 120 / `0x0078` | [`0x55CBF7`](../CA.exe.c#L311280) | `sub_55CBF7` | — | — | ✓ |
| 120 / `0x0078` | [`0x55CC9E`](../CA.exe.c#L311330) | `sub_55CC9E` | — | — | ✓ |
| 121 / `0x0079` | [`0x512458`](../CA.exe.c#L242327) | `sub_512458` | — | — | ✓ |
| 135 / `0x0087` | [`0x51260C`](../CA.exe.c#L242415) | `sub_51260C` | — | — | ✓ |
| 143 / `0x008F` | [`0x511E5D`](../CA.exe.c#L242038) | `sub_511E5D` | — | — | ✓ |
| 154 / `0x009A` | [`0x44E2AD`](../CA.exe.c#L77100) | `CGOBomber::sub_44E2AD` | — | `u16(v6)`, `u16(0)`, `u16(v7)`, `u16(v8)`, `send` | ✓ |
| 154 / `0x009A` | [`0x459D15`](../CA.exe.c#L86386) | `CGOGameBomb::sub_459D15` | — | `u16(v5)`, `u16(1)`, `u32(v6)`, `send` | ✓ |
| 154 / `0x009A` | [`0x516139`](../CA.exe.c#L245906) | `CGamePlayMap::sub_516139` | — | `u16(v16)`, `u16(1)`, `u32(v8)`, `send?` | ✓ |
| 154 / `0x009A` | [`0x516139`](../CA.exe.c#L245917) | `CGamePlayMap::sub_516139` | — | `u16(v12)`, `u16(4)`, `u16((a4[1] - *a4) / 12)`, `u16(*(unsigned __int16 *)(v10 + v9))`, `u16(*(unsigned __int16 *)(v10 + *a4 + 4))`, `u16(*(unsigned __int16 *)(v10 + *a4 + 8))`, `send?` | ✓ |
| 156 / `0x009C` | [`0x5635CA`](../CA.exe.c#L318047) | `CGOAIBattleBomber::sub_5635CA` | — | `u16(v9)`, `u16(v6)`, `u16(v8)`, `send` | ✓ |
| 273 / `0x0111` | [`0x6128FF`](../CA.exe.c#L470071) | `sub_6128FF` | — | `u32(v24[55])` | ✓ |
| 295 / `0x0127` | [`0x598BB3`](../CA.exe.c#L366759) | `sub_598BB3` | — | `u8(*(unsigned __int8 *)(this + 123968))`, `str(v13)`, `send` | ✓ |
| 296 / `0x0128` | [`0x58D1EB`](../CA.exe.c#L357921) | `sub_58D1EB` | — | `str((int)(this + 3069))`, `send` | ✓ |
| 298 / `0x012A` | [`0x58454F`](../CA.exe.c#L350853) | `sub_58454F` | — | `u8(*(this + 69484))` | ✓ |
| 312 / `0x0138` | [`0x6128FF`](../CA.exe.c#L470060) | `sub_6128FF` | — | — | ✓ |
| 317 / `0x013D` | [`0x6451E1`](../CA.exe.c#L516130) | `CBasketDlg::sub_6451E1` | — | `u8(*(unsigned __int8 *)(this + 180))` | ✓ |
| 345 / `0x0159` | [`0x5B1317`](../CA.exe.c#L386766) | `sub_5B1317` | — | `u32(a1[1007])`, `u32(0)`, `u32(10)`, `send` | ✓ |
| 347 / `0x015B` | [`0x5B1317`](../CA.exe.c#L386738) | `sub_5B1317` | — | `str(a2 + 36)`, `u32(v19)`, `u32(a1[1009])`, `send` | ✓ |
| 347 / `0x015B` | [`0x5B1FCB`](../CA.exe.c#L387472) | `sub_5B1FCB` | — | `str((int)v13)`, `u32(v12)`, `u32(*(this + 3143))`, `send` | ✓ |
| 369 / `0x0171` | [`0x5E8199`](../CA.exe.c#L430145) | `int *__userpurge CSquareMsgCache::sub_5E8199` | — | — | ✓ |
| 370 / `0x0172` | [`0x5E825D`](../CA.exe.c#L430189) | `CSquareMsgCache::sub_5E825D` | — | — | ✓ |
| 372 / `0x0174` | [`0x5E80FB`](../CA.exe.c#L430111) | `CSquareMsgCache::sub_5E80FB` | — | `blob((int)v5, 8)`, `send` | ✓ |

## Base

9 個 site；3 個不同 literal opcode；4 個非 literal。

| opcode 十進位 / hex 或運算式 | 建包 VA / C 行 | 函式 | 額外 ctor 參數 | 顯式 writer／發送（線性） | bin |
|---|---|---|---|---|---|
| 2 / `0x0002` | [`0x661B90`](../CA.exe.c#L541788) | `sub_661B90` | `2u` | `u8(v20)`, `u32(v7)`, `blob(v8, v7)`, `keyStr((int)v16, 287454020)`, `keyStr((int)v15, 1144201745)`, `keyStr((int)v14, 1144201745)`, `str((int)v24)`, `u8(*(_DWORD *)(v21 + dword_8D1810))`, `blob(v19, 16)`, `u32(a3)`, `u32(**(_DWORD **)v13->h_addr_list)` | ✓ |
| 6 / `0x0006` | [`0x6617D9`](../CA.exe.c#L541585) | `sub_6617D9` | `2u` | `u8(v2)`, `str((int)v7)`, `u32(v5)` | ✓ |
| 6 / `0x0006` | [`0x66189D`](../CA.exe.c#L541631) | `sub_66189D` | `2u` | `u8(v6)`, `str((int)v16)`, `u32(v8)`, `u32(v9)`, `u8(*((unsigned __int8 *)v4 + 8))`, `u32(a2)`, `u32(a3)`, `u8(v11)`, `str(v13)`, `u32(*(_DWORD *)(v14 + 24))`（尾表受 `cfg(50)` 控制；[三種 `6` 的原生證據](packet-flows.md#redirect-tx6-builders)） | ✓ |
| 6 / `0x0006` | [`0x6619F7`](../CA.exe.c#L541691) | `sub_6619F7` | `2u` | `u8(v3)`, `str((int)v8)`, `u32(v6)`, `u8(a2)` | ✓ |
| 31 / `0x001F` | [`0x661531`](../CA.exe.c#L541476) | `sub_661531` | `2u` | `u8(v1)`, `keyStr((int)v7, 287454020)`, `keyStr((int)v6, 1144201745)` | ✓ |
| `a2` | [`0x5FDB40`](../CA.exe.c#L449566) | `_DWORD *__thiscall CSendPacket::possible_ctor_or_dtor_1` | `a3` | — | ✓ |
| `a2` | [`0x5FDB74`](../CA.exe.c#L449576) | `_DWORD *__thiscall CSendPacket::possible_ctor_or_dtor_2` | `2u` | — | ✓ |
| `a2` | [`0x5FDBA7`](../CA.exe.c#L449586) | `_DWORD *__thiscall CSendPacket::possible_ctor_or_dtor_3` | `2u` | — | ✓ |
| `a2` | [`0x5FDC46`](../CA.exe.c#L449627) | `_DWORD *__thiscall CSendPacketUDP::possible_ctor_or_dtor_1` | `0` | — | ✓ |

## Base reset

3 個 site；0 個不同 literal opcode；3 個非 literal。

| opcode 十進位 / hex 或運算式 | 建包 VA / C 行 | 函式 | 額外 ctor 參數 | 顯式 writer／發送（線性） | bin |
|---|---|---|---|---|---|
| `a2` | [`0x5FDBDA`](../CA.exe.c#L449595) | `sub_5FDBDA` | `2u` | — | ✓ |
| `a2` | [`0x5FDBE8`](../CA.exe.c#L449601) | `sub_5FDBE8` | `2u` | — | ✓ |
| `a2` | [`0x5FDC79`](../CA.exe.c#L449636) | `sub_5FDC79` | `0` | — | ✓ |

## UDP

8 個 site；7 個不同 literal opcode；0 個非 literal。

| opcode 十進位 / hex 或運算式 | 建包 VA / C 行 | 函式 | 額外 ctor 參數 | 顯式 writer／發送（線性） | bin |
|---|---|---|---|---|---|
| 2 / `0x0002` | [`0x512114`](../CA.exe.c#L242147) | `sub_512114` | — | `u8(*(_DWORD *)(dword_8D18A4 + 10476))`, `u8((unsigned __int8)(16 * a2) \| *(_BYTE *)(v3 + 4) & 0xF)`, `u8(*(unsigned __int8 *)(v3 + 8))`, `u16(*(unsigned __int16 *)(v3 + 12))`, `u16(*(unsigned __int16 *)(v3 + 16))`, `sendUDP` | ✓ |
| 4 / `0x0004` | [`0x5FB97B`](../CA.exe.c#L447366) | `sub_5FB97B` | — | `u8(*(_DWORD *)(dword_8D18A4 + 10476))`, `u16(*(_DWORD *)(a1 + 144))`, `sendUDP` | ✓ |
| 4 / `0x0004` | [`0x5FC085`](../CA.exe.c#L447942) | `sub_5FC085` | — | `u8(*(_DWORD *)(dword_8D18A4 + 10476))`, `u16(v3[36])`, `sendUDP` | ✓ |
| 7 / `0x0007` | [`0x51AFAE`](../CA.exe.c#L250675) | `sub_51AFAE` | — | `u8(v21)`, `u8(v20)`, `u8(v19)`, `u8(v21)`, `u8(v20)`, `u16(v22[0])` | ✓ |
| 8 / `0x0008` | [`0x51B146`](../CA.exe.c#L250772) | `sub_51B146` | — | `u8(v6)`, `u16(v7)`, `u8(v9[0])`, `u8(v9[1])` | ✓ |
| 9 / `0x0009` | [`0x516D81`](../CA.exe.c#L246801) | `sub_516D81` | — | `u8(v8)`, `smart((int)v6)` | ✓ |
| 10 / `0x000A` | [`0x51B249`](../CA.exe.c#L250803) | `sub_51B249` | — | `u8(1)`, `u8(v8)`, `u8(v5)`, `u8(0)` | ✓ |
| 11 / `0x000B` | [`0x51B323`](../CA.exe.c#L250863) | `sub_51B323` | — | `u8(v9)`, `smart((int)v7)` | ✓ |

## UDP reset

3 個 site；3 個不同 literal opcode；0 個非 literal。

| opcode 十進位 / hex 或運算式 | 建包 VA / C 行 | 函式 | 額外 ctor 參數 | 顯式 writer／發送（線性） | bin |
|---|---|---|---|---|---|
| 0 / `0x0000` | [`0x511ED3`](../CA.exe.c#L242117) | `CGameMsgCache::sub_511ED3` | — | `u8(v12)`, `blob((int)v10, 4)`, `u8(v6)`, `sendUDP` | ✓ |
| 1 / `0x0001` | [`0x511ED3`](../CA.exe.c#L242093) | `CGameMsgCache::sub_511ED3` | — | `u8(*(_DWORD *)(dword_8D18A4 + 10476))`, `u8(a2)`, `u8(v8)`, `u8(*(unsigned __int8 *)(v4 + 4))`, `u16(*(unsigned __int16 *)(v4 + 8))`, `u16(*(unsigned __int16 *)(v4 + 12))`, `u8(*(unsigned __int8 *)(v4 + 28))`, `u8(*(unsigned __int8 *)(v4 + 32))` | ✓ |
| 3 / `0x0003` | [`0x511ED3`](../CA.exe.c#L242082) | `CGameMsgCache::sub_511ED3` | — | `u8(v12)`, `blob((int)v10, 4)`, `blob(v4 + 48, 16)`, `u8(*(unsigned __int8 *)(v4 + 64))`, `u8(*(unsigned __int8 *)(v4 + 68))` | ✓ |

## Connect

0 個 site；0 個不同 literal opcode；0 個非 literal。

