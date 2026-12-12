# 接收 reader 與分派定位索引

這是 [主規格](packet-protocol.md) 的靜態查核清冊，不是未命名 opcode 表。函式可以只讀子結構；也可能是離線回放、測試或其他非 TCP 路徑。`u8/u16/u32/u64` 是讀取寬度；`@` 不移 cursor（含 `@blob`）；`conn.` 為 Connect 類；`typed.blob` 可見 native LE；`smart` 為巢狀 stream。讀取次數是函式文字中的 call-site 數，不代表同一次封包讀取次數。對照 PE direct `call` 數以「不同 helper 位址」計。用 [`audit_packet_inventory.py`](../tools/audit_packet_inventory.py) 重掃已選 helper；末四列是補列的底層 wrapper。C body 中顯式呼叫未必在 PE 是 `call`：例如 `437311 → 723680`、`43732D → 722A50` 是 tail jump，所以仍列 `0/1`。`722EE0` 是 keyed writer，不列為 reader；實際 keyed offset readers `723300/723570` 的 PE wrappers 未呈現在這份 C 清冊，另見[字串證據](packet-protocol.md#nested-field-verification)。

Prepare 的 S→C `94` 由比較鏈分派，見[短／長版欄位與游標核對](packet-match-lifecycle.md#prepare-room-info-83-94)。

[Prepare／Practice](packet-dispatch-matrix.md#prepare-raw-dispatch)、[Session／Chat](packet-dispatch-matrix.md#session-chat-raw-dispatch)、[CStage](packet-dispatch-matrix.md#cstage-raw-dispatch)與 [Game](packet-dispatch-matrix.md#game-raw-dispatch) 比較鏈及虛擬分派是此索引外的獨立覆核。

## 顯式 switch 候選

只有 switch 的變數可在同函式回溯到一個直接 reader 賦值才收錄。標記「首個顯式 reader」也可能已由上一層消耗 opcode，或識別的是狀態碼、模式、子命令而非 opcode。比較鏈、立即數分支、virtual dispatch 不在這張 switch 表內。`→` 後面是 case 首行直接可見的 helper，不是完整 handler；請點 VA 看整個分支。

| switch 位置／函式 VA | 函式 | selector | 可見 case 值（十進位） |
|---|---|---|---|
| [`0x444A19`](../CA.exe.c#L68868) | `sub_444A19` | `u8`／首個顯式 reader | 2→`0x402989`, 1→`0x722990`, 0 |
| [`0x4D185E`](../CA.exe.c#L186318) | `CChatStage::sub_4D185E` | `u8`／首個顯式 reader | 0→`0x723680`, 1→`0x723680`, 2→`0x723680`, 3→`0x722920`, 4, 5→`0x723680`, 6→`0x723680`, 7, 8→`0x723680`, 9→`0x723680` |
| [`0x4D7F50`](../CA.exe.c#L191535) | `sub_4D7F50` | `u8`／首個顯式 reader | 0, 1, 2→`0x723680`, 3→`0x723680`, 5→`0x723680` |
| [`0x4E5BAD`](../CA.exe.c#L204251) | `sub_4E5BAD` | `u8`／首個顯式 reader | 0, 1, 2, 3, 4, 5, 6, 7, 8 |
| [`0x4EC5C2`](../CA.exe.c#L209362) | `CLobbyStage::sub_4EC5C2` | `u16`／首個顯式 reader | 289→`0x4EA99E`, 290→`0x4EAC8B`, 366→`0x4E3305`, 373→`0x4E789C` |
| [`0x4EC5C2`](../CA.exe.c#L209382) | `CLobbyStage::sub_4EC5C2` | `u16`／首個顯式 reader | 261→`0x4E2BDF`, 88, 89→`0x4E3FA0`, 90→`0x4E693D`, 239→`0x4EA2BC`, 241→`0x4EAF19` |
| [`0x4EC5C2`](../CA.exe.c#L209436) | `CLobbyStage::sub_4EC5C2` | `u16`／首個顯式 reader | 70→`0x4E3246`, 7→`0x4E75E8`, 15→`0x4E7D9E`, 24→`0x676ED8`, 28→`0x4EC102`, 31 |
| [`0x504DBE`](../CA.exe.c#L228633) | `sub_504DBE` | `u8`／首個顯式 reader | 0, 1, 2→`0x723680`, 5→`0x723680`, 3→`0x723680`, 7 |
| [`0x58A45C`](../CA.exe.c#L356046) | `sub_58A45C` | `u8`／首個顯式 reader | 0, 3, 1, 2, 4, 5, 6, 7, 8, 9→`0x722920`, 10, 11, 12, 50, 255 |
| [`0x595DA6`](../CA.exe.c#L364526) | `sub_595DA6` | `u8`／首個顯式 reader | 1, 3, 2→`0x722990` |
| [`0x596A60`](../CA.exe.c#L365237) | `sub_596A60` | `u8`／首個顯式 reader | 24, 25, 27 |
| [`0x596D8D`](../CA.exe.c#L365395) | `sub_596D8D` | `u8`／首個顯式 reader | 24, 25, 27 |
| [`0x59967C`](../CA.exe.c#L367259) | `sub_59967C` | `u8`／首個顯式 reader | 2, 1, 0→`0x402989` |
| [`0x5C6916`](../CA.exe.c#L403106) | `sub_5C6916` | `u8`／首個顯式 reader | 1→`0x723680`, 2, 3, 4→`0x723680`, 5, 6→`0x5C3105`, 7→`0x723680`, 8→`0x723680`, 9, 10, 11, 12, 13, 14→`0x723680`, 15, 16, 17, 18 |
| [`0x5D7652`](../CA.exe.c#L416706) | `sub_5D7652` | `u8`／首個顯式 reader | 0, 2, 4, 5, 11, 12, 13, 14→`0x7236A0`, 16, 15, 17 |
| [`0x5EEA6F`](../CA.exe.c#L435387) | `sub_5EEA6F` | `u8`／後續 reader | 0, 1, 2, 3→`0x402989`, 4→`0x402989`, 5→`0x402989`, 6→`0x402989`, 7→`0x402989`, 8→`0x402989` |
| [`0x5F0B15`](../CA.exe.c#L436970) | `CSquareStage::sub_5F0B15` | `u16`／首個顯式 reader | 343→`0x5E9DC0`, 344→`0x5EB304`, 345→`0x5EB4DE`, 346→`0x5E87C8`, 347→`0x5E8B8B`, 348→`0x5EF600`, 349→`0x5EDE68`, 350→`0x5EF20B`, 351→`0x5EEA6F`, 352→`0x5EC6B5`, 354→`0x5EB200`, 355→`0x5E8772`, 374, 375→`0x5ECE69`, 376→`0x5ECF54`, 377→`0x5E8838`, 378→`0x5E8855`, 379→`0x5E8D56`, 380→`0x5E88AB` |
| [`0x5F0B15`](../CA.exe.c#L437039) | `CSquareStage::sub_5F0B15` | `u16`／首個顯式 reader | 333→`0x5E9803`, 334→`0x5EB1A0`, 335→`0x5EAE9D`, 336→`0x5EDD00`, 337→`0x5EDDA1`, 338→`0x5EDDCB`, 339→`0x5E8705`, 340→`0x5E8DB5`, 341→`0x5E98A9` |
| [`0x5F0B15`](../CA.exe.c#L437078) | `CSquareStage::sub_5F0B15` | `u16`／首個顯式 reader | 327→`0x5EACED`, 328→`0x5F08BF`, 330→`0x5F0878`, 331→`0x5EAE0D` |
| [`0x5F0B15`](../CA.exe.c#L437098) | `CSquareStage::sub_5F0B15` | `u16`／首個顯式 reader | 261→`0x5E87A8`, 12→`0x5E9BA6`, 20→`0x5EF40F`, 82→`0x5EBE59`, 83→`0x5EC7C5`, 208→`0x5E897C` |
| [`0x619D29`](../CA.exe.c#L476282) | `sub_619D29` | `u8`／後續 reader | 200→`0x655057`, 201, 204 |
| [`0x619D29`](../CA.exe.c#L476726) | `sub_619D29` | `u8`／後續 reader | 201, 203→`0x655057`, 205→`0x655057`, 202→`0x655057`, 204 |
| [`0x619D29`](../CA.exe.c#L477015) | `sub_619D29` | `u8`／後續 reader | 200→`0x655057`, 201, 204 |

## 顯式 reader 清冊（516 個函式）

| 首個讀取位置／函式 VA | 函式 | reader 次數 | PE 可見種類／C 種類 |
|---|---|---|---|
| [`0x437311`](../CA.exe.c#L55862) | `sub_437311` | `str` | 0/1 |
| [`0x43732D`](../CA.exe.c#L55878) | `sub_43732D` | `blob` | 0/1 |
| [`0x4374A5`](../CA.exe.c#L55964) | `PUserInfoResult::sub_4374A5` | `typed.blob×46`, `typed.str×13`（[分支、重複表與接手條件](packet-gameplay.md#typed-user-info-73)） | 2/2 |
| [`0x437ED2`](../CA.exe.c#L56475) | `CSetPlayerPacket::possible_ctor_or_dtor` | `u8×7`, `u32×3`, `blob`, `str` | 4/4 |
| [`0x43801F`](../CA.exe.c#L56551) | `char **__thiscall CSlotAccessoryPacket::possible_ctor_or_dtor` | `u16×2`, `u8×6`, `u32×7` | 3/3 |
| [`0x43852F`](../CA.exe.c#L56808) | `PTimebombServer::sub_43852F` | `typed.blob×2`（[第二處只在 selector `2/3`](packet-gameplay.md#game-item-186-147)） | 1/1 |
| [`0x442C4E`](../CA.exe.c#L67093) | `sub_442C4E` | `u8` | 1/1 |
| [`0x442C83`](../CA.exe.c#L67105) | `sub_442C83` | `u8×5` | 1/1 |
| [`0x444A19`](../CA.exe.c#L68866) | `sub_444A19` | `u8×12`, `u16×7`, `u32×6` | 3/3 |
| [`0x444D64`](../CA.exe.c#L69001) | `sub_444D64` | `u8`, `u32` | 2/2 |
| [`0x444DED`](../CA.exe.c#L69034) | `sub_444DED` | `u32` | 1/1 |
| [`0x444E0C`](../CA.exe.c#L69052) | `sub_444E0C` | `u8×2` | 1/1 |
| [`0x45C23F`](../CA.exe.c#L88075) | `CGOGameResult::sub_45C23F` | `@u8×12`, `@u16×6`, `@u32×4` | 3/3 |
| [`0x46F88D`](../CA.exe.c#L107413) | `sub_46F88D` | `str×2` | 1/1 |
| [`0x4779BB`](../CA.exe.c#L113473) | `sub_4779BB` | `u8` | 1/1 |
| [`0x47816F`](../CA.exe.c#L113860) | `sub_47816F` | `u16` | 1/1 |
| [`0x497DFC`](../CA.exe.c#L138801) | `sub_497DFC` | `u8` | 1/1 |
| [`0x497E13`](../CA.exe.c#L138808) | `sub_497E13` | `u8` | 1/1 |
| [`0x49C1ED`](../CA.exe.c#L142575) | `sub_49C1ED` | `u8` | 1/1 |
| [`0x49CDCF`](../CA.exe.c#L143130) | `sub_49CDCF` | `u8×3`, `u32`, `str×2`, `u16×4` | 4/4 |
| [`0x49CFD2`](../CA.exe.c#L143205) | `sub_49CFD2` | `u16` | 1/1 |
| [`0x4AFEBF`](../CA.exe.c#L157589) | `sub_4AFEBF` | `u8` | 1/1 |
| [`0x4B0339`](../CA.exe.c#L157764) | `sub_4B0339` | `u16` | 1/1 |
| [`0x4B9713`](../CA.exe.c#L164574) | `sub_4B9713` | `u8×2`, `u16` | 2/2 |
| [`0x4BA9D3`](../CA.exe.c#L165793) | `sub_4BA9D3` | `u16×3`, `u8`, `u32×2` | 3/3 |
| [`0x4BBE30`](../CA.exe.c#L166875) | `sub_4BBE30` | `u8`, `smart`（[RX `192` 影像快取](packet-flows.md#bootstrap-image-filter)） | 2/2 |
| [`0x4BF108`](../CA.exe.c#L169973) | `sub_4BF108` | `u32`, `u8` | 2/2 |
| [`0x4BF197`](../CA.exe.c#L170011) | `char *__thiscall sub_4BF197` | `u32`, `u8` | 2/2 |
| [`0x4C42FB`](../CA.exe.c#L174880) | `sub_4C42FB` | `str`, `u8×3`, `u32×7`, `u16×5`, `str` | 5/5 |
| [`0x4C4D20`](../CA.exe.c#L175375) | `sub_4C4D20` | `str`, `u8×3`, `u32×7`, `u16×5`, `str` | 5/5 |
| [`0x4C5051`](../CA.exe.c#L175504) | `sub_4C5051` | `u16`, `u8` | 2/2 |
| [`0x4C50F2`](../CA.exe.c#L175546) | `sub_4C50F2` | `u16`, `u8` | 2/2 |
| [`0x4C5168`](../CA.exe.c#L175579) | `sub_4C5168` | `u8` | 1/1 |
| [`0x4C51BC`](../CA.exe.c#L175618) | `sub_4C51BC` | `u8×2`, `u32` | 2/2 |
| [`0x4C7909`](../CA.exe.c#L178196) | `sub_4C7909` | `u8` | 1/1 |
| [`0x4C7A0A`](../CA.exe.c#L178247) | `sub_4C7A0A` | `u8`, `str` | 2/2 |
| [`0x4C7BDC`](../CA.exe.c#L178334) | `sub_4C7BDC` | `u8`, `str` | 2/2 |
| [`0x4C7DAE`](../CA.exe.c#L178421) | `sub_4C7DAE` | `u8`, `str` | 2/2 |
| [`0x4C801D`](../CA.exe.c#L178506) | `sub_4C801D` | `u8`, `str`, `u32` | 3/3 |
| [`0x4C811E`](../CA.exe.c#L178553) | `sub_4C811E` | `str`, `u32` | 2/2 |
| [`0x4C819D`](../CA.exe.c#L178581) | `sub_4C819D` | `str` | 1/1 |
| [`0x4C81EB`](../CA.exe.c#L178612) | `sub_4C81EB` | `str` | 1/1 |
| [`0x4C89B0`](../CA.exe.c#L179020) | `sub_4C89B0` | `u32×14` | 1/1 |
| [`0x4CA8CA`](../CA.exe.c#L180603) | `sub_4CA8CA` | `str`, `u8×2` | 2/2 |
| [`0x4CAE54`](../CA.exe.c#L180914) | `sub_4CAE54` | `u8×2`, `str` | 2/2 |
| [`0x4CB8F4`](../CA.exe.c#L181430) | `sub_4CB8F4` | `str`, `u8` | 2/2 |
| [`0x4CBCAD`](../CA.exe.c#L181641) | `sub_4CBCAD` | `u16`, `str` | 2/2 |
| [`0x4CC803`](../CA.exe.c#L182250) | `sub_4CC803` | `str` | 1/1 |
| [`0x4CC866`](../CA.exe.c#L182289) | `sub_4CC866` | `str`, `u32×2`, `u8` | 3/3 |
| [`0x4CD513`](../CA.exe.c#L182843) | `sub_4CD513` | `u32×2`, `str×2` | 2/2 |
| [`0x4CD76B`](../CA.exe.c#L182946) | `sub_4CD76B` | `u8`, `str` | 2/2 |
| [`0x4CD97D`](../CA.exe.c#L183066) | `sub_4CD97D` | `u8×2`, `str`, `u16×2` | 3/3 |
| [`0x4CDD43`](../CA.exe.c#L183308) | `sub_4CDD43` | `u8×3`, `str`, `u32`, `str×2`, `u16` | 5/5 |
| [`0x4CE82E`](../CA.exe.c#L183802) | `sub_4CE82E` | `u8×3`, `str`, `u32`, `str×2`, `u16` | 5/5 |
| [`0x4CED17`](../CA.exe.c#L184026) | `sub_4CED17` | `u16`, `u8` | 2/2 |
| [`0x4CFFF6`](../CA.exe.c#L184932) | `sub_4CFFF6` | `u8`, `str` | 2/2 |
| [`0x4D025E`](../CA.exe.c#L185071) | `sub_4D025E` | `u8×2`, `str` | 2/2 |
| [`0x4D1115`](../CA.exe.c#L185871) | `sub_4D1115` | `str×2`, `u8` | 2/2 |
| [`0x4D146C`](../CA.exe.c#L186056) | `sub_4D146C` | `str×2`, `u32`, `u8` | 3/3 |
| [`0x4D185E`](../CA.exe.c#L186309) | `CChatStage::sub_4D185E` | `u8×2`, `str×7`, `u16`, `u32` | 4/4 |
| [`0x4D27EA`](../CA.exe.c#L186942) | `CChatStage::sub_4D27EA` | `u16`, `u8×3`, `u32` | 3/3 |
| [`0x4D37C3`](../CA.exe.c#L187952) | `sub_4D37C3` | `u16` | 1/1 |
| [`0x4D37FF`](../CA.exe.c#L187967) | `sub_4D37FF` | `u8` | 1/1 |
| [`0x4D38AD`](../CA.exe.c#L187989) | `CChattingStage::sub_4D38AD` | `u8×2` | 1/1 |
| [`0x4D3975`](../CA.exe.c#L188014) | `sub_4D3975` | `u8` | 1/1 |
| [`0x4D39F9`](../CA.exe.c#L188032) | `sub_4D39F9` | `u8×4`, `u16` | 2/2 |
| [`0x4D4679`](../CA.exe.c#L188713) | `sub_4D4679` | `u8` | 1/1 |
| [`0x4D4757`](../CA.exe.c#L188769) | `sub_4D4757` | `str` | 1/1 |
| [`0x4D496D`](../CA.exe.c#L188897) | `sub_4D496D` | `u8` | 1/1 |
| [`0x4D4B07`](../CA.exe.c#L188991) | `sub_4D4B07` | `u8×2`, `u32×2`, `u16` | 3/3 |
| [`0x4D52DC`](../CA.exe.c#L189351) | `char *__stdcall sub_4D52DC` | `u16`, `u32×3` | 2/2 |
| [`0x4D533A`](../CA.exe.c#L189388) | `sub_4D533A` | `u8` | 1/1 |
| [`0x4D5B13`](../CA.exe.c#L189746) | `CChattingStage::sub_4D5B13` | `u8×2`, `u32` | 2/2 |
| [`0x4D6015`](../CA.exe.c#L189985) | `CChattingStage::sub_4D6015` | `u8`, `blob` | 2/2 |
| [`0x4D6180`](../CA.exe.c#L190047) | `sub_4D6180` | `u32`, `str` | 2/2 |
| [`0x4D639E`](../CA.exe.c#L190157) | `sub_4D639E` | `u8`, `u16×2` | 2/2 |
| [`0x4D6848`](../CA.exe.c#L190375) | `CChattingStage::sub_4D6848` | `u16`, `u8` | 2/2 |
| [`0x4D7F50`](../CA.exe.c#L191534) | `sub_4D7F50` | `u8`, `str×3` | 2/2 |
| [`0x4D846F`](../CA.exe.c#L191776) | `CChattingStage::sub_4D846F` | `u16` | 1/1 |
| [`0x4D8632`](../CA.exe.c#L191938) | `CCreditStage::sub_4D8632` | `u16` | 1/1 |
| [`0x4D921F`](../CA.exe.c#L192534) | `sub_4D921F` | `u8×2` | 1/1 |
| [`0x4D9264`](../CA.exe.c#L192548) | `sub_4D9264` | `u8` | 1/1 |
| [`0x4D9281`](../CA.exe.c#L192577) | `sub_4D9281` | `u8×2`, `u32×2`, `u16` | 3/3 |
| [`0x4D9538`](../CA.exe.c#L192703) | `CSessionStage::sub_4D9538` | `u16`, `u8` | 2/2 |
| [`0x4D9BB1`](../CA.exe.c#L193078) | `CSessionStage::sub_4D9BB1` | `u8×2`, `u32` | 2/2 |
| [`0x4DA5AB`](../CA.exe.c#L193653) | `_DWORD *__thiscall sub_4DA5AB` | `u8` | 1/1 |
| [`0x4DA646`](../CA.exe.c#L193682) | `_DWORD *__thiscall CSlotStage::sub_4DA646` | `u8×2` | 1/1 |
| [`0x4DAA8D`](../CA.exe.c#L193946) | `sub_4DAA8D` | `u32` | 1/1 |
| [`0x4DAAA7`](../CA.exe.c#L193953) | `sub_4DAAA7` | `u16` | 1/1 |
| [`0x4DB3E7`](../CA.exe.c#L194748) | `sub_4DB3E7` | `u32×2` | 1/1 |
| [`0x4DB40D`](../CA.exe.c#L194761) | `CStage::sub_4DB40D` | `u32×2` | 1/1 |
| [`0x4DB449`](../CA.exe.c#L194784) | `Concurrency::details::SchedulerBase *__stdcall sub_4DB449` | `u32` | 1/1 |
| [`0x4DB54F`](../CA.exe.c#L194843) | `sub_4DB54F` | `u8×3` | 1/1 |
| [`0x4DB594`](../CA.exe.c#L194868) | `sub_4DB594` | `smart` | 1/1 |
| [`0x4DB5DB`](../CA.exe.c#L194883) | `sub_4DB5DB` | `smart` | 1/1 |
| [`0x4DB677`](../CA.exe.c#L194931) | `sub_4DB677` | `smart` | 1/1 |
| [`0x4DB6BE`](../CA.exe.c#L194950) | `CStage::sub_4DB6BE` | `u8×4`（兩個有條件；[SelectServer `13` 原生驗證](packet-flows.md#select-server-wait)；[modal／stage 交接](packet-flows.md#select-server-stage-handoff)） | 1/1 |
| [`0x4DB7C8`](../CA.exe.c#L195009) | `CStage::sub_4DB7C8` | `u16` | 1/1 |
| [`0x4DB9A9`](../CA.exe.c#L195131) | `sub_4DB9A9` | `u8`, `u32` | 2/2 |
| [`0x4DBDE4`](../CA.exe.c#L195360) | `sub_4DBDE4` | `u32×2` | 1/1 |
| [`0x4DBE0A`](../CA.exe.c#L195371) | `sub_4DBE0A` | `u16` | 1/1 |
| [`0x4DBE62`](../CA.exe.c#L195401) | `sub_4DBE62` | `u8×2`, `u32` | 2/2 |
| [`0x4DBF1D`](../CA.exe.c#L195441) | `void *__stdcall sub_4DBF1D` | `u8` | 0/1 |
| [`0x4DC567`](../CA.exe.c#L195998) | `sub_4DC567` | `u16×5` | 1/1 |
| [`0x4DC913`](../CA.exe.c#L196207) | `sub_4DC913` | `u16`, `u32×2` | 2/2 |
| [`0x4DCE4B`](../CA.exe.c#L196504) | `sub_4DCE4B` | `u8`, `u32`, `str` | 3/3 |
| [`0x4DD3B1`](../CA.exe.c#L196815) | `sub_4DD3B1` | `u8×3`, `u32×5`, `str` | 3/3 |
| [`0x4DD50A`](../CA.exe.c#L196869) | `CStage::sub_4DD50A` | `u8`, `str` | 2/2 |
| [`0x4DD5B0`](../CA.exe.c#L196919) | `sub_4DD5B0` | `str`, `u8×3`, `u32` | 3/3 |
| [`0x4DE4F2`](../CA.exe.c#L197605) | `CStage::sub_4DE4F2` | `u8×2`, `str` | 2/2 |
| [`0x4DE88D`](../CA.exe.c#L197784) | `sub_4DE88D` | `u8` | 1/1 |
| [`0x4DEF00`](../CA.exe.c#L198103) | `sub_4DEF00` | `u8×4`, `u32×2`, `u16` | 3/3 |
| [`0x4DF80E`](../CA.exe.c#L198495) | `sub_4DF80E` | `u8×3`, `u32×3`, `u16` | 3/3 |
| [`0x4DFC86`](../CA.exe.c#L198750) | `sub_4DFC86` | `u8×2`, `str`, `u32×2` | 3/3 |
| [`0x4E01B6`](../CA.exe.c#L198988) | `CStage::sub_4E01B6` | `u8`, `u32×2`, `str` | 3/3 |
| [`0x4E0405`](../CA.exe.c#L199118) | `CStage::sub_4E0405` | `u16`, `u8` | 2/2 |
| [`0x4E0571`](../CA.exe.c#L199220) | `sub_4E0571` | `str×3`, `u32×2` | 2/2 |
| [`0x4E092D`](../CA.exe.c#L199369) | `sub_4E092D` | `u8`, `str` | 2/2 |
| [`0x4E11B6`](../CA.exe.c#L199824) | `sub_4E11B6` | `u16`, `u32×3` | 2/2 |
| [`0x4E1393`](../CA.exe.c#L199954) | `CStage::sub_4E1393` | `u16`, `u32×4`, `str`, `blob`, `u8×3` | 5/5 |
| [`0x4E31A0`](../CA.exe.c#L201910) | `CLobbyStage::sub_4E31A0` | `u8×4` | 1/1 |
| [`0x4E3583`](../CA.exe.c#L202192) | `sub_4E3583` | `u32×2`, `str`, `u8×8`, `u16` | 4/4 |
| [`0x4E368A`](../CA.exe.c#L202229) | `sub_4E368A` | `u32×2`, `str`, `u8×7` | 3/3 |
| [`0x4E37F7`](../CA.exe.c#L202300) | `CLobbyStage::sub_4E37F7` | `u16` | 1/1 |
| [`0x4E3830`](../CA.exe.c#L202314) | `CLobbyStage::sub_4E3830` | `u16` | 1/1 |
| [`0x4E3B2F`](../CA.exe.c#L202472) | `sub_4E3B2F` | `u32` | 1/1 |
| [`0x4E3FA0`](../CA.exe.c#L202669) | `sub_4E3FA0` | `u16` | 1/1 |
| [`0x4E3FD9`](../CA.exe.c#L202688) | `sub_4E3FD9` | `u16`, `u8×2` | 2/2 |
| [`0x4E4C7C`](../CA.exe.c#L203424) | `sub_4E4C7C` | `u32×2`, `u16×2`, `u8×9`, `str×2` | 4/4 |
| [`0x4E51B3`](../CA.exe.c#L203686) | `sub_4E51B3` | `u8` | 1/1 |
| [`0x4E5298`](../CA.exe.c#L203730) | `CLobbyStage::sub_4E5298` | `u16` | 1/1 |
| [`0x4E52D1`](../CA.exe.c#L203790) | `sub_4E52D1` | `u8` | 1/1 |
| [`0x4E5BAD`](../CA.exe.c#L204249) | `sub_4E5BAD` | `u8` | 1/1 |
| [`0x4E62D9`](../CA.exe.c#L204607) | `sub_4E62D9` | `u8×3`, `u16`, `u32` | 3/3 |
| [`0x4E693D`](../CA.exe.c#L204930) | `sub_4E693D` | `u8` | 1/1 |
| [`0x4E75E8`](../CA.exe.c#L205588) | `sub_4E75E8` | `u8×2`, `u32×2`, `u16` | 3/3 |
| [`0x4E789C`](../CA.exe.c#L205735) | `sub_4E789C` | `u8×2`, `u32×2`, `u16` | 3/3 |
| [`0x4E7C49`](../CA.exe.c#L205904) | `CLobbyStage::sub_4E7C49` | `u8`, `u16` | 2/2 |
| [`0x4EA384`](../CA.exe.c#L207801) | `sub_4EA384` | `u16`, `u32`, `str×2`, `u8×2` | 4/4 |
| [`0x4EA99E`](../CA.exe.c#L208084) | `sub_4EA99E` | `str`, `u32×2` | 2/2 |
| [`0x4EAC8B`](../CA.exe.c#L208248) | `sub_4EAC8B` | `str`, `u32×3` | 2/2 |
| [`0x4EAF19`](../CA.exe.c#L208388) | `sub_4EAF19` | `str`, `u32×7` | 2/2 |
| [`0x4EC102`](../CA.exe.c#L209119) | `sub_4EC102` | `u8×4`, `str`, `str×2`, `u16×2` | 4/4 |
| [`0x4EC5C2`](../CA.exe.c#L209356) | `CLobbyStage::sub_4EC5C2` | `u16×2` | 1/1 |
| [`0x4F0B66`](../CA.exe.c#L212687) | `CExchangeLobbyStrategy::sub_4F0B66` | `u8` | 1/1 |
| [`0x4F0C5D`](../CA.exe.c#L212762) | `CExchangeLobbyStrategy::sub_4F0C5D` | `u8`, `u16`, `u32` | 3/3 |
| [`0x4F0EB2`](../CA.exe.c#L212884) | `CExchangeLobbyStrategy::sub_4F0EB2` | `u8×4`, `str`, `u16`, `u32` | 4/4 |
| [`0x4F15CF`](../CA.exe.c#L213238) | `CLadderLobbyStrategy::sub_4F15CF` | `u16`, `u32`, `u8` | 3/3 |
| [`0x4F179F`](../CA.exe.c#L213333) | `CLadderLobbyStrategy::sub_4F179F` | `u8×4`, `str`, `u16`, `u32` | 4/4 |
| [`0x4F220B`](../CA.exe.c#L213842) | `CMissionLobbyStrategy::sub_4F220B` | `u8` | 1/1 |
| [`0x4F2233`](../CA.exe.c#L213857) | `CMissionLobbyStrategy::sub_4F2233` | `u16`, `u32`, `u8` | 3/3 |
| [`0x4F23FA`](../CA.exe.c#L213945) | `CMissionLobbyStrategy::sub_4F23FA` | `u8×4`, `str`, `u16`, `u32` | 4/4 |
| [`0x4F2C4B`](../CA.exe.c#L214352) | `CNormalLobbyStrategy::sub_4F2C4B` | `u8` | 1/1 |
| [`0x4F2C80`](../CA.exe.c#L214366) | `CNormalLobbyStrategy::sub_4F2C80` | `u16`, `u32` | 2/2 |
| [`0x4F2EA6`](../CA.exe.c#L214501) | `CNormalLobbyStrategy::sub_4F2EA6` | `u16`, `u32`, `u8×3` | 3/3 |
| [`0x4F319F`](../CA.exe.c#L214599) | `CNormalLobbyStrategy::sub_4F319F` | `u8×4`, `str`, `u16`, `u32` | 4/4 |
| [`0x4F3ED2`](../CA.exe.c#L215226) | `CSpecialTournamentLobbyStrategy::sub_4F3ED2` | `u16`, `u32`, `u8` | 3/3 |
| [`0x4F412C`](../CA.exe.c#L215359) | `CSpecialTournamentLobbyStrategy::sub_4F412C` | `u8×4`, `str`, `u16`, `u32` | 4/4 |
| [`0x4F73BC`](../CA.exe.c#L218019) | `CPrepareStagePractice::sub_4F73BC` | `u8×3` | 1/1 |
| [`0x4F749F`](../CA.exe.c#L218060) | `CPrepareStagePractice::sub_4F749F` | `u8×2`, `blob`, `u16` | 3/3 |
| [`0x4F7693`](../CA.exe.c#L218122) | `sub_4F7693` | `u8`, `u16` | 2/2 |
| [`0x4F76FB`](../CA.exe.c#L218146) | `CPrepareStagePractice::sub_4F76FB` | `u8`, `u16` | 2/2 |
| [`0x4F79F4`](../CA.exe.c#L218283) | `CPrepareStagePractice::sub_4F79F4` | `u16` | 1/1 |
| [`0x4F8A00`](../CA.exe.c#L219111) | `sub_4F8A00` | `u8` | 1/1 |
| [`0x4F9108`](../CA.exe.c#L219656) | `CPrepareStage::sub_4F9108` | `u8` | 1/1 |
| [`0x4F9807`](../CA.exe.c#L220014) | `sub_4F9807` | `u8`, `u16×2` | 2/2 |
| [`0x4F9BD3`](../CA.exe.c#L220294) | `sub_4F9BD3` | `u8×5`, `u16` | 2/2 |
| [`0x4FA2E6`](../CA.exe.c#L220696) | `sub_4FA2E6` | `u16`, `u32` | 2/2 |
| [`0x4FA757`](../CA.exe.c#L220943) | `CPrepareStage::sub_4FA757` | `u8×3` | 1/1 |
| [`0x4FBA15`](../CA.exe.c#L221785) | `sub_4FBA15` | `u8` | 1/1 |
| [`0x4FBB93`](../CA.exe.c#L221883) | `CPrepareStage::sub_4FBB93` | `u16`, `u8` | 2/2 |
| [`0x4FBE7D`](../CA.exe.c#L222017) | `sub_4FBE7D` | `u8×3` | 1/1 |
| [`0x4FCE8B`](../CA.exe.c#L222825) | `sub_4FCE8B` | `str` | 1/1 |
| [`0x4FD63F`](../CA.exe.c#L223312) | `sub_4FD63F` | `u8` | 1/1 |
| [`0x4FDA0B`](../CA.exe.c#L223533) | `sub_4FDA0B` | `u8` | 1/1 |
| [`0x4FDF83`](../CA.exe.c#L223816) | `sub_4FDF83` | `str×2` | 1/1 |
| [`0x4FE0FE`](../CA.exe.c#L223913) | `sub_4FE0FE` | `str×2`, `u8×2` | 2/2 |
| [`0x4FE475`](../CA.exe.c#L224068) | `sub_4FE475` | `u8` | 1/1 |
| [`0x5012DD`](../CA.exe.c#L225942) | `CPrepareStage::sub_5012DD` | `u8×2`, `blob` | 2/2 |
| [`0x50151A`](../CA.exe.c#L226024) | `sub_50151A` | `u8` | 1/1 |
| [`0x5015A8`](../CA.exe.c#L226134) | `sub_5015A8` | `u8×11`, `blob×2`, `u32×5`, `str×2`, `u16` | 5/5 |
| [`0x501DF4`](../CA.exe.c#L226513) | `sub_501DF4` | `u8×9`, `blob×2`, `u32×5`, `str×2`, `u16` | 5/5 |
| [`0x502AE6`](../CA.exe.c#L227022) | `sub_502AE6` | `u32`, `str` | 2/2 |
| [`0x502D04`](../CA.exe.c#L227133) | `sub_502D04` | `u8`, `u16×2` | 2/2 |
| [`0x504DBE`](../CA.exe.c#L228632) | `sub_504DBE` | `u8`, `str×3` | 2/2 |
| [`0x5053AF`](../CA.exe.c#L228920) | `CPrepareStage::sub_5053AF` | `u16` | 1/1 |
| [`0x505C72`](../CA.exe.c#L229471) | `sub_505C72` | `u8×2` | 1/1 |
| [`0x505D3A`](../CA.exe.c#L229542) | `sub_505D3A` | `u16×3`, `u8` | 2/2 |
| [`0x506B91`](../CA.exe.c#L230372) | `sub_506B91` | `u16×3` | 1/1 |
| [`0x5074C2`](../CA.exe.c#L230866) | `sub_5074C2` | `str`, `u8×2` | 2/2 |
| [`0x507817`](../CA.exe.c#L231045) | `CPrepareStrategyAIBattle::sub_507817` | `u16` | 1/1 |
| [`0x507D2B`](../CA.exe.c#L231337) | `CPrepareStrategyTutorial::sub_507D2B` | `u16` | 1/1 |
| [`0x507F7E`](../CA.exe.c#L231468) | `CPrepareStrategyTutorial::sub_507F7E` | `u16×3`, `u8` | 2/2 |
| [`0x50BED9`](../CA.exe.c#L234728) | `sub_50BED9` | `smart` | 1/1 |
| [`0x5167EE`](../CA.exe.c#L246407) | `CGameStage::sub_5167EE` | `u8×5`, `u16` | 2/2 |
| [`0x51686F`](../CA.exe.c#L246431) | `sub_51686F` | `u8` | 1/1 |
| [`0x516BF6`](../CA.exe.c#L246639) | `sub_516BF6` | `u16` | 1/1 |
| [`0x516E29`](../CA.exe.c#L246820) | `sub_516E29` | `u8×3`, `u16` | 2/2 |
| [`0x516E8B`](../CA.exe.c#L246840) | `sub_516E8B` | `u8`, `smart` | 2/2 |
| [`0x516F00`](../CA.exe.c#L246869) | `sub_516F00` | `u8`, `smart` | 2/2 |
| [`0x5177BC`](../CA.exe.c#L247557) | `sub_5177BC` | `u8×2`, `u16×3` | 2/2 |
| [`0x517851`](../CA.exe.c#L247582) | `_DWORD *__stdcall sub_517851` | `u8`, `blob` | 2/2 |
| [`0x51788F`](../CA.exe.c#L247598) | `sub_51788F` | `u8×4`, `u32×2` | 2/2 |
| [`0x51791E`](../CA.exe.c#L247619) | `sub_51791E` | `u8×2`, `u16`, `u32` | 3/3 |
| [`0x517974`](../CA.exe.c#L247652) | `sub_517974` | `u8×3` | 1/1 |
| [`0x517E86`](../CA.exe.c#L247951) | `sub_517E86` | `u8`, `u16×2` | 2/2 |
| [`0x517F13`](../CA.exe.c#L247979) | `sub_517F13` | `u8×4` | 1/1 |
| [`0x518045`](../CA.exe.c#L248066) | `sub_518045` | `u8×8`, `u32` | 2/2 |
| [`0x5186CA`](../CA.exe.c#L248544) | `sub_5186CA` | `u16×3`, `u8×11`, `u32×3` | 3/3 |
| [`0x518882`](../CA.exe.c#L248604) | `_DWORD *__thiscall sub_518882` | `u16×2`, `u32` | 2/2 |
| [`0x5188E5`](../CA.exe.c#L248635) | `sub_5188E5` | `u8×6` | 1/1 |
| [`0x518971`](../CA.exe.c#L248657) | `sub_518971` | `u8×3` | 1/1 |
| [`0x518A17`](../CA.exe.c#L248684) | `sub_518A17` | `u16` | 1/1 |
| [`0x5198E5`](../CA.exe.c#L249617) | `sub_5198E5` | `u8×3` | 1/1 |
| [`0x519A3A`](../CA.exe.c#L249680) | `sub_519A3A` | `u8×6` | 1/1 |
| [`0x519BF3`](../CA.exe.c#L249734) | `sub_519BF3` | `u8×5`, `u16` | 2/2 |
| [`0x519D37`](../CA.exe.c#L249796) | `sub_519D37` | `u8×7`, `u32` | 2/2 |
| [`0x51A021`](../CA.exe.c#L249925) | `sub_51A021` | `u8×4` | 1/1 |
| [`0x51A12A`](../CA.exe.c#L249959) | `sub_51A12A` | `u8` | 1/1 |
| [`0x51A83A`](../CA.exe.c#L250292) | `sub_51A83A` | `u16`, `u8` | 2/2 |
| [`0x51AA63`](../CA.exe.c#L250377) | `void *__thiscall sub_51AA63` | `u32`, `u8×2` | 2/2 |
| [`0x51AB23`](../CA.exe.c#L250421) | `sub_51AB23` | `u8×3` | 1/1 |
| [`0x51ACB4`](../CA.exe.c#L250492) | `char *__thiscall sub_51ACB4` | `u32×2`, `u8×4` | 2/2 |
| [`0x51ADB1`](../CA.exe.c#L250542) | `sub_51ADB1` | `u8`, `u32×3` | 2/2 |
| [`0x51B3C3`](../CA.exe.c#L250900) | `sub_51B3C3` | `u8×5`, `u16` | 2/2 |
| [`0x51B635`](../CA.exe.c#L251010) | `sub_51B635` | `u8×3` | 1/1 |
| [`0x51BC2E`](../CA.exe.c#L251333) | `sub_51BC2E` | `u8×4` | 1/1 |
| [`0x51BDDD`](../CA.exe.c#L251459) | `CGameStage::sub_51BDDD` | `u16×5`, `u8×16`, `blob×3` | 3/3 |
| [`0x51C37A`](../CA.exe.c#L251645) | `sub_51C37A` | `u8`, `u32×3`, `u16×2`, `str` | 4/4 |
| [`0x51C680`](../CA.exe.c#L251790) | `sub_51C680` | `u8×3`, `blob×2`, `u32×2`, `u16` | 4/4 |
| [`0x51D9E4`](../CA.exe.c#L252710) | `sub_51D9E4` | `u8` | 1/1 |
| [`0x51DE10`](../CA.exe.c#L252967) | `sub_51DE10` | `u32×6`, `u8×3`, `u16×2` | 3/3 |
| [`0x51EED5`](../CA.exe.c#L253820) | `sub_51EED5` | `u16×4`, `u8×4` | 2/2 |
| [`0x51F086`](../CA.exe.c#L253946) | `sub_51F086` | `u8×21`, `u16×6`, `u32` | 3/3 |
| [`0x51F7AE`](../CA.exe.c#L254219) | `sub_51F7AE` | `u8×3`, `blob×2`, `u32×2`, `str` | 4/4 |
| [`0x51FA39`](../CA.exe.c#L254368) | `sub_51FA39` | `u8×7`, `u16×14`, `u32`, `str` | 4/4 |
| [`0x520917`](../CA.exe.c#L255046) | `sub_520917` | `u8×2`, `u32`, `u16` | 3/3 |
| [`0x5209CD`](../CA.exe.c#L255089) | `sub_5209CD` | `u32×3`, `u8` | 2/2 |
| [`0x520F79`](../CA.exe.c#L255363) | `sub_520F79` | `u8×3`, `u32×3` | 2/2 |
| [`0x521D89`](../CA.exe.c#L256020) | `sub_521D89` | `str`, `u8` | 2/2 |
| [`0x521F98`](../CA.exe.c#L256123) | `sub_521F98` | `str` | 1/1 |
| [`0x52217C`](../CA.exe.c#L256211) | `sub_52217C` | `u16`, `u8` | 2/2 |
| [`0x5238EB`](../CA.exe.c#L257245) | `sub_5238EB` | `u8` | 1/1 |
| [`0x523AB4`](../CA.exe.c#L257350) | `sub_523AB4` | `u16×6` | 1/1 |
| [`0x52463F`](../CA.exe.c#L257961) | `sub_52463F` | `u16×2`, `u8×6`, `u32` | 3/3 |
| [`0x524A9A`](../CA.exe.c#L258152) | `CGameStage::sub_524A9A` | `u16`, `u8` | 2/2 |
| [`0x5310DF`](../CA.exe.c#L270339) | `sub_5310DF` | `u8×4` | 1/1 |
| [`0x531842`](../CA.exe.c#L270848) | `sub_531842` | `u8×10` | 1/1 |
| [`0x531A9F`](../CA.exe.c#L270989) | `CBulaComponent::sub_531A9F` | `u16` | 1/1 |
| [`0x537197`](../CA.exe.c#L275944) | `CGOGameResultCaptain::sub_537197` | `@u8`, `u8`, `u32` | 3/3 |
| [`0x537CC8`](../CA.exe.c#L276611) | `sub_537CC8` | `str` | 1/1 |
| [`0x537D61`](../CA.exe.c#L276642) | `CEvent2004Component::sub_537D61` | `u16` | 1/1 |
| [`0x53B362`](../CA.exe.c#L279698) | `char *__thiscall sub_53B362` | `u8×3` | 1/1 |
| [`0x53B3A2`](../CA.exe.c#L279711) | `sub_53B3A2` | `u16×3`, `u8×10`, `u32×3` | 3/3 |
| [`0x53B458`](../CA.exe.c#L279738) | `sub_53B458` | `u8×5`, `u16` | 2/2 |
| [`0x53B4A8`](../CA.exe.c#L279755) | `unsigned int *__thiscall sub_53B4A8` | `u8×6` | 1/1 |
| [`0x53B50E`](../CA.exe.c#L279771) | `sub_53B50E` | `u8×5` | 1/1 |
| [`0x53B565`](../CA.exe.c#L279785) | `sub_53B565` | `u8×2`, `u32` | 2/2 |
| [`0x53B994`](../CA.exe.c#L280020) | `sub_53B994` | `u8×4` | 1/1 |
| [`0x53BA20`](../CA.exe.c#L280052) | `sub_53BA20` | `u8×6` | 1/1 |
| [`0x53BACE`](../CA.exe.c#L280086) | `sub_53BACE` | `u8×6`, `u16×2` | 2/2 |
| [`0x53BBB3`](../CA.exe.c#L280134) | `sub_53BBB3` | `u8×2`, `u16`, `u32` | 3/3 |
| [`0x53BCD5`](../CA.exe.c#L280204) | `CPracticeComponent::sub_53BCD5` | `u16` | 1/1 |
| [`0x53FC6F`](../CA.exe.c#L283356) | `CSurvivalComponent::sub_53FC6F` | `u8×2` | 1/1 |
| [`0x54022E`](../CA.exe.c#L283655) | `sub_54022E` | `u8×2`, `u32` | 2/2 |
| [`0x540C4B`](../CA.exe.c#L284268) | `void *__thiscall sub_540C4B` | `u8×5` | 1/1 |
| [`0x540F3C`](../CA.exe.c#L284381) | `void *__thiscall CSurvivalComponent::sub_540F3C` | `u16` | 1/1 |
| [`0x5419C6`](../CA.exe.c#L284763) | `CGOGameResultSurvival::sub_5419C6` | `@u8`, `u8×2` | 2/2 |
| [`0x548734`](../CA.exe.c#L291796) | `CStageClearComponent::sub_548734` | `u16`, `@u8`, `u8` | 3/3 |
| [`0x549174`](../CA.exe.c#L292374) | `sub_549174` | `u8×2`, `u16×2`, `u32` | 3/3 |
| [`0x549345`](../CA.exe.c#L292463) | `sub_549345` | `u8×2`, `u32` | 2/2 |
| [`0x5494BF`](../CA.exe.c#L292524) | `CStageClearComponent::sub_5494BF` | `u16` | 1/1 |
| [`0x5515D9`](../CA.exe.c#L300359) | `sub_5515D9` | `smart` | 1/1 |
| [`0x5516F2`](../CA.exe.c#L300410) | `CGOGameResultStageClear::sub_5516F2` | `@u8` | 1/1 |
| [`0x552925`](../CA.exe.c#L301448) | `CScriptObject::sub_552925` | `@u8`, `u8×2`, `u32`, `u16×2` | 4/4 |
| [`0x554915`](../CA.exe.c#L303425) | `CScriptObject::sub_554915` | `u8×6`, `u16×6`, `str` | 3/3 |
| [`0x555497`](../CA.exe.c#L304176) | `CGONpcIceMon::sub_555497` | `u8` | 1/1 |
| [`0x5555F0`](../CA.exe.c#L304258) | `CScriptObject::sub_5555F0` | `@u8` | 1/1 |
| [`0x556397`](../CA.exe.c#L305085) | `CScriptObject::sub_556397` | `@u8` | 1/1 |
| [`0x556B47`](../CA.exe.c#L305605) | `CScriptObject::sub_556B47` | `@u8` | 1/1 |
| [`0x556F00`](../CA.exe.c#L305859) | `CScriptObject::sub_556F00` | `@u8`, `@u32`, `@u16×3` | 3/3 |
| [`0x55C15F`](../CA.exe.c#L310779) | `CGOGameResultRabbitCatch::sub_55C15F` | `@u8` | 1/1 |
| [`0x55D71D`](../CA.exe.c#L312004) | `CScriptObject::sub_55D71D` | `u16×12`, `u32` | 2/2 |
| [`0x55E5D3`](../CA.exe.c#L312889) | `CRabbitCatchComponent::sub_55E5D3` | `u16`, `@u16` | 2/2 |
| [`0x55E652`](../CA.exe.c#L312932) | `CRabbitCatchComponent::sub_55E652` | `u16×6` | 1/1 |
| [`0x561670`](../CA.exe.c#L315904) | `sub_561670` | `u8×5`, `u16` | 2/2 |
| [`0x5616E2`](../CA.exe.c#L315926) | `_DWORD *__thiscall sub_5616E2` | `u8×3` | 1/1 |
| [`0x561828`](../CA.exe.c#L316055) | `sub_561828` | `u8×6` | 1/1 |
| [`0x5618D3`](../CA.exe.c#L316086) | `sub_5618D3` | `u16×3`, `u8` | 2/2 |
| [`0x561B10`](../CA.exe.c#L316257) | `sub_561B10` | `u8×5` | 1/1 |
| [`0x561E1D`](../CA.exe.c#L316397) | `sub_561E1D` | `u8×6` | 1/1 |
| [`0x562191`](../CA.exe.c#L316627) | `sub_562191` | `u8×2`, `u16×2`, `u32×3`, `str` | 4/4 |
| [`0x562712`](../CA.exe.c#L316934) | `sub_562712` | `u16×2`, `u8×8`, `u32×3` | 3/3 |
| [`0x5627FF`](../CA.exe.c#L316989) | `sub_5627FF` | `u8×2`, `u16`, `u32` | 3/3 |
| [`0x56299E`](../CA.exe.c#L317076) | `sub_56299E` | `u16×3` | 1/1 |
| [`0x562BF4`](../CA.exe.c#L317196) | `CAIBattleComponent::sub_562BF4` | `u16` | 1/1 |
| [`0x5645CE`](../CA.exe.c#L319020) | `sub_5645CE` | `@u8` | 1/1 |
| [`0x573DC5`](../CA.exe.c#L335945) | `_DWORD *__thiscall sub_573DC5` | `u8×5` | 1/1 |
| [`0x573E09`](../CA.exe.c#L335961) | `sub_573E09` | `u8×6` | 1/1 |
| [`0x573E6C`](../CA.exe.c#L335977) | `sub_573E6C` | `u8×5`, `u16` | 2/2 |
| [`0x573EDE`](../CA.exe.c#L335999) | `_DWORD *__thiscall sub_573EDE` | `u8×3` | 1/1 |
| [`0x5741C3`](../CA.exe.c#L336250) | `sub_5741C3` | `u8×6` | 1/1 |
| [`0x5745FF`](../CA.exe.c#L336500) | `sub_5745FF` | `u16×2`, `u8×8`, `u32×3` | 3/3 |
| [`0x5746EC`](../CA.exe.c#L336555) | `sub_5746EC` | `u8×2`, `u16`, `u32` | 3/3 |
| [`0x5748A7`](../CA.exe.c#L336631) | `CTutorialComponent::sub_5748A7` | `u16` | 1/1 |
| [`0x577CA3`](../CA.exe.c#L340121) | `sub_577CA3` | `u8` | 1/1 |
| [`0x5845A7`](../CA.exe.c#L350867) | `sub_5845A7` | `u8`, `u32` | 2/2 |
| [`0x584602`](../CA.exe.c#L350895) | `sub_584602` | `u16` | 1/1 |
| [`0x58599C`](../CA.exe.c#L352120) | `sub_58599C` | `str`, `u32`, `blob` | 3/3 |
| [`0x586535`](../CA.exe.c#L352702) | `sub_586535` | `u32`, `u8×2`, `str` | 3/3 |
| [`0x58662A`](../CA.exe.c#L352745) | `sub_58662A` | `u8` | 1/1 |
| [`0x58739C`](../CA.exe.c#L353369) | `sub_58739C` | `u8`, `u32×3`, `str`, `smart` | 4/4 |
| [`0x587D68`](../CA.exe.c#L353849) | `_DWORD *__thiscall sub_587D68` | `u8`, `u16` | 2/2 |
| [`0x588A62`](../CA.exe.c#L354952) | `sub_588A62` | `u16` | 1/1 |
| [`0x58991E`](../CA.exe.c#L355100) | `sub_58991E` | `u32×6` | 1/1 |
| [`0x589C86`](../CA.exe.c#L355253) | `sub_589C86` | `str`, `u32×2` | 2/2 |
| [`0x589F59`](../CA.exe.c#L355408) | `sub_589F59` | `str`, `u32×3` | 2/2 |
| [`0x58A45C`](../CA.exe.c#L355717) | `sub_58A45C` | `u8`, `u32×5`, `blob`, `u16` | 4/4 |
| [`0x58BD9E`](../CA.exe.c#L356825) | `CShopStageNew::sub_58BD9E` | `u16`, `u32` | 2/2 |
| [`0x58D3EB`](../CA.exe.c#L358003) | `sub_58D3EB` | `u32×2` | 1/1 |
| [`0x58DBB5`](../CA.exe.c#L358284) | `sub_58DBB5` | `str` | 1/1 |
| [`0x58F8E6`](../CA.exe.c#L359712) | `sub_58F8E6` | `u8×3`, `str`, `u32`, `str×2`, `u16` | 5/5 |
| [`0x58FABA`](../CA.exe.c#L359790) | `sub_58FABA` | `u16` | 1/1 |
| [`0x59407A`](../CA.exe.c#L363317) | `sub_59407A` | `u16` | 1/1 |
| [`0x595C4A`](../CA.exe.c#L364441) | `sub_595C4A` | `u32`, `u8`, `str` | 3/3 |
| [`0x595CD2`](../CA.exe.c#L364472) | `sub_595CD2` | `u32×3`, `str`, `u8` | 3/3 |
| [`0x595DA6`](../CA.exe.c#L364523) | `sub_595DA6` | `u8`, `u32×2` | 2/2 |
| [`0x596A60`](../CA.exe.c#L365234) | `sub_596A60` | `u8×2`, `u32` | 2/2 |
| [`0x596D8D`](../CA.exe.c#L365392) | `sub_596D8D` | `u8×2`, `u32` | 2/2 |
| [`0x598B49`](../CA.exe.c#L366660) | `sub_598B49` | `u8` | 1/1 |
| [`0x59967C`](../CA.exe.c#L367258) | `sub_59967C` | `u8`, `str`, `u32×3` | 3/3 |
| [`0x59998F`](../CA.exe.c#L367411) | `sub_59998F` | `u16×2`, `u8` | 2/2 |
| [`0x59A573`](../CA.exe.c#L368090) | `sub_59A573` | `u16×2`, `u8×5`, `str` | 3/3 |
| [`0x59E450`](../CA.exe.c#L370913) | `sub_59E450` | `u8×3`, `str`, `u32`, `str×2`, `u16` | 5/5 |
| [`0x59E66A`](../CA.exe.c#L370997) | `sub_59E66A` | `u16` | 1/1 |
| [`0x5A45D7`](../CA.exe.c#L375692) | `sub_5A45D7` | `u16`, `u8×2`, `u32` | 3/3 |
| [`0x5AC6F9`](../CA.exe.c#L382934) | `sub_5AC6F9` | `u16×3`, `u32×5`, `str×3`, `u8` | 4/4 |
| [`0x5AC8D6`](../CA.exe.c#L383030) | `sub_5AC8D6` | `u16×3`, `u32×4`, `str×3`, `u8` | 4/4 |
| [`0x5ACB65`](../CA.exe.c#L383131) | `sub_5ACB65` | `u16` | 1/1 |
| [`0x5AE71D`](../CA.exe.c#L384412) | `sub_5AE71D` | `u8` | 1/1 |
| [`0x5AEFAE`](../CA.exe.c#L384787) | `sub_5AEFAE` | `u8`, `str`, `u32` | 3/3 |
| [`0x5AF294`](../CA.exe.c#L384908) | `sub_5AF294` | `u16` | 1/1 |
| [`0x5B1317`](../CA.exe.c#L386723) | `sub_5B1317` | `u8×3` | 1/1 |
| [`0x5B57E1`](../CA.exe.c#L389918) | `sub_5B57E1` | `u16`, `str×3`, `u32` | 3/3 |
| [`0x5B591F`](../CA.exe.c#L389981) | `sub_5B591F` | `u16`, `str×3`, `u32×2`, `u8` | 4/4 |
| [`0x5B735C`](../CA.exe.c#L391438) | `sub_5B735C` | `u32×2`, `u16`, `str×3` | 3/3 |
| [`0x5B78E7`](../CA.exe.c#L391678) | `sub_5B78E7` | `u32×5`, `str×4`, `u8`, `u16×2` | 4/4 |
| [`0x5BB834`](../CA.exe.c#L394529) | `sub_5BB834` | `u16`, `str×3`, `u32×2`, `u8` | 4/4 |
| [`0x5BB9A0`](../CA.exe.c#L394603) | `sub_5BB9A0` | `u16`, `str×3`, `u32×2`, `u8` | 4/4 |
| [`0x5BC339`](../CA.exe.c#L395169) | `sub_5BC339` | `u32` | 1/1 |
| [`0x5BC7C1`](../CA.exe.c#L395392) | `sub_5BC7C1` | `u8×2` | 1/1 |
| [`0x5BD11B`](../CA.exe.c#L395863) | `sub_5BD11B` | `u8×2`, `u32` | 2/2 |
| [`0x5BDDF3`](../CA.exe.c#L396462) | `void **__thiscall sub_5BDDF3` | `u32×8`, `u8×3`, `str×5`, `u16×2` | 4/4 |
| [`0x5BE8B7`](../CA.exe.c#L396995) | `sub_5BE8B7` | `u16`, `u32`, `str×3` | 3/3 |
| [`0x5BE9D6`](../CA.exe.c#L397069) | `sub_5BE9D6` | `u16`, `u32` | 2/2 |
| [`0x5BFE59`](../CA.exe.c#L397931) | `sub_5BFE59` | `str×2`, `u32` | 2/2 |
| [`0x5C0586`](../CA.exe.c#L398230) | `sub_5C0586` | `u32×5`, `str×4`, `u8`, `u16×2` | 4/4 |
| [`0x5C28D0`](../CA.exe.c#L399792) | `sub_5C28D0` | `u16`, `u8`, `str`, `u32` | 4/4 |
| [`0x5C2D9C`](../CA.exe.c#L400037) | `sub_5C2D9C` | `u8` | 1/1 |
| [`0x5C2E50`](../CA.exe.c#L400101) | `_DWORD *__thiscall CExchangeStage::sub_5C2E50` | `u8×2` | 1/1 |
| [`0x5C3072`](../CA.exe.c#L400229) | `sub_5C3072` | `u8×4`, `u16` | 2/2 |
| [`0x5C33FC`](../CA.exe.c#L400416) | `CExchangeStage::sub_5C33FC` | `u8`, `blob` | 2/2 |
| [`0x5C3D77`](../CA.exe.c#L400868) | `sub_5C3D77` | `str` | 1/1 |
| [`0x5C4352`](../CA.exe.c#L401164) | `sub_5C4352` | `u8` | 1/1 |
| [`0x5C441C`](../CA.exe.c#L401236) | `sub_5C441C` | `u8` | 1/1 |
| [`0x5C5F7C`](../CA.exe.c#L402560) | `CExchangeStage::sub_5C5F7C` | `u8×2`, `u32` | 2/2 |
| [`0x5C646C`](../CA.exe.c#L402820) | `sub_5C646C` | `u8`, `u16×2` | 2/2 |
| [`0x5C6916`](../CA.exe.c#L403101) | `sub_5C6916` | `u8`, `str×6`, `u32×2` | 3/3 |
| [`0x5C80D9`](../CA.exe.c#L404089) | `sub_5C80D9` | `u8` | 1/1 |
| [`0x5C80FF`](../CA.exe.c#L404108) | `CExchangeStage::sub_5C80FF` | `u16` | 1/1 |
| [`0x5C91A7`](../CA.exe.c#L405129) | `sub_5C91A7` | `u32`, `u8` | 2/2 |
| [`0x5CB203`](../CA.exe.c#L406772) | `sub_5CB203` | `u8×2`, `u32` | 2/2 |
| [`0x5CCB9B`](../CA.exe.c#L408195) | `sub_5CCB9B` | `u8×2`, `u16` | 2/2 |
| [`0x5CCE90`](../CA.exe.c#L408309) | `sub_5CCE90` | `u8` | 1/1 |
| [`0x5CCEAC`](../CA.exe.c#L408319) | `sub_5CCEAC` | `u16` | 1/1 |
| [`0x5CD778`](../CA.exe.c#L408751) | `_DWORD *__thiscall CLoginStageChina::sub_5CD778` | `u16` | 1/1 |
| [`0x5CDCEE`](../CA.exe.c#L409021) | `sub_5CDCEE` | `u16×2` | 1/1 |
| [`0x5CE20D`](../CA.exe.c#L409304) | `sub_5CE20D` | `u8×2` | 1/1 |
| [`0x5CE457`](../CA.exe.c#L409429) | `sub_5CE457` | `u8` | 1/1 |
| [`0x5CE66D`](../CA.exe.c#L409535) | `sub_5CE66D` | `u8×2` | 1/1 |
| [`0x5CE8B9`](../CA.exe.c#L409677) | `sub_5CE8B9` | `u8` | 1/1 |
| [`0x5CEC84`](../CA.exe.c#L409860) | `sub_5CEC84` | `u8`, `str×3` | 2/2 |
| [`0x5CF04C`](../CA.exe.c#L410030) | `sub_5CF04C` | `smart` | 1/1 |
| [`0x5CF0D6`](../CA.exe.c#L410068) | `sub_5CF0D6` | `smart` | 1/1 |
| [`0x5CF2CD`](../CA.exe.c#L410154) | `sub_5CF2CD` | `u8×2` | 1/1 |
| [`0x5CF44A`](../CA.exe.c#L410221) | `sub_5CF44A` | `u8×3` | 1/1 |
| [`0x5CFA34`](../CA.exe.c#L410604) | `sub_5CFA34` | `u8×13`, `u16×7`, `str×5`, `u32×4` | 4/4 |
| [`0x5D0728`](../CA.exe.c#L411159) | `sub_5D0728` | `u8×4`, `str×2`, `u32` | 3/3 |
| [`0x5D0E7A`](../CA.exe.c#L411465) | `CLoginStageChina::sub_5D0E7A` | `u16` | 1/1 |
| [`0x5D230F`](../CA.exe.c#L412392) | `_DWORD *__thiscall CLoginStage::sub_5D230F` | `u16` | 1/1 |
| [`0x5D24FD`](../CA.exe.c#L412508) | `sub_5D24FD` | `u16×2` | 1/1 |
| [`0x5D2565`](../CA.exe.c#L412540) | `sub_5D2565` | `u8`, `str` | 2/2 |
| [`0x5D2FD8`](../CA.exe.c#L413096) | `sub_5D2FD8` | `u8×2` | 1/1 |
| [`0x5D3255`](../CA.exe.c#L413230) | `sub_5D3255` | `u8` | 1/1 |
| [`0x5D346B`](../CA.exe.c#L413385) | `sub_5D346B` | `u16×7`, `u8×13`, `u32×7`, `str×2` | 4/4 |
| [`0x5D3AB8`](../CA.exe.c#L413645) | `sub_5D3AB8` | `smart` | 1/1 |
| [`0x5D4D12`](../CA.exe.c#L414583) | `sub_5D4D12` | `u8` | 1/1 |
| [`0x5D5042`](../CA.exe.c#L414789) | `sub_5D5042` | `u8×7`, `u16×2` | 2/2 |
| [`0x5D59B3`](../CA.exe.c#L415202) | `sub_5D59B3` | `u8`, `str×2` | 2/2 |
| [`0x5D5D83`](../CA.exe.c#L415374) | `CLoginStage::sub_5D5D83` | `u16` | 1/1 |
| [`0x5D7499`](../CA.exe.c#L416525) | `sub_5D7499` | `u16×2` | 1/1 |
| [`0x5D7652`](../CA.exe.c#L416705) | `sub_5D7652` | `u8×2`, `str`, `u32×2`, `u16` | 4/4 |
| [`0x5D8869`](../CA.exe.c#L417479) | `sub_5D8869` | `str` | 1/1 |
| [`0x5DAE29`](../CA.exe.c#L419255) | `CSelectServerStage::sub_5DAE29` | `u16` | 1/1 |
| [`0x5DD7C6`](../CA.exe.c#L421658) | `sub_5DD7C6` | `u8×2`, `u16×2`, `u32×3`, `str` | 4/4 |
| [`0x5DD92F`](../CA.exe.c#L421733) | `sub_5DD92F` | `u16×2`, `u32×3`, `str` | 3/3 |
| [`0x5DEC81`](../CA.exe.c#L422574) | `sub_5DEC81` | `u32×2` | 1/1 |
| [`0x5DEEF0`](../CA.exe.c#L422695) | `sub_5DEEF0` | `u16` | 1/1 |
| [`0x5DF105`](../CA.exe.c#L422808) | `sub_5DF105` | `u32` | 1/1 |
| [`0x5DF121`](../CA.exe.c#L422817) | `sub_5DF121` | `u32` | 1/1 |
| [`0x5E08D6`](../CA.exe.c#L423898) | `sub_5E08D6` | `u16`, `u32` | 2/2 |
| [`0x5E0AFE`](../CA.exe.c#L424006) | `sub_5E0AFE` | `u16`, `u32` | 2/2 |
| [`0x5E0CBA`](../CA.exe.c#L424091) | `sub_5E0CBA` | `u16`, `u32×2` | 2/2 |
| [`0x5E0DBC`](../CA.exe.c#L424170) | `sub_5E0DBC` | `u16`, `u32×2`, `blob` | 3/3 |
| [`0x5E140A`](../CA.exe.c#L424482) | `CUserMarketStage::sub_5E140A` | `u16` | 1/1 |
| [`0x5E8705`](../CA.exe.c#L430399) | `sub_5E8705` | `u16×2`, `u8`, `u32` | 3/3 |
| [`0x5E8772`](../CA.exe.c#L430423) | `sub_5E8772` | `u8` | 1/1 |
| [`0x5E87C8`](../CA.exe.c#L430447) | `sub_5E87C8` | `u32`, `u8×2` | 2/2 |
| [`0x5E8855`](../CA.exe.c#L430501) | `sub_5E8855` | `u8` | 1/1 |
| [`0x5E88AB`](../CA.exe.c#L430529) | `sub_5E88AB` | `u16×3` | 1/1 |
| [`0x5E897C`](../CA.exe.c#L430574) | `sub_5E897C` | `u8×4`, `u32×2`, `u16` | 3/3 |
| [`0x5E8B40`](../CA.exe.c#L430703) | `CSquareStage::sub_5E8B40` | `u8×2` | 1/1 |
| [`0x5E8B8B`](../CA.exe.c#L430723) | `sub_5E8B8B` | `u16`, `u32`, `u8` | 3/3 |
| [`0x5E8D56`](../CA.exe.c#L430824) | `sub_5E8D56` | `u8×2` | 1/1 |
| [`0x5E8DB5`](../CA.exe.c#L430864) | `sub_5E8DB5` | `u16×3`, `u32×3`, `u8×10` | 3/3 |
| [`0x5E9763`](../CA.exe.c#L431251) | `sub_5E9763` | `u16`, `blob` | 2/2 |
| [`0x5E9803`](../CA.exe.c#L431283) | `sub_5E9803` | `u16×2`, `u8×3` | 2/2 |
| [`0x5E98A9`](../CA.exe.c#L431320) | `sub_5E98A9` | `u16`, `u8×6`, `u32` | 3/3 |
| [`0x5E9BA6`](../CA.exe.c#L431481) | `sub_5E9BA6` | `u16×2` | 1/1 |
| [`0x5E9DC0`](../CA.exe.c#L431571) | `sub_5E9DC0` | `u16×2`, `u32×2`, `u8×4` | 3/3 |
| [`0x5EACED`](../CA.exe.c#L432363) | `sub_5EACED` | `str×2`, `u32` | 2/2 |
| [`0x5EAE0D`](../CA.exe.c#L432416) | `sub_5EAE0D` | `u16` | 1/1 |
| [`0x5EAE9D`](../CA.exe.c#L432484) | `sub_5EAE9D` | `u16`, `u8` | 2/2 |
| [`0x5EB1A0`](../CA.exe.c#L432595) | `sub_5EB1A0` | `u16`, `u8` | 2/2 |
| [`0x5EB304`](../CA.exe.c#L432669) | `sub_5EB304` | `u8` | 1/1 |
| [`0x5EB4DE`](../CA.exe.c#L432787) | `sub_5EB4DE` | `u8` | 1/1 |
| [`0x5EBE59`](../CA.exe.c#L433359) | `sub_5EBE59` | `u8×4`, `u16`, `u32` | 3/3 |
| [`0x5EC6B5`](../CA.exe.c#L433687) | `sub_5EC6B5` | `u16`, `u32` | 2/2 |
| [`0x5EC7C5`](../CA.exe.c#L433769) | `sub_5EC7C5` | `u8×4`, `u16` | 2/2 |
| [`0x5ECE69`](../CA.exe.c#L434038) | `sub_5ECE69` | `u8` | 1/1 |
| [`0x5ECF54`](../CA.exe.c#L434091) | `sub_5ECF54` | `u8` | 1/1 |
| [`0x5EDD00`](../CA.exe.c#L434650) | `sub_5EDD00` | `u16`, `str`, `u32` | 3/3 |
| [`0x5EDDA1`](../CA.exe.c#L434675) | `sub_5EDDA1` | `u16`, `u8` | 2/2 |
| [`0x5EDDCB`](../CA.exe.c#L434692) | `sub_5EDDCB` | `u16`, `u32`, `str` | 3/3 |
| [`0x5EDE68`](../CA.exe.c#L434747) | `sub_5EDE68` | `u16`, `str` | 2/2 |
| [`0x5EEA6F`](../CA.exe.c#L435375) | `sub_5EEA6F` | `u16`, `u8` | 2/2 |
| [`0x5EF20B`](../CA.exe.c#L435705) | `sub_5EF20B` | `u16` | 1/1 |
| [`0x5EF40F`](../CA.exe.c#L435823) | `sub_5EF40F` | `str`, `u8` | 2/2 |
| [`0x5EF600`](../CA.exe.c#L435937) | `sub_5EF600` | `u16×3`, `u32×2`, `u8` | 3/3 |
| [`0x5EF80B`](../CA.exe.c#L436085) | `sub_5EF80B` | `u32×3`, `str×2`, `u8×4`, `u16×3` | 4/4 |
| [`0x5F0878`](../CA.exe.c#L436828) | `sub_5F0878` | `u16` | 1/1 |
| [`0x5F08A0`](../CA.exe.c#L436838) | `sub_5F08A0` | `u16` | 1/1 |
| [`0x5F08BF`](../CA.exe.c#L436859) | `sub_5F08BF` | `u16` | 1/1 |
| [`0x5F09D7`](../CA.exe.c#L436918) | `sub_5F09D7` | `u8×6`, `u32` | 2/2 |
| [`0x5F0B15`](../CA.exe.c#L436967) | `CSquareStage::sub_5F0B15` | `u16×2` | 1/1 |
| [`0x5FC451`](../CA.exe.c#L448135) | `sub_5FC451` | `u8`, `u16` | 2/2 |
| [`0x5FC817`](../CA.exe.c#L448396) | `sub_5FC817` | `u16` | 1/1 |
| [`0x5FD97C`](../CA.exe.c#L449465) | `sub_5FD97C` | `u16×5`, `u32`, `u8×2`, `blob` | 4/4 |
| [`0x5FDDD6`](../CA.exe.c#L449780) | `CSyncGameObject::sub_5FDDD6` | `u8`, `u16×2` | 2/2 |
| [`0x6062CD`](../CA.exe.c#L457560) | `void *__thiscall sub_6062CD` | `u32×4` | 1/1 |
| [`0x60F3F8`](../CA.exe.c#L467326) | `sub_60F3F8` | `u8`, `u32×2` | 2/2 |
| [`0x612C03`](../CA.exe.c#L470410) | `sub_612C03` | `u8`, `u32×5`, `str×3`, `blob` | 4/4 |
| [`0x617874`](../CA.exe.c#L473990) | `sub_617874` | `u32×2`, `u8`, `str` | 3/3 |
| [`0x618B11`](../CA.exe.c#L474893) | `sub_618B11` | `u8` | 1/1 |
| [`0x6190FB`](../CA.exe.c#L475377) | `sub_6190FB` | `u32×3`, `u8×2`, `str`, `blob` | 4/4 |
| [`0x619550`](../CA.exe.c#L475622) | `sub_619550` | `u8`, `u32` | 2/2 |
| [`0x6196DC`](../CA.exe.c#L475689) | `sub_6196DC` | `u8`, `u32` | 2/2 |
| [`0x619D29`](../CA.exe.c#L476242) | `sub_619D29` | `u8×5`, `u32×3`, `u16`, `str×2` | 4/4 |
| [`0x61B9DB`](../CA.exe.c#L477442) | `sub_61B9DB` | `u8`, `u32`, `str` | 3/3 |
| [`0x61D6AF`](../CA.exe.c#L479141) | `sub_61D6AF` | `smart` | 1/1 |
| [`0x626F1D`](../CA.exe.c#L488120) | `int sub_626F1D` | `u16×5`, `u8` | 2/2 |
| [`0x633CD2`](../CA.exe.c#L499920) | `int *__stdcall sub_633CD2` | `u16` | 1/1 |
| [`0x633D0E`](../CA.exe.c#L499943) | `int *__stdcall sub_633D0E` | `u16` | 1/1 |
| [`0x6341F4`](../CA.exe.c#L500311) | `_DWORD *__thiscall CMainWnd::sub_6341F4` | `u16` | 1/1 |
| [`0x63B4A6`](../CA.exe.c#L507400) | `CExchangeCouponDlg::sub_63B4A6` | `u32×6` | 1/1 |
| [`0x63D2B1`](../CA.exe.c#L509036) | `sub_63D2B1` | `smart` | 1/1 |
| [`0x63DD3F`](../CA.exe.c#L509570) | `sub_63DD3F` | `u8×2`, `str×2` | 2/2 |
| [`0x63FA88`](../CA.exe.c#L511018) | `sub_63FA88` | `u8×3`, `str×2`, `u16` | 3/3 |
| [`0x63FC3C`](../CA.exe.c#L511092) | `sub_63FC3C` | `u8×2`, `str` | 2/2 |
| [`0x63FCE9`](../CA.exe.c#L511125) | `sub_63FCE9` | `u8` | 1/1 |
| [`0x63FD1D`](../CA.exe.c#L511147) | `sub_63FD1D` | `u8×3`, `str×2` | 2/2 |
| [`0x642AAA`](../CA.exe.c#L513688) | `sub_642AAA` | `u16` | 1/1 |
| [`0x64436D`](../CA.exe.c#L515208) | `sub_64436D` | `u32×3` | 1/1 |
| [`0x646C3A`](../CA.exe.c#L517178) | `sub_646C3A` | `u32×4`, `str` | 2/2 |
| [`0x646DB8`](../CA.exe.c#L517248) | `sub_646DB8` | `u16` | 1/1 |
| [`0x649EB8`](../CA.exe.c#L519993) | `sub_649EB8` | `u32×2`, `str` | 2/2 |
| [`0x64AC4E`](../CA.exe.c#L521026) | `sub_64AC4E` | `u32×4`, `u8` | 2/2 |
| [`0x64AEF9`](../CA.exe.c#L521195) | `sub_64AEF9` | `u32×2`, `blob` | 2/2 |
| [`0x64B1D8`](../CA.exe.c#L521383) | `_DWORD *__cdecl sub_64B1D8` | `u32`, `str`, `u16` | 3/3 |
| [`0x64E44D`](../CA.exe.c#L524027) | `CStockInfo::possible_ctor_or_dtor_3` | `u32`, `blob` | 2/2 |
| [`0x64F1EA`](../CA.exe.c#L525015) | `sub_64F1EA` | `u8`, `smart`（[RX `51` 過濾表](packet-flows.md#bootstrap-image-filter)） | 2/2 |
| [`0x650C37`](../CA.exe.c#L526810) | `sub_650C37` | `smart` | 1/1 |
| [`0x651B74`](../CA.exe.c#L527511) | `sub_651B74` | `u32×2`, `blob` | 2/2 |
| [`0x651BA6`](../CA.exe.c#L527529) | `sub_651BA6` | `str` | 1/1 |
| [`0x651EDE`](../CA.exe.c#L527753) | `sub_651EDE` | `u32×2`, `str` | 2/2 |
| [`0x652B92`](../CA.exe.c#L528461) | `sub_652B92` | `u32×2`, `u16`, `u8×2`, `str` | 4/4 |
| [`0x65719D`](../CA.exe.c#L532665) | `sub_65719D` | `u16` | 1/1 |
| [`0x6571F7`](../CA.exe.c#L532682) | `sub_6571F7` | `conn.u8` | 1/1 |
| [`0x6572AE`](../CA.exe.c#L532718) | `sub_6572AE` | `u16` | 1/1 |
| [`0x657DDC`](../CA.exe.c#L533324) | `sub_657DDC` | `u8`, `smart`（[RX `67`：Quest 字串 cache](packet-flows.md#bootstrap-cache-consumers)） | 2/2 |
| [`0x65814A`](../CA.exe.c#L533502) | `sub_65814A` | `u8`, `smart`（[RX `2`：系統字串 cache](packet-flows.md#bootstrap-cache-consumers)） | 2/2 |
| [`0x65CE39`](../CA.exe.c#L537581) | `sub_65CE39` | `u8`, `smart` | 2/2 |
| [`0x65D0EF`](../CA.exe.c#L537769) | `sub_65D0EF` | `u16×2`（靜態 call-site；[S→C `12` 的第二個 reader 在迴圈內，值作 `i16`](packet-flows.md#channel-cache-application)） | 1/1 |
| [`0x660D5A`](../CA.exe.c#L540955) | `sub_660D5A` | `u8×3`, `smart×3`（[RX `1`：常態／雙清單](packet-flows.md#bootstrap-cache-consumers)） | 2/2 |
| [`0x66163D`](../CA.exe.c#L541522) | `sub_66163D` | `conn.u8×7`, `conn.u16×3`, `conn.u32×2`, `conn.str`, `conn.str` | 5/5 |
| [`0x66C92C`](../CA.exe.c#L552122) | `sub_66C92C` | `u8` | 1/1 |
| [`0x66CD65`](../CA.exe.c#L552352) | `sub_66CD65` | `u16` | 1/1 |
| [`0x675FE5`](../CA.exe.c#L559851) | `CUDPPeerManBase::sub_675FE5` | `u8×3` | 1/1 |
| [`0x676FA7`](../CA.exe.c#L560848) | `sub_676FA7` | `u8×10`, `u16×2`, `u32×6`, `str` | 4/4 |
| [`0x678F75`](../CA.exe.c#L562696) | `_DWORD *__cdecl sub_678F75` | `u8` | 1/1 |
| [`0x6790C9`](../CA.exe.c#L562803) | `_DWORD *__cdecl sub_6790C9` | `u16` | 1/1 |
| [`0x679343`](../CA.exe.c#L562962) | `_DWORD *__cdecl sub_679343` | `u32` | 1/1 |
| [`0x721BE0`](../CA.exe.c#L711079) | `sub_721BE0` | `@u32`, `@blob` | 2/2 |
| [`0x722A50`](../CA.exe.c#L711837) | `sub_722A50` | `@blob` | 1/1 |
| [`0x722A90`](../CA.exe.c#L711855) | `sub_722A90` | `u16×8` | 1/1 |
| [`0x722B00`](../CA.exe.c#L711869) | `sub_722B00` | `u16×6`, `u32` | 2/2 |
