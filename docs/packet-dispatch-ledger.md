# L01 分派矩陣（機器生成：方向×transport×stage×opcode）

<a id="dispatch-ledger-axes"></a>
## 0. 軸與狀態詞

本表由 `tools/build_dispatch_ledger.py` 自 inventory 與路由表生成，為
「Server 開工門檻」的分母骨架；逐格**用途**語意見連結的明細文件
（[send-index](packet-send-index.md)／[receive-index](packet-receive-index.md)／
[dispatch-matrix](packet-dispatch-matrix.md)／[flows](packet-flows.md)）。

- 行為狀態：`續`＝交下傳、`返`＝本層返回、`後置`／`終止`＝Practice 特例；
  `建包族`＝opcode 由參數決定（非 literal）；均為【原生】或雙源驗證。
- 已結軸（C68）：typed 兩層接手序＝General→Game→stage +184 必經順位；
  登錄寫點＝Game 73／186 兩處（全 asm 寫點掃描收斂）。
- 殘餘軸（未結）：其餘 subtype 業務語意（113／118／56／226–234 已收
  C69、全矩陣具名掃描 C70、值域映射 C71；L09／L13 其餘）、
  業務欄名（L06／L12）、對端權威（E06／E08）。

<a id="dispatch-ledger-raw"></a>
## 1. Raw stage 分派（S→C；vtable slot／直接目標）

### Prepare／Practice

| stage | opcode | 呼叫點 | 目標 | 行為 |
|---|---:|---|---|---|
| Prepare | 94 | `0x505444` | `0x501DBA` | 續 |
| Prepare | 105 | `0x505436` | `+188`:`0x5012DD` | 續 |
| Prepare | 107 | `0x505427` | `0x4FBE7D` | 續 |
| Prepare | 108 | `0x505419` | `+178`:`0x4FA757` | 續 |
| Prepare | 109 | `0x505409` | `+18C`:`0x4F9108` | 續 |
| Prepare | 111 | `0x5053FA` | `0x4FA2E6` | 續 |
| Prepare | 112 | `0x505451` | `0x502AE6` | 續 |
| Prepare | 113 | `0x5054B7` | `0x504DBE` | 續 |
| Prepare | 114 | `0x5054AA` | `0x50151A` | 續 |
| Prepare | 115 | `0x50549D` | `0x5015A8` | 續 |
| Prepare | 116 | `0x505490` | `0x4FCE8B` | 續 |
| Prepare | 117 | `0x505483` | `0x4F9BD3` | 續 |
| Prepare | 118 | `0x505476` | `0x502D04` | 續 |
| Prepare | 119 | `0x5054C4` | `0x4FD63F` | 續 |
| Prepare | 120 | `0x505534` | `0x4FD893` | 續 |
| Prepare | 121 | `0x50552A` | `0x4FD94B` | 續 |
| Prepare | 126 | `0x505520` | `0x4FDA0B` | 續 |
| Prepare | 168 | `0x505516` | `0x4F9807` | 續 |
| Prepare | 187 | `0x505509` | `0x4FE475` | 返 |
| Prepare | 231 | `0x5054FC` | `0x4FBA15` | 續 |
| Prepare | 261 | `0x50553E` | `0x4F898F` | 返 |
| Prepare | 280 | `0x505585` | `0x4F8A00` | 續 |
| Prepare | 365 | `0x50557B` | `0x4F99C4` | 返 |
| Prepare | 366 | `0x505571` | `0x4F99A6` | 返 |
| Prepare | 367 | `0x505567` | `0x4F99D6` | 返 |
| Prepare | 368 | `0x50555D` | `0x501DF4` | 續 |
| Practice | 103 | `0x4F7A2C` | `0x4FA384` | 後置 |
| Practice | 105 | `0x4F7A50` | `+188`:`0x4F749F` | 終止 |
| Practice | 108 | `0x4F7A46` | `+178`:`0x4F73BC` | 終止 |
| Practice | 109 | `0x4F7A3C` | `+18C`:`0x4F76FB` | 終止 |
| Practice | 110 | `0x4F7A33` | `0x4F7693` | 終止 |

### Session／Chat

| stage | opcode | 呼叫點 | 目標 | 行為 |
|---|---:|---|---|---|
| Session | 7 | `0x4D95BC` | 4D9281 | 續 |
| Session | 20 | `0x4D95B2` | 4D91B3 | 返 |
| Session | 103 | `0x4D95A7` | +16C | 返 |
| Session | 104 | `0x4D959A` | +174 | 返 |
| Session | 135 | `0x4D958E` | 4D921F | 返 |
| Session | 136 | `0x4D9584` | 62A5B7 | 返 |
| Session | 190 | `0x4D956C` | 4D9264 | 返 |
| Chat | 17 | `0x4D2912` | 4D146C | 續 |
| Chat | 20 | `0x4D2905` | 4D1115 | 續 |
| Chat | 22 | `0x4D28F8` | 4C81EB | 續 |
| Chat | 23 | `0x4D28BB` | 4CFFF6 | 續 |
| Chat | 25 | `0x4D2EE9` | 4CB8F4 | 續 |
| Chat | 26 | `0x4D28A5` | 4CD76B | 續 |
| Chat | 27 | `0x4D2897` | 4C819D | 續 |
| Chat | 30 | `0x4D291F` | 4CBCAD | 續 |
| Chat | 47 | `0x4D29E5` | 4CC803 | 返 |
| Chat | 55 | `0x4D29D8` | 4C89B0 | 返 |
| Chat | 56 | `0x4D29CB` | 4CD513 | 續 |
| Chat | 74 | `0x4D2983` | 分支 | 續 |
| Chat | 76 | `0x4D2978` | +158 | 續 |
| Chat | 80 | `0x4D2969` | 4CAE54 | 續 |
| Chat | 122 | `0x4D295C` | 4CD97D | 續 |
| Chat | 194 | `0x4D29F2` | 4CED17 | 返 |
| Chat | 226 | `0x4D2A7B` | 4C801D | 續 |
| Chat | 227 | `0x4D2A6E` | 4C7909 | 續 |
| Chat | 228 | `0x4D2A61` | 4C7A0A | 續 |
| Chat | 229 | `0x4D2A54` | 4C7BDC | 續 |
| Chat | 230 | `0x4D2A47` | 4C7DAE | 續 |
| Chat | 233 | `0x4D2A3A` | 4CA8CA | 續 |
| Chat | 234 | `0x4D2A2D` | 4C811E | 續 |
| Chat | 249 | `0x4D2A88` | 4CC866 | 返 |
| Chat | 264 | `0x4D2EC5` | 分支 | 續 |
| Chat | 266 | `0x4D2D13` | 分支 | 條件 |
| Chat | 323 | `0x4D2CC5` | 分支 | 續 |
| Chat | 324 | `0x4D2BC8` | 分支 | 條件 |
| Chat | 325 | `0x4D2AD2` | 分支 | 續 |
| Chat | 361 | `0x4D2AC8` | 4D025E | 續 |

### CStage

| stage | opcode | 呼叫點 | 目標 | 行為 |
|---|---:|---|---|---|
| CStage | 9 | `0x4E1437` | 4DAA8D | 續 |
| CStage | 10 | `0x4E141F` | 65D2A1 | 續 |
| CStage | 12 | `0x4E140E` | 65D0EF | 續 |
| CStage | 13 | `0x4E13FC` | +C0 | 續 |
| CStage | 14 | `0x4E1446` | +C8 | 續 |
| CStage | 16 | `0x4E14BC` | 4DD3B1 | 續 |
| CStage | 18 | `0x4E14AC` | +C4 | 續 |
| CStage | 19 | `0x4E147A` | +DC | 返 |
| CStage | 21 | `0x4E146A` | +D4 | 續 |
| CStage | 31 | `0x4E14CB` | +E0 | 續 |
| CStage | 48 | `0x4E1551` | 4BF108 | 返 |
| CStage | 53 | `0x4E1518` | 返回 | 返 |
| CStage | 58 | `0x4E1540` | 6631B1 | 返 |
| CStage | 61 | `0x4E152F` | 4DB638 | 返 |
| CStage | 64 | `0x4E152F` | 4DB638 | 返 |
| CStage | 65 | `0x4E158D` | 4DB594 | 返 |
| CStage | 66 | `0x4E1580` | 4DB677 | 返 |
| CStage | 69 | `0x4E1573` | 4C50F2 | 續 |
| CStage | 72 | `0x4E159E` | 4C5051 | 續 |
| CStage | 78 | `0x4E161B` | 4DB48D | 續 |
| CStage | 79 | `0x4E160E` | 4DB449 | 續 |
| CStage | 81 | `0x4E1601` | 4DB987 | 續 |
| CStage | 91 | `0x4E15F4` | 4DB9A9 | 續 |
| CStage | 100 | `0x4E15E7` | 4DBE0A | 返 |
| CStage | 124 | `0x4E15DA` | 4DCE4B | 續 |
| CStage | 125 | `0x4E15CD` | 4DB54F | 續 |
| CStage | 188 | `0x4E162A` | +130 | 返 |
| CStage | 189 | `0x4E16E1` | 4DB3E7 | 續 |
| CStage | 191 | `0x4E170B` | 4DBE57 | 返 |
| CStage | 192 | `0x4E171C` | 4BBE30 | 返 |
| CStage | 196 | `0x4E1661` | 4DB622 | 返 |
| CStage | 198 | `0x4E166E` | 4DB62D | 返 |
| CStage | 201 | `0x4E1654` | 4DB5DB | 返 |
| CStage | 204 | `0x4E1698` | 4DB643 | 返 |
| CStage | 206 | `0x4E16C3` | 50BED9 | 續 |
| CStage | 207 | `0x4E16D4` | 5515D9 | 續 |
| CStage | 208 | `0x4E167B` | 4DEF00 | 返 |
| CStage | 211 | `0x4E16A5` | 4DB8F5 | 續 |
| CStage | 213 | `0x4E168A` | +EC | 續 |
| CStage | 224 | `0x4E16B2` | 4DB992 | 續 |
| CStage | 232 | `0x4E16F0` | +F4 | 續 |
| CStage | 235 | `0x4E16FE` | 4DBDE4 | 續 |
| CStage | 237 | `0x4E1729` | 4DC567 | 續 |
| CStage | 240 | `0x4E1787` | 4C5168 | 續 |
| CStage | 248 | `0x4E1794` | 4DBE62 | 續 |
| CStage | 250 | `0x4E17A5` | 63FA88 | 返 |
| CStage | 251 | `0x4E17C7` | 63DD3F | 返 |
| CStage | 252 | `0x4E17D8` | 63FD1D | 返 |
| CStage | 253 | `0x4E17B6` | 63FC3C | 返 |
| CStage | 254 | `0x4E17F3` | 63FCE9 | 返 |
| CStage | 256 | `0x4E1776` | 4DB778 | 續 |
| CStage | 260 | `0x4E1816` | +144 | 返 |
| CStage | 263 | `0x4E18C4` | 618615 | 返 |
| CStage | 267 | `0x4E1896` | 4DBF1D | 續 |
| CStage | 268 | `0x4E1889` | 4DD5B0 | 續 |
| CStage | 269 | `0x4E187C` | 4DAAA7 | 返 |
| CStage | 280 | `0x4E186F` | 4DE88D | 續 |
| CStage | 298 | `0x4E1862` | 4DFC86 | 續 |
| CStage | 306 | `0x4E1855` | 5B78E7 | 續 |
| CStage | 311 | `0x4E18D1` | 4E0571 | 續 |
| CStage | 315 | `0x4E1A19` | 4E092D | 續 |
| CStage | 317 | `0x4E1A0C` | 4DBF28 | 返 |
| CStage | 318 | `0x4E1A00` | 4DC913 | 返 |
| CStage | 319 | `0x4E19F3` | 4E11B6 | 返 |
| CStage | 320 | `0x4E19E6` | 4DC9E8 | 返 |
| CStage | 322 | `0x4E1952` | 74C870 | 返 |
| CStage | 326 | `0x4E19BA` | 6550AD | 返 |
| CStage | 362 | `0x4E1A2C` | 7236A0 | 返 |
| CStage | 363 | `0x4E1BDC` | 4DBFD2 | 續 |
| CStage | 364 | `0x4E1BD2` | 4DF80E | 續 |
| CStage | 365 | `0x4E1BC5` | 4DC058 | 返 |
| CStage | 366 | `0x4E1BB8` | 4DC046 | 返 |
| CStage | 367 | `0x4E1BAB` | 4DC06A | 返 |
| CStage | 374 | `0x4E1BA0` | +D8 | 續 |
| CStage | 381 | `0x4E1B91` | 630792 | 返 |

### Game raw

| stage | opcode | 呼叫點 | 目標 | 行為 |
|---|---:|---|---|---|
| Game | 16 | `0x524ADE` | 返回 | 返 |
| Game | 20 | `0x524B50` | 521D89 | 續 |
| Game | 22 | `0x524B43` | 521F98 | 續 |
| Game | 105 | `0x524B20` | 517851 | 返 |
| Game | 117 | `0x524B12` | +180 | 續 |
| Game | 122 | `0x524B03` | 51FA39 | 返 |
| Game | 127 | `0x524B6D` | 676292 | 返 |
| Game | 137 | `0x524BC5` | 51EE2C | 返 |
| Game | 138 | `0x524BB8` | 51686F | 返 |
| Game | 139 | `0x524BAB` | 51791E | 續 |
| Game | 140 | `0x524B9E` | 5186CA | 續 |
| Game | 141 | `0x524B91` | 518882 | 續 |
| Game | 142 | `0x524BD2` | 519BF3 | 續 |
| Game | 143 | `0x524BF4` | 5188E5 | 續 |
| Game | 144 | `0x524C01` | 519D37 | 續 |
| Game | 145 | `0x524C0E` | 518971 | 續 |
| Game | 147 | `0x524C1B` | 51F086 | 續 |
| Game | 148 | `0x524C28` | 5177BC | 返 |
| Game | 149 | `0x524C35` | 5198E5 | 續 |
| Game | 151 | `0x524C7E` | +184 | 返 |
| Game | 152 | `0x524C8C` | 518A17 | 返 |
| Game | 154 | `0x524C99` | 51EED5 | 返 |
| Game | 156 | `0x524C3F` | 6214E5 | 返 |
| Game | 157 | `0x524C62` | 517974 | 返 |
| Game | 159 | `0x524C6F` | 51A021 | 返 |
| Game | 160 | `0x524CA6` | 51A12A | 返 |
| Game | 161 | `0x524CFC` | 5238EB | 返 |
| Game | 167 | `0x524D23` | 51AB23 | 返 |
| Game | 168 | `0x524CE2` | 517E86 | 返 |
| Game | 169 | `0x524CEF` | 520917 | 返 |
| Game | 170 | `0x524D09` | 51AA63 | 返 |
| Game | 171 | `0x524D16` | 5209CD | 返 |
| Game | 172 | `0x524D30` | 52463F | 返 |
| Game | 173 | `0x524D3D` | 51788F | 返 |
| Game | 174 | `0x524D4A` | 519A3A | 續 |
| Game | 176 | `0x524D57` | 51ACB4 | 返 |
| Game | 177 | `0x524D64` | 516BF6 | 返 |
| Game | 183 | `0x524D71` | 517F13 | 返 |
| Game | 184 | `0x524D7E` | 51BC2E | 續 |
| Game | 185 | `0x524DE2` | 5167AB | 返 |
| Game | 187 | `0x524DD5` | 51D9E4 | 返 |
| Game | 193 | `0x524DC8` | 51D45C | 返 |
| Game | 194 | `0x524DBB` | 52217C | 返 |
| Game | 270 | `0x524DAE` | 518045 | 返 |
| Game | 275 | `0x524DEF` | 51C37A | 返 |
| Game | 276 | `0x524E8A` | 520F79 | 返 |
| Game | 277 | `0x524E80` | 51ADB1 | 返 |
| Game | 278 | `0x524E76` | 523AB4 | 返 |
| Game | 369 | `0x524E6C` | 52110A | 返 |
| Game | 371 | `0x524E62` | 51C680 | 返 |

<a id="dispatch-ledger-tx"></a>
## 2. C→S 建包面（TX；按 section／literal opcode 聚合）

| section | opcode | site 數 | 建包代表（首行函式） |
|---|---:|---:|---|
| TCP | 0 | 1 | `int sub_626F1D` |
| TCP | 3 | 2 | `sub_4B1A3F` |
| TCP | 4 | 2 | `sub_4B1CAE` |
| TCP | 5 | 1 | `sub_4C1124` |
| TCP | 6 | 1 | `sub_4E75E8` |
| TCP | 7 | 2 | `void sub_62D843` |
| TCP | 8 | 2 | `sub_65879D` |
| TCP | 9 | 2 | `sub_4DB48D` |
| TCP | 10 | 2 | `sub_5CFA34` |
| TCP | 11 | 1 | `void sub_4E7E6A` |
| TCP | 12 | 3 | `sub_4CE82E` |
| TCP | 13 | 1 | `sub_62F4F7` |
| TCP | 20 | 1 | `sub_4CF61D` |
| TCP | 21 | 4 | `CChattingStage::sub_4D6F47` |
| TCP | 22 | 9 | `sub_453F3B` |
| TCP | 29 | 1 | `sub_4778C7` |
| TCP | 32 | 1 | `sub_5CB203` |
| TCP | 33 | 1 | `sub_5CCB9B` |
| TCP | 34 | 2 | `sub_4B7EB9` |
| TCP | 35 | 1 | `sub_4B83F6` |
| TCP | 36 | 1 | `sub_4B8FD3` |
| TCP | 37 | 1 | `sub_577B7D` |
| TCP | 43 | 1 | `CQuestWnd::sub_5A3B6A` |
| TCP | 44 | 1 | `sub_59F41B` |
| TCP | 45 | 1 | `sub_4B0BCB` |
| TCP | 64 | 1 | `sub_4C4798` |
| TCP | 65 | 1 | `sub_598BB3` |
| TCP | 66 | 9 | `CGameIdListDlg::sub_46F6DF` |
| TCP | 67 | 2 | `sub_4E3EEB` |
| TCP | 68 | 4 | `CChatStage::sub_4CC4B0` |
| TCP | 70 | 3 | `CChatStage::sub_4D036A` |
| TCP | 71 | 1 | `sub_4C6177` |
| TCP | 72 | 1 | `sub_4C2765` |
| TCP | 73 | 2 | `void sub_4DBD68` |
| TCP | 74 | 1 | `sub_67698A` |
| TCP | 75 | 7 | `sub_4F0D01` |
| TCP | 76 | 3 | `sub_4E6C69` |
| TCP | 77 | 1 | `sub_4E86E4` |
| TCP | 78 | 1 | `void sub_62F476` |
| TCP | 79 | 1 | `sub_4C4815` |
| TCP | 80 | 1 | `CNormalLobbyStrategy::sub_4F2D3A` |
| TCP | 81 | 2 | `sub_584602` |
| TCP | 82 | 1 | `sub_4DB48D` |
| TCP | 83 | 2 | `sub_4FDDDB` |
| TCP | 85 | 2 | `sub_4D3A76` |
| TCP | 86 | 2 | `sub_4D3BA3` |
| TCP | 87 | 2 | `sub_4D9FBE` |
| TCP | 88 | 3 | `sub_4DA048` |
| TCP | 89 | 4 | `sub_505BD7` |
| TCP | 90 | 2 | `sub_4DA0C5` |
| TCP | 91 | 2 | `sub_4D69C8` |
| TCP | 92 | 2 | `sub_4D6180` |
| TCP | 93 | 1 | `sub_4FD1C5` |
| TCP | 94 | 3 | `CChattingStage::sub_4D6F47` |
| TCP | 95 | 6 | `sub_4D36EE` |
| TCP | 96 | 1 | `sub_4F7858` |
| TCP | 97 | 1 | `sub_4CF61D` |
| TCP | 98 | 1 | `sub_4DAB2E` |
| TCP | 99 | 1 | `sub_4D4213` |
| TCP | 100 | 1 | `sub_5C37AD` |
| TCP | 101 | 1 | `sub_5C42F1` |
| TCP | 103 | 1 | `CMyPageDialog::sub_593DFD` |
| TCP | 104 | 1 | `sub_4E1D7C` |
| TCP | 105 | 1 | `sub_488713` |
| TCP | 106 | 1 | `void sub_4BB968` |
| TCP | 109 | 5 | `sub_44BDB6` |
| TCP | 113 | 16 | `sub_44D5A7` |
| TCP | 114 | 1 | `sub_548D82` |
| TCP | 115 | 5 | `CGONpcAttackMon::sub_552F46` |
| TCP | 116 | 1 | `CGONpcAttackMon::sub_55217B` |
| TCP | 117 | 21 | `CScriptObject::sub_462DCB` |
| TCP | 118 | 5 | `sub_5169B1` |
| TCP | 122 | 1 | `sub_518CAA` |
| TCP | 123 | 1 | `CGOBomber::sub_452B11` |
| TCP | 124 | 1 | `sub_452FC9` |
| TCP | 126 | 1 | `sub_51A70F` |
| TCP | 127 | 2 | `sub_52011D` |
| TCP | 128 | 1 | `sub_516906` |
| TCP | 129 | 3 | `sub_450204` |
| TCP | 130 | 1 | `sub_51A93E` |
| TCP | 131 | 1 | `sub_51A83A` |
| TCP | 132 | 2 | `sub_520B4F` |
| TCP | 133 | 1 | `sub_51D530` |
| TCP | 134 | 1 | `CGOTileStaticLucci::sub_546DFF` |
| TCP | 136 | 1 | `void sub_5176EA` |
| TCP | 137 | 1 | `sub_5FB44C` |
| TCP | 138 | 1 | `sub_5FC494` |
| TCP | 139 | 1 | `sub_514BC6` |
| TCP | 140 | 1 | `sub_533807` |
| TCP | 141 | 1 | `sub_53401D` |
| TCP | 142 | 1 | `sub_608911` |
| TCP | 144 | 1 | `sub_60A86F` |
| TCP | 145 | 3 | `sub_53B635` |
| TCP | 146 | 1 | `sub_5167AB` |
| TCP | 147 | 7 | `sub_542671` |
| TCP | 148 | 1 | `CUDPPeerMan::sub_5FE581` |
| TCP | 149 | 3 | `CBombOwner::sub_439531` |
| TCP | 150 | 1 | `CUDPPeerMan::sub_5FE581` |
| TCP | 151 | 1 | `void sub_4F8958` |
| TCP | 154 | 2 | `CGOGameBomber::sub_45A05E` |
| TCP | 155 | 1 | `sub_55868C` |
| TCP | 156 | 4 | `CPrepareStrategyAIBattle::sub_507A86` |
| TCP | 157 | 2 | `sub_50D681` |
| TCP | 158 | 1 | `sub_4F89AF` |
| TCP | 159 | 1 | `sub_561B10` |
| TCP | 258 | 1 | `sub_6186BD` |
| TCP | 264 | 1 | `CLobbyStage::sub_4EF2D0` |
| TCP | 272 | 3 | `CShopStageNew::sub_5844F1` |
| TCP | 274 | 1 | `sub_602373` |
| TCP | 275 | 1 | `sub_619D29` |
| TCP | 277 | 6 | `sub_474790` |
| TCP | 278 | 4 | `sub_590677` |
| TCP | 279 | 1 | `CShopTextDlg::sub_4A77DC` |
| TCP | 280 | 1 | `sub_618615` |
| TCP | 281 | 1 | `int sub_60CF5B` |
| TCP | 282 | 1 | `sub_61875C` |
| TCP | 283 | 2 | `sub_57A0BB` |
| TCP | 284 | 2 | `sub_4AA48D` |
| TCP | 285 | 1 | `void sub_50903B` |
| TCP | 286 | 1 | `sub_610886` |
| TCP | 287 | 3 | `sub_4DF000` |
| TCP | 288 | 1 | `sub_63AFFB` |
| TCP | 289 | 1 | `sub_639D3A` |
| TCP | 291 | 1 | `sub_585EFA` |
| TCP | 292 | 1 | `sub_598DF5` |
| TCP | 293 | 1 | `sub_58D1EB` |
| TCP | 297 | 1 | `void sub_4E2C22` |
| TCP | 299 | 1 | `void sub_4C487E` |
| TCP | 300 | 1 | `sub_499935` |
| TCP | 301 | 3 | `sub_497D38` |
| TCP | 302 | 1 | `sub_498569` |
| TCP | 303 | 1 | `sub_497DA0` |
| TCP | 304 | 1 | `CLobbyStage::sub_4EF2D0` |
| TCP | 305 | 1 | `CStage::sub_4DE3F0` |
| TCP | 306 | 3 | `CStage::sub_4DCD28` |
| TCP | 307 | 1 | `sub_63DCD3` |
| TCP | 308 | 1 | `sub_63DA1C` |
| TCP | 309 | 1 | `sub_63E8AC` |
| TCP | 310 | 1 | `CGachaponDlg::sub_647DC8` |
| TCP | 311 | 2 | `sub_643199` |
| TCP | 313 | 1 | `sub_612C03` |
| TCP | 314 | 3 | `sub_4C48B5` |
| TCP | 315 | 1 | `sub_646201` |
| TCP | 316 | 1 | `CBasketDlg::sub_6451E1` |
| TCP | 318 | 1 | `sub_643138` |
| TCP | 320 | 1 | `sub_57780C` |
| TCP | 321 | 1 | `sub_577B7D` |
| TCP | 324 | 1 | `CUserMarketStage::sub_5DEE00` |
| TCP | 325 | 1 | `CChatStage::sub_4D27EA` |
| TCP | 326 | 1 | `CStage::sub_4DE6C3` |
| TCP | 327 | 1 | `CUserMarketStage::sub_5DECBD` |
| TCP | 328 | 1 | `sub_5DD664` |
| TCP | 329 | 1 | `sub_5E2669` |
| TCP | 330 | 1 | `sub_5DB948` |
| TCP | 331 | 1 | `sub_5DBA7A` |
| TCP | 332 | 1 | `sub_5DF3EA` |
| TCP | 333 | 1 | `sub_5E491F` |
| TCP | 335 | 2 | `sub_5B1317` |
| TCP | 336 | 1 | `sub_5AA269` |
| TCP | 337 | 1 | `sub_5B5B42` |
| TCP | 338 | 4 | `sub_5B62E8` |
| TCP | 339 | 4 | `sub_5B24D4` |
| TCP | 340 | 2 | `sub_5B882F` |
| TCP | 341 | 1 | `sub_5BA0E0` |
| TCP | 342 | 1 | `sub_5ADB8B` |
| TCP | 343 | 2 | `sub_5AA412` |
| TCP | 344 | 1 | `sub_5B9FCE` |
| TCP | 345 | 2 | `sub_5B9DD6` |
| TCP | 346 | 3 | `sub_5AF6C2` |
| TCP | 347 | 1 | `sub_5B0E34` |
| TCP | 348 | 2 | `sub_5BC7C1` |
| TCP | 349 | 1 | `sub_5ACDC9` |
| TCP | 350 | 3 | `sub_5B7637` |
| TCP | 352 | 1 | `sub_5B0968` |
| TCP | 353 | 1 | `sub_5C1AE2` |
| TCP | 354 | 1 | `sub_5C173B` |
| TCP | 355 | 1 | `sub_5BFED0` |
| TCP | 356 | 2 | `sub_5B1317` |
| TCP | 357 | 4 | `sub_4E0571` |
| TCP | 358 | 1 | `void sub_4DBF28` |
| TCP | 359 | 1 | `sub_4DC9E8` |
| TCP | 363 | 1 | `CStage::sub_4E1393` |
| TCP | 364 | 3 | `sub_488713` |
| TCP | 365 | 1 | `sub_4DB48D` |
| TCP | 366 | 1 | `CSquareStage::sub_5EE8B4` |
| TCP | 367 | 1 | `sub_5F08BF` |
| TCP | 368 | 5 | `sub_5E9BA6` |
| TCP | 371 | 1 | `CGOSquareBomber::sub_5E6595` |
| TCP | 373 | 2 | `CItemBoxOwner::sub_5EA44F` |
| TCP | 374 | 1 | `sub_5E9547` |
| TCP | 375 | 1 | `sub_5EBB42` |
| TCP | 376 | 1 | `CGOSquareBomber::sub_5E632C` |
| TCP | 377 | 2 | `CInventoryWndStrategyMyInfo::sub_60278F` |
| TCP | 378 | 1 | `sub_5EE11E` |
| TCP | 379 | 1 | `sub_5EBA2C` |
| TCP | 380 | 1 | `sub_5EF20B` |
| TCP | 382 | 1 | `sub_5EB200` |
| TCP | 383 | 2 | `CInventoryWndStrategyMyInfo::sub_60278F` |
| TCP | 384 | 3 | `sub_436D08` |
| TCP | 385 | 1 | `sub_5CF2CD` |
| TCP | 386 | 1 | `sub_5CF44A` |
| TCP | 387 | 1 | `sub_5D0728` |
| TCP | 388 | 1 | `CLobbyStage::sub_4E4E45` |
| TCP | 389 | 1 | `sub_630792` |
| TCP | 391 | 1 | `sub_5E9A2E` |
| TCP | 392 | 1 | `sub_5FA01B` |
| TCP | 394 | 2 | `void sub_473B9D` |
| TCP | 建包族 | 8 | `sub_499D7D` |
| TCP reset | 16 | 2 | `sub_4C2765` |
| TCP reset | 39 | 1 | `sub_4BF2DE` |
| TCP reset | 47 | 1 | `sub_4CF61D` |
| TCP reset | 68 | 1 | `sub_58D1EB` |
| TCP reset | 107 | 1 | `int *__userpurge CGameMsgCache::sub_5121C7` |
| TCP reset | 108 | 1 | `sub_512568` |
| TCP reset | 110 | 1 | `sub_5124DA` |
| TCP reset | 111 | 1 | `CGameMsgCache::sub_5122EB` |
| TCP reset | 112 | 1 | `sub_5123CA` |
| TCP reset | 120 | 5 | `sub_55C9ED` |
| TCP reset | 121 | 1 | `sub_512458` |
| TCP reset | 135 | 1 | `sub_51260C` |
| TCP reset | 143 | 1 | `sub_511E5D` |
| TCP reset | 154 | 4 | `CGOBomber::sub_44E2AD` |
| TCP reset | 156 | 1 | `CGOAIBattleBomber::sub_5635CA` |
| TCP reset | 273 | 1 | `sub_6128FF` |
| TCP reset | 295 | 1 | `sub_598BB3` |
| TCP reset | 296 | 1 | `sub_58D1EB` |
| TCP reset | 298 | 1 | `sub_58454F` |
| TCP reset | 312 | 1 | `sub_6128FF` |
| TCP reset | 317 | 1 | `CBasketDlg::sub_6451E1` |
| TCP reset | 345 | 1 | `sub_5B1317` |
| TCP reset | 347 | 2 | `sub_5B1317` |
| TCP reset | 369 | 1 | `int *__userpurge CSquareMsgCache::sub_5E8199` |
| TCP reset | 370 | 1 | `CSquareMsgCache::sub_5E825D` |
| TCP reset | 372 | 1 | `CSquareMsgCache::sub_5E80FB` |
| Base | 2 | 1 | `sub_661B90` |
| Base | 6 | 3 | `sub_6617D9` |
| Base | 31 | 1 | `sub_661531` |
| Base | 建包族 | 4 | `_DWORD *__thiscall CSendPacket::possible_ctor_or_dtor_1` |
| Base reset | 建包族 | 3 | `sub_5FDBDA` |
| UDP | 2 | 1 | `sub_512114` |
| UDP | 4 | 2 | `sub_5FB97B` |
| UDP | 7 | 1 | `sub_51AFAE` |
| UDP | 8 | 1 | `sub_51B146` |
| UDP | 9 | 1 | `sub_516D81` |
| UDP | 10 | 1 | `sub_51B249` |
| UDP | 11 | 1 | `sub_51B323` |
| UDP reset | 0 | 1 | `CGameMsgCache::sub_511ED3` |
| UDP reset | 1 | 1 | `CGameMsgCache::sub_511ED3` |
| UDP reset | 3 | 1 | `CGameMsgCache::sub_511ED3` |

合計：TX site **454** 個、聚合 cell **249** 格（與 inventory tx_sites 454 相互閉合）。

<a id="dispatch-ledger-rx"></a>
## 3. S→C 讀者面（RX）

- 顯式 reader 清冊：**516** 個函式（[receive-index](packet-receive-index.md)；逐函式語意註記在該文件）。
- 顯式 switch 候選與 typed 登錄：見 [dispatch-matrix](packet-dispatch-matrix.md)
  （Game `73`／`186`／General；兩層接手序＝L01 殘餘）。
- 同步物件尾：`+136`／`+140` 全 17 表（[UDP 附錄 A](packet-udp-review.md)；68 槽值機器驗證）。

<a id="dispatch-ledger-tally"></a>
## 4. 分母結算（Server 開工門檻用）

- raw stage 分派 cell：**193** 格（行為狀態全數【原生】驗證）。
- C→S 建包 cell：**249** 格（含建包族；site 總數 454 與 inventory 閉合）。
- S→C 讀者函式：**516** 個（shape 由 fixture 可重播）。
- 語意狀態：行為（續／返／後置／終止）＝全數已驗；**用途／業務名**＝
  已註記者見各明細文件，待名項彙整於 [spec §9](server-packet-spec.md#server-spec-cosmetic)，
  對端權威項見 [spec §8](server-packet-spec.md#server-spec-decisions)。
- 門檻判定沿用總表方法論：矩陣骨架已立（本文件），typed 接手序已結
  （C68）；subtype 語意補齊後方可判定「絕大部分」達成；typed 後續包
  結構已收 C73。

