| opcode | handler | 读字段序列 | 备注字符串 |
|---:|---|---|---|
| 9 | `sub_4DAA8D` | u32 | |
| 10 | `sub_65D2A1` | u8 [present=0→本地.ssd] | [present=1→blob→CChannelInfo] |；另: sub_661200 |
| 12 | `sub_65D0EF` | u16 u16 | |
| 13 | `sub_4EBA5A` | — | |
| 14 | `sub_4D0AEC` | — | |
| 16 | `sub_4DD3B1` | u8 u8 u32 u32 u32 u32 u32 str u8 | |
| 18 | `sub_4DD26A` | u32 u32 | |
| 19 | `sub_4DAAC6(stub)` | — | |
| 21 | `sub_4E31A0` | u8 u8 u8 u8 | |
| 31 | `sub_4D0AF4(stub)` | — | |
| 48 | `sub_4BF108` | u32 u8 | |
| 58 | `sub_6631B1` | u32 u32 str | |
| 61 | `sub_4DB638` | blob | |
| 64 | `sub_4DB638` | blob | |
| 65 | `sub_4DB594` | blob | |
| 66 | `sub_4DB677` | blob | |
| 69 | `sub_4C50F2` | u16 u8 str u8 u8 u32 u16 u32 u32 u32 u32 u8 u32 str u32 u16 u16 u16 u16 | |
| 72 | `sub_4C5051` | u16 u8 str u8 u8 u32 u16 u32 u32 u32 u32 u8 u32 str u32 u16 u16 u16 u16 | |
| 73 | `PUserInfoResult::sub_4374A5` | u32 u32 u8 str u8 str str u8 str u32 u32 u32 u32 u32 u32 u8 u32 str u16 str u32 u32 u8 u32 u32 u32 u32 u32 u32 u32 u32 u8 u32 u32 u32 str u16 str str str u32 u32 u32 u32 u8 u32 u32 u32 u32 u32 u32 u32 u8 str u32 str str u32 u32 | |
| 78 | `sub_4DB48D` | — | |
| 79 | `sub_4DB449` | u32 | |
| 81 | `sub_4DB987` | u32 u8 u32 str | |
| 91 | `sub_4DB9A9` | u8 u32 | |
| 100 | `sub_4DBE0A` | u16 | |
| 124 | `sub_4DCE4B` | u8 u32 str | |
| 125 | `sub_4DB54F` | u8 u8 u8 | |
| 186 | `PTimebombServer::sub_43852F` | u32 u32 | |
| 188 | `sub_4E70F2` | — | |
| 189 | `sub_4DB3E7` | u32 u32 | |
| 191 | `sub_4DBE57` | u8 u32 | |
| 192 | `sub_4BBE30` | u8 blob | |
| 196 | `sub_4DB622` | u8 u32 | |
| 198 | `sub_4DB62D` | u8 u32 str | |
| 201 | `sub_4DB5DB` | blob | |
| 204 | `sub_4DB643` | u8 u8 u32 u8 u32 u32 u8 u8 u16 str str | |
| 206 | `sub_50BED9` | blob | |
| 207 | `sub_5515D9` | blob u16* u32* u32* u32* str* | |
| 208 | `sub_4DEF00` | u8 u32 u8 u16 u32 u8 u8 | |
| 211 | `sub_4DB8F5` | u32 u8 | |
| 213 | `sub_4E2BFF` | u8 u8 u8 u8 | |
| 224 | `sub_4DB992` | — | |
| 232 | `sub_4E7C49` | u8 u16 | |
| 235 | `sub_4DBDE4` | u32 u32 | |
| 237 | `sub_4DC567` | u16 u16 u16 u16 u16 | |
| 240 | `sub_4C5168` | u8 | |
| 248 | `sub_4DBE62` | u8 u32 u8 | |
| 250 | `sub_63FA88` | u8 u8 u8 str u16 str | |
| 251 | `sub_63DD3F` | u8 str str u8 | |
| 252 | `sub_63FD1D` | u8 u8 str str u8 |；另: slot78 |
| 253 | `sub_63FC3C` | u8 u8 str | |
| 254 | `sub_63FCE9` | u8 |；另: slot79 |
| 256 | `sub_4DB778` | u8 u32 u8 | |
| 260 | `slot81(u8)` | — | |
| 263 | `sub_618615` | u16* | |
| 267 | `sub_4DBF1D` | u8 | |
| 268 | `sub_4DD5B0` | str u8 u32 u8 u8 | |
| 269 | `sub_4DAAA7` | u16 | |
| 280 | `sub_4DE88D` | u8 | |
| 298 | `sub_4DFC86` | u8 u8 str u32 u32 | |
| 306 | `sub_5B78E7` | u32 str str str u8 u32 u16 str u32 u16 u32 u32 | |
| 311 | `sub_4E0571` | str str u32 u32 str | |
| 315 | `sub_4E092D` | u8 str | |
| 317 | `sub_4DBF28` | — | |
| 318 | `sub_4DC913` | u16 u32 u32 | |
| 319 | `sub_4E11B6` | u16 u32 u32 u32 | |
| 320 | `sub_4DC9E8` | — | |
| 322 | `echo->C2S363` | — |；另: [flag25] sub_5CAF16(u8) |
| 326 | `[flag25] sub_5CAF16(u8)` | — | |
| 362 | `TimeGiftYouSelectedWiningUser` | — | |
| 363 | `sub_4DBFD2` | — | |
| 364 | `sub_4DF80E` | u8 u8 u8 u32 u16 u32 u32 | |
| 365 | `sub_4DC058` | — | |
| 366 | `sub_4DC046` | — | |
| 367 | `sub_4DC06A` | — | |
| 374 | `sub_4D0AF1(stub)` | — | |
| 381 | `sub_630792` | — | |
