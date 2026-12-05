# 09 · opcode 2 键值表 & 字串资源（`CStringMan`）完整解析

> 目的：把 `docs/08` 里标为「未知」的 opcode 2（玩家资料键值表）**从结构到键名彻底落地**。
> 本篇所有结论都可用仓库里的 `csysstr.ssd` 与 `CA.exe.c` 自查。

---

## 1. `CStringMan` = 客户端字串資源管理器

`sub_657F0F`（`CStringMan::possible_ctor_or_dtor_0`）：

```c
dword_8D1928 = a1;                 // 全局单例
sub_463215(a1 + 2);                // 红黑树 map 初始化（键 string → 值 string）
CLocalCache::possible_ctor_or_dtor_0(a1 + 8);
sub_40274F(Src, "csysstr.ssd", ...);
sub_64EE94(a1 + 8, Src);           // 载入 csysstr.ssd 到本地缓存
```

- 查询：`sub_657E73(key)` → **先把键 `_mbctolower`**（`sub_6F1980`）再查树（`sub_462A61`）。
- 插入：`sub_54B4C1(key)` → `Trie::operator[]`，键同样先小写。
- **结论：键的大小写不敏感，服务端可以随意大小写，客户端统一转小写后查。**

## 2. `csysstr.ssd` 的真实格式（**已逐字节校验，5335 条全部解析成功**）

```
+0   2   u16 LE 条目数 = 5335
+2   …   N × { u32 LE 键长度, 键字节, u32 LE 值长度, 值字节 }
```

解析后的偏移刚好等于文件解压长度 226599，零剩余 → **格式确认**。

实测样本：

| 键 | 值（解码后） |
|---|---|
| `?ChangeUserTitleFail` | 稱號變更失敗（CP949 韓文） |
| `?UserTitleDlgExplain` | 203 字节長說明 |
| `2FreeNiddle` | `2` |
| `713` | 一段帶 `%s` 的提示 |
| `Above` | 單個空格 `" "` |
| `Lucci` | `Lucci`（未翻譯，直接用英文） |
| `UserTalk` | `%s 빨:`（聊天格式，`%s` = 名字） |

> ⚠ **編碼是 CP949 / EUC-KR，不是 UTF-8**。
> 直接用 UTF-8 解會得到 `쫁붙` 這類亂碼；必須 `cp949`（Python）或 `iconv('euc-kr')`。
> 也就是說：**這份「繁中版」客戶端其實是韓文版換皮**，字串表仍是韓文原文。
> 服務端若下發中文，必須自行按 CP950/Big5 編碼，或直接下發 ASCII（英數字最安全）。

## 3. 程式碼裡實際使用的鍵（1045 個，機器可讀清單見 `docs/_string_keys.json`）

抽取方法：全文找出所有 `sub_657E73(Src, v)` 呼叫，回溯同一變數最近一次的字串常數賦值（`sub_40274F`/`sub_402989`/`sub_436BE0`）。

| 統計 | 數量 |
|---|---|
| 程式碼中出現的鍵（含非字串表用途的常數） | 1045 |
| 其中**存在於 `csysstr.ssd`** | **755** |
| 缺失（多為新版才有的鍵，或誤抓的常數） | 282 |

高頻鍵（出現次數）：

```
32 CurseWarnMsg      16 Level            12 NotValidUserId   12 SubMyItem04
11 ErrCannotLogin    10 SubMyItem02       9 CreateDlgTitle    9 CreateDlgPassword
 8 Grade              8 ErrorBuying        8 ErrAlreadyId      6 ItemName / ItemDays / ItemPieces
```

`docs/_string_keys.json` 結構：

```json
{
  "all_keys": ["?ChangeUserTitleFail", "...5335 個"],
  "exe_keys_used": ["Above", "AcceptFriend", "...755 個"],
  "exe_keys_missing": ["AllTab", "...282 個"]
}
```

## 4. opcode 2 的 blob 究竟要放什麼

`sub_65814A` → `sub_657FB5` → `map[key] = value`（`dword_8D1928+4` 那棵樹）。

消費端都是 `sub_657E73(鍵)`，例如 `CLobbyStage::sub_4E932E`（大廳資訊面板）：

```c
sub_40274F(v85, "Level", ...);  v23 = sub_657E73(dword_8D1928, v85);   // 顯示等級
sub_40274F(v85, "Grade", ...);  v31 = sub_657E73(dword_8D1928, v85);   // 顯示階級名
```

**因此 opcode 2 的 blob = 「覆蓋客戶端字串表的補丁」**，而不是角色的結構化資料。
兩條可行路線：

### 路線 A（推薦）：覆蓋關鍵鍵，讓 UI 顯示自訂文案

```ts
// 只覆蓋少量鍵，其餘保留 csysstr.ssd 原值
const patch: [string, string][] = [
  ['nickname', '玩家名稱'],
  ['level', '99'],
];
blob = u16(count) + Σ( str(key) + str(value) )
```

### 路線 B：整表下發

把 `csysstr.ssd` 解壓後的 5335 條原樣塞進 opcode 2 的 blob（約 226 KB，**超過 8192 的建議上限**，
但客戶端上限 0x1FFFE ≈ 128 KB 也放不下 → **必須分片或改用本地檔案**）。
→ 實務上只能走路線 A。

> 注意：`CLocalCache`（`sub_64ED48`）會把 opcode 2 的 blob **寫入本地快取檔案**並按 `sub_7238C0`（stream size）
> 判斷是否與快取一致。這解釋了為什麼 `docs/08` §2 說「`present=0` 時客戶端會直接用本地快取」——
> 第一次登入必須發真實 blob，之後才會命中快取。

## 5. 對服務端的落地建議

1. **M3 階段**：opcode 2 發 `u16 count = 0` 的空表。客戶端 UI 會用 `csysstr.ssd` 的原文，不影響登入。
2. **M4 階段**：若要改寫顯示文案（例如把「LUCCI」換成「金幣」），走路線 A 只覆蓋必要鍵。
3. **絕對不要**用 UTF-8 下發中文 —— 客戶端按 CP949/CP950 解釋多位元組字串，UTF-8 會變亂碼或截斷。
4. 若要做真正的「繁體中文化」，正確做法是**替換客戶端本地的 `csysstr.ssd`**（用 `writeSsd` 重新打包），
   而不是走網路 —— 因為 226 KB 塞不進單包。

## 6. 相關檔案

| 檔案 | 內容 |
|---|---|
| `docs/_string_keys.json` | 1045 個程式碼鍵 + 5335 個資源鍵 + 差集 |
| `server/src/codec/ssd.ts` | `readSsd` / `writeSsd`（可直接重新打包 `csysstr.ssd`） |
| `csysstr.ssd` | 原廠資源（5335 條，CP949） |
