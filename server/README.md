# BnB TW 34 私服（TypeScript 重写）

协议逆向文档在仓库根目录 `docs/`（00–07）。本目录是可运行骨架：**0 依赖**，Node ≥ 22.5 与 Bun 1.4 均可运行。

## 快速开始

```bash
# Node（沙箱内已验证）
node --experimental-strip-types --no-warnings src/main.ts

# Bun
bun run src/main.ts
```

默认监听：

| 通道 | 端口 | 说明 |
|---|---:|---|
| 登录服（Connect，u8 opcode） | `BNB_PORT` (18000) | 服务端先发首帧，客户端据此推导 key36 |
| 游戏服（Game，u16 opcode） | `BNB_PORT+1` (18001) | 登录推送 192 → 2 → 1 → 51（192/2 用 degree 0，1/51 起用 **degree 3**） |
| UDP | `BNB_UDP_PORT` (同 BNB_PORT) | 游戏内实时同步 |

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `BNB_HOST` | `0.0.0.0` | 绑定地址 |
| `BNB_PORT` | `18000` | TCP 基端口 |
| `BNB_UDP_PORT` | = `BNB_PORT` | UDP 端口 |
| `BNB_DB` | `data/bnb.db` | SQLite 文件（`*:memory:*` 可用于测试） |
| `BNB_KEY36` | `0` | 握手种子；0 → S2C 首字节 `0x69`、C2S `0x0F`、置换表第 0 行 |
| `BNB_MAX_PACKET` | `8192` | 单包上限（客户端硬上限 0x1FFFE） |
| `BNB_IDLE_TIMEOUT` | `30000` | 空闲断开毫秒 |
| `BNB_LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error` |
| `BNB_STRICT_CRC` | `1` | 是否校验 C2S 的 CRC8/CRC32 |

## 测试

```bash
node --experimental-strip-types --no-warnings --test "test/*.test.ts"
```

24 个用例覆盖：置换表互逆性、CRC8/CRC32/Adler-32 变体、`multisvr.ssd` 真实文件回归（16 条记录、端口 3838/3848）、`ssi1` 往返、XOR 链往返、握手首字节反函数、degree 0/2/3 组帧往返、Connect 帧、端到端登录→频道→聊天→心跳→回声、登录包 blob 结构断言、`csysstr.ssd` 5335 条字串表解析/往返、opcode 2 补丁编码与「截断到单包上限」、错误首字节断连。

## 目录

```
src/
├── main.ts               入口（双 TCP 监听 + UDP）
├── config.ts  log.ts  db.ts
├── codec/
│   ├── tables.ts         由 CA.exe 导出的 16×256 opcode 置换表
│   ├── bytes.ts          Reader/Writer（大端 + 掩码变体）
│   ├── crypto.ts         XOR 链 / CRC32 / CRC8 / Adler-32(a=b=0)
│   ├── frame.ts          组帧/拆帧（degree 0..3，Connect 3 字节头）
│   └── ssd.ts            ssi1 容器 + multisvr 列表 + CISmartStream blob
├── net/
│   ├── listener.ts  session.ts  udp.ts
├── proto/
│   ├── c2s.ts            C2S opcode 全量清单（207 个）
│   ├── c2s_ops.ts        常用 opcode 常量
│   ├── c2s_parse.ts      关键 C2S 包字段解析
│   └── s2c.ts            S2C 编码器（全部已知 opcode）
└── game/
    ├── login.ts  lobby.ts  chat.ts  game.ts  udp_handler.ts
```

## 登录链路（依据 `docs/08`）

```
C2S 0 ──────────────▶ S2C 192 (degree 0)  u8(1) + blob(fxdynimginfo.ssd)
                      S2C 2   (degree 0)  u8(1) + blob(字串表补丁，默认 u16 0)
                      ★ 客户端 socket degree → 3（此后不再切回）
                      S2C 1   (degree 3)  u8(1)+blob(服务器表)[×2]
                      S2C 51  (degree 3)  u8(1) + blob(u16 0)
                      S2C 78  (degree 3)  无字段  ← 触发客户端回上行 9/82
```

服务端会自动从 `../multisvr.ssd` / `../fxdynimginfo.ssd` 读真实内容并改写成本机地址
（`BNB_CLIENT_DIR` 可改目录，`BNB_ADVERTISE_HOST` 可改下发 IP）。

`BNB_STRING_PATCH=/path/patch.json` 可让 opcode 2 下发字串补丁（JSON 数组 `[["键","ASCII 值"], …]`）。
键大小写不敏感、值需为 ASCII（客户端按 CP949/CP950 解释，UTF-8 会乱码），细节见 `docs/09`。

## 客户端对接

把客户端目录里的 `multisvr.ssd` 替换为指向本机（见 `src/codec/ssd.ts` 的 `buildLocalServerListSsd`）：

```ts
import { buildLocalServerListSsd } from './src/codec/ssd.ts';
import { writeFileSync } from 'node:fs';
writeFileSync('multisvr.ssd', buildLocalServerListSsd('127.0.0.1', 18184));
```

> 端口映射：`multisvr.ssd` 里每条记录的端口就是客户端要连的 **Connect 端口**；
> 建议把第一条设为 `BNB_PORT`，客户端进屋后由登录服下发的 S2C 1 决定后续 Game 端口。

## 已知限制

- S2C 192 的 blob 内容会照抄 `fxdynimginfo.ssd`；若客户端缓存版本号不匹配仍会登录失败（`sub_4BBD2A` 的版本校验）。
- S2C 2（玩家资料键值表）目前发空表；键名需从 UI 代码反查（`sub_54B4C1` 的调用点）。
- S2C 1 的第二个 blob（备用服表）暂未发送，可通过 `BNB_STRICT_CRC` 之外的环境变量开启。
- UDP 只实现回声（C2S 363），其余 opcode 仅记日志。
- 未实现房间/游戏逻辑（S2C 16/65/66/117/186）、商店（272–357）、物品箱（384–386）。
