// 登录引导（依据 docs/08-登录链路精读.md，全部为「u8 存在标志 + CISmartStream blob」）。
//
// 客户端 sub_626F1D 的阻塞式序列：
//   C2S 0  → S2C 192(degree 0) → S2C 2(degree 0) → [S2C 67(degree 0)]
//          → ★ socket degree 切到 3 → S2C 1(degree 3) → S2C 51(degree 3)
// 每个 S2C 的第一个字节是「存在标志」：非 0 表示后面跟一个 blob，0 表示用客户端本地缓存。

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import type { Store } from '../db.ts';
import { log } from '../log.ts';
import { S2C } from '../proto/s2c.ts';
import type { Session } from '../net/session.ts';

import {
  buildStringPatch,
  encodeAsciiOnly,
  packBlob,
  readServerList,
  readSsd,
  fitStringTable,
  readStringTable,
  writeServerList,
} from '../codec/ssd.ts';

/** Connect 通道（登录服）阶段 */
export function handleConnectPacket(session: Session, _store: Store, opcode: number, payload: Uint8Array): void {
  switch (opcode) {
    case 0:
      log.info(`sess#${session.id}`, 'connect: login request -> 切到 Game 通道并开始登录序列');
      session.enterGamePhase();
      startLoginSequence(session, _store, { uid: 0 });
      break;
    default:
      log.debug(`sess#${session.id}`, `connect: unhandled op ${opcode} (${payload.length}B)`);
      break;
  }
}

/**
 * 服务器列表 blob 内容（= multisvr.ssd 解压后的格式）：
 *   u8 名称条目数 + N×(str,str,u32) + u16 LE 记录数 + N×7 字节 + u8 尾
 * 本机配置：把仓库里的 multisvr.ssd 读出来，改成本机 IP/端口。
 */
export function buildServerListBlob(host: string, port: number): Uint8Array {
  return writeServerList({
    names: [],
    entries: [
      ...Array.from({ length: 8 }, () => ({ ip: host, port, flag: 0 })),
      ...Array.from({ length: 8 }, () => ({ ip: host, port: port + 10, flag: 0 })),
    ],
    tail: 0,
  });
}

/** 读仓库自带的 fxdynimginfo.ssd（opcode 192 的合法内容），失败则退回空表 */
function loadFxDynImgInfo(root: string): Uint8Array {
  try {
    const ssd = readSsd(`${root}/fxdynimginfo.ssd`);
    log.info('login', `fxdynimginfo.ssd 载入 ${ssd.data.length} 字节`);
    return ssd.data;
  } catch (err) {
    const m = err instanceof Error ? err.message : String(err);
    log.warn('login', `fxdynimginfo.ssd 不可用（${m}），改用空表`);
    return new Uint8Array([0, 0]); // u16 count = 0
  }
}

/** 读仓库自带 multisvr.ssd 并改写成指向本机（保留原始结构） */
export function loadServerListBlob(root: string, host: string, port: number): Uint8Array {
  try {
    const ssd = readSsd(`${root}/multisvr.ssd`);
    const list = readServerList(ssd.data);
    log.info('login', `multisvr.ssd 载入 ${list.entries.length} 条记录（原端口 ${list.entries[0]?.port}）`);
    // 只改 IP/端口，结构保持不变
    list.entries = list.entries.map((e) => ({ ...e, ip: host, port }));
    return writeServerList(list);
  } catch (err) {
    const m = err instanceof Error ? err.message : String(err);
    log.warn('login', `multisvr.ssd 不可用（${m}），改用内置表`);
    return buildServerListBlob(host, port);
  }
}

const ROOT = process.env.BNB_CLIENT_DIR ?? '..';

/**
 * opcode 2 的 payload 来源（docs/09）：
 *   BNB_STRING_TABLE=full   → 整张 csysstr.ssd（226,599 B，压缩后 82 KB）一次下发
 *   BNB_STRING_PATCH=<json> → 只下发 [[key, value(ASCII)], …] 的补丁
 *   都不设 → 空表（客户端沿用本地缓存/自带 csysstr.ssd）
 */
function loadStringPayload(): { payload: Uint8Array; compress: boolean } {
  if (process.env.BNB_STRING_TABLE === 'full') {
    try {
      const table = readStringTable(readSsd(resolve(ROOT, 'csysstr.ssd')).data);
      const entries = table.entries.map((e) => ({
        key: e.key,
        value: Uint8Array.from(Buffer.from(e.value, 'latin1')),
      }));
      // degree 0 的包长字段只有 u16（sub_7219D0 case 0），单包上限 65535；
      // 整表 226,599 B 压缩后仍有 82 KB → 只能尽量塞满，其余沿用客户端本地值。
      const { payload, used, dropped } = fitStringTable(entries);
      log.info('login', `opcode 2 字串表 ${used}/${entries.length} 条 (${payload.length}B 压缩下发)，${dropped} 条沿用客户端本地值`);
      return { payload, compress: true };
    } catch (e) {
      log.warn('login', `csysstr.ssd 读取失败，回退空表：${(e as Error).message}`);
      return { payload: new Uint8Array([0, 0]), compress: false };
    }
  }
  const file = process.env.BNB_STRING_PATCH;
  if (!file) return { payload: new Uint8Array([0, 0]), compress: false };
  try {
    const pairs = JSON.parse(readFileSync(file, 'utf8')) as [string, string][];
    const blob = buildStringPatch(pairs.map(([k, v]) => [k, encodeAsciiOnly(v)] as [string, Uint8Array]));
    log.info('login', `opcode 2 字符串补丁 ${pairs.length} 条 <- ${file}`);
    return { payload: blob, compress: false };
  } catch (e) {
    log.warn('login', `字符串补丁读取失败，回退空表：${(e as Error).message}`);
    return { payload: new Uint8Array([0, 0]), compress: false };
  }
}

export function startLoginSequence(session: Session, _store: Store, fields: any): void {
  const uid = Number(fields.uid ?? fields.accountId ?? 0);
  const host = process.env.BNB_ADVERTISE_HOST ?? '127.0.0.1';
  const port = Number(process.env.BNB_PORT ?? 18000);

  log.info(`sess#${session.id}`, `login uid=${uid} -> 192/2/1/51`);

  // ① opcode 192：fxdynimginfo.ssd（子 4BBD2A 会校验版本号，尽量发真实文件内容）
  session.sendGame(S2C.LoginAccount, { payload: loadFxDynImgInfo(ROOT) }, 0);

  // ② opcode 2：字串表（CStringMan，见 docs/09）。
  //    blob = u16 LE 条目数 + N × {u32 键长, 键, u32 值长, 值}；大小写不敏感。
  //    BNB_STRING_TABLE=full 时整表压缩下发（82 KB < 0x1FFFE），否则按补丁/空表。
  session.sendGame(S2C.LoginUserInfo, loadStringPayload(), 0);

  // ③（可选）opcode 67：第二账号资料，仅 flag37 开启时发。默认不发。

  // ④ ★ 客户端在此处把入站 degree 切成 3：sub_626F1D 的 socket->vtbl[7](3)
  //    而且**此后不会切回**，所以从这里开始所有下发都用 degree 3。
  session.useDegree3();
  session.sendGame(S2C.LoginServerInfo, { lists: [loadServerListBlob(ROOT, host, port)] });

  // ⑤ opcode 51：登录完成（空 blob）
  session.sendGame(S2C.LoginDone, { payload: new Uint8Array([0, 0]) });

  // ⑥ ★ opcode 78：登录成功后必须由服务端主动推（docs/10）。
  //    客户端 sub_4DB48D 收到后立刻回上行 C2S 9 / 82 /（flag25）365，
  //    其中 9 是「请求崩溃转储第 N 字节起的分片」。少了这一包，大廳状态机不推进。
  session.sendGame(S2C.HeartbeatAck);
}
