import { on, num, str } from './index.ts';
import type { Session } from '../session.ts';
import { Writer } from '../protocol/table.ts';
import {
  loginResult, LOGIN_STATUS, loginForbidden, loginSuccess, userInfoEmpty, chat, notice,
  serverStatus, SERVER_STATUS_OK, userInfoSingle, signal, sessionMode,
} from '../protocol/outgoing.ts';

/** Client -> server login request (id 4: `u8 mode, str16 account, str16 password, …`). */
on(4, (f, ctx) => {
  // The exact payload varies by client build; accept the two common shapes:
  //   u8 mode, str16 id, str16 pw          (China build)
  //   str16 id, str16 pw                   (international build)
  const first = f[0];
  const base = first && typeof first.value === 'number' ? 1 : 0;
  const username = str(f, base);
  const password = str(f, base + 1);
  const s = ctx as Session;

  if (!username) {
    s.send(4, loginResult(0xff)); // malformed
    return;
  }

  let account = s.store.findAccount(username);
  const autoCreate = process.env.BNB_AUTOCREATE !== '0';
  if (!account && autoCreate && password) {
    account = s.store.createAccount(username, password);
    s.obs.info(`auto-created account ${username}`);
  }
  if (!account || account.password !== password) {
    s.send(4, loginResult(LOGIN_STATUS.UNKNOWN));
    return;
  }
  if (account.banned) {
    s.send(4, loginForbidden());
    return;
  }

  // Commit persistence first: failure must leave both the old DB row and the
  // connection's identity intact. This preserves the existing re-login policy.
  const sessionRowId = s.store.replaceSession(s.sessionRowId, account.id, s.remote);
  s.accountId = account.id;
  s.accountName = account.username;
  s.sessionRowId = sessionRowId;
  s.state = 'authed';

  // id 4 status 0 = ok.  The character list rides in this same packet, so the
  // client can go straight to character selection.
  const chars = s.store.listCharacters(account.id);
  s.send(
    4,
    loginSuccess(
      0,
      account.username,
      chars.map((c) => ({
        id: c.id,
        level: c.level,
        name: c.name,
        extra: [c.guild, c.title, c.partner] as [string, string, string],
      })),
    ),
  );
  // CSessionStage is entered right after character selection.  id 190 reads a
  // single u8 mode selector (`sub_4D9264`), so it is cheap and safe to send.
  //
  // id 136 is NOT sent: its handler is recorded as `inline` (no recovered body),
  // so "reads nothing" is unverified rather than confirmed.  Sending an empty
  // payload on an unverified id is the id-7 failure mode in reverse, and the
  // guard in signal() refuses it - which is why this line is a comment.
  s.send(190, sessionMode(0));
  // id 73: send the real record when the account has a character, otherwise the
  // empty list.  The full-record path is the one that exercises the 34-field
  // layout; without a character there is nothing to describe, and `u32 0` is a
  // complete, valid packet (docs/02 §3.1.1).
  const char0 = chars[0];
  s.send(
    73,
    char0
      ? userInfoSingle({
          name: char0.name,
          level: char0.level,
          index: 0,
          guild: char0.guild,
          title: char0.title,
          partner: char0.partner,
        })
      : userInfoEmpty(),
  );
  s.send(39, notice('Welcome to BnB TW 3.4 dev server'));
});

/**
 * Client -> server chat (id 20).
 *
 * The sender is `sub_4CF61D`: it writes exactly two `str16`s and nothing else
 * (verified against both the ctor site at 0x4CF61D and the writer pair right
 * after it).  The first is the line; for a "//command arg" line the sender has
 * already split it, so the second is the argument/list name and may be empty.
 * There is *no* trailing channel byte - an earlier note here claimed one, which
 * made a conforming client look like it had trailing bytes.
 */
on(20, (f, ctx) => {
  const s = ctx as Session;
  const text = str(f, 0) || str(f, 1);
  s.obs.trace(`#${s.id} chat: ${text}`);
  s.send(30, chat(`<${s.accountName || 'guest'}> ${text}`));
});

/**
 * Timeout / afk upload (id 64).  Read this before "improving" it.
 *
 * Client side, `sub_4C4798(this, a2)` writes `u16(*(this+1047) + a2)` and the
 * callers pass -1 (`sub_4E30D4`) or +1 (`sub_4E30FE`); `*(this+1049) = 1` makes
 * it fire once per connection.  So the payload is a timeout counter, and 64 is
 * something the client *uploads* - it is not a ping that expects the same id
 * back.
 *
 * The client also *parses* 64 (CStage: `v3 == 64` -> sub_4DB638 -> sub_61D6AF,
 * which reads a CISmartStream of UserItems).  Two different payloads for one
 * id: see docs/04-shared-ids.md.
 *
 * What the server should do is NOT established. The legacy u16 echo below
 * conflicts with the recovered receive-side stream layout and is not a safe
 * or verified round-trip mechanism. Preserved pending a protocol decision;
 * see docs/06-runtime-hardcoding-audit.md. Do not substitute another guessed id.
 */
on(64, (f, ctx) => {
  const s = ctx as Session;
  s.send(64, new Writer(true).u16(num(f, 0, 0)).finish());
});

/**
 * Client asks whether the chosen server is joinable (id 7).  Status 14 means
 * "go ahead" and its handler (`sub_5D7652` case 14) reads a str16 message
 * afterwards, so the payload is `u8 14, str16 ""` rather than a lone byte.
 */
on(7, (_f, ctx) => {
  const s = ctx as Session;
  s.send(7, serverStatus(SERVER_STATUS_OK));
});

/**
 * id 5 — logout / "back to login screen".
 *
 * The client's handler (`sub_5CE20D`) reads a status byte, and on status 0 it
 * reads a second u8 which selects *which* slot's obfuscated cell gets cleared
 * (`sub_438C73(this + 3*slot + 1304, 1)`).  We therefore answer
 * `u8 0, u8 slot` and only then drop the session, so the client has something
 * to parse: an empty echo would leave it reading past the payload boundary.
 */
on(5, (f, ctx) => {
  const s = ctx as Session;
  const slot = num(f, 0, 0) & 0xff;
  s.send(5, new Writer(true).u8(0).u8(slot).finish());
  s.state = 'connected';
  s.accountId = null;
  s.close();
});

/** id 6 / 9 — logout and crash-dump request: keep the plain close behaviour. */
for (const pid of [6, 9]) {
  on(pid, (_f, ctx) => {
    const s = ctx as Session;
    s.state = 'connected';
    s.accountId = null;
    s.close();
  });
}
