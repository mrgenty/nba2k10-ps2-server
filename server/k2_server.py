#!/usr/bin/env python3
"""
k2_server.py - NBA 2K10 (PS2) online server on TCP 3659 (transport: k2_crypto.py).

Accounts and login, user records and leaderboards, roster check, lobbies and
challenges, quick match, peer info for the P2P game (UDP 23658), end-of-game
reports, leagues (schedule, standings, playoffs, trades, news, admin), friends
and game invites. Protocol notes: docs/FINDINGS.md.

Every packet is logged (decrypted) to logs/k2.log. State is stored in
data/accounts.json.

Usage: python server/k2_server.py [--port 3659] [--accept-any]
"""
import argparse
import asyncio
import datetime as dt
import json
import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from k2_crypto import (K2Stream, Reader, Writer, build_packet, challenge_responses,  # noqa: E402
                       handshake_blob, parse_header)

ROOT = Path(__file__).resolve().parent.parent
LOG = ROOT / "logs" / "k2.log"
ACCOUNTS = ROOT / "data" / "accounts.json"
CLIENT_VERSION = 0x20040615


def log(msg):
    line = f"[{dt.datetime.now():%H:%M:%S.%f}"[:-3] + f"] {msg}"
    print(line, flush=True)
    LOG.parent.mkdir(exist_ok=True)
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def hexdump(b):
    return "\n".join(
        f"  {i:04x}  {b[i:i+16].hex(' '):<48} {''.join(chr(c) if 32 <= c < 127 else '.' for c in b[i:i+16])}"
        for i in range(0, len(b), 16))



def rec_decode(raw: bytes, typ: int) -> int:
    """Record value: type 1 = signed 32-bit in the low half, type 2 = signed 64-bit.
    All ff = 'unset' -> 0."""
    if raw == b"\xff" * 8:
        return 0
    return struct.unpack_from("<i", raw)[0] if typ == 1 else struct.unpack("<q", raw)[0]


def rec_encode(v: int, typ: int) -> bytes:
    return struct.pack("<iI", v, 0) if typ == 1 else struct.pack("<q", v)


class Accounts:
    def __init__(self, path: Path):
        self.path = path
        self.data = json.loads(path.read_text("utf-8")) if path.exists() else {}

    def save(self):
        self.path.parent.mkdir(exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2), "utf-8")

    def get(self, user):
        return self.data.get(user.lower())

    def records(self, uid: bytes, kind: int) -> dict:
        """Stat record store, keyed by the 8-byte id the client uses."""
        recs = self.data.setdefault("_records", {})
        return recs.setdefault(uid.hex(), {}).setdefault(str(kind), {})

    def create(self, user, password, extra):
        acc = {"user": user, "password": password, "id": sum(1 for k in self.data if not k.startswith("_")) + 1, "extra": extra,
               "created": dt.datetime.now().isoformat(timespec="seconds")}
        self.data[user.lower()] = acc
        self.save()
        return acc


class Session:
    def __init__(self, server, reader, writer):
        self.srv, self.r, self.w = server, reader, writer
        self.peer = writer.get_extra_info("peername")
        key = os.urandom(16)
        self.tx, self.rx = K2Stream(key), K2Stream(key)
        self.key = key
        self.buf = b""
        self.user = None
        self.challenge = None
        self.acc = None
        self.uid = None
        self.room = None
        self.room_data = b""

    def send(self, ptype, payload=b"", flags=0, seq=0):
        pkt = build_packet(ptype, payload, flags, seq=seq)
        log(f"-> type 0x{ptype:02x} len {len(payload)}\n{hexdump(payload)}" if payload else f"-> type 0x{ptype:02x}")
        self.w.write(self.tx.xor(pkt))

    async def run(self):
        log(f"connect {self.peer[0]}:{self.peer[1]}, session key {self.key.hex()}")
        self.w.write(handshake_blob(self.key))
        await self.w.drain()
        try:
            while True:
                data = await asyncio.wait_for(self.r.read(65536), timeout=300)
                if not data:
                    break
                self.buf += self.rx.xor(data)
                while len(self.buf) >= 8:
                    h = parse_header(self.buf)
                    if len(self.buf) < 8 + h["len"]:
                        break
                    payload = self.buf[8:8 + h["len"]]
                    self.buf = self.buf[8 + h["len"]:]
                    self.handle(h, payload)
                await self.w.drain()
        except (asyncio.TimeoutError, ConnectionError) as e:
            log(f"connection ended: {e!r}")
        log(f"closed {self.peer[0]}:{self.peer[1]}")
        self.srv.drop_session(self)
        self.w.close()

    def handle(self, h, payload):
        t = h["type"]
        log(f"<- type 0x{t:02x} len {h['len']} flags {h['flags']} id {h['id']} seq {h['seq']}"
            + (f"\n{hexdump(payload)}" if payload else ""))
        self.cur_seq = h["seq"]
        fn = getattr(self, f"on_{t:02x}", None)
        if fn:
            try:
                fn(Reader(payload))
            except Exception as e:  # keep the session alive while we explore
                log(f"handler error for 0x{t:02x}: {e!r}")

    # --- type 1: login request -------------------------------------------------
    def on_01(self, r):
        version, user, a, b = r.u32(), r.cstr(), r.u32(), r.u32()
        log(f"LOGIN user={user!r} version=0x{version:08x} a=0x{a:x} b=0x{b:x}")
        self.user = user
        self.challenge = os.urandom(16)
        self.send(0x83, self.challenge)

    # --- type 3: challenge answer ----------------------------------------------
    def on_03(self, r):
        answer = r.raw(16)
        acc = self.srv.accounts.get(self.user or "")
        verdict = "no account"
        ok = self.srv.accept_any
        if acc:
            cands = challenge_responses(acc["password"], self.challenge)
            match = [k for k, v in cands.items() if v == answer]
            verdict = f"match {match}" if match else "WRONG password"
            ok = ok or bool(match)
        log(f"CHALLENGE answer {answer.hex()} -> {verdict}")
        if ok:
            if not acc:
                acc = self.srv.accounts.create(self.user, "", {"auto": True})
            self.login_ok(0x81, acc)
        else:
            self.send(0x81, Writer().u32(1).bytes())

    # --- type 2: create account ------------------------------------------------
    def on_02(self, r):
        version = r.u32()
        user, password, s3, s4, s5, s6 = (r.cstr() for _ in range(6))
        n1, n2, n3 = r.u32(), r.u32(), r.u32()
        extra = {"s3": s3, "s4": s4, "s5": s5, "s6": s6, "n1": n1, "n2": n2, "n3": n3}
        log(f"CREATE user={user!r} version=0x{version:08x} {extra}")
        if self.srv.accounts.get(user) and not self.srv.accept_any:
            self.send(0x82, Writer().u32(1).bytes())
            return
        acc = self.srv.accounts.create(user, password, extra)
        self.user = user
        self.login_ok(0x82, acc)

    def login_ok(self, ptype, acc):
        self.acc = acc
        self.uid = struct.pack("<II", acc["id"], 0)
        self.srv.sessions[self.uid] = self
        self.srv.stamp_online(acc)
        w = Writer().u32(0).cstr(acc["user"]).u32(acc["id"]).u32(0)
        self.send(ptype, w.bytes())
        self.srv.push_presence(self.uid.hex())

    # --- type 0x7e: keepalive --------------------------------------------------
    def on_7e(self, r):
        self.send(0x7E)

    # --- post-login requests: the answer type is request | 0x80 ----------------
    # Empty lists for now; the client handlers are FUN_001e9dd8 / FUN_001ebbe0.
    def on_41(self, r):
        """Friends list (FUN_001e95d0, sent after login) -> 0xc1 (FUN_001e9dd8): u32 n,
        n * {8-byte id, char name[16], u32 flags, u16, u64, u16 len, data}. Flags
        (FUN_0019bc20): 1 online, 2 playing, 0x10 joinable, 0x200000 friend request
        received (Accept / Decline), 0x100000 request sent; 0x10000-0x80000 game
        invites."""
        me = self.uid.hex() if self.uid else ""
        rel = self.srv.friends_of(me)
        w = Writer().u32(len(rel))
        for other in rel:
            name = self.srv.user_name(other)
            w.raw(bytes.fromhex(other)).raw(name.encode("latin-1", "replace")[:15].ljust(16, bytes(1)))
            flags, title, gid = self.srv.invite_info(other, me)
            w.u32(self.srv.friend_flags(me, other) | flags).u16(title).raw(gid).u16(0)
        self.send(0xC1, w.bytes())
        log(f"FRIENDS of {self.user}: {rel}")

    def on_2f(self, r):  # -> 0xaf (FUN_001e9aa8): u32 count, 8-byte entries
        self.send(0xAF, Writer().u32(0).bytes())

    def on_12(self, r):  # -> 0x92 (callback 6bec): u32 count, entries
        self.send(0x92, Writer().u32(0).bytes())

    def on_0c(self, r):
        """Online counters ("Online: N  In Game: M"): u16 n; n * {u8 type, u8 sub,
        u32 title id (55576), u32 0} -> 0x8c (FUN_001eb4d0): same entries with the last
        u32 = value. Seen: type 1 sub 0 = users online, type 1 sub 1 = users in a match."""
        n = r.u16()
        users = [s for s in self.srv.sessions.values()]
        w = Writer().u16(n)
        for _ in range(n):
            typ, sub, title, _v = r.u8(), r.u8(), r.u32(), r.u32()
            if typ == 1 and sub == 0:
                val = len(users)
            elif typ == 1 and sub == 1:
                val = sum(1 for s in users if getattr(s, "state", 0) == 3)
            else:
                val = 0
            log(f"COUNTER type={typ} sub={sub} title={title} -> {val}")
            w.u8(typ).u8(sub).u32(title).u32(val)
        self.send(0x8C, w.bytes())

    def on_3c(self, r):  # -> 0xbc (FUN_001eeec8): u16 count, entries
        self.send(0xBC, Writer().u16(0).bytes())

    def on_50(self, r):
        """User records (FUN_001ee1d0). Request and answer 0xd0 share the layout:
        u32 n; n * {u32 kind, 8-byte user id, u32 nf; nf * {u16 a, u16 b, u64 value}}.
        A value of all ff = 'please send this field'; any other value is stored."""
        accs = self.srv.accounts
        out = Writer()
        n = r.u32()
        out.u32(n)
        changed = False
        for _ in range(n):
            kind, uid, nf = r.u32(), r.raw(8), r.u32()
            out.u32(kind).raw(uid).u32(nf)
            store = accs.records(uid, kind)
            for _ in range(nf):
                a, b, val = r.u16(), r.u16(), r.raw(8)
                key = f"{a}:{b}"
                if val != b"\xff" * 8:
                    store[key] = val.hex()
                    changed = True
                cur = bytes.fromhex(store.get(key, "00" * 8))
                if a == 0xFFFF and 1 <= kind <= 8 and key not in store:
                    cur = rec_encode(self.srv.rank(uid, kind), b)
                out.u16(a).u16(b).raw(cur)
            log(f"RECORDS kind={kind} user={uid.hex()} fields={nf}")
        if changed:
            accs.save()
        self.send(0xD0, out.bytes())

    def on_51(self, r):
        """Write user records (FUN_001edfa8), e.g. after a match: u16 n; n * {u16 op,
        [if op is 0x8001 or 0x8003: 8-byte user id, u32 kind, u32 0, u32 nf,
        nf * {u16 field, u16 type, u64 value}]}. op 0x8001 = set, 0x8003 = add.
        Reply 0xd1: u32 status (0 = ok)."""
        n = r.u16()
        self.srv.apply_record_ops(r, count=n)
        self.send(0xD1, Writer().u32(0).bytes())

    def on_52(self, r):
        """Leaderboard (FUN_001ede50 via FUN_001f7110): u32 table (= record kind),
        8-byte user id (non-zero: rows around that user), u32 start, u32 rows, u32 ncols,
        ncols * u16 column (= record field). Reply 0xd2 (FUN_001f68d0): u32 total,
        u32 n; n * {cstr name, 8-byte user id, ncols * {u16 type, u64 value}}."""
        table, uid, start, rows, ncols = r.u32(), r.raw(8), r.u32(), r.u32(), r.u32()
        cols = [r.u16() for _ in range(ncols)]
        ranking = self.srv.leaderboard(table, cols)
        if uid != bytes(8):
            pos = next((i for i, e in enumerate(ranking) if e["uid"] == uid), 0)
            start = max(0, pos - rows // 2)
        page = ranking[start:start + rows]
        log(f"LEADERBOARD table={table} cols={cols} start={start} rows={rows} "
            f"around={uid.hex()} -> {len(page)}/{len(ranking)}")
        w = Writer().u32(len(ranking)).u32(len(page))
        for e in page:
            w.cstr(e["name"][:15]).raw(e["uid"])
            for c in cols:
                typ, val = e["values"][c]
                w.u16(typ).raw(rec_encode(val, typ))
        self.send(0xD2, w.bytes())

    def on_0f(self, r):
        """2K Rating summary by id (FUN_001f0578, "Getting 2K Rating.") -> 0x8e
        (FUN_001eb7e0): u32 n; n * {8-byte id, u32 positive, u32 neutral, u32 negative,
        u8 badge level, u8 badge tier}. Shown as total (% positive+neutral) and as the
        badge icon (FUN_0019a570: table Icon_Bronze_lv1.. at tier * 3 + level)."""
        n = r.u32()
        ids = [r.raw(8) for _ in range(n)]
        w = Writer().u32(len(ids))
        for uid in ids:
            st = self.srv.feedback_stats(uid)
            w.raw(uid).u32(st["all"][0]).u32(st["all"][1]).u32(st["all"][2])
            w.u8(st["level"]).u8(st["tier"])
            log(f"2K RATING SUMMARY {uid.hex()}: {st['all']}")
        self.send(0x8E, w.bytes())

    def on_15(self, r):
        """Last online date (FUN_001f07a8, "Getting last online date."): u32 n,
        n * 8-byte id -> 0x95 (FUN_001eba70): u32 n; n * {8-byte id, date, u32 ?} (the page copies the first word after the id),
        date = u16 year, u8 day, u8 month (shown as month/day/year)."""
        n = r.u32()
        ids = [r.raw(8) for _ in range(n)]
        w = Writer().u32(len(ids))
        for uid in ids:
            w.raw(uid).raw(self.srv.last_online(uid)).u32(0)
        self.send(0x95, w.bytes())

    def on_1c(self, r):
        """2K Rating page (FUN_001f0648 from FUN_00157df0): 8-byte id, u32 max entries.
        -> 0x8f (FUN_001eb8b0): 4 * {u32 positive, u32 neutral, u32 negative}
        (all time, last week, last month, last 3 months), u8 badge level, u8 badge tier,
        u32 n, n * {wstr rater, date (u16 year, u8 day, u8 month), u8 rating,
        u8 comment, u8 level, u8 tier} = the latest ratings received."""
        uid, maxn = r.raw(8), r.u32()
        st = self.srv.feedback_stats(uid)
        w = Writer()
        for period in ("all", "week", "month", "quarter"):
            for v in st[period]:
                w.u32(v)
        w.u8(st["level"]).u8(st["tier"])
        fb = self.srv.accounts.data.get("_feedback", {}).get(uid.hex(), [])[:maxn or 15]
        w.u32(len(fb))
        for f in fb:
            rater = self.srv.feedback_stats(bytes.fromhex(f["from_uid"]))
            w.raw(f["from"][:15].encode("utf-16-le") + b"\0\0")
            w.raw(self.srv.pack_date(dt.date.fromisoformat(f["date"])))
            w.u8(f["rating"]).u8(f["comment"]).u8(rater["level"]).u8(rater["tier"])
        log(f"2K RATING {uid.hex()}: {st['all']}, {len(fb)} entries")
        self.send(0x8F, w.bytes())

    def on_4b(self, r):
        """File list (FUN_001efa78) -> 0xcb: u32 n; n * {cstr name, u32 size, 16-byte hash, u64}.
        For '=roster=' the client compares entry 0's hash with the hash of its own roster
        (FUN_001a72e8); equal = roster validated, otherwise it downloads 'size' bytes."""
        pattern = r.cstr()
        log(f"FILE LIST {pattern!r}")
        w = Writer()
        if pattern == "=roster=" or (len(pattern) == 1 and ord(pattern) < 0x20):
            # ''.. = league roster check (league id as the name): same answer, the
            # league plays with the roster the server validates
            h = self.srv.roster_hash()
            w.u32(1).cstr(pattern).u32(0).raw(h).raw(bytes(8))
        else:
            w.u32(0)
        self.send(0xCB, w.bytes())

    # --- matchmaking (client wrappers at 0x1f45e8..0x1f4f58) ----------------
    def on_30(self, r):
        """Create game (FUN_001ec8e8): u32 a, u32 b, u32 c, u32 n, u32 attr_len, attrs.
        -> 0xb0: u32 status, 8-byte game id (stored by the client at 0x9aa178)."""
        a, b, c, n, alen = r.u32(), r.u32(), r.u32(), r.u32(), r.u32()
        attrs = r.raw(alen)
        g = self.srv.create_game(self, {"a": a, "b": b, "c": c, "n": n}, attrs)
        log(f"GAME CREATE {g['id'].hex()} a={a} b={b} c={c} n={n} attrs={attrs.hex()}")
        self.send(0xB0, Writer().u32(0).raw(g["id"]).bytes())

    def on_33(self, r):
        """Search games (FUN_001ec9e0): u32 n_filters, u32 max_results, u32 n, u32 len,
        filter attrs. -> 0xb3: u32 status, u32 count | 0x80000000 (= last), count
        entries: 8-byte game id (the id the host got in 0xb0: the host only answers UDP
        pings carrying it, FUN_001f5c80), u32 host IPv4, 12 bytes 0, then the requested
        result values. Their size is computed on the client (FUN_001ecad8: 8 bytes per
        numeric value) and is NOT sent: quick match asks 4 numeric values (32 bytes);
        FUN_001a48f8 checks value 2 (skill, 1000 = any) and value 3 (100 = any). We send
        the last 4 numeric attributes of the host's game (..., 1000, 100)."""
        a, maxres, n, alen = r.u32(), r.u32(), r.u32(), r.u32()
        filt = r.raw(alen)
        if a == 1 and n == 1 and alen >= 16:
            # Join a friend's game (FUN_001a5098 -> FUN_0019d218): one filter, the game
            # id from the friend's presence. Values: 3 numbers + a 0xb0-byte blob (u16
            # length + data); FUN_0019d218 wants value 2 = version (0x320027, attr 3).
            gid = filt[8:16]
            g = self.srv.games.get(gid)
            w = Writer().u32(0).u32((1 if g else 0) | 0x80000000)
            if g:
                at = self.srv.game_attrs(g["attrs"])
                w.raw(self.srv.game_entry(g))
                for k in (1, 2, 3):
                    w.raw(at.get(k, bytes(8))[:8].ljust(8, bytes(1)))
                blob = at.get(6, b"")[:0xb0].ljust(0xb0, bytes(1))
                w.u16(0xb0).raw(blob).raw(bytes(2))
            log(f"GAME JOIN SEARCH {gid.hex()} -> {'found' if g else 'none'}")
            self.send(0xB3, w.bytes())
            return
        games = [g for g in self.srv.games.values() if g["host"] is not self][:maxres or 25]
        log(f"GAME SEARCH a={a} max={maxres} n={n} filter={filt.hex()} -> {len(games)} games")
        w = Writer().u32(0).u32(len(games) | 0x80000000)
        for g in games:
            w.raw(self.srv.game_entry(g))
            vals = self.srv.game_values(g["attrs"])[-4:]
            vals = [0] * (4 - len(vals)) + vals
            for v in vals:
                w.raw(struct.pack("<q", v))
        self.send(0xB3, w.bytes())

    def on_31(self, r):
        """Delete my game (FUN_001ecce0 via FUN_001f4aa8, e.g. quick match cancelled)."""
        gid = r.raw(8)
        g = self.srv.games.get(gid)
        if g and g["host"] is self:
            del self.srv.games[gid]
        log(f"GAME DELETE {gid.hex()} ({'removed' if g else 'unknown'})")

    def on_35(self, r):
        gid = r.raw(8)
        log(f"GAME 0x35 {gid.hex()}")

    def on_36(self, r):
        """Peer info of a user (FUN_001ece48, used by FUN_001a5548 "retrieving opponent
        info" and FUN_0016a378 on room join): 8-byte user id -> 0xb6 {u32 status,
        0x18 bytes: 8-byte user id, 4-byte IPv4 (network order), 12 bytes ?}.
        The client accepts the reply ONLY if its header seq equals the request seq
        (FUN_001f47a0). The P2P port is fixed in the client (0x5c6a)."""
        uid = r.raw(8)
        peer = self.srv.sessions.get(uid)
        log(f"PEER INFO {uid.hex()} -> {peer.peer[0] if peer else 'offline'}")
        if peer:
            ip = bytes(int(x) for x in peer.peer[0].split("."))
            self.send(0xB6, Writer().u32(0).raw(uid).raw(ip).raw(bytes(12)).bytes(), seq=self.cur_seq)
        else:
            self.send(0xB6, Writer().u32(1).raw(bytes(0x18)).bytes(), seq=self.cur_seq)

    def on_06(self, r):
        """Ping test with peers (FUN_001eeb30): u32 n, n * 8-byte user ids. For each peer
        the server answers 0x86 (FUN_001e9a68 -> FUN_001f5c08): 8-byte id, u32 result.
        result 0 = done without UDP pings; non-zero = the client sends 10 UDP pings
        to peer IP:0x5c6a (FUN_001f5a18) before going on."""
        n = r.u32()
        ids = [r.raw(8) for _ in range(n)]
        log(f"PING TEST with {[i.hex() for i in ids]}")
        # Answer "ping it" (non-zero): the client then sends UDP pings from its port
        # 23658 to the peer. Besides measuring latency this opens the port in NATs
        # (and in PCSX2 "Sockets" mode, which only binds a UDP port once the PS2 sends).
        for i in ids:
            self.send(0x86, Writer().raw(i).u32(1).bytes())

    def on_40(self, r):
        """Friend operation (FUN_001eaa30 / FUN_001ed5c0, flags 2): u32 op, 8-byte
        target id, rest. Ops: 0 send friend request, 1 decline, 2 accept, 7 cancel
        request / remove friend, 8 block, 9 request by name (UTF-16 name after a zero
        id), 5 presence (zero id), 3 / 4 / 6 game invites. Answer 0xc0 {u32 result,
        rest} to the callback of slot 0x2c (FUN_00158448: 0 = ok, else "Unable to add
        %s as a friend. %s")."""
        op, target = r.u32(), r.raw(8).hex()
        me = self.uid.hex() if self.uid else ""
        err = ""
        if op == 9:
            name = r.wstr() if len(r.rest()) >= 2 else ""
            acc = self.srv.accounts.get(name)
            target = struct.pack("<II", acc["id"], 0).hex() if acc else ""
            err = "" if acc else "User not found."
        log(f"FRIEND op {op} by {self.user} -> {self.srv.user_name(target) if target else '-'} ({target}) rest={r.rest().hex()}")
        if op in (0, 9) and not err:
            err = self.srv.friend_request(me, target)
        elif op == 2:
            self.srv.friend_set(me, target, "friend")
            self.srv.forward_op(target, 2, me)
        elif op in (1, 7):
            self.srv.friend_set(me, target, None)
            self.srv.forward_op(target, op, me)
        elif op == 8:
            self.srv.friend_set(me, target, "blocked")
            self.srv.forward_op(target, 8, me)
        elif op == 3:
            # Invite to my game (FUN_001ed8b0: the inviter has just created it, 0x30).
            g = next((g for g in self.srv.games.values() if g["host"] is self), None)
            if g and target:
                self.srv.invites[(me, target)] = g["id"]
                self.srv.push_friend(target, me)  # title + game id first
                self.srv.forward_op(target, 3, me)
            else:
                err = "No game to share."
            log(f"INVITE {self.user} -> {self.srv.user_name(target)}: game {g['id'].hex() if g else '-'}")
        elif op == 5:
            # Inviter withdraws the invite (FUN_001ed938; zero id = all of them).
            for k in [k for k in self.srv.invites if k[0] == me and target in (k[1], "00" * 8)]:
                del self.srv.invites[k]
                self.srv.forward_op(k[1], 5, me)
        elif op in (4, 6):
            # Invitee answers: 6 accept (FUN_001ed9b0, then joins the game found by
            # its id), 4 decline (FUN_001ed820). Tell the inviter 0x40000 / 0x80000.
            if op == 4:
                self.srv.invites.pop((target, me), None)
            self.srv.forward_op(target, op, me)
            log(f"INVITE from {self.srv.user_name(target)} {'accepted' if op == 6 else 'declined'} by {self.user}")
        w = Writer().u32(1 if err else 0)
        if err:
            w.wstr(err)
        self.send(0xC0, w.bytes(), seq=self.cur_seq)

    # --- lobbies / rooms ("Sale d'attesa") -----------------------------------
    def user_entry(self):
        """User record of 0xe3 / 0xeb event 0: 8-byte id, wstr name, u32, u32, u16 len, blob."""
        return (Writer().raw(self.uid or bytes(8)).wstr(self.user or "?").u32(0).u32(0)
                .u16(len(self.room_data)).raw(self.room_data).bytes())

    def on_64(self, r):
        """Room list (FUN_001efd58) -> 0xe4 (FUN_001eb148): u32 n; n * {u32 id, u32 group,
        u32 c, u32 flags, wstr name, wstr desc, u16 users, u16 capacity, u16 len, blob}.
        UI (FUN_0016ab20/0016adb8): rooms are grouped by `group`; users == capacity means
        "full"; flags & 8 = password protected; c unused by the UI."""
        arg = r.u32()
        rooms = list(self.srv.rooms.values())
        log(f"ROOM LIST arg={arg} -> {len(rooms)} rooms")
        w = Writer().u32(len(rooms))
        for rm in rooms:
            flags = 8 if rm.get("password") else 0
            w.u32(rm["id"]).u32(rm["group"]).u32(0).u32(flags)
            w.wstr(rm["name"]).wstr(rm["desc"]).u16(len(rm["members"])).u16(rm["max"])
            w.u16(len(rm["blob"])).raw(rm["blob"])
        self.send(0xE4, w.bytes())

    def on_60(self, r):
        """Join room (FUN_001f4548): u32 room id, wstr password, u16 len, my data (0x2c)
        -> 0xe0 {u8 0x60, u32 result}; the others get 0xeb event 0 (user joined)."""
        rid, pw = r.u32(), r.wstr()
        data = r.raw(r.u16())
        rm = self.srv.rooms.get(rid)
        log(f"ROOM JOIN {rid} pw={pw!r} ({'ok' if rm else 'unknown'}) data={data.hex()}")
        if not rm:
            self.send(0xE0, Writer().u8(0x60).u32(1).wstr("Room not found").bytes())
            return
        if rm.get("password") and pw != rm["password"]:
            self.send(0xE0, Writer().u8(0x60).u32(1).wstr("Password errata").bytes())
            return
        if len(rm["members"]) >= rm["max"]:
            self.send(0xE0, Writer().u8(0x60).u32(1).wstr("Room full").bytes())
            return
        self.srv.leave_room(self)
        self.room_data = data
        rm["members"].append(self)
        self.room = rm
        self.send(0xE0, Writer().u8(0x60).u32(0).bytes())
        self.srv.room_broadcast(rm, 0xEB, Writer().u32(0).raw(self.user_entry()).bytes(), skip=self)

    def on_63(self, r):
        """User list of a room (FUN_001efdf0): u32 room id -> 0xe3 (FUN_001eb070):
        u32 n; n * user entry."""
        rid = r.u32()
        rm = self.srv.rooms.get(rid)
        log(f"ROOM USERS {rid} ({'ok' if rm else 'unknown'})")
        if not rm:
            self.send(0xE0, Writer().u8(0x63).u32(1).wstr("Room not found").bytes())
            return
        w = Writer().u32(len(rm["members"]))
        for m in rm["members"]:
            w.raw(m.user_entry())
        self.send(0xE3, w.bytes())

    def on_61(self, r):
        """Leave room (FUN_001effd8) -> 0xe0 {u8 req type, u32 result}; others 0xeb event 1."""
        log("ROOM LEAVE")
        self.srv.leave_room(self)
        self.send(0xE0, Writer().u8(0x61).u32(0).bytes())

    def on_6b(self, r):
        """Update my data in the room (FUN_001f0068): u16 len, blob -> others 0xeb event 2."""
        self.room_data = r.raw(r.u16())
        log(f"ROOM DATA {self.room_data.hex()}")
        if self.room:
            body = Writer().u32(2).raw(self.uid).u16(len(self.room_data)).raw(self.room_data).bytes()
            self.srv.room_broadcast(self.room, 0xEB, body, skip=self)

    def on_65(self, r):
        """Room/private message (FUN_001f0108): u16 kind, u16, u32, [u32 room if kind 0],
        u32 n, n * 8-byte ids, u16 len, data. Relayed as 0xe5 (FUN_001eb268):
        u16, u32, 8-byte sender id, wstr sender name, u32, u16 len, data."""
        kind, x, y = r.u16(), r.u16(), r.u32()
        room = r.u32() if kind == 0 else None
        targets = [r.raw(8) for _ in range(r.u32())]
        data = r.raw(r.u16())
        log(f"ROOM MSG kind={kind} x={x} y=0x{y:x} room={room} to={[t.hex() for t in targets]} data={data.hex()}")
        body = (Writer().u16(kind).u32(y).raw(self.uid or bytes(8)).wstr(self.user or "?").u32(x)
                .u16(len(data)).raw(data).bytes())
        if targets:
            for t in targets:
                s2 = self.srv.sessions.get(t)
                if s2:
                    s2.send(0xE5, body)
        elif self.room:
            self.srv.room_broadcast(self.room, 0xE5, body, skip=self)

    def user_file(self, uid, name):
        """Per-user files uploaded with 0x4a (e.g. the VIP profile)."""
        safe = name.replace("\\", "_").replace("/", "_")
        return ROOT / "data" / "users" / uid.hex() / safe

    def on_4c(self, r):
        """File download (FUN_001efaf8): u32 kind, [u64 user id if kind==0x10000], cstr name.
        Answer 0xcc chunks (u32 offset, u32 len, data); len 0 ends it. Offset 0 + len 0
        means 'not found' (client sets error 0x23), so an empty file ends with offset 1.
        kind 0x10000 = a user's own file (VIP profile, MACROS), served from what that
        user uploaded with 0x4a."""
        kind = r.u32()
        uid = r.raw(8) if kind == 0x10000 else None
        name = r.cstr()
        log(f"DOWNLOAD kind=0x{kind:x} {uid.hex() if uid else ''} name={name!r}")
        path = self.user_file(uid, name) if uid else None
        if not (path and path.is_file()):
            path = ROOT / "data" / "files" / name.replace("\\", "/").lstrip("/")
        data = path.read_bytes() if path.is_file() else b""
        off = 0
        while off < len(data):
            chunk = data[off:off + 0x1000]
            self.send(0xCC, Writer().u32(off).u32(len(chunk)).raw(chunk).bytes())
            off += len(chunk)
        self.send(0xCC, Writer().u32(off or 1).u32(0).bytes())

    def on_4a(self, r):
        """File upload: u32 kind (0x10000 = own user file), cstr name, u32 len, data.
        Sent at the end of an online match with the 'VIP' profile (0x8078 bytes)."""
        kind, name = r.u32(), r.cstr()
        data = r.raw(r.u32())
        if not self.uid:
            return
        path = self.user_file(self.uid, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        log(f"UPLOAD kind=0x{kind:x} {name!r} {len(data)} bytes -> {path.relative_to(ROOT)}")

    # --- online match bookkeeping (no reply expected) ---------------------------
    def on_08(self, r):
        """User state: 1 = in lobby, 3 = playing."""
        self.state = r.u32()
        log(f"STATE {self.user} = {self.state}")
        self.srv.push_presence(self.uid.hex() if self.uid else "")

    def on_09(self, r):
        """Live score, ~every minute: u16 0x1c, u32 ?, cstr[4] home, cstr[4] away,
        u16 home pts, u16 away pts, cstr[8] clock, cstr[4] quarter. len 3 = finished."""
        d = r.rest()
        if len(d) >= 0x1c:
            home, away = d[6:10].split(b"\0")[0].decode(), d[10:14].split(b"\0")[0].decode()
            hp, ap = struct.unpack_from("<HH", d, 14)
            clock = d[18:26].split(b"\0")[0].decode()
            q = d[26:].split(b"\0")[0].decode()
            log(f"SCORE {self.user}: {home} {hp} - {ap} {away}  {q} {clock}")
            self.last_score = (hp, ap)  # own points first
        else:
            log(f"SCORE {self.user}: end {d.hex()}")

    def on_53(self, r):
        """Match registration: u32 1, 8-byte match id, u32 user id, u32, cstr name."""
        a, match = r.u32(), r.raw(8)
        log(f"MATCH REGISTER {a} match={match.hex()} rest={r.rest().hex()}")
        self.last_score = None
        self.srv.match_players.setdefault(match, []).append(self)

    def on_54(self, r):
        """End of match report: u32 ?, 8-byte match id, u32 len, then record operations
        for BOTH players, same entry layout as 0x51 without the count:
        {u16 op, 8-byte user id, u32 kind, u32 0, u32 nf, nf * {u16 field, u16 type, u64}}
        op 0x8003 adds (kind 1: field 1 games, 2 wins, 5 losses, 3 quits?, 6 streak...).
        A final op 0x8005 has another layout (floats, rating?) and is only logged.
        Every player sends the same report: apply it once per match id."""
        a, match, length = r.u32(), r.raw(8), r.u32()
        body = Reader(r.raw(length) if length <= len(r.rest()) else r.rest())
        if match in self.srv.reported:
            log(f"MATCH REPORT {match.hex()} from {self.user}: duplicate, ignored")
            return
        self.srv.reported.add(match)
        log(f"MATCH REPORT {match.hex()} from {self.user}: {length} bytes")
        self.srv.apply_record_ops(body)
        # league games are counted from 0x25 (on_25), not from friendly matches

    def on_24(self, r):
        """League match start (no reply case in FUN_001ebbe0), like 0x53: 8-byte match id,
        u32 ?, u32 user id, u32 0, cstr name[16]. Only logged."""
        log(f"LEAGUE MATCH START from {self.user}: {r.rest().hex()}")

    def on_25(self, r):
        """League match report (FUN_0018e1f8 -> FUN_001ef768/808/8b8): 8-byte match id
        (same as 0x24), u16 ranked (1 = counts for the league), then 0x20 bytes, the same
        from both players: u32 home team, u32 away team, u32 league id, u32 week (member
        state +0), u32 ?, u32 home score, u32 away score, u16, u16. A finished game adds
        ~2.5 KB more (box score?), saved to data/league_reports/ for later.
        A game that did not finish sends 0-0 (and 1, 1). The client waits on
        "Sending game report" until 0xa5 {u32} arrives (callback ignores it)."""
        match, ranked = r.raw(8), r.u16()
        home_team, away_team, lid, week, unk, hs, as_, f1, f2 = (
            r.u32(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32(), r.u32(), r.u16(), r.u16())
        extra = r.rest()
        log(f"LEAGUE REPORT from {self.user}: match {match.hex()} league {lid} ranked {ranked} "
            f"week {week}: team {home_team} {hs} - {as_} team {away_team} ({unk}, {f1}, {f2}) "
            f"+{len(extra)} bytes")
        self.send(0xa5, Writer().u32(1).bytes())
        if extra:
            d = ROOT / "data" / "league_reports"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{lid}_{week}_{match.hex()}_{self.user}.bin").write_bytes(extra)
        if hs or as_:
            if ranked:
                self.srv.league_report(lid, week, home_team, away_team, hs, as_)
            else:  # playoff game: week = series index, unk = game id (FUN_0018c218)
                self.srv.playoff_report(lid, week, unk, hs, as_)

    def on_55(self, r):
        """Match message (flags 2): u32 kind (2 = player joined, 3 = match closed),
        u32 1, 8-byte match id, ..."""
        log(f"MATCH EVENT kind={r.u32()} {r.u32()} match={r.raw(8).hex()} rest={r.rest().hex()}")

    def on_0e(self, r):
        """Rate the opponent after a match (FUN_001f06f8 from FUN_001912b0): 8-byte id
        of the rated user, u8 rating (0 positive, 1 neutral, 2 negative), u8 comment
        (0-3, text from FUN_001f3240)."""
        target, rating, comment = r.raw(8), r.u8(), r.u8()
        log(f"FEEDBACK from {self.user} to {target.hex()}: rating {rating} comment {comment}")
        if self.uid and rating <= 2:
            fb = self.srv.accounts.data.setdefault("_feedback", {}).setdefault(target.hex(), [])
            fb.insert(0, {"from": self.user, "from_uid": self.uid.hex(), "rating": rating,
                          "comment": comment, "date": dt.date.today().isoformat()})
            del fb[50:]
            self.srv.accounts.save()

    def on_1b(self, r):
        """Offensive-name check (FUN_001eea18): u16 n, n * cstr. Reply 0x9b: u32,
        0 = accepted (FUN_001eeae0); anything else = "offensive name"."""
        names = [r.cstr() for _ in range(r.u16())]
        log(f"NAME CHECK {names}")
        self.send(0x9B, Writer().u32(0).bytes())

    def on_21(self, r):
        """League/tournament RPC (FUN_001ef4f8, flags 4): u32 code + request struct.
        Reply 0xa1 with the request's seq (checked against DAT_009a67dd), payload
        u32 code + data, handed raw to the callback registered for the call.
        League entry (0x68 bytes, as in the lists and FUN_0019f668): cstr name[0x30],
        cstr owner[0x10], 8-byte owner id, +0x48.. settings, +0x50 u32 league id (sent
        back by codes 15/28), +0x60 low nibble = 1 league / other = tournament.
        code 10 (FUN_0019f950, "retrieving member list") and code 9 (FUN_0019ea70,
        join list): request 0x38 bytes {32 bytes filter, 8-byte user id, u32 mode}.
        Reply data: i32 n, n * entry.
        code 48 (FUN_0019f0d0, create): request = entry fields + u32, u32 len, blob
        (0x278 bytes). Reply data: i32 1 (ok), the new entry."""
        code = r.u32()
        data = r.rest()
        log(f"LEAGUE RPC code {code} data {data[:0x80].hex()}")
        leagues = self.srv.accounts.data.setdefault("_leagues", [])
        me = self.uid.hex() if self.uid else ""
        w = None
        if code in (9, 10):
            mine = code == 10
            sel = [lg for lg in leagues if (me in lg["members"]) == mine]
            w = Writer().u32(len(sel))
            for lg in sel:
                w.raw(self.srv.league_entry(lg))
            log(f"LEAGUE LIST code {code}: {[lg['name'] for lg in sel]}")
        elif code == 48:
            lid = max((lg["id"] for lg in leagues), default=0) + 1
            name = data[:0x30].split(b"\0")[0].decode("latin1")
            lg = {"id": lid, "name": name, "request": data.hex(), "owner": me, "members": [me],
                  "status": 0}
            leagues.append(lg)
            self.srv.accounts.save()
            log(f"LEAGUE CREATE {lid} {name!r} by {self.user}")
            w = Writer().u32(1).raw(self.srv.league_entry(lg))
        elif code == 3:
            # FUN_0018bbe8 "Joining League": 8-byte user id, u32 league id, u32 team.
            # Reply FUN_0018aa70: i32 status, 0 = joined.
            uid, lid, team = data[:8], *struct.unpack_from("<II", data, 8)
            lg = next((x for x in leagues if x["id"] == lid), None)
            req = bytes.fromhex(lg["request"]) if lg else b""
            full = lg and len(lg["members"]) >= (req[0x4c] if len(req) > 0x4c else 0)
            ok = lg is not None and not full and lg.get("status", 0) == 0
            if ok and uid.hex() not in lg["members"]:
                lg["members"].append(uid.hex())
                lg.setdefault("teams", {})[uid.hex()] = team
                self.srv.accounts.save()
            log(f"LEAGUE JOIN {lid} by {self.user} team {team}: {'ok' if ok else 'refused'}")
            w = Writer().u32(0 if ok else 1)
        elif code == 4:
            # leave (FUN_0019d950 with code 4, generic callback FUN_0019d8a8:
            # i32 1 = ok): 8-byte user id, u32 league id, u32 0.
            uid, lid = data[:8], struct.unpack_from("<I", data, 8)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            ok = lg is not None and uid.hex() in lg["members"]
            if ok:
                lg["members"].remove(uid.hex())
                lg.get("teams", {}).pop(uid.hex(), None)
                if not lg["members"]:
                    leagues.remove(lg)
                self.srv.accounts.save()
            log(f"LEAGUE LEAVE {lid} by {self.user}: {'ok' if ok else 'not a member'}")
            w = Writer().u32(1 if ok else 0)
        elif code in (19, 24):
            # Playoff bracket, u32 league id. 19 (FUN_0018be48 -> FUN_0018ab18): i32 n,
            # n * 0x28 series {8-byte id A, 8-byte id B, u32 next game id, u16 team A,
            # u16 team B, u8 series index (FUN_0018b8e0: final 63, semis 61-62, ...),
            # u8, u8 wins A, u8 wins B, u8, u8 series over, u16 year/month/day, 4 pad}.
            # 24 (FUN_0018adc8 -> FUN_0018ac98), same order: i32 n, n * {u32 series
            # index, u32 wins A, u32 wins B}. The Programma shows the last round that
            # has a series (FUN_0016eff0); A is at home when wins A + wins B is even
            # (FUN_0018c218).
            lid = struct.unpack_from("<I", data)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            series = (lg or {}).get("playoffs", {}).get("series", [])
            w = Writer().u32(len(series))
            today = dt.date.today()
            for sr in series:
                if code == 19:
                    teams = lg.get("teams", {})
                    uid = lambda u: bytes.fromhex(u) if u else bytes(8)
                    team = lambda u: teams.get(u, 0) if u else 0xFFFF  # bye: "[Empty]"
                    w.raw(uid(sr["a"])).raw(uid(sr["b"]))
                    w.u32(self.srv.playoff_game_id(sr))
                    w.u16(team(sr["a"])).u16(team(sr["b"]))
                    w.u8(sr["idx"]).u8(0).u8(sr["wa"]).u8(sr["wb"]).u8(0).u8(1 if sr["done"] else 0)
                    due = self.srv.week_deadline(lg, f"po{sr['round']}")
                    w.u16(due.year).u16(due.month).u16(due.day).u32(0)
                else:
                    w.u32(sr["idx"]).u32(sr["wa"]).u32(sr["wb"])
            log(f"LEAGUE {lid} playoffs (code {code}): {[(x['idx'], x['wa'], x['wb']) for x in series]}")
        elif code == 13:
            # standings (FUN_001a2bb0 -> FUN_001a2a70), u32 league id: i32 n,
            # n * 0x20 {cstr name[0x10]?, u32 team (FUN_001a2d18, matched with the
            # member's team), u32 wins (FUN_001a2ce8), u32 losses (FUN_001a2d00), u32}
            lid = struct.unpack_from("<I", data)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            rows = lg["members"] if lg else []
            w = Writer().u32(len(rows))
            for uid_hex in rows:
                acc = self.srv.account_by_uid(bytes.fromhex(uid_hex))
                nm = (acc["user"] if acc else "?").encode("latin1")[:15]
                rec = lg.get("record", {}).get(uid_hex, [0, 0])
                w.raw(nm.ljust(0x10, bytes(1))).u32(lg.get("teams", {}).get(uid_hex, 0))
                w.u32(rec[0]).u32(rec[1]).u32(0)
            log(f"LEAGUE {lid} standings: {len(rows)} rows")
        elif code == 12:
            # "Getting League Settings." (FUN_0018c360 -> FUN_0018af28): u32 league id.
            # Reply: i32 ok, 0x200 bytes (kept at 0x980150). Only on success does the
            # settings page (FUN_00160540 / FUN_0017e3c8) read difficulty (entry
            # +0x55), quarter length (+0x56) and trades / injuries (+0x57 bits 0 / 1).
            lid = struct.unpack_from("<I", data)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            blob = bytes.fromhex((lg or {}).get("game_settings", "")).ljust(0x200, bytes(1))[:0x200]
            w = Writer().u32(1 if lg else 0).raw(blob)
            log(f"LEAGUE {lid} game settings: {'sent' if lg else 'unknown id'}")
        elif code == 1:
            # Save league settings (FUN_0019da00, admin page, FUN_001605c0): 0x20c
            # bytes {u32 league id, u32 flags = entry +0x54 (+5 difficulty, +6 quarter
            # minutes, +7 bit 0 trades, bit 1 injuries), u32, 0x200 bytes}. Generic
            # callback FUN_0019d8a8: i32 1 = ok; the client then posts a news item and
            # reloads the entry with code 11.
            lid = struct.unpack_from("<I", data)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            ok = bool(lg) and me == lg.get("owner") and len(data) >= 12
            if ok:
                req = bytearray(bytes.fromhex(lg["request"]).ljust(0x278, bytes(1)))
                req[0x6c:0x70] = data[4:8]
                lg["request"] = bytes(req).hex()
                lg["game_settings"] = data[12:12 + 0x200].hex()
                self.srv.accounts.save()
            w = Writer().u32(1 if ok else 0)
            log(f"LEAGUE {lid} settings saved: {data[4:8].hex() if ok else 'refused'}")
        elif code == 58:
            # "Getting Schedule Status." (FUN_0014e2c8 -> FUN_001a2748 -> FUN_001a15a0):
            # u32 member state +0. Reply: u32 games played in the league. With fixed
            # opponents (entry bits 32-35 = 1) the admin gets "Advance Schedule" when it
            # equals games * max members / 2 (FUN_0014f4f8).
            lg = next((x for x in leagues if x.get("status") in (1, 2) and me in x["members"]), None)
            n = sum(g["played"] for g in self.srv.league_games(lg)) if lg else 0
            w = Writer().u32(n)
            log(f"LEAGUE {lg['id'] if lg else '?'} schedule status: {n} games played")
        elif code == 57:
            # "Getting Standings." (FUN_0017dbe8 -> FUN_001a2678 -> FUN_001a14e0): u32
            # member state +0. Reply: u32 n, n * 8 {u32 bits: 0-9 home points,
            # 10-19 away points, 20-25 home outcome, 26-31 away outcome (2 = win), u16
            # home team, u16 away team}; FUN_0017da80 adds each side to the team stats.
            # n = 0 -> "There are no standings to display at this time."
            lg = next((x for x in leagues if x.get("status") in (1, 2) and me in x["members"]), None)
            played = [g for g in self.srv.league_games(lg) if g["played"]] if lg else []
            w = Writer().u32(len(played))
            for g in played:
                bits = ((g["hs"] & 0x3FF) | (g["as"] & 0x3FF) << 10
                        | (g["ho"] & 0x3F) << 20 | (g["ao"] & 0x3F) << 26)
                w.u32(bits).u16(g["home"]).u16(g["away"])
            log(f"LEAGUE {lg['id'] if lg else '?'} standings (code 57): {len(played)} games")
        elif code == 56:
            # "Getting Scores." (FUN_001a1680 -> FUN_001a07e0): u32 league id, u32 league
            # type, u32 max games. Reply: i32 n, n * {u32 game, u32, u32 home score,
            # u32 away score, u16 home team, u16 away team, u8 played, u8}; the league
            # page (FUN_00163038 / FUN_001636d0) shows them as "user (team)" + scores.
            # We send the last played game and the next unplayed ones of the schedule.
            lid, _kind, maxn = struct.unpack_from("<III", data)
            lg = next((x for x in leagues if x["id"] == lid), None)
            games = self.srv.league_games(lg) if lg else []
            done = [g for g in games if g["played"]]
            todo = [g for g in games if not g["played"]]
            pick = (done[-1:] + todo)[:maxn or 4]
            w = Writer().u32(len(pick))
            for g in pick:
                w.u32(g["no"]).u32(0).u32(g["hs"]).u32(g["as"])
                w.u16(g["home"]).u16(g["away"]).u8(1 if g["played"] else 0).u8(0)
            log(f"LEAGUE {lid} scores: {len(done)} played, sent {[g['no'] for g in pick]}")
        elif code in (30, 31):
            # A member's schedule (FUN_001a2338 / FUN_001a2260 -> FUN_001a11b0,
            # "Getting League Info."): 31 = 8-byte user id, u32, u32; 30 = u32, u32
            # (league lobby, our own games). Reply: i32 n, n * 0x28 {8-byte id A,
            # 8-byte id B, u32 result (0 not played, 1 A won, 2 B won), u32 game id,
            # u32, u32 score A, u32 score B, u16 team A, u16 team B}. The first unplayed
            # game is the next opponent (FUN_0018bd48), A plays at home (FUN_0017a6b0),
            # played games count as "%d of %d Games Played" (FUN_001a2428).
            # 30 (Programma, FUN_0016f0e0) = u32 state +0, u32 shown week (starts at
            # state +10): only that week's games. 31 (league page, FUN_00163348) =
            # 8-byte user id, u32 state +0, u32 0: the played games (counted for
            # "%d of %d Games Played") plus the current week's. Never all 82 at once
            # (3288 bytes hang the league menu).
            uid_hex = data[:8].hex() if code == 31 else me
            if code == 30:
                week = struct.unpack_from("<I", data, 4 if len(data) >= 8 else 0)[0]
            else:
                week = struct.unpack_from("<I", data, 8)[0] if len(data) >= 12 else 0
            lg = next((x for x in leagues if x.get("status") == 1 and uid_hex in x["members"]), None)
            games = [g for g in self.srv.league_games(lg) if uid_hex in (g["home_uid"], g["away_uid"])] if lg else []
            if code == 30:
                games = [g for g in games if g["no"] == week]
            else:
                cur = next((g["no"] for g in games if not g["played"]), None)
                games = [g for g in games if g["played"] or g["no"] == (week or cur)][-60:]
            w = Writer().u32(len(games))
            for g in games:
                res = 0 if not g["played"] else (1 if g["ho"] == 2 else 2)
                w.raw(bytes.fromhex(g["home_uid"])).raw(bytes.fromhex(g["away_uid"]))
                w.u32(res).u32(g["idx"] + 1).u32(0).u32(g["hs"]).u32(g["as"])
                w.u16(g["home"]).u16(g["away"])
            log(f"LEAGUE schedule of {uid_hex}: {len(games)} games, {sum(g['played'] for g in games)} played")
        elif code == 29:
            # Result of a league game (FUN_0019e4a0, 0x20 bytes: i32 team A, i32 team B,
            # ...); generic callback FUN_0019d8a8 (i32 1 = ok). Fields still to map.
            # Admin manual result ("Win awarded to {0}"), 0x20 bytes: u32 home
            # team, u32 away team, u32 league id, u32 game index, u32 game id (code 30
            # +0x14 = index + 1), u32 home points, u32 away points, u16 home outcome,
            # u16 away outcome (2 = win, 3 = forfeit loss, as in code 57).
            log(f"LEAGUE RESULT REPORT {data.hex()}")
            ht, at, lid, gidx, gid, hs, as_, ho, ao = struct.unpack_from("<IIIIIIIHH", data)
            ok = self.srv.league_manual_result(lid, gid - 1 if gid else gidx, ht, at, hs, as_, ho, ao, me)
            w = Writer().u32(1 if ok else 0)
        elif code == 51:
            # "Getting list of opponents." (FUN_001a2548, leagues with fixed opponents,
            # entry +0x60 bits 32-35 = 1): u32 week (member state +0, code 28), u32 my
            # team. Reply FUN_001a1418: i32 n, n * {u32 game id, u32 bits: 0-15 opponent
            # team, 16-30 value (FUN_001a2490), 31 flag (FUN_001a2510)}. We send the
            # next unplayed game against each other member.
            _week, myteam = struct.unpack_from("<Ii", data)
            lg = next((x for x in leagues if x.get("status") == 1 and me in x["members"]), None)
            w2, sent, left = Writer(), [], {}
            todo = [g for g in (self.srv.league_games(lg) if lg else [])
                    if not g["played"] and me in (g["home_uid"], g["away_uid"])]
            for g in todo:
                opp = g["away"] if g["home_uid"] == me else g["home"]
                left[opp] = left.get(opp, 0) + 1
            for g in todo:
                opp = g["away"] if g["home_uid"] == me else g["home"]
                if opp in [x[1] for x in sent]:
                    continue
                home = g["home_uid"] == me
                sent.append((g["no"], opp, left[opp], "home" if home else "away"))
                # bits 16-30 = games left against this opponent ("N games left"),
                # bit 31 = I play at home (FUN_0018b958 picks home/away teams with it:
                # both sides must agree, otherwise the P2P game never syncs)
                w2.u32(g["no"]).u32((opp & 0xFFFF) | (min(left[opp], 0x7FFF) << 16)
                                    | (0x80000000 if home else 0))
            w = Writer().u32(len(sent)).raw(w2.bytes())
            log(f"LEAGUE opponents of {self.user} (team {myteam}): {sent}")
        elif code == 35:
            # Trade proposal (FUN_001a3258, 0x48 bytes): 8-byte my id, 8-byte other id,
            # u32 league id, u32 my team, u32, 5 * u32 my players, 5 * u32 theirs
            # (-1 = empty). Reply (FUN_001a2d30): i32 0 = proposed.
            frm, to = data[:8].hex(), data[8:16].hex()
            lid, team = struct.unpack_from("<II", data, 0x10)
            give = [v & 0xFFFF for v in struct.unpack_from("<5i", data, 0x1c)]
            get = [v & 0xFFFF for v in struct.unpack_from("<5i", data, 0x30)]
            lg = next((x for x in leagues if x["id"] == lid), None)
            if lg and to in lg["members"]:
                t = self.srv.new_trade(lg, frm, to, give, get)
                log(f"LEAGUE {lid} trade {t['id']} proposed by {self.user}: {give} for {get}")
                w = Writer().u32(0)
            else:
                log(f"LEAGUE {lid} trade proposal refused: {data.hex()}")
                w = Writer().u32(1)
        elif code == 36:
            # Trade action (FUN_001a2e90, 0x60 bytes): u32 trade id, u32 action
            # (1 accept, 2 revoke / decline, 4 admin approves, 5 admin refuses); approve
            # also carries 2 teams + 10 player ids + 10 u32 the client worked out.
            # Reply (FUN_001a2de8): i32 != 0 = done.
            tid, action = struct.unpack_from("<II", data)
            ok = self.srv.trade_action(tid, action, me)
            log(f"TRADE {tid} action {action} by {self.user}: {'ok' if ok else 'refused'} "
                f"{data[8:0x60].hex() if action == 4 else ''}")
            w = Writer().u32(1 if ok else 0)
        elif code in (37, 38):
            # Trade lists, i32 n, n * 0x30 {8-byte proposer, 8-byte other, u32 trade id,
            # 5 * u16 proposer's players, 5 * u16 other's, 8 bytes}. 37 (FUN_001a3568
            # -> FUN_001a2f58, request 8-byte user id, u32 league id, u32): the trades
            # waiting for me or the other team; picking one = accept / decline / revoke.
            # 38 (FUN_001a36d0 -> FUN_001a30d8, u32 league id): trades both teams
            # accepted, waiting for an admin; their count is "Pending Trade Requests".
            if code == 37:
                uid, lid = data[:8].hex(), struct.unpack_from("<I", data, 8)[0]
            else:
                uid, lid = None, struct.unpack_from("<I", data)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            want = "pending" if code == 37 else "accepted"
            todo = [t for t in (lg or {}).get("trades", []) if t["status"] == want
                    and (uid is None or uid in (t["from"], t["to"]))]
            w = Writer().u32(len(todo))
            for t in todo:
                w.raw(bytes.fromhex(t["from"])).raw(bytes.fromhex(t["to"])).u32(t["id"])
                for v in t["give"] + t["get"]:
                    w.u16(v)
                w.raw(bytes(8))
            log(f"LEAGUE {lid} trades (code {code}): {[t['id'] for t in todo]}")
        elif code == 34:
            # League roster of a team (FUN_001a03b0 / FUN_001a0148 -> FUN_0019fdf8):
            # u32 league id, u32 team. Reply: i32 n, n * 8 {u24 contract (player
            # +0x32), u8 (player +0x34), u16 player id, u16 (player +0x2e)}. Before a
            # league game FUN_00167190 EMPTIES both teams and refills them from these
            # lists: an empty reply = no players on the court.
            lid, team = struct.unpack_from("<II", data)
            lg = next((x for x in leagues if x["id"] == lid), None)
            roster = self.srv.league_roster(lg, team) if lg else []
            w = Writer().u32(len(roster))
            for e in roster:
                w.raw(e)
            log(f"LEAGUE {lid} roster team {team}: {len(roster)} players")
        elif code == 42:
            # Roster upload (FUN_001a01c0, after a league game, FUN_001928a8): u32 league
            # id, then the roster; layout not verified yet, so only logged.
            log(f"LEAGUE ROSTER UPLOAD {data.hex()}")
            w = Writer().u32(1)
        elif code in (40, 41):
            # lineups / substitutions per team. 40 (FUN_0018ba30 -> FUN_0018a9c0):
            # u32 league id, u32 team -> i32 len (< 0x800), blob. 41 (FUN_0018baf0 ->
            # FUN_0018aa40): u32 league id, u32 team, u32 len, blob -> i32 != 0 = ok.
            lid, team = struct.unpack_from("<II", data)
            lg = next((x for x in leagues if x["id"] == lid), None)
            store = lg.setdefault("lineups", {}) if lg else {}
            if code == 41 and lg:
                ln = struct.unpack_from("<I", data, 8)[0]
                store[str(team)] = self.srv.fix_lineup(data[12:12 + ln]).hex()
                self.srv.accounts.save()
                w = Writer().u32(1)
            elif code == 41:
                w = Writer().u32(0)
            else:
                blob = bytes.fromhex(store.get(str(team), ""))
                w = Writer().u32(len(blob)).raw(blob)
            log(f"LEAGUE {lid} lineup team {team}: {'saved' if code == 41 else 'sent'}")
        elif code == 11:
            # "Getting League Settings" (FUN_0018b150 -> FUN_0018a818): u32 league id.
            # Reply: i32 != 0, entry (0x68 bytes; the client keeps its own +0x40).
            lid = struct.unpack_from("<I", data)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            w = Writer().u32(1).raw(self.srv.league_entry(lg)) if lg else Writer().u32(0)
            log(f"LEAGUE {lid} settings: {'sent' if lg else 'unknown id'}")
        elif code == 43:
            # generate schedule (FUN_001a1f70 from FUN_0014e510, admin only): the CLIENT
            # builds the whole schedule (FUN_001a1ce0/FUN_001a1e20) and uploads 0x3168
            # bytes: u64 header {u32 league id, members/settings bit fields} + games.
            # Reply FUN_001a1018: i32 != 0 = ok; the client then marks the league as
            # running (status 1 in bits 8-11 of entry +0x60).
            lid = struct.unpack_from("<I", data)[0]
            lg = next((x for x in leagues if x["id"] == lid), None)
            ok = lg is not None and lg.get("status", 0) == 0
            if ok:
                lg["schedule"] = data.hex()
                lg["status"] = 1
                self.srv.accounts.save()
            log(f"LEAGUE SCHEDULE {lid} by {self.user}: {len(data)} bytes, {'ok' if ok else 'refused'}")
            w = Writer().u32(1 if ok else 0)
        elif code in (15, 28):
            lid = struct.unpack_from("<I", data)[0] if len(data) >= 4 else 0
            lg = next((x for x in leagues if x["id"] == lid), None)
            if code == 15:
                # FUN_001a3b40 "Getting User Information." -> FUN_001a37d8:
                # i32 n, n * {cstr name[0x10], 8-byte user id, u16 team, u16 admin,
                # 4 bytes pad}. Admin != 0 (member record +0x2a, FUN_0019db50) shows the
                # admin choices, e.g. Approve / Reject Trade.
                members = lg["members"] if lg else []
                admins = {lg.get("owner")} | set(lg.get("admins", [])) if lg else set()
                w = Writer().u32(len(members))
                for uid_hex in members:
                    acc = self.srv.account_by_uid(bytes.fromhex(uid_hex))
                    nm = (acc["user"] if acc else "?").encode("latin1")[:15]
                    team = lg.get("teams", {}).get(uid_hex, 0)
                    w.raw(nm.ljust(0x10, bytes(1))).raw(bytes.fromhex(uid_hex)).u16(team)
                    w.u16(1 if uid_hex in admins else 0).u32(0)
                log(f"LEAGUE {lid} members: {len(members)}")
            else:
                # FUN_001a2150 "Getting League Info." -> FUN_001a10c0: i32 ok (!= 0),
                # 12 bytes copied to the member state DAT_0097f790: +0 u32 (sent back
                # with codes 30/31), +4 6 bytes (date?), +10 u8, +11 u8. +10 must be
                # != 0 for a lobby challenge to start as a LEAGUE game (FUN_0018e1f8,
                # otherwise "unranked"); notification type 1 steps it up to +11
                # (FUN_0018b400). We send the current week, today, current week, weeks.
                # +10 = current week (the Programma opens on it, FUN_0016f0a0), +11 =
                # number of weeks (FUN_0016e098, the week selector wraps there).
                # In the playoffs (and after the final) +10 = 0: the Programma then
                # shows the bracket from code 19 (FUN_0016f338 -> FUN_0016eff0) and
                # lobby challenges start the next playoff game (FUN_0018c218).
                games = self.srv.league_games(lg) if lg and lg.get("status") in (1, 2) else []
                weeks = max((g["no"] for g in games), default=1)
                cur = next((g["no"] for g in games if not g["played"]), weeks)
                w = Writer().u32(1 if lg else 0)
                today = dt.date.today()  # shown in the schedule as u16 year, month, day
                # The date is the "Week %d - Play By %s" deadline of the Programma
                # (FUN_0016f0e0 copies it from the member state, FUN_0016e238).
                if lg and lg.get("playoffs"):
                    rnd = max(x["round"] for x in lg["playoffs"]["series"])
                    due = self.srv.week_deadline(lg, f"po{rnd}") if lg.get("status") == 1 else today
                    w.u32(weeks + 1).u16(due.year).u16(due.month).u16(due.day).u8(0).u8(0)
                else:
                    due = self.srv.week_deadline(lg, str(cur)) if lg and lg.get("status") == 1 else today
                    w.u32(cur).u16(due.year).u16(due.month).u16(due.day)
                    w.u8(min(cur, 255)).u8(min(weeks, 255))
                if lg:
                    self.srv.accounts.save()
                log(f"LEAGUE {lid} info: {'found' if lg else 'unknown id'}")
        if w is not None:
            self.send(0xA1, Writer().u32(code).raw(w.bytes()).bytes(), seq=self.cur_seq)
        else:
            log(f"LEAGUE RPC code {code}: no answer implemented")

    def on_26(self, r):
        """League stats download, part 1 (FUN_00431c48 -> FUN_001ef9c0): u32 league id,
        u32 member state +0. Answer 0xa6 (FUN_001ebbe0): u16 n (bit 15 = last packet),
        n * {u32 team, u8 count, count * u32 team stats} -> FUN_001926f8; the last
        packet ends with callback(0, 0) = done. Then the client asks 0x27."""
        lid, week = r.u32(), r.u32()
        log(f"LEAGUE {lid} team stats download (week {week}): none kept yet")
        self.send(0xA6, Writer().u16(0x8000).bytes(), seq=self.cur_seq)

    def on_27(self, r):
        """League stats download, part 2 (FUN_001ef908): u32 league id, u32 member
        state +0. Answer 0xa7 like 0xa6: n * {u32 player, u8 count, count * {u8 stat
        (< 0x11, table 0x528460), u32 value}} -> FUN_001927a0."""
        lid, week = r.u32(), r.u32()
        log(f"LEAGUE {lid} player stats download (week {week}): none kept yet")
        self.send(0xA7, Writer().u16(0x8000).bytes(), seq=self.cur_seq)

    def on_22(self, r):
        """League mail and news RPC: u32 code + data. Answer 0xa2: u32 code + data,
        parsed by the table at 0x9aa050. Strings are UTF-16 with a 00 00 end, dates
        4 bytes {u16 year, u8 month, u8 day}, times 4 bytes {u8 h, u8 m, u8 s, u8}.
        0 (FUN_001f3f00, u32 league id): my messages, u32 n, n * {8-byte sender,
          8-byte recipient, u32 id, u16 kind, u16 read, date, time, subject, body}.
        1 (FUN_001f3f48, u32 id): u32 id, body.  2 (FUN_001f3f90): send, u32 league
          id, u16 kind, 8-byte sender, subject, body, u32 n, n * 8-byte recipients.
        3 (FUN_001f40b0, u32 id): delete.  4 (FUN_001f41c0, league, page, 0x11):
          transaction log, u32 n, n * {u32, date, time, u32, u32, u32} (not kept).
        5 (FUN_001f4258, league, first, 16): admin log, u32 n, n * {8-byte user,
          subject, text, date, time}.  6 (FUN_001f42f0): league id, text = news.
        7 (FUN_001f40e8): unread mail, u32 n, n * {u32 league id, u32 count}: the
          league menu shows it as the news counter (FUN_001f4150).
        11 (FUN_001f4400): u32 league id, u32 type, u32 len, data, u32 n, n * 8-byte
          users: an event the server hands on (0xa2 code 11 {league, type, data},
          FUN_001f3e38 -> FUN_0018b400).  Server pushes: code 8 {u32 league id} =
          one more unread message (FUN_001f3ce8), code 11 as above."""
        code = r.u32()
        data = r.rest()
        log(f"MAIL RPC code {code} data {data[:0x80].hex()}")
        acc = self.srv.accounts.data
        me = self.uid.hex() if self.uid else ""
        mail = acc.setdefault("_mail", [])
        w = None
        if code == 0:
            lid = struct.unpack_from("<I", data)[0]
            mine = [m for m in mail if m["to"] == me and m["lid"] == lid][-0x40:]
            w = Writer().u32(len(mine))
            for m in reversed(mine):
                w.raw(bytes.fromhex(m["from"])).raw(bytes.fromhex(m["to"])).u32(m["id"])
                w.u16(m["kind"]).u16(1 if m["read"] else 0)
                w.raw(self.srv.pack_when(m["when"]))
                w.wstr(m["subject"][:15]).wstr(m["body"][:127])
            log(f"MAIL {self.user} league {lid}: {len(mine)} messages")
        elif code == 1:
            mid = struct.unpack_from("<I", data)[0]
            m = next((x for x in mail if x["id"] == mid and x["to"] == me), None)
            if m:
                m["read"] = True
                self.srv.accounts.save()
            w = Writer().u32(mid).wstr(m["body"] if m else "")
        elif code == 2:
            rr = Reader(data)
            lid, kind, frm = rr.u32(), rr.u16(), rr.raw(8)
            subject, body = rr.wstr(), rr.wstr()
            to = [rr.raw(8) for _ in range(rr.u32())]
            for uid in to:
                self.srv.post_mail(lid, kind, frm.hex(), uid.hex(), subject, body)
            log(f"MAIL from {self.user} kind {kind} to {[x.hex() for x in to]}: {subject!r} {body!r}")
        elif code == 3:
            mid = struct.unpack_from("<I", data)[0]
            acc["_mail"] = [m for m in mail if not (m["id"] == mid and m["to"] == me)]
            self.srv.accounts.save()
        elif code == 4:
            # Page of the transaction log (FUN_001829d8 -> FUN_001828d8): u32 league
            # id, u32 page, u32 rows wanted (0x11: 16 shown + 1 to know there is a next
            # page). Row 0x18: u32 id, u16 year, u8 month, u8 day, u8 h, u8 m, u8 s, u8,
            # u32 type (ADD / DROP / TRADE, table 0x978da0), u32 team, u32 player slot
            # in that team (FUN_00182e00: team struct +slot*4, FUN_00182e80 shows the
            # team's user and name).
            lid, page, count = struct.unpack_from("<III", data)
            lg = next((x for x in acc.get("_leagues", []) if x["id"] == lid), None)
            rows = list(reversed((lg or {}).get("transactions", [])))[page * 16:page * 16 + count]
            w = Writer().u32(len(rows))
            for t in rows:
                w.u32(t["id"]).raw(self.srv.pack_when(t["when"]))
                w.u32(t["type"]).u32(t["team"]).u32(t["slot"])
            log(f"LEAGUE {lid} transactions page {page}: {len(rows)} rows")
        elif code == 5:
            lid, first, count = struct.unpack_from("<III", data)
            lg = next((x for x in acc.get("_leagues", []) if x["id"] == lid), None)
            news = list(reversed((lg or {}).get("news", [])))[first:first + count]
            w = Writer().u32(len(news))
            for n in news:
                w.raw(bytes.fromhex(n["uid"])).wstr(n["subject"][:15]).wstr(n["text"][:255])
                w.raw(self.srv.pack_when(n["when"]))
        elif code == 6:
            rr = Reader(data)
            lid, text = rr.u32(), rr.wstr()
            self.srv.post_news(lid, me, self.user or "", text)
        elif code == 7:
            counts = {}
            for m in mail:
                if m["to"] == me and not m["read"]:
                    counts[m["lid"]] = counts.get(m["lid"], 0) + 1
            w = Writer().u32(len(counts))
            for lid, n in counts.items():
                w.u32(lid).u32(min(n, 0x40))
        elif code == 11:
            rr = Reader(data)
            lid, typ = rr.u32(), rr.u32()
            blob = rr.raw(rr.u32())
            to = [rr.raw(8) for _ in range(rr.u32())]
            for uid in to:
                s2 = self.srv.sessions.get(uid)
                if s2 and s2 is not self:
                    s2.send(0xA2, Writer().u32(11).u32(lid).u32(typ).raw(blob).bytes())
            log(f"LEAGUE {lid} event {typ} {blob.hex()} to {[x.hex() for x in to]}")
        else:
            log(f"MAIL RPC code {code}: no answer implemented")
        if w is not None:
            self.send(0xA2, Writer().u32(code).raw(w.bytes()).bytes())


class Server:
    def __init__(self, accept_any):
        self.accounts = Accounts(ACCOUNTS)
        self.accept_any = accept_any
        self.sessions = {}
        self.games = {}
        self.next_game = 0
        self.invites = {}  # (inviter uid hex, invitee uid hex) -> game id
        self.match_players = {}  # match id -> sessions (0x53)
        self.reported = set()  # match ids whose end report was applied
        self.rooms = {}
        for name, desc in (("Italy", "Friendly games"), ("Europe", "All levels")):
            self.create_room(name, desc)

    # Address of the local roster hash (16 bytes) in each language ELF; the roster
    # name "=roster=" (UTF-16) sits 0x28 bytes before it. Found with FUN_001a7170.
    ROSTER_HASH_ADDR = {"ENGLISH": 0x98EEF8, "ITALIAN": 0x9927F8, "FRENCH": 0x9942F8,
                        "GERMAN": 0x9950F8, "SPANISH": 0x993378}
    ROSTER_FILE = ROOT / "data" / "roster_hash.txt"

    def drop_session(self, sess):
        self.leave_room(sess)
        if sess.uid and self.sessions.get(sess.uid) is sess:
            del self.sessions[sess.uid]
        if sess.acc:
            self.stamp_online(sess.acc)
        if sess.uid:
            self.push_presence(sess.uid.hex())
        for gid in [k for k, g in self.games.items() if g["host"] is sess]:
            log(f"GAME {gid.hex()} removed (host left)")
            del self.games[gid]

    def create_room(self, name, desc, blob=b"", password=""):
        rid = max(self.rooms, default=0) + 1
        self.rooms[rid] = {"id": rid, "group": rid, "name": name, "desc": desc, "blob": blob,
                           "members": [], "max": 50, "password": password}
        return self.rooms[rid]

    def leave_room(self, sess):
        rm = sess.room
        if not rm:
            return
        sess.room = None
        if sess in rm["members"]:
            rm["members"].remove(sess)
        self.room_broadcast(rm, 0xEB, Writer().u32(1).raw(sess.uid or bytes(8)).bytes())

    def room_broadcast(self, rm, ptype, payload, skip=None):
        for m in rm["members"]:
            if m is not skip:
                m.send(ptype, payload)

    @staticmethod
    def pack_when(when: str) -> bytes:
        t = dt.datetime.fromisoformat(when)
        return struct.pack("<HBBBBBB", t.year, t.month, t.day, t.hour, t.minute, t.second, 0)

    def post_mail(self, lid, kind, frm, to, subject, body):
        acc = self.accounts.data
        mid = acc.get("_next_mail", 1)
        acc["_next_mail"] = mid + 1
        acc.setdefault("_mail", []).append({
            "id": mid, "lid": lid, "kind": kind, "from": frm, "to": to, "subject": subject,
            "body": body, "when": dt.datetime.now().isoformat(timespec="seconds"), "read": False})
        self.accounts.save()
        s2 = self.sessions.get(bytes.fromhex(to))
        if s2:
            s2.send(0xA2, Writer().u32(8).u32(lid).bytes())

    def post_news(self, lid, uid, subject, text):
        lg = next((x for x in self.accounts.data.get("_leagues", []) if x["id"] == lid), None)
        if not lg:
            return
        lg.setdefault("news", []).append({"uid": uid or "00" * 8, "subject": subject, "text": text,
                                          "when": dt.datetime.now().isoformat(timespec="seconds")})
        self.accounts.save()
        log(f"LEAGUE {lid} news by {subject}: {text!r}")

    def new_trade(self, lg, frm, to, give, get):
        acc = self.accounts.data
        tid = acc.get("_next_trade", 1)
        acc["_next_trade"] = tid + 1
        teams = lg.get("teams", {})
        t = {"id": tid, "from": frm, "to": to, "team_from": teams.get(frm, 0),
             "team_to": teams.get(to, 0), "give": give, "get": get, "status": "pending",
             "when": dt.datetime.now().isoformat(timespec="seconds")}
        lg.setdefault("trades", []).append(t)
        self.accounts.save()
        return t

    def trade_action(self, tid, action, me):
        """Trade flow: proposed (pending) -> the other team accepts (accepted) -> an
        admin approves (done: players move) or refuses. The proposer can revoke and
        the other team decline while it is pending."""
        for lg in self.accounts.data.get("_leagues", []):
            t = next((x for x in lg.get("trades", []) if x["id"] == tid), None)
            if t:
                break
        else:
            return False
        st = t["status"]
        if action == 1 and st == "pending" and me == t["to"]:
            t["status"] = "accepted"
        elif action == 2 and st == "pending" and me in (t["from"], t["to"]):
            t["status"] = "revoked" if me == t["from"] else "declined"
        elif action == 4 and st == "accepted":
            self.apply_trade(lg, t)
            t["status"] = "done"
        elif action == 5 and st == "accepted":
            t["status"] = "refused"
        else:
            return False
        self.accounts.save()
        return True

    def log_transaction(self, lg, kind, team, slot, pid):
        """A row of the league transaction log: kind 0 ADD, 1 DROP, 2 TRADE."""
        acc = self.accounts.data
        tid = acc.get("_next_transaction", 1)
        acc["_next_transaction"] = tid + 1
        lg.setdefault("transactions", []).append({
            "id": tid, "type": kind, "team": team, "slot": slot, "player": pid,
            "when": dt.datetime.now().isoformat(timespec="seconds")})

    @staticmethod
    def week_deadline(lg, key):
        """'Play By' date of a week (or playoff round): the day it became the current
        one plus the league's days per week (request +0x58, entry +0x60 bits 4-7)."""
        days = Server.league_setting(lg, 0x58) & 0xF or 7
        seen = lg.setdefault("week_start", {})
        if key not in seen:
            seen[key] = dt.date.today().isoformat()
        return dt.date.fromisoformat(seen[key]) + dt.timedelta(days=days)

    def apply_trade(self, lg, t):
        """Move the players between the two teams' saved lineups (code 40/41 blobs):
        roster entries (at 0x8c) change team, and in the rows a player who left is
        replaced by the one who arrived in the same trade slot."""
        lineups = lg.setdefault("lineups", {})
        sides = [(str(t["team_from"]), [p for p in t["give"] if p != 0xFFFF],
                  [p for p in t["get"] if p != 0xFFFF]),
                 (str(t["team_to"]), [p for p in t["get"] if p != 0xFFFF],
                  [p for p in t["give"] if p != 0xFFFF])]
        blobs = {k: bytearray(bytes.fromhex(lineups.get(k, ""))) for k, _, _ in sides}
        entries = {}
        for k, out, _ in sides:
            b = blobs[k]
            if len(b) >= 0x130:
                n = min(struct.unpack_from("<I", b, 0x8c)[0], 20)
                for i in range(n):
                    e = bytes(b[0x90 + 8 * i:0x98 + 8 * i])
                    entries[struct.unpack_from("<H", e, 4)[0]] = e
        for k, out, inc in sides:
            b = blobs[k]
            if len(b) < 0x130:
                log(f"TRADE {t['id']}: no lineup for team {k}, players not moved")
                continue
            n = min(struct.unpack_from("<I", b, 0x8c)[0], 20)
            keep = [bytes(b[0x90 + 8 * i:0x98 + 8 * i]) for i in range(n)]
            keep = [e for e in keep if struct.unpack_from("<H", e, 4)[0] not in out]
            keep += [entries.get(p, struct.pack("<IHH", 0, p, 0)) for p in inc]
            keep = keep[:20]
            ids = [struct.unpack_from("<H", e, 4)[0] for e in keep]
            for pid in inc:
                self.log_transaction(lg, 2, int(k), ids.index(pid) if pid in ids else 0, pid)
            b[0x8c:0x90 + 8 * 20] = struct.pack("<I", len(keep)) + b"".join(keep).ljust(8 * 20, bytes(1))
            swap = dict(zip(out, inc))
            for i in range(35):
                pid = struct.unpack_from("<I", b, i * 4)[0]
                if pid in out:
                    struct.pack_into("<I", b, i * 4, swap.get(pid, 0xFFFFFFFF))
            lineups[k] = bytes(b).hex()
        log(f"TRADE {t['id']} done: team {t['team_from']} gives {t['give']}, "
            f"team {t['team_to']} gives {t['get']}")

    @staticmethod
    def fix_lineup(blob: bytes) -> bytes:
        """Lineup blob (0x130 bytes, FUN_00332280 / FUN_00332100): 7 rows * 5 u32
        player ids, then at 0x8c the team roster {u32 n, 20 * 8-byte entries} built by
        FUN_00332010 from the team's players. Once the league has emptied the teams that
        roster is uploaded with n = 0: rebuild it from the player ids of the rows."""
        if len(blob) < 0x130 or struct.unpack_from("<I", blob, 0x8c)[0] > 0:
            return blob
        ids = []
        for i in range(35):
            pid = struct.unpack_from("<I", blob, i * 4)[0]
            if pid < 0xFFFF and pid not in ids:
                ids.append(pid)
        ids = ids[:18]
        roster = struct.pack("<I", len(ids)) + b"".join(struct.pack("<IHH", 0, p, 0) for p in ids)
        out = bytearray(blob)
        out[0x8c:0x8c + len(roster)] = roster
        return bytes(out)

    def league_roster(self, lg, team: int) -> list:
        blob = bytes.fromhex(lg.get("lineups", {}).get(str(team), ""))
        if len(blob) < 0x130:
            return []
        n = min(struct.unpack_from("<I", blob, 0x8c)[0], 20)
        return [blob[0x90 + 8 * i:0x98 + 8 * i] for i in range(n)]

    def league_games(self, lg) -> list:
        """Games of a league schedule (code 43 blob: u64 header, then at 0x208 4-byte
        entries {u8 game number, u8 home member index, u8 away member index, u8 0xff},
        member index = order of the members list, as sent with code 15), merged with
        the results saved in lg["results"] (game number -> [home score, away score])."""
        blob = bytes.fromhex(lg.get("schedule", ""))
        teams = lg.get("teams", {})
        weeks = self.league_setting(lg, 0x54, 1)  # games in the season (entry +0x5c)
        out = []
        for i in range(0x208, len(blob) - 3, 4):
            no, h, a, _ = blob[i:i + 4]
            if no in (0, 0xFF):
                break  # end of the schedule (the rest of the 0x3168 buffer is junk)
            if h >= len(lg["members"]) or a >= len(lg["members"]) or (weeks and no > weeks):
                continue
            hu, au = lg["members"][h], lg["members"][a]
            res = lg.get("results", {}).get(str(len(out)))
            out.append({"idx": len(out), "no": no, "home_uid": hu, "away_uid": au,
                        "home": teams.get(hu, 0), "away": teams.get(au, 0),
                        "played": res is not None, "hs": res[0] if res else 0,
                        "as": res[1] if res else 0,
                        "ho": res[2] if res and len(res) > 3 else (2 if res and res[0] > res[1] else 1),
                        "ao": res[3] if res and len(res) > 3 else (1 if res and res[0] > res[1] else 2)})
        return out

    @staticmethod
    def league_setting(lg, off, size=4):
        """A value of the stored league creation request (0x278 bytes)."""
        req = bytes.fromhex(lg.get("request", "")).ljust(0x278, bytes(1))
        return int.from_bytes(req[off:off + size], "little")

    @staticmethod
    def playoff_size(lg):
        """Bracket size: the setting (request +0x68, entry +0x60 bits 24-29) cut to the
        smallest bracket that holds every member, never under 4: the bracket page only
        has layouts for 64/32/16/8/4 teams (table 0x5274d8, FUN_00183108) and draws
        nothing for 2. Empty seeds are byes. 0 = no playoffs."""
        want = Server.league_setting(lg, 0x68) & 0x3F
        if want < 2 or len(lg["members"]) < 2:
            return 0
        p = 4
        while p < 64 and p < want and p < len(lg["members"]):
            p *= 2
        return p

    @staticmethod
    def playoff_rounds(p):
        """Rounds of the bracket, as the client counts them (FUN_0018b808)."""
        half, u = p >> 1, 0
        if half > 1:
            u = 1
            while (1 << u) < half:
                u += 1
        return u + 1

    @staticmethod
    def series_index(rounds, rnd, slot):
        """Series number of a bracket slot (FUN_0018b8e0): final 63, semis 61-62..."""
        v = 1
        for _ in range(rnd + 6 - rounds):
            v = v + 32 - v // 2
        return v + slot

    def new_series(self, rounds, rnd, slot, a, b):
        """A bracket series; a missing team (None) is a bye: already won by the other."""
        sr = {"idx": self.series_index(rounds, rnd, slot), "round": rnd, "slot": slot,
              "a": a, "b": b, "wa": 0, "wb": 0, "done": False}
        if a is None or b is None:
            sr.update(done=True, winner=a or b, wa=1 if a else 0, wb=0 if a else 1)
        return sr

    def playoff_advance(self, lg):
        """While the last round is complete, start the next one (or crown the winner)."""
        po = lg["playoffs"]
        while True:
            rnd = max(x["round"] for x in po["series"])
            cur = sorted([x for x in po["series"] if x["round"] == rnd], key=lambda x: x["slot"])
            if not all(x["done"] for x in cur):
                return
            if rnd + 1 >= po["rounds"]:
                lg["status"] = 2
                lg["champion"] = cur[0]["winner"]
                log(f"LEAGUE {lg['id']} champion: {lg['champion']}")
                return
            for slot in range(len(cur) // 2):
                pair = [cur[2 * slot]["winner"], cur[2 * slot + 1]["winner"]]
                a, b = sorted(pair, key=lambda u: po["seed"].get(u, 99) if u else 999)
                po["series"].append(self.new_series(po["rounds"], rnd + 1, slot, a, b))
            log(f"LEAGUE {lg['id']} playoffs round {rnd + 2} ready")

    @staticmethod
    def playoff_game_id(sr):
        return 0x10000 + sr["idx"] * 0x100 + sr["wa"] + sr["wb"] + 1

    def league_check_season(self, lg):
        """When every regular season game is played, seed the playoffs by record
        (wins, then fewer losses) in the usual bracket order (1-8, 4-5, 2-7, 3-6)."""
        if lg.get("status") != 1 or lg.get("playoffs"):
            return
        games = self.league_games(lg)
        if not games or not all(g["played"] for g in games):
            return
        p = self.playoff_size(lg)
        rec = lg.get("record", {})
        order = sorted(lg["members"], key=lambda u: (-rec.get(u, [0, 0])[0], rec.get(u, [0, 0])[1]))
        if not p:
            lg["status"] = 2
            lg["champion"] = order[0]
            log(f"LEAGUE {lg['id']} season over, no playoffs: champion {order[0]}")
            return
        seeds = [1]
        while len(seeds) < p:
            n = len(seeds) * 2
            seeds = [x for sd in seeds for x in (sd, n + 1 - sd)]
        rounds = self.playoff_rounds(p)
        series = []
        seeded = lambda n: order[n - 1] if n <= len(order) else None  # None = bye
        for slot in range(p // 2):
            series.append(self.new_series(rounds, 0, slot, seeded(seeds[2 * slot]),
                                          seeded(seeds[2 * slot + 1])))
        lg["playoffs"] = {"size": p, "rounds": rounds,
                          "best_of": max(1, self.league_setting(lg, 0x60) & 0xF),
                          "seed": {u: i + 1 for i, u in enumerate(order)},
                          "series": series, "games": []}
        log(f"LEAGUE {lg['id']} regular season over: playoffs {p} teams, {rounds} rounds, "
            f"best of {lg['playoffs']['best_of']}: {[(x['idx'], x['a'], x['b']) for x in series]}")
        self.playoff_advance(lg)

    def playoff_report(self, lid, idx, game_id, sa, sb):
        """A playoff game (0x25 with ranked 0): scores of team A / team B of series
        `idx`. Both players report it: count it once per game id."""
        lg = next((x for x in self.accounts.data.get("_leagues", []) if x.get("id") == lid), None)
        po = (lg or {}).get("playoffs")
        sr = next((x for x in (po or {}).get("series", []) if x["idx"] == idx), None)
        if not sr:
            log(f"LEAGUE {lid} playoff report: no series {idx}")
            return
        key = f"{idx}:{game_id}"
        if key in po["games"] or sr["done"]:
            log(f"LEAGUE {lid} playoff series {idx}: second report {sa}-{sb}")
            return
        po["games"].append(key)
        if sa > sb:
            sr["wa"] += 1
        else:
            sr["wb"] += 1
        need = po["best_of"] // 2 + 1
        if max(sr["wa"], sr["wb"]) >= need:
            sr["done"] = True
            sr["winner"] = sr["a"] if sr["wa"] > sr["wb"] else sr["b"]
        log(f"LEAGUE {lid} playoff series {idx}: {sa}-{sb}, wins {sr['wa']}-{sr['wb']}"
            f"{' -> winner ' + sr['winner'] if sr['done'] else ''}")
        self.playoff_advance(lg)
        self.accounts.save()

    def league_report(self, lid, week, home_team, away_team, hs, as_):
        """Save a finished league game (0x25): game number `week`, scores already
        home / away. Both players report it: the first one counts, the second is only
        compared."""
        lg = next((x for x in self.accounts.data.get("_leagues", [])
                   if x.get("id") == lid and x.get("status") == 1), None)
        if not lg:
            return
        g = next((g for g in self.league_games(lg) if g["no"] == week), None)
        if not g:
            log(f"LEAGUE {lid} report: no game {week}")
            return
        if (g["home"], g["away"]) != (home_team, away_team):
            log(f"LEAGUE {lid} game {week}: teams {home_team}/{away_team} differ from "
                f"schedule {g['home']}/{g['away']}")
        if g["played"]:
            same = [g["hs"], g["as"]] == [hs, as_]
            log(f"LEAGUE {lid} game {week}: second report {hs}-{as_} ({'same' if same else 'DIFFERENT'})")
            return
        lg.setdefault("results", {})[str(g["idx"])] = [hs, as_]
        rec = lg.setdefault("record", {})
        win, lose = (g["home_uid"], g["away_uid"]) if hs > as_ else (g["away_uid"], g["home_uid"])
        rec.setdefault(win, [0, 0])[0] += 1
        rec.setdefault(lose, [0, 0])[1] += 1
        self.league_check_season(lg)
        self.accounts.save()
        log(f"LEAGUE {lid} game {week}: {hs}-{as_} saved")

    def league_manual_result(self, lid, idx, ht, at, hs, as_, ho, ao, me):
        """Admin sets the result of a regular season game (code 29)."""
        lg = next((x for x in self.accounts.data.get("_leagues", [])
                   if x.get("id") == lid and x.get("status") == 1), None)
        if not lg or me not in {lg.get("owner")} | set(lg.get("admins", [])):
            log(f"LEAGUE {lid} manual result refused")
            return False
        g = next((g for g in self.league_games(lg) if g["idx"] == idx), None)
        if not g or (g["home"], g["away"]) != (ht, at):
            log(f"LEAGUE {lid} manual result: no game {idx} {ht}/{at}")
            return False
        rec = lg.setdefault("record", {})
        if g["played"]:  # replace an earlier result
            pw, pl = (g["home_uid"], g["away_uid"]) if g["ho"] == 2 else (g["away_uid"], g["home_uid"])
            rec.setdefault(pw, [0, 0])[0] -= 1
            rec.setdefault(pl, [0, 0])[1] -= 1
        lg.setdefault("results", {})[str(idx)] = [hs, as_, ho, ao]
        win, lose = (g["home_uid"], g["away_uid"]) if ho == 2 else (g["away_uid"], g["home_uid"])
        rec.setdefault(win, [0, 0])[0] += 1
        rec.setdefault(lose, [0, 0])[1] += 1
        self.league_check_season(lg)
        self.accounts.save()
        log(f"LEAGUE {lid} game {g['no']} set by admin: {hs}-{as_}, outcomes {ho}/{ao}")
        return True

    def league_result(self, match: bytes):
        """A finished match between two members of a running league counts as their next
        unplayed league game: save the score, update wins / losses (code 13)."""
        players = self.match_players.pop(match, [])
        if len(players) != 2 or not all(p.uid for p in players):
            return
        uids = {p.uid.hex(): p for p in players}
        for lg in self.accounts.data.get("_leagues", []):
            if lg.get("status") != 1 or not set(uids) <= set(lg["members"]):
                continue
            g = next((g for g in self.league_games(lg) if not g["played"]
                      and {g["home_uid"], g["away_uid"]} == set(uids)), None)
            if not g:
                continue
            hp = uids[g["home_uid"]]
            my, their = getattr(hp, "last_score", None) or (0, 0)
            lg.setdefault("results", {})[str(g["idx"])] = [my, their]
            rec = lg.setdefault("record", {})
            win, lose = (g["home_uid"], g["away_uid"]) if my > their else (g["away_uid"], g["home_uid"])
            rec.setdefault(win, [0, 0])[0] += 1
            rec.setdefault(lose, [0, 0])[1] += 1
            self.accounts.save()
            log(f"LEAGUE {lg['id']} game {g['no']}: {my}-{their}")
            return

    def apply_record_ops(self, r, count=None):
        """Apply record operations (0x51 entries / 0x54 match report) to the store."""
        accs = self.accounts
        done = 0
        while (count is None or done < count) and len(r.rest()) >= 2:
            op = r.u16()
            done += 1
            if op not in (0x8001, 0x8003):
                log(f"RECORD op=0x{op:x} not handled, rest={r.rest().hex()}")
                break
            uid, kind, _zero, nf = r.raw(8), r.u32(), r.u32(), r.u32()
            store = accs.records(uid, kind)
            changes = []
            for _ in range(nf):
                field, typ = r.u16(), r.u16()
                val = rec_decode(r.raw(8), typ)
                key = f"{field}:{typ}"
                old = rec_decode(bytes.fromhex(store.get(key, "00" * 8)), typ)
                new = old + val if op == 0x8003 else val
                store[key] = rec_encode(new, typ).hex()
                if new != old:
                    changes.append(f"{field}:{old}->{new}")
            log(f"RECORD op=0x{op:x} user={uid.hex()} kind={kind} {' '.join(changes) or '(no change)'}")
        accs.save()

    def account_by_uid(self, uid: bytes):
        num = struct.unpack_from("<I", uid)[0]
        return next((a for k, a in self.accounts.data.items()
                     if not k.startswith("_") and a.get("id") == num), None)

    def rec_value(self, uid: bytes, kind: int, field: int) -> int:
        store = self.accounts.records(uid, kind)
        key = next((k for k in store if k.split(":")[0] == str(field)), None)
        return rec_decode(bytes.fromhex(store[key]), int(key.split(":")[1])) if key else 0

    def wlq(self, uid: bytes):
        """Wins, losses without quits, quits (record kind 1: 2 wins, 5 losses incl. quits,
        3 quits), so that wins + losses + quits = games."""
        wins, losses, quits = (self.rec_value(uid, 1, f) for f in (2, 5, 3))
        return max(wins, 0), max(losses - quits, 0), max(quits, 0)

    def rank(self, uid: bytes, kind: int) -> int:
        board = self.leaderboard(kind, [2])
        return next((i + 1 for i, e in enumerate(board) if e["uid"] == uid), 0)

    @staticmethod
    def pack_date(d: dt.date) -> bytes:
        return struct.pack("<HBB", d.year, d.day, d.month)

    # --- friends ----------------------------------------------------------------
    # accounts["_friends"][me][other] = "friend" | "sent" | "received" | "blocked"
    def user_name(self, uid_hex):
        for k, a in self.accounts.data.items():
            if not k.startswith("_") and struct.pack("<II", a["id"], 0).hex() == uid_hex:
                return a["user"]
        return "?"

    def friends_of(self, me):
        rel = self.accounts.data.get("_friends", {}).get(me, {})
        return [o for o, v in rel.items() if v in ("friend", "sent", "received")]

    def friend_flags(self, me, other):
        rel = self.accounts.data.get("_friends", {}).get(me, {}).get(other)
        f = {"sent": 0x100000, "received": 0x200000}.get(rel, 0)
        sess = self.sessions.get(bytes.fromhex(other))
        if sess:
            f |= 1 | (2 if getattr(sess, "state", 0) == 3 else 0)
        return f

    def friend_set(self, a, b, rel):
        """Set the relation a -> b and the matching b -> a (None = remove)."""
        fr = self.accounts.data.setdefault("_friends", {})
        back = {"friend": "friend", "sent": "received", "received": "sent"}.get(rel)
        for x, y, v in ((a, b, rel), (b, a, back)):
            d = fr.setdefault(x, {})
            if v is None:
                if d.get(y) != "blocked" or x == a:
                    d.pop(y, None)
            else:
                d[y] = v
        self.accounts.save()
        log(f"FRIENDS {self.user_name(a)} -> {self.user_name(b)}: {rel}")

    def friend_request(self, me, target):
        """Error text, or '' after storing the request and telling the target."""
        fr = self.accounts.data.setdefault("_friends", {})
        if not target or target == "00" * 8 or self.user_name(target) == "?":
            return "User not found."
        if target == me:
            return "You cannot add yourself."
        if fr.get(target, {}).get(me) == "blocked":
            return "Request not accepted."
        cur = fr.get(me, {}).get(target)
        if cur == "friend":
            return "Already on your friends list."
        if cur == "received":  # they asked first: become friends
            self.friend_set(me, target, "friend")
            self.forward_op(target, 2, me)
            return ""
        self.friend_set(me, target, "sent")
        for who, other in ((target, me), (me, target)):
            sess = self.sessions.get(bytes.fromhex(who))
            if sess:  # 0xc2 adds one entry: {8-byte id, UTF-16 name, u32 flags}
                sess.send(0xC2, Writer().raw(bytes.fromhex(other)).wstr(self.user_name(other))
                          .u32(self.friend_flags(who, other)).bytes())
        return ""

    TITLE_ID = 55576  # DAT_009a67f0, also in every packet header (+4)

    def invite_info(self, frm, to):
        """(flags, title id, game id) of a pending game invite frm -> to. FUN_001ed498
        lets the invitee accept only if the title id matches its own."""
        gid = self.invites.get((frm, to))
        if gid and gid in self.games:
            return 0x20000, self.TITLE_ID, gid
        self.invites.pop((frm, to), None)
        return 0, 0, bytes(8)

    def forward_op(self, to, op, about):
        """Push 0x40 {u32 op, 8-byte id} to `to` (FUN_001e98a0): what friend `about`
        did. 1 / 7 / 8 remove the entry, 2 request accepted (clears 0x100000), 3 game
        invite received (0x20000 + notice), 4 invite declined (0x80000), 5 invite
        withdrawn (clears 0x20000), 6 invite accepted (0x40000)."""
        sess = self.sessions.get(bytes.fromhex(to)) if to else None
        if sess:
            sess.send(0x40, Writer().u32(op).raw(bytes.fromhex(about)).bytes())

    def push_friend(self, to, about, extra=0):
        """0xc3 to `to` with the current state of friend `about` (+ invite data)."""
        sess = self.sessions.get(bytes.fromhex(to))
        if not sess:
            return
        flags, title, gid = self.invite_info(about, to)
        f = (self.friend_flags(to, about) & 0xFFFF) | flags | extra
        sess.send(0xC3, Writer().raw(bytes.fromhex(about)).u32(f).u16(title)
                  .raw(gid).u16(0).bytes())

    @staticmethod
    def game_attrs(attrs: bytes):
        """0x30 attribute list {u32 id | type flags, u32 len, value} -> {id: raw}."""
        rd, out = Reader(attrs), {}
        while len(rd.rest()) >= 8:
            aid, ln = rd.u32(), rd.u32()
            if ln > len(rd.rest()):
                break
            out[aid & 0xFFFF] = rd.raw(ln)
            rd.raw((-ln) % 4)
        return out

    def push_presence(self, uid_hex):
        """0xc3 to each online friend: {8-byte id, u32 flags (low 16 bits replace the
        entry's, FUN_001e97f0), u16, u64, u16 len, data}."""
        if not uid_hex:
            return
        for other, rel in self.accounts.data.get("_friends", {}).get(uid_hex, {}).items():
            sess = self.sessions.get(bytes.fromhex(other))
            if sess and rel in ("friend", "sent", "received"):
                self.push_friend(other, uid_hex)

    def stamp_online(self, acc):
        acc["last_online"] = dt.date.today().isoformat()
        self.accounts.save()

    def last_online(self, uid: bytes) -> bytes:
        acc = self.account_by_uid(uid)
        if uid in self.sessions or not acc:
            return self.pack_date(dt.date.today())
        return self.pack_date(dt.date.fromisoformat(acc.get("last_online", acc["created"][:10])))

    def feedback_stats(self, uid: bytes) -> dict:
        """Ratings received: counts (positive, neutral, negative) over all time / 7 / 30 /
        90 days, and the badge: one step every 5 positive ratings beyond the negative
        ones, 3 levels per tier (Bronze, Silver, Gold)."""
        today = dt.date.today()
        fb = self.accounts.data.get("_feedback", {}).get(uid.hex(), [])
        out = {}
        for name, days in (("all", None), ("week", 7), ("month", 30), ("quarter", 90)):
            c = [0, 0, 0]
            for f in fb:
                if days is None or (today - dt.date.fromisoformat(f["date"])).days < days:
                    c[f["rating"]] += 1
            out[name] = c
        step = min(max(out["all"][0] - out["all"][2], 0) // 5, 8)
        out["tier"], out["level"] = divmod(step, 3)
        return out

    @staticmethod
    def league_entry(lg) -> bytes:
        """0x68-byte league entry from the stored creation request (0x988700), packed
        the way FUN_0019f0d0 and the setters FUN_0019ee28.. build the client's copy at
        0x988978: name[0x30], owner[0x10], owner id, +0x50 league id, +0x54 u32 flags
        (req +0x6c), +0x58 -1, +0x5c req +0x54, +0x5e members, +0x5f max members
        (req +0x4c), +0x60 u64 bit field: type (req +0x50), req +0x58 << 4,
        status << 8 (0 open, 1 running, 2 finished), req +0x5c << 12, req +0x60 << 16,
        req +0x64 << 20, req +0x68 << 24, req +0x52 << 32."""
        req = bytes.fromhex(lg["request"]).ljust(0x278, bytes(1))
        u16 = lambda o: struct.unpack_from("<H", req, o)[0]
        u32 = lambda o: struct.unpack_from("<I", req, o)[0]
        e = bytearray(0x68)
        e[:0x48] = req[:0x48]
        e[0x48:0x50] = bytes.fromhex(lg["owner"])  # administrator (FUN_0019db40)
        struct.pack_into("<IIi", e, 0x50, lg["id"], u32(0x6c), -1)
        e[0x5c] = req[0x54]
        e[0x5e] = len(lg["members"])
        e[0x5f] = req[0x4c]
        bits = ((u16(0x50) & 0xF) | (u32(0x58) & 0xF) << 4 | (lg.get("status", 0) & 0xF) << 8
                | (u32(0x5c) & 1) << 12 | (u32(0x60) & 0xF) << 16 | (u32(0x64) & 0xF) << 20
                | ((Server.playoff_size(lg) if lg.get("status", 0) else u32(0x68)) & 0x3F) << 24
                | (u16(0x52) & 0xF) << 32)
        struct.pack_into("<Q", e, 0x60, bits)
        return bytes(e)

    def leaderboard(self, kind, cols):
        """Users ranked by the first column (descending), from the stored records."""
        names = {struct.pack("<II", a["id"], 0): a["user"]
                 for k, a in self.accounts.data.items() if not k.startswith("_")}
        out = []
        recs = self.accounts.data.get("_records", {})
        # every registered user is listed (0 if no record yet), plus any stray record owner
        uids = {u.hex() for u in names} | set(recs)
        for uid_hex in sorted(uids):
            store = recs.get(uid_hex, {}).get(str(kind), {})
            values = {}
            for c in cols:
                key = next((k for k in store if k.split(":")[0] == str(c)), None)
                typ = int(key.split(":")[1]) if key else 1
                values[c] = (typ, rec_decode(bytes.fromhex(store[key]), typ) if key else 0)
            uid = bytes.fromhex(uid_hex)
            out.append({"uid": uid, "name": names.get(uid, uid_hex[:8]), "values": values})
        if cols:
            out.sort(key=lambda e: e["values"][cols[0]][1], reverse=True)
        return out

    def create_game(self, host, params, attrs):
        self.next_game += 1
        gid = struct.pack("<II", self.next_game, 0)
        g = {"id": gid, "host": host, "params": params, "attrs": attrs}
        self.games[gid] = g
        return g

    @staticmethod
    def game_entry(g):
        """0x18-byte head of a 0xb3 search result: game id, host IPv4 (network order),
        12 bytes 0 (the P2P port is fixed on the client)."""
        ip = bytes(int(x) for x in g["host"].peer[0].split("."))
        return g["id"] + ip + bytes(12)

    @staticmethod
    def game_values(attrs: bytes):
        """Numeric values of a 0x30 attribute list {u32 op, u32 len, value}."""
        rd, vals = Reader(attrs), []
        while len(rd.rest()) >= 8:
            _op, ln = rd.u32(), rd.u32()
            raw = rd.raw(ln)
            if ln == 8:
                vals.append(struct.unpack("<q", raw)[0])
            rd.raw((-ln) % 4)
        return vals

    def roster_hash(self):
        """Hash of the official online roster the server offers.

        The client's own hash is NOT computed: FUN_00144d00 loads a previously
        downloaded '=roster=' save from the memory card together with its hash.
        With no such save (stock roster) the hash is 16 zero bytes, so offering
        zeros validates the stock roster. data/roster_hash.txt can override it.
        If PCSX2 PINE is reachable, the client's hash is logged for debugging."""
        self.log_client_roster_hash()
        if self.ROSTER_FILE.exists():
            return bytes.fromhex(self.ROSTER_FILE.read_text().split()[0])
        return bytes(16)

    def log_client_roster_hash(self):
        sys.path.insert(0, str(ROOT / "tools"))
        try:
            import pine
        except ImportError:
            return
        name = "=roster=".encode("utf-16-le")
        for lang, addr in self.ROSTER_HASH_ADDR.items():
            try:
                mem = pine.read(addr - 0x28, 0x38, timeout=0.5)
            except OSError:
                return
            if mem.startswith(name):
                log(f"client roster hash (PCSX2 {lang}): {mem[0x28:0x38].hex()}")
                return

    async def client(self, reader, writer):
        await Session(self, reader, writer).run()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=3659)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--accept-any", action="store_true", help="accept any password / unknown users")
    args = ap.parse_args()
    srv = Server(args.accept_any)
    s = await asyncio.start_server(srv.client, args.bind, args.port)
    log(f"k2 server listening on {args.bind}:{args.port} ({sum(1 for k in srv.accounts.data if not k.startswith('_'))} accounts)")
    async with s:
        await s.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
