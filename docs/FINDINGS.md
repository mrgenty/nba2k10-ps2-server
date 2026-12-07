# Findings – ISO analysis

Version analyzed: **NBA 2K10 PAL (Europe), SLES-55576**, multilingual En/Fr/De/Es/It.

## Disc layout

| File | Description |
|---|---|
| `SLES_555.76` (99 KB) | Loader only: selects the language and boots the actual ELF |
| `ENGLISH.`, `ITALIAN.`, `FRENCH.`, `GERMAN.`, `SPANISH.` (~12 MB) | **The game executables**, one complete ELF per language |
| `0.`, `1.`, `2.` (~3 GB) | Data archives (graphics, audio, rosters); proprietary format |
| `DATA/DNAS280.IMG`, `DATA/IOPRP280.IMG` | Sony DNAS 2.80 library |
| `DATA/NET/*.IRX` | Standard Sony network stack (INET, PPPoE, SMAP, NETCNF) |
| `NETGUI/` | Sony network configuration utility (not part of the game) |

## Online server

- **Hostname:** `nba2k9eu.games.2ksports.com`, stored as UTF-16 in the ELF.
  The name says **2k9**: the PS2 backend of NBA 2K10 reuses the European NBA 2K9 one.
  It is the **only** host used by the game, so only one DNS name needs redirecting.
- **No trace of GameSpy:** no `gamename`, `gpcm`, `natneg`, `peerchat`.
  The protocol is a **proprietary 2K / Visual Concepts backend**, so OpenSpy does not
  apply: it must be reconstructed.
- **SSL present:** the ELF contains a period OpenSSL/SSLeay (RC4-MD5 ciphers,
  SSLv2/SSLv3, `ssl_lib.c`, `rsa_pk.c`) and the Sony `libinsck` library. It is only
  used by DNAS; the game server protocol on TCP 3659 has its own encryption.
- **Candidate message formats** (near the server string):
  `%i,%i,%i,%i,%i,%i` · `,,,,%s,%i` · `%i,%i,%s,%s,%s,%i` → possibly match results
  and user records in CSV.

## Online features (from UI strings)

1. **DNAS** – errors -101…-626 on failure (`Connection to the DNAS server failed`).
2. **2K Sports account** – create, load, login (`Create Online Account`, minimum age 13).
3. **"Locating Servers"** → connection to `nba2k9eu.games.2ksports.com`.
4. **User records / last online** (`Retrieving User Records`, `Getting last online date`).
5. **Online roster** – version check + download (`Checking roster version`, `Updating online roster: %d%%`).
6. **Lobbies, friends, invites, challenges** (`online_sendchallenge`, `game invite`).
7. **Online match** – version/framerate compatibility check, result reporting, arbitration on disconnect.
8. **Leaderboards** (`Could not retrieve leaderboard`).
9. **VIP profile, skin pack, reporting of offensive names/messages.**

## First contact (PCSX2)

PCSX2 settings: Ethernet **Sockets**, DNS1 **Manual = PC IP** (in Sockets mode
"Intercept DHCP" is forced and the checkbox is disabled: this is expected).
Without a manual DNS the game uses the router's DNS → **error -611**.

Observed sequence:

1. `PTR 100.2.0.192.in-addr.arpa` – reverse lookup of its own virtual IP (192.0.2.100), can be ignored.
2. `A gate1.eu.dnas.playstation.org` → answered with our IP.
3. **TCP 443**: an **SSLv2-compatible ClientHello** arrives (102 bytes) requesting
   TLS 1.0, 25 ciphers, all old (DHE-DSS-RC4-SHA, DES-CBC3-SHA, RC4-MD5,
   SSL2 and export ciphers), no session id, 16-byte challenge.
4. Nothing answers → the game fails with a DNAS error.

**The game never gets to resolve `nba2k9eu.games.2ksports.com`:** DNAS comes first
and blocks it. The DNAS client verifies Sony's signed response, so the service
**cannot be imitated** for an unknown title ID.

## DNAS

- **Replay** of captured Sony responses: `server/dnas_server.py`
  (TLS 1.0 RC4-MD5 in pure Python, `server/tls10.py`) completes the handshake with the PS2,
  which **accepts the replayed certificates**. However, the game's DNAS ID
  **`1a568275c5b20100`** (query `01180000`, 308 bytes) **is not in any known capture**
  → error **-864**.
- The only way past DNAS is on the client: the game's DNAS state machine (EN `0x1d7f58`,
  state at `0x995c40`, 7 states) can be made to report success (result `2`, subcode `0`)
  from state 1 and jump to state 6. Client patches are kept out of this repository.

## 2K server

- After DNAS the game shows the 2K account screen; at "Locating Servers" it only issues
  `A nba2k9eu.games.2ksports.com` (code at `0x18ebe0`, asynchronous lookup `0x1f7d48`).
- On **login** and **account creation** it opens **TCP 3659** (hard-coded port:
  `addiu v1,zero,0xe4b` at `0x1ec4ac`, stored in a large state structure
  around `0x9a67c0`, base `0x9a67e0`).
- **The client sends nothing** until it hears from the server: the protocol is
  **server-first**.
- No public documentation of this protocol exists; everything below was reconstructed
  from the executable.

## TCP 3659 protocol

Reconstructed from the network module (`0x1e8xxx`–`0x1f1xxx`, state at `0x9a42c4`);
implemented in `server/k2_crypto.py` + `server/k2_server.py`.

- **Handshake:** the server first sends **16 bytes** = session key encrypted with
  Blowfish-ECB using the fixed ASCII key `12345678901234567890123456789012` (32-bit
  little-endian words). The client decrypts it and initializes two stream ciphers (send
  `0x9a6848`, receive `0x9a6a08`) with the same key.
- **Stream cipher:** additive lagged-Fibonacci generator over 55 64-bit words
  (indices 54/23), seeded with LCG `x*0x19660d+0x3c6ef35f`; each byte is XORed with
  `(low32 % 255) + 1`.
- **Packet:** 8-byte header (`type | length<<8 (20 bits) | flag<<28`, u16 id,
  u8 sequence, u8 checksum `c = b*(c^b)` starting from 0xff) + payload, all encrypted.
  Fields are little-endian, strings NUL-terminated.
- General rule: **response = request type | 0x80**.
- **Known messages:**

| Type | Direction | Content |
|---|---|---|
| 1 | C→S | login: u32 version `0x20040615`, user, u32, u32 |
| 2 | C→S | account creation: version, 6 strings (user, password, …), 3 u32 |
| 0x83 | S→C | challenge: the client decrypts it with Blowfish(SHA1(password+`NETMARE2`)) |
| 3 | C→S | challenge response: MD5 of the decrypted challenge (16 bytes) |
| 0x81 / 0x82 | S→C | login / creation result: u32 status (0 = ok), name, 8-byte id |
| 4 | C→S | logout |
| 0x7e | C→S | keepalive (the client disconnects if it receives nothing) |
| 0x41 → 0xc1 | C↔S | friends list: u32 count + entries |
| 0x2f → 0xaf | C↔S | u32 count + 8-byte entries |
| 0x12 → 0x92 | C↔S | u32 count + entries |
| 0x0c → 0x8c, 0x3c → 0xbc | C↔S | u16 count + entries |
| 0x22 → 0xa2 | C↔S | RPC: u32 code + data; responses dispatched via table `0x9aa050` (codes 0–11); after login the game requests code 7 |
| 0x4c → 0xcc | C↔S | file download (after login: `MACROS`, `VIP`): u32 type, name; chunked response (u32 offset, u32 len, data), len 0 = end |
| 0x50 → 0xd0 | C↔S | user records (same layout): u32 n; per record u32 type, 8-byte user id, u32 nf; per field u16, u16, u64 value (`ff…ff` = requested). After login it requests 9 fields (1–6, 9, 0xfffe, 0xffff) |
| 0x0f → 0x8e | C↔S | user info: u32 n + 8-byte ids → n × {id, u32, u32, u32, u8, u8} |
| 0x4b → 0xcb | C↔S | file listing by name: n × {name, u32 size, 16-byte hash, u64} |
| 0x52 → 0xd2 | C↔S | leaderboard: u32 table, 8-byte id, u32 start, u32 rows, u32 n, n × u16 columns |
| 0x30 → 0xb0 | C↔S | create match (quick match): u32 a, b, c, n, u32 len + attributes `{u32 key, u32 8, u64 value}`; response u32 status + 8-byte match id |
| 0x33 → 0xb3 | C↔S | search matches: u32 a, b, n, len + filter; response u32 status, u32 count \| 0x80000000 (end), entries: 8-byte match id, host IPv4, 12 zero bytes, then 4 × u64 result values (size computed by the client, not sent) |
| 0x31 | C→S | delete my match (cancel search) |
| 0x36 → 0xb6 | C↔S | match info by id |
| 0x40 → 0xc0 | C↔S | friend operations and match invites (op 0–9, recipient id) |
| 0x64 → 0xe4 | C↔S | room list: n × {u32 ×4, UTF-16 name, UTF-16 description, u16 ×2, u16 len + blob} |
| 0x63 → 0xe3 | C↔S | join room (u32 id): user list {id 8, UTF-16 name, u32, u32, u16 len + blob} |
| 0x61, 0x60 → 0xe0 | C↔S | leave / create room; response {u8 request type, u32 result, [message]} |
| 0x6b | C→S | update my room data (u16 len + blob) |
| 0xeb | S→C | room event: 0 joined (user entry), 1 left (id), 2 data updated (id + blob) |
| 0x65 → 0xe5 | C↔S | room/private message |
| 8, 9 | C→S | status updates |

Full table of server→client types in `FUN_001ebbe0` / `FUN_001e9dd8`
(0x40, 0x56, 0x86, 0x8c–0x9f, 0xa1–0xa7, 0xaf–0xd4, 0xe0–0xfe).

**Roster validation** (`FUN_001a7578`): `FUN_001a7170` clears the local hash (EN
`0x98eef8`, IT `0x9927f8`, FR `0x9942f8`, DE `0x9950f8`, ES `0x993378`; the UTF-16 name
`=roster=` sits 0x28 bytes before it) and uses `FUN_00144d00` to search the memory card for a
saved online roster (type 0x11, name `=roster=`), loading its hash. It then requests
the `=roster=` listing (0x4b) and compares the hash of the first entry: equal = valid;
different = download (0x4c, type 0x40000); empty listing/no response = "roster not
validated". **With no saved roster the hash is 16 zero bytes**: the server offers zeros (or
`data/roster_hash.txt`). With PCSX2 + PINE (`tools/pine.py`) the server logs the client's
hash.

### Lobbies — fields
- 0xe4 entry: `u32 id` (+0x800, used by 0x60 to join), `u32 group` (+0x804, rooms are grouped by this value; "N°" = rooms in the group), `u32 c` (+0x808, not used by the UI), `u32 flag` (+0x80c; bit 8 = password-protected room), wstr name, wstr description, `u16 users` (+0xa4e), `u16 capacity` (+0xa50; users == capacity → "room full"), `u16 len` + blob.
- 0x60 = **join room** (FUN_001f4548): `u32 id`, wstr password, `u16 len` + 0x2c bytes of player data → 0xe0 {u8 0x60, u32 result}.
- The client then requests 0x63 (`u32 id`) → 0xe3 user list (u32 n + user entries). An error here = "unable to retrieve the user list".

### User-to-user challenge (lobby)
- Invites: messages 0x65 → 0xe5 (y=2 invite/response with player data, y=5 follow-up).
- **0x36** (u64 user id) → **0xb6** {u32 result, 8B user id, 4B IPv4, 12B ?}. The client accepts the response **only if the header seq equals that of the request** (FUN_001f47a0), otherwise it stays on "retrieving opponent information". Fixed P2P port in the client: 0x5c6a.
- **0x06** (u32 n, n × id) = ping test → **0x86** for each peer {8B id, u32 result}; result 0 = no UDP ping, non-zero = 10 UDP pings to IP:0x5c6a (FUN_001f5a18).
- 0x1e empty = end/cancel peer request (FUN_001ee928).
- Game P2P: fixed UDP **23658** (0x5c6a), local bind in FUN_00195120. The player accepting the challenge sends first, to the opponent's IP:23658.
- With PCSX2 in Sockets mode a UDP port is opened on the host only when the PS2 sends from it: a side that is only listening receives nothing. For this reason the server replies 0x86 with result 1 (active ping), so both clients send UDP pings from 23658 and the port opens.
- Testing with two instances on the same PC: two physical network adapters on the same LAN are required; DNS must be bound to the server's address (`--bind`), otherwise it replies from the wrong IP and PCSX2 discards the response.

### Online match
Challenge in room → acceptance → UDP 23658 pings between clients → match started. Messages seen during the match (none expects a response):
- **0x08** u32 user status: 1 = in room, 3 = in match.
- **0x53** (flags 0): u32 1, 8B match id, u32 user id, u32 0, cstr name (16) — registers a player in the match (one per player).
- **0x55** (flags 2): u32 2, u32 1, 8B match id, u32 user id, u32 0, wstr name — same information.
- **0x09** every ~1 min: u16 0x1c, u32 ?, cstr home/away team (4+4), u16 points ×2, cstr clock ("4:30"), cstr quarter ("Q1"), ... — live score.
- End of match (quit): **0x54** deregistration (u32 1, 8B match id), **0x09** len 3 = match ended, **0x55** kind 3 = match closed, **0x4a** upload of the **VIP** profile (u32 0x10000, cstr "VIP", u32 0x8078, data), then **0x0e** feedback on the opponent (u32 rating + 6 bytes). None requires a response.
- The server stores 0x4a uploads in `data/users/<id>/<name>` and returns them via 0x4c kind 0x10000 (download of a user's file).

### Leaderboards and record writes
- **0x51** record write (FUN_001edfa8): u16 n; n × {u16 op; if op = 0x8001 (set) or 0x8003 (add, hypothesis): 8B user id, u32 type, u32 0, u32 nf, nf × {u16 field, u16 type, u64 value}} → **0xd1** {u32 result}.
- **0x52** leaderboard (FUN_001ede50 / FUN_001f7110): u32 table (= record type), 8B user id (≠0: rows around that user), u32 start, u32 rows, u32 ncol, ncol × u16 column (= record field).
- **0xd2** (FUN_001f68d0): u32 total, u32 n; n × {cstr name, 8B user id, ncol × {u16 type, u64 value}}. The server sorts users by the first column (descending).
- The overall leaderboard in the online menu is table 1, column 2 = **wins**.
- **0x0c** counters: u16 n; n × {u8 type, u8 sub, u32 title id (55576), u32 0} → **0x8c** same entries with the last u32 = value. 1/0 = users online, 1/1 = users in a match ("Online: N  In Game: M").

### End-of-match report → wins/losses
- Wins are NOT written by the client with 0x51: the server computes them from the **0x54** report (u32, 8B match id, u32 len, record operations for **both** players, same format as 0x51 entries without the count). Both clients send it identically → it must be applied only once per match id.
- Op 0x8003 = add. Record type 1 (overall leaderboard): field 1 games, 2 wins, 5 losses, 3 quits (hypothesis), 6 streak (+1/−1), 7/8/9 ... (unknown). Types 3–8 repeat the same fields (leaderboards per period/mode?). Field 0xfffe = additional key.
- Record values: type 1 = signed 32-bit integer in the low half of the 8 bytes, type 2 = 64-bit.
- Final op 0x8005: different format (contains float 1.0, possibly a rating), currently only logged.
- 0x51 after the match writes type 11 (fields 17–29: opponent history, e.g. field 18 = opponent name in ASCII).

### Quick match (FUN_001a52e0)
- Each player: 0x30 creates its own match (attributes {1:0},{2:0},{3:0x00320027 version},{5:user id},{7:1000 any level},{8:100}), then 0x33 searches with a filter (version, user id).
- No results → it waits as host and answers UDP pings only if they contain **its own match id** (the one received in 0xb0).
- Results → pings to entry+8 (IP) with entry+0 (match id); FUN_001a48f8 picks the entry with ping < 200 ms, losses < 3 and compatible values 3/4 (1000/100), then 0x31 to delete its own match and starts the P2P match.
- Size of the values at the end of the entry: sum of the requested result fields (FUN_001ecad8: numeric +8, 0x100000 +2·n, 0x200000 +2+n), aligned to 4. Quick search requests 4 numeric ones = 32 bytes.
- PCSX2 Sockets mode: the host has not yet sent anything from 23658, so the first incoming pings are dropped. On the second attempt (cancel and reopen on the guest) it works. On a real PS2 / normal network the problem should not occur.

### Player details and 2K Level
- **0x0f → 0x8e** (FUN_001eb7e0): per id {8B id, u32 positive, u32 neutral, u32 negative, u8 level, u8 tier}. This is the "FEEDBACK n (%)" on the player page: n = total, % = (positive+neutral)/total. Badge = FUN_0019a570: table Icon_Bronze_lv1 … Icon_Gold_lv3 at index tier·3 + level.
- **0x15 → 0x95** (FUN_001eba70): last online. u32 n, n × id → n × {8B id, date, u32 ?}. Date = u16 year, u8 day, u8 month (displayed month/day/year).
- **0x1c → 0x8f** (FUN_001eb8b0, 2K Level page): request 8B id + u32 maximum (15). Response: 4 × {u32 positive, neutral, negative} (total, last week, last month, last 3 months), u8 level, u8 tier, u32 n, n × {wstr rater, date, u8 rating, u8 comment, u8 level, u8 tier}. Note: the response is 0x8f, not 0x9c.
- **0x0e** (FUN_001f06f8, end of match): opponent rating = 8B rated id, u8 rating (0 positive, 1 neutral, 2 negative), u8 comment (0–3).
- Record field 0xffff in types 1–8 = leaderboard position: computed by the server.
- The badge rule is decided by the server (one step every 5 net positives): the original one is not in the client.

### Leagues — RPC 0x21 → 0xa1
- Request 0x21 (FUN_001ef4f8, flags 4): u32 code + structure. Response 0xa1 with the **same seq** as the request: u32 code + data, passed raw to the call's callback (the callback receives the data starting from the code). About forty codes (callers of FUN_001ef4f8).
- Offensive name check: 0x1b (u16 n, n × cstr) → 0x9b u32 (0 = accepted).
- League entry 0x68 bytes (client copy at 0x988978, built by FUN_0019f0d0 and the setters FUN_0019ee28…): name[0x30], owner[0x10], owner id 8B, +0x50 u32 **league id**, +0x54 u32 flags (request +0x6c), +0x58 −1, +0x5c (request +0x54), +0x5e members, +0x5f max members (request +0x4c), +0x60 u64 bit field: type (1 = league), state <<8 (0 open, 1 in progress, 2 finished), other settings.
- List columns: members/maximum; progress = full if members == maximum, then matchday, finished.

| code | caller → callback | request | response |
|---|---|---|---|
| 10 | FUN_0019f950 → FUN_0019f358 (my leagues) | 32 B name filter, 8B user id, u32 mode 2 | i32 n, n × entry |
| 9 | FUN_0019ea70 → FUN_0019e888 (join list) | as 10, mode 1 | i32 n, n × entry |
| 48 | FUN_0019f0d0 → FUN_0019ed18 (create) | 0x278 B: name, owner, id, settings, u32, u32 len, blob | i32 1, new entry |
| 15 | FUN_001a3b40 → FUN_001a37d8 (members) | u32 league id | i32 n, n × {cstr name[0x10], 8B id, u16 team, u16 admin, u32} |
| 28 | FUN_001a2150 → FUN_001a10c0 (league info) | u32 league id | i32 ≠0, member state (see below) |
| 3 | FUN_0018bbe8 → FUN_0018aa70 (join) | 8B user id, u32 league id, u32 team | i32 0 = ok |
| 4 | FUN_0019d950 → FUN_0019d8a8 (leave) | 8B user id, u32 league id, u32 | i32 1 |
| 11 | FUN_0018b150 → FUN_0018a818 (league entry) | u32 league id | i32 1, entry |
| 43 | FUN_001a1f70 → FUN_001a1018 (generate schedule, the calendar is created by the client) | 0x3168 B (u32 league id, …) | i32 ≠0 |
| 19 / 24 | FUN_0018be48 / FUN_0018adc8 (playoff status) | u32 league id | i32 n, n × 0x28 / n × 3 u32 |
| 13 | FUN_001a2bb0 → FUN_001a2a70 (standings) | u32 league id | i32 n, n × 0x20 {name[0x10], u32 team, u32 W, u32 L, u32} |
| 56 | FUN_001a1680 → FUN_001a07e0 (scores) | u32 league id, u32, u32 | i32 n, n × 0x18 |
| 30 / 31 | FUN_001a2338 / FUN_001a2260 → FUN_001a11b0 | 8B user id, … | i32 n, n × 0x28 |
| 38 | FUN_001a36d0 → FUN_001a30d8 (trades) | u32 league id | i32 n, n × 0x30 |
| 34 | FUN_001a03b0 → FUN_0019fdf8 (league roster) | u32 league id, u32 | i32 n, n × 8 |
| 40 / 41 | FUN_0018ba30 / FUN_0018baf0 (lineups: read / save) | u32 league id, u32 team [, u32 len, blob] | i32 len, blob / i32 ≠0 |

- League administrator = entry +0x48 (FUN_0019db40); only the administrator can enter before the schedule exists and generates it (FUN_0014e918). The league roster check uses 0x4b with name = league id, same response as `=roster=`.

### League games
- **28** response: i32 1, then 12 bytes of member state: u32 week (= games played + 1, sent back in codes 30/31), date u16 year / u16 month / u16 day, u8 +10, u8 +11. **+10 = current week** (the schedule starts there, FUN_0016f0a0; with 0 the challenge starts unranked, FUN_0018b780; otherwise FUN_0018e1f8 sends it as a league game). **+11 = number of weeks** (FUN_0016e098). The date is the week's "play by" deadline.
- **30/31** entries 0x28: {8B id A (home), 8B id B, u32 result 0/1/2, u32 match id, u32, u32 points A, u32 points B, u16 team A, u16 team B}. Reply only with the requested week: with all 82 games the client fails to load the standings. Code 30 = {u32 state +0, u32 displayed week}; code 31 = {8B id, u32 state +0, u32 0}, from which FUN_00163348 counts games with result ≠ 0 for "%d of %d Games Played" (the total is byte +0x5c of the league entry).
- **51** opponent list (FUN_001a1418): u32 n, n × {u32 match id, u32 bits 0-15 opponent team, 16-30 games remaining, **31 = home game**}. Bit 31 decides in FUN_0018b958 which team is at home: if the two consoles disagree they load different matches and time out after 20 s with a network error (FUN_00194b00 → FUN_00190168).
- **34** league roster: n × {u24 contract, u8, u16 player id, u16}. Empty = no players on court (FUN_00167190 clears the teams and fills them from here). The lineup blob (codes 40/41, 0x130 B) has 7 rows × 5 player ids and at 0x8c the roster {u32 n, 20 × 8 B}: if n = 0 the server rebuilds it from the row ids.
- **0x24** (league game start, like 0x53, no response): 8B match id, u32, u32 user id, u32 0, cstr name.
- **0x25** report (FUN_0018e1f8, called by FUN_00196570 at the end of the game): 8B match id, u16 ranked, then 0x20 B identical from both clients: u32 home team, u32 away team, u32 league id, u32 week, u32, u32 home points, u32 away points, u16, u16; if the game was completed ~2.5 KB follow (box score?). Incomplete game = 0-0. The client waits on "Sending game report" until **0xa5** {u32} arrives (callback FUN_0018d6d0). Quitting at halftime counts as a completed game with the score at that moment.

### Playoffs and end of season
- Playoff phase = byte **+10 of the member state set to 0** (code 28). The schedule then shows the bracket (FUN_0016f338 → FUN_0016eff0) and the lobby challenge starts the current series (FUN_0018c218).
- **19** bracket (FUN_0018be48 → FUN_0018ab18): i32 n, n × 0x28 {8B id A, 8B id B, u32 next match id, u16 team A, u16 team B, u8 series index, u8, u8 wins A, u8 wins B, u8, u8 series finished, u16 year/month/day, 4 pad}. Team 0xFFFF = empty slot.
- **24** (FUN_0018adc8 → FUN_0018ac98, called if "best of 1" or entry +0x5c == 1): i32 n, n × {u32 series index, u32 wins A, u32 wins B}, in the same order as 19.
- Series index (FUN_0018b8e0): v = 1, repeated (round + 6 − rounds) times v = v + 32 − v/2, plus the position within the round. Final 63, semifinals 61-62, quarterfinals 57-60, round of 16 49-56… Rounds (FUN_0018b808) from bits 24-29 of the entry (teams in the playoffs). Team A is at home when wins A + B is even.
- The bracket page (FUN_00183868) only has layouts for 64/32/16/8/4 teams (table 0x5274d8, FUN_00183108): with 2 it draws nothing. The server uses at least 4 slots and empty slots are byes.
- "Best of" = bits 16-19 of the entry (request +0x60). Games per season = entry +0x5c (request +0x54).
- Report of a playoff game: 0x25 with ranked = 0; the week field contains the series index and the field after it the match id sent in 19.
- League finished = state 2 in bits 8-11 of the entry.

### Trades and league mail
- **0x21 code 35** proposal (0x48 bytes): 8B my id, 8B other id, u32 league, u32 my team, u32 ?, 5 × i32 my players, 5 × i32 theirs (0xffff = empty) → i32 0 = ok.
- **36** action: u32 trade id, u32 action (1 accept, 2 withdraw/reject, 4 approve, 5 deny). Approval appends teams, 10 player ids and 10 u32. Response i32 ≠ 0 = ok.
- **37** (8B id, u32 league, u32) = the user's trades; **38** (u32 league) = trades awaiting approval. Entry 0x30: 8B from, 8B to, u32 id, 5 × u16, 5 × u16, 8 bytes.
- Admin approval is always required. **The admin is the u16 field after the team in the code 15 member entry**: if it is 0 the approve/reject menu does not appear (FUN_0019db50).
- When applying the trade the server moves the 8-byte roster entries (lineup blob, from 0x8c) between teams.
- **0x22** mail/news: 0 message list, 1 text, 2 send (subject/text encoded by the client as u16+1, the server returns them unchanged), 3 delete, 4 transaction log, 5 admin log, 6 publish news, 7 unread counters `{u32 league, u32 n}`, 11 forward to another member (push 0xa2). Push **0xa2 {8, league}** = new message.
- **Transaction log** (0x22 code 4, FUN_001829d8 → FUN_001828d8): request u32 league, u32 page, u32 rows (0x11 = 16 + 1 to detect whether a next page exists). Response u32 n, n × 0x18 {u32 id, u16 year, u8 month, u8 day, u8 hours, u8 min, u8 sec, u8, u32 type (0 ADD, 1 DROP, 2 TRADE, table 0x978da0), u32 team, u32 position of the player in that team's roster}. The server writes one TRADE row per traded player, with the receiving team.
- Week deadline (FUN_0016e238): the date comes from the code 28 member state (FUN_0016f0e0 copies it into the schedule). The server computes it as the day the week became current + days per week (request +0x58, bits 4-7 of the entry, 7 by default); for playoffs the same per round, including the dates in code 19.
- The admin can advance the schedule (FUN_0014f4f8) when all games of the week have been played: the request has not been observed yet.

### League settings, standings, schedule status
- **12** settings (FUN_0018c360 → FUN_0018af28): u32 league → i32 ok, 0x200 bytes. Only if it succeeds does the settings page (FUN_00160540 / FUN_0017e3c8) read difficulty (+0x55), minutes per quarter (+0x56), trades (+0x57 bit 0) and injuries (+0x57 bit 1) from the league entry.
- **1** save settings (FUN_0019da00, from FUN_001605c0): 0x20c bytes {u32 league, u32 flags = entry +0x54, u32, 0x200 bytes} → i32 1. The client then publishes a news item and reloads the entry with code 11. The server rewrites request +0x6c.
- **57** standings (FUN_0017dbe8 → FUN_001a2678 → FUN_001a14e0): u32 member state +0 → u32 n, n × 8 {u32 bits: 0-9 home points, 10-19 away points, 20-25 home result, 26-31 away result (2 = win), u16 home team, u16 away team}. FUN_0017da80 sums the statistics per team.
- **58** schedule status (FUN_0014e2c8 → FUN_001a2748): u32 member state +0 → u32 games played in the league. With fixed opponents (bits 32-35 = 1) the admin can advance when it equals games × max members / 2.
- **29** result assigned by the admin (Manage Schedule): 0x20 bytes {u32 home team, u32 away team, u32 league, u32 match index, u32 match id (= index + 1 from code 30), u32 home points, u32 away points, u16 home result, u16 away result}; results 2 = win, 3 = forfeit loss. Afterwards the game publishes the news item (0x22 code 6) and forwards it to the members (0x22 code 11). The server stores the result and updates the records.
- **League stats download** (Statistics menu, FUN_00431c48, at most every 300 s): message **0x26** {u32 league, u32 member state +0} → **0xa6**, then on success **0x27** (same fields) → **0xa7**. Response (FUN_001ebbe0): u16 n with bit 15 = last packet, n × {u32 key, u8 count, data}; the last packet ends with callback(0, 0). 0xa6: key = team, count × u32 team stats (FUN_001926f8, table 0x5284e8). 0xa7: key = player, count × {u8 stat < 0x11 (table 0x528460), u32 value} (FUN_001927a0). For now the server replies with empty lists.

### Friends
- **0x41** (after login) → **0xc1** friends list (FUN_001e9dd8): u32 n, n × {8B id, char name[16], u32 flags, u16, u64, u16 len, data}. Flags (FUN_0019bc20): 0x1 online, 0x2 in match, 0x10 joinable match, 0x200000 friend request received, 0x100000 request sent, 0x10000 / 0x20000 / 0x40000 / 0x80000 game invite sent / received / accepted / rejected.
- **0xc2** push, adds an entry: {8B id, wstr name, u32 flags}. **0xc3** push, friend status: {8B id, u32 flags (replaces only the low 16 bits, FUN_001e97f0), u16, u64, u16 len, data}.
- **0xc2 always adds** an entry (no duplicate check) and **0xc1 appends** to the list: the count resets to 0 only when the client sends 0x41.
- **0x40** (flags 2) operations (FUN_001eaa30 / FUN_001ed5c0): u32 op, 8B recipient id, rest. 0 friend request, 1 reject, 2 accept, 7 cancel request / remove friend, 8 block, 9 request by name (zero id + wstr name), 5 presence (zero id), 3 / 4 / 6 game invites. Response **0xc0** {u32 result, rest} to the callback in slot 0x2c (FUN_00158448: 0 = ok, otherwise the message is shown).
- Server push **0x40** {u32 op, 8B id} to the recipient (FUN_001e98a0, from dispatcher FUN_001e9dd8): 1 / 7 / 8 remove the entry, 2 request accepted (clears 0x100000), 3 invite received (0x20000 + notification), 4 invite rejected (0x80000), 5 invite withdrawn (clears 0x20000), 6 invite accepted (0x40000).
- 0x2f → 0xaf: another id list (max 100, 0x2d add / 0x2e remove), probably ignored users.
- The server keeps relationships in accounts.json `_friends` and sends 0xc3 to online friends on login, logout and status change (0x08).

### Direct game invite
- Op 0x40: **3** invite (FUN_001ed8b0, the inviter has just created the match with 0x30 and sets 0x10000 locally), **5** withdraw the invite (FUN_001ed938; zero id = all), **6** accept (FUN_001ed9b0), **4** reject (FUN_001ed820). No data besides the id.
- The game does not communicate the match itself: the server supplies it in the inviter's friend entry (0xc1 / 0xc3): flag 0x20000, u16 = title id **55576** (DAT_009a67f0, the same as in the packet header; FUN_001ed498 accepts only if it matches, otherwise "You must switch to the game this invite originated from"), u64 = the host's **match id**. Then it forwards op 3 with push 0x40.
- On accept (FUN_0019bf00 case 5 → FUN_0019d218): op 6, then search 0x33 with **a = 1**, a filter {u32 0, u32 8, u64 match id}; result values 3 × u64 + blob 0xb0 (u16 length + data, total rounded to 4). Value 2 must be the version (match attr 3, 0x320027: framerate << 16 | 0x27, FUN_00195dc0), otherwise "game version or video framerate is different". The server sends attr 1, 2, 3 and the attr 6 blob.
- The entry then goes into the connection list (0x9aa200, max 4, FUN_001f4bd8), host IP → P2P peer (FUN_00196da8, port 0x5c6a) and the game starts (FUN_001969e8). Other received invites are rejected automatically (op 4).
- **PCSX2 Sockets mode**: as with quick match, if the host has not yet sent anything from UDP 23658 the connection fails ("This game could not be started"). After a quick match or challenge in the same session the invite works.

### Week title overflow (IT/FR/DE)
- FUN_0016e238 writes the week selector title into a 0x40-byte buffer (0x9762c8, 32 UTF-16 characters) immediately followed by the selected week (0x976308). In Italian, French and German the text with the date exceeds 31 characters: the tail of the date overwrites the week ("20" of the year = 0x00300032 → week 3145778). This is a client bug, not a server issue; it goes away if the three strings are shortened.
- In the ITALIAN ELF data addresses are shifted by +0x3900 relative to ENGLISH (the difference in the start of .data); code addresses differ too, so functions have to be located by instruction pattern.
