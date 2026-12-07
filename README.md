# nba2k10-ps2-server

A replacement for the discontinued online services of **NBA 2K10** for PlayStation 2
(PAL, SLES-55576). It speaks the game's own protocol on TCP 3659, so an unmodified
game (plus the DNAS bypass below) can log in and play online again.

No game data is included or distributed. You need your own copy of the game.

## Status

| Feature | State |
|---|---|
| Account creation, login, user records | working |
| Online roster check | working |
| Lobbies, chat, challenges | working |
| Quick match | working |
| 1v1 online games (P2P, UDP 23658) | working |
| Leaderboards, win/loss records, player details | working |
| Leagues: schedule, standings, playoffs, trades, news, admin tools | working |
| Friends, presence, direct game invites | working |
| Tournaments | partial |
| Detailed league stats (box scores) | not implemented |

Tested on PCSX2; see [docs/FINDINGS.md](docs/FINDINGS.md) for
the protocol notes.

## Requirements

- Python 3.10+ (standard library only; the analysis helpers in `tools/` use
  `capstone`)
- The machine running the server must be reachable by the consoles on TCP 3659 and
  UDP 53 (DNS)

## Layout

```
server/
  k2_server.py      game server (TCP 3659)
  k2_crypto.py      handshake, framing and stream cipher
  sniffer.py        DNS responder (answers every name with this host) + port logger
  dnas_server.py    DNAS replay server (experimental)
  tls10.py          minimal TLS 1.0 / RC4-MD5 used by dnas_server.py
  wide_listener.py  port-range listener for protocol discovery
tools/
  iso_recon.py      ISO inventory and string scan
  elf.py, pine.py   ELF helpers, PCSX2 PINE memory reader
  ghidra/           headless Ghidra scripts used for the analysis
docs/FINDINGS.md    protocol and game internals
```

## Running the server

```sh
python server/sniffer.py --ip <server LAN IP>
python server/k2_server.py --accept-any
```

`sniffer.py` resolves the game's host names (`nba2k9eu.games.2ksports.com`) to the
server. Binding UDP 53 may require administrator rights. `--accept-any` creates
unknown accounts on first login. Data is kept in `data/accounts.json` and every
packet is logged to `logs/k2.log`.

## Client setup

Sony's DNAS servers are offline: the game only gets past DNAS authentication when
it is patched to skip it. Client patches are not distributed with this repository.

- **PCSX2**: Ethernet enabled, **Sockets** mode, DNS1 set manually to the server IP.
- **PlayStation 2**: in the game's network settings, set the primary DNS to the
  server IP.

## Known issues

- PCSX2 in Sockets mode only opens a UDP port after the guest has sent from it, so
  the first P2P connection to a host that has only been listening fails. Playing a
  quick match first works around it.
- Tournaments are only partially implemented.

## Legal

This project is not affiliated with or endorsed by 2K, Visual Concepts or Sony.
It contains no copyrighted game code or data.

## License

[AGPL-3.0](LICENSE). If you run a modified version of the server for other people,
make your changes available to them.
