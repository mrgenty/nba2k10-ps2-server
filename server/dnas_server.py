#!/usr/bin/env python3
"""
dnas_server.py - DNAS replacement server (Python port of the DNASrep idea).

The PS2 DNAS client talks HTTPS (TLS 1.0 / old ciphers) to
gate1.<region>.dnas.playstation.org and POSTs a binary query. Real Sony answers,
captured by the "DNAS forever" project and shipped with DNASrep
(https://github.com/FogNo23/DNASrep, AGPL-3.0), are replayed:

  * .../v2.5_i-connect : game id = query[0x2c:0x34]; the stored answer is
    re-encrypted with keys derived from the query (3DES-like chain + XOR).
  * .../v2.5_others    : game id = query[0x1b:0x23]; stored answer sent as is.

Answers are looked up as packets/<gameid hex>_<first 4 bytes hex>. Every
request is logged (with the game id) so unknown games can be identified.

Needs: pip install pycryptodome ; a DNASrep checkout in vendor/DNASrep.
Usage:  python server/dnas_server.py [--region eu] [--port 443]
"""
import argparse
import datetime as dt
import hashlib
import socket
import sys
import threading
from pathlib import Path

from Crypto.Cipher import DES

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tls10 import TLS10Connection, TLSError, load_server_identity  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DNASREP = ROOT / "vendor" / "DNASrep"
LOG_DIR = ROOT / "logs"

# Fixed "envelope" keyset used by the DNAS server (from DNASrep).
ENVELOPE = tuple(bytes.fromhex(h) for h in ("eb711416cb0ab016", "ae190174b5ce6339", "7b01b91880145e34", "c510a6400a9b022f"))


def log(msg):
    line = f"[{dt.datetime.now():%H:%M:%S}] {msg}"
    print(line, flush=True)
    LOG_DIR.mkdir(exist_ok=True)
    with (LOG_DIR / "dnas.log").open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def encrypt3(data: bytearray, offset, length, k1, k2, k3, seed):
    e1, d2, e3 = DES.new(k1, DES.MODE_ECB), DES.new(k2, DES.MODE_ECB), DES.new(k3, DES.MODE_ECB)
    chain = seed
    for i in range(0, length, 8):
        block = bytes(a ^ b for a, b in zip(data[offset + i : offset + i + 8], chain))
        enc = e3.encrypt(d2.decrypt(e1.encrypt(block)))
        data[offset + i : offset + i + 8] = enc
        chain = enc
    return data


def answer_connect(query: bytes, packets: Path):
    game_id, qtype = query[0x2C:0x34], query[0:4]
    name = f"{game_id.hex()}_{qtype.hex()}"
    stored = packets / name
    if not stored.exists():
        return name, None
    chk1 = hashlib.sha1(query[0x34 : 0x34 + 0x100]).digest()
    chk2 = hashlib.sha1(query[0x48 : 0x48 + 0xEC]).digest()
    full = chk2[:20] + chk1[:12]
    k1, k2, k3, seed = full[0:8], full[8:16], full[16:24], full[24:32]
    data = bytearray(stored.read_bytes())
    if len(data) < 0x28 + 0x120:
        log(f"  capture {name} is only {len(data)} bytes, sending it unencrypted")
        return name, bytes(data)
    encrypt3(data, 0xC8, 0x20, k1, k2, k3, seed)
    encrypt3(data, 0x28, 0x120, *ENVELOPE)
    return name, bytes(data)


def answer_others(query: bytes, packets: Path):
    game_id, qtype = query[0x1B:0x23], query[0:4]
    name = f"{game_id.hex()}_{qtype.hex()}"
    stored = packets / name
    return name, (stored.read_bytes() if stored.exists() else None)


def read_http(conn):
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None, None, buf
        buf += chunk
    head, body = buf.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    headers = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in lines[1:] if ":" in l)}
    length = int(headers.get("content-length", "0"))
    while len(body) < length:
        chunk = conn.recv(4096)
        if not chunk:
            break
        body += chunk
    return lines[0], headers, body


def handle(conn, addr, region_dir):
    packets = region_dir / "packets"
    try:
        request_line, headers, body = read_http(conn)
        if request_line is None:
            log(f"{addr[0]} closed before sending a request")
            return
        log(f"{addr[0]} {request_line}  host={headers.get('host')}  body={len(body)} bytes")
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        (LOG_DIR / f"dnas_query_{stamp}.bin").write_bytes(body)

        if "i-connect" in request_line:
            name, reply = answer_connect(body, packets)
        elif "others" in request_line:
            name, reply = answer_others(body, packets)
        else:
            name, reply = "?", None
        if reply is None:
            log(f"  NO capture for {name}  -> sending error.raw")
            reply = (region_dir / "error.raw").read_bytes()
        else:
            log(f"  replaying {name} ({len(reply)} bytes)")
        conn.sendall(
            b"HTTP/1.0 200 OK\r\nContent-Type: image/gif\r\n"
            + f"Content-Length: {len(reply)}\r\n\r\n".encode()
            + reply
        )
    except (TLSError, OSError) as e:
        log(f"{addr[0]} error: {e}")
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--region", choices=["eu", "us", "jp"], default="eu")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=443)
    args = ap.parse_args()

    etc = DNASREP / "etc" / "dnas"
    region_dir = DNASREP / "www" / "dnas" / {"eu": "eu-gw", "us": "us-gw", "jp": "gai-gw"}[args.region]

    # Leaf + the fake "VeriSign" CA as chain, as DNASrep's Apache config does.
    certs, key = load_server_identity(
        etc / f"cert-{args.region}.pem", etc / f"cert-{args.region}-key.pem", etc / "ca-cert.pem"
    )

    srv = socket.create_server((args.bind, args.port))
    log(f"DNAS server ({args.region}) on tcp/{args.port}, {len(list((region_dir / 'packets').iterdir()))} captures")
    while True:
        raw, addr = srv.accept()
        raw.settimeout(30)
        threading.Thread(target=serve, args=(raw, addr, certs, key, region_dir), daemon=True).start()


def serve(raw, addr, certs, key, region_dir):
    log(f"{addr[0]} TCP connect")
    conn = TLS10Connection(raw, certs, key, log=log)
    try:
        log(f"  TLS 1.0 ok: {conn.handshake()}")
    except (TLSError, OSError, ValueError) as e:
        log(f"  TLS handshake failed: {e}")
        raw.close()
        return
    handle(conn, addr, region_dir)


if __name__ == "__main__":
    main()
