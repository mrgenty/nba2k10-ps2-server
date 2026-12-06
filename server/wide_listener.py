#!/usr/bin/env python3
"""
wide_listener.py - Listen on a whole port range (TCP and UDP) to discover which
port a client uses. Logs the first bytes of every connection / datagram to the
console and logs/wide.log. Ports already in use are skipped silently.

Uses asyncio (IOCP on Windows), so it is not bound by select()'s 512-socket limit.

Usage: python server/wide_listener.py [--from 1024] [--to 49151] [--no-udp]
"""
import argparse
import asyncio
import datetime as dt
import socket
from pathlib import Path

LOG = Path(__file__).resolve().parent.parent / "logs" / "wide.log"


def log(msg):
    line = f"[{dt.datetime.now():%H:%M:%S.%f}"[:-3] + f"] {msg}"
    print(line, flush=True)
    LOG.parent.mkdir(exist_ok=True)
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def hexdump(b):
    return "\n".join(
        f"  {i:04x}  {b[i:i+16].hex(' '):<48} {''.join(chr(c) if 32 <= c < 127 else '.' for c in b[i:i+16])}"
        for i in range(0, len(b), 16)
    )


def tcp_handler(port):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername")
        log(f"TCP:{port} connect from {peer[0]}:{peer[1]}")
        try:
            while True:
                data = await asyncio.wait_for(reader.read(65536), timeout=120)
                if not data:
                    break
                log(f"TCP:{port} <- {len(data)} bytes\n{hexdump(data)}")
        except (asyncio.TimeoutError, ConnectionError):
            pass
        log(f"TCP:{port} closed")
        writer.close()

    return handle


class UDP(asyncio.DatagramProtocol):
    def __init__(self, port):
        self.port = port

    def datagram_received(self, data, addr):
        log(f"UDP:{self.port} <- {addr[0]}:{addr[1]} {len(data)} bytes\n{hexdump(data)}")


def make_sock(kind, bind, port):
    s = socket.socket(socket.AF_INET, kind)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        s.bind((bind, port))
        if kind == socket.SOCK_STREAM:
            s.listen(4)
        s.setblocking(False)
        return s
    except OSError:
        s.close()
        return None


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="lo", type=int, default=1024)
    ap.add_argument("--to", dest="hi", type=int, default=49151)
    ap.add_argument("--no-udp", action="store_true")
    ap.add_argument("--bind", default="0.0.0.0")
    args = ap.parse_args()

    loop = asyncio.get_running_loop()
    tcp = udp = 0
    for port in range(args.lo, args.hi + 1):
        s = make_sock(socket.SOCK_STREAM, args.bind, port)
        if s:
            await asyncio.start_server(tcp_handler(port), sock=s)
            tcp += 1
        if not args.no_udp:
            u = make_sock(socket.SOCK_DGRAM, args.bind, port)
            if u:
                await loop.create_datagram_endpoint(lambda p=port: UDP(p), sock=u)
                udp += 1
    log(f"wide listener ready: {tcp} TCP + {udp} UDP ports in {args.lo}-{args.hi}")
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
