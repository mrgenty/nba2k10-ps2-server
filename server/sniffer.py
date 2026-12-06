#!/usr/bin/env python3
"""
sniffer.py - "Honeypot" server for the discovery phase.

Runs two things at once (standard library only):

  * A tiny DNS server (UDP 53) that answers EVERY A query with this PC's IP
    and logs the name. Point the PS2 / PCSX2 DNS at this PC and you learn
    exactly which servers the game is looking for.

  * Catch-all listeners on a list of TCP and UDP ports. Every connection /
    datagram is logged as a hex dump to logs/<timestamp>_<proto><port>.log
    and printed to the console. Nothing is answered (except an optional
    banner), so we see the very first bytes the game sends.

Default ports are the classic GameSpy ones plus HTTP/HTTPS; add more with
--tcp / --udp once the DNS log or Wireshark shows others.

Usage (as Administrator on Windows, ports < 1024 need it on some setups):
  python server/sniffer.py --ip 192.168.1.50
  python server/sniffer.py --ip 192.168.1.50 --tcp 80 443 29900 --udp 27900
  python server/sniffer.py --no-dns            # if PCSX2's internal DNS/hosts is used
"""
import argparse
import asyncio
import datetime as dt
import socket
import struct
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent.parent / "logs"

# GameSpy-era defaults: 80 http, 443 https/DNAS, 6667 peerchat, 28910 master (tcp),
# 29900 gpcm, 29901 gpsp, 29920 gamestats; UDP 27900 qr/available, 27901 natneg.
DEFAULT_TCP = [80, 443, 6667, 28910, 29900, 29901, 29920]
DEFAULT_UDP = [27900, 27901, 3658]


def now():
    return dt.datetime.now().strftime("%H:%M:%S.%f")[:-3]


def hexdump(data, width=16):
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:06x}  {hx:<{width * 3}} {asc}")
    return "\n".join(lines)


class Logger:
    def __init__(self):
        LOG_DIR.mkdir(exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.path = LOG_DIR / f"session_{stamp}.log"
        self.fh = self.path.open("a", encoding="utf-8")

    def __call__(self, tag, msg, data=None):
        line = f"[{now()}] {tag:<10} {msg}"
        if data:
            line += f"  ({len(data)} bytes)\n" + hexdump(data)
        print(line, flush=True)
        self.fh.write(line + "\n")
        self.fh.flush()


log = None


# --------------------------------------------------------------------------- DNS


def parse_qname(packet, offset):
    labels = []
    while True:
        n = packet[offset]
        if n == 0:
            return ".".join(labels), offset + 1
        if n & 0xC0 == 0xC0:  # compression pointer (rare in queries)
            ptr = struct.unpack_from(">H", packet, offset)[0] & 0x3FFF
            name, _ = parse_qname(packet, ptr)
            labels.append(name)
            return ".".join(labels), offset + 2
        labels.append(packet[offset + 1 : offset + 1 + n].decode("ascii", "replace"))
        offset += 1 + n


class DNSProtocol(asyncio.DatagramProtocol):
    def __init__(self, answer_ip, overrides):
        self.answer_ip = answer_ip
        self.overrides = overrides

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        try:
            tid, flags, qd = struct.unpack_from(">HHH", data, 0)
            if qd < 1:
                return
            name, off = parse_qname(data, 12)
            qtype, qclass = struct.unpack_from(">HH", data, off)
            question = data[12 : off + 4]
        except (struct.error, IndexError):
            log("DNS", f"malformed query from {addr[0]}", data)
            return

        ip = self.overrides.get(name.lower(), self.answer_ip)
        if qtype == 1:  # A
            log("DNS", f"{addr[0]} asks A {name}  ->  {ip}")
            answer = (
                b"\xc0\x0c"  # pointer to qname
                + struct.pack(">HHIH", 1, 1, 60, 4)
                + socket.inet_aton(ip)
            )
            header = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0)
        else:
            log("DNS", f"{addr[0]} asks type {qtype} {name}  ->  empty")
            answer = b""
            header = struct.pack(">HHHHHH", tid, 0x8180, 1, 0, 0, 0)
        self.transport.sendto(header + question + answer, addr)


# --------------------------------------------------------------------------- catch-all TCP / UDP


def make_tcp_handler(port, banner):
    async def handle(reader, writer):
        peer = writer.get_extra_info("peername")
        log(f"TCP:{port}", f"connect from {peer[0]}:{peer[1]}")
        if banner:
            writer.write(banner)
            await writer.drain()
            log(f"TCP:{port}", "sent banner", banner)
        try:
            while True:
                data = await asyncio.wait_for(reader.read(65536), timeout=120)
                if not data:
                    break
                log(f"TCP:{port}", f"<- {peer[0]}", data)
        except (asyncio.TimeoutError, ConnectionError):
            pass
        log(f"TCP:{port}", f"closed {peer[0]}:{peer[1]}")
        writer.close()

    return handle


class UDPCatchAll(asyncio.DatagramProtocol):
    def __init__(self, port):
        self.port = port

    def datagram_received(self, data, addr):
        log(f"UDP:{self.port}", f"<- {addr[0]}:{addr[1]}", data)


# --------------------------------------------------------------------------- main


def guess_lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


async def main():
    global log
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ip", default=None, help="IP the DNS hands out (default: this PC's LAN IP)")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--tcp", type=int, nargs="*", default=DEFAULT_TCP)
    ap.add_argument("--udp", type=int, nargs="*", default=DEFAULT_UDP)
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--no-dns", action="store_true")
    ap.add_argument("--map", nargs="*", default=[], metavar="HOST=IP", help="per-host DNS overrides")
    ap.add_argument("--banner", default=None, help="text sent on every TCP connect (\\n allowed)")
    args = ap.parse_args()

    log = Logger()
    ip = args.ip or guess_lan_ip()
    overrides = dict(m.lower().split("=", 1) for m in args.map)
    banner = args.banner.encode().decode("unicode_escape").encode() if args.banner else None
    loop = asyncio.get_running_loop()

    log("INFO", f"answer IP {ip}, log file {log.path}")
    if not args.no_dns:
        try:
            await loop.create_datagram_endpoint(
                lambda: DNSProtocol(ip, overrides), local_addr=(args.bind, args.dns_port)
            )
            log("INFO", f"DNS listening on udp/{args.dns_port}")
        except OSError as e:
            log("WARN", f"DNS udp/{args.dns_port} failed: {e}")

    for port in args.tcp:
        try:
            await asyncio.start_server(make_tcp_handler(port, banner), args.bind, port)
            log("INFO", f"listening tcp/{port}")
        except OSError as e:
            log("WARN", f"tcp/{port} failed: {e}")
    for port in args.udp:
        try:
            await loop.create_datagram_endpoint(lambda p=port: UDPCatchAll(p), local_addr=(args.bind, port))
            log("INFO", f"listening udp/{port}")
        except OSError as e:
            log("WARN", f"udp/{port} failed: {e}")

    log("INFO", "ready - start the game and go online (Ctrl+C to stop)")
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
