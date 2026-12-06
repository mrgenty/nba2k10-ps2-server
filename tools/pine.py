"""
pine.py - Minimal PCSX2 PINE client (read EE memory of the running game).

Enable it in PCSX2: Settings > Advanced > "Enable PINE" (default slot 28011).
Usage: python tools/pine.py <addr> [len]   e.g. python tools/pine.py 0x9927f8 16
"""
import socket
import struct
import sys

MSG_READ8 = 0
MSG_READ64 = 3


def read(addr: int, n: int, port: int = 28011, timeout: float = 2.0) -> bytes:
    """Read n bytes of EE memory at addr (batched 64-bit reads + byte tail)."""
    cmds, plan = b"", []
    a = addr
    while a + 8 <= addr + n:
        cmds += struct.pack("<BI", MSG_READ64, a)
        plan.append(8)
        a += 8
    while a < addr + n:
        cmds += struct.pack("<BI", MSG_READ8, a)
        plan.append(1)
        a += 1
    msg = struct.pack("<I", len(cmds) + 4) + cmds
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(msg)
        hdr = b""
        while len(hdr) < 4:
            chunk = s.recv(4 - len(hdr))
            if not chunk:
                raise ConnectionError("PINE closed")
            hdr += chunk
        size = struct.unpack("<I", hdr)[0]
        body = b""
        while len(body) < size - 4:
            chunk = s.recv(size - 4 - len(body))
            if not chunk:
                raise ConnectionError("PINE closed")
            body += chunk
    if body[0] != 0:
        raise IOError(f"PINE error code {body[0]}")
    data = body[1:]
    out, p = b"", 0
    for size in plan:
        out += data[p:p + size]
        p += size
    return out


if __name__ == "__main__":
    addr = int(sys.argv[1], 0)
    n = int(sys.argv[2], 0) if len(sys.argv) > 2 else 16
    print(read(addr, n).hex(" "))
