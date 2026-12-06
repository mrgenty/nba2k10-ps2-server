"""
k2_crypto.py - Crypto and framing of the NBA 2K10 (PS2) online protocol on TCP 3659.

Reverse engineered from ENGLISH. (SLES-55576), net module 0x1e8xxx-0x1f1xxx:

Handshake (client state 2, FUN_001ef018):
    the server sends 16 bytes. The client decrypts them with Blowfish-ECB, key =
    ASCII "12345678901234567890123456789012" (UTF-16 string at 0x90c912),
    32-bit halves read LITTLE-endian (the PS2 loads them as native words).
    The 16 plain bytes are the session key: both the send stream (0x9a6848) and
    the receive stream (0x9a6a08) are seeded with it (FUN_001e9228).

Stream cipher (FUN_001e9228 / FUN_001e90c8):
    additive lagged-Fibonacci generator over 55 64-bit words (lags 55/24, indices
    start at 54/23), seeded through the LCG x*0x19660d+0x3c6ef35f. Every byte is
    XORed with (low32(sum) % 255) + 1.

Packet (FUN_001eacd8 sends, FUN_001ef018 receives): 8-byte header + payload,
    the whole thing passed through the stream cipher.
    word0 (LE) = type | payload_len << 8 (20 bits) | flags << 28
    u16  id (client sends its DAT_009a67f0)
    u8   sequence 1..0xfe (client), not checked on receive except type 0xa1
    u8   checksum of the plain payload: c = 0xff; c = b * (c ^ b) for each byte
Payload fields are little-endian; strings are NUL-terminated.

Login challenge (packet 0x83, FUN_001ebbe0):
    client: Blowfish-decrypt(payload, key = SHA1(password + "NETMARE2")) in place,
    then sends packet 3 with MD5(decrypted payload).
"""
import hashlib
import struct

from Crypto.Cipher import Blowfish

M32 = 0xFFFFFFFF
M64 = (1 << 64) - 1
HANDSHAKE_KEY = b"12345678901234567890123456789012"
CHALLENGE_SALT = b"NETMARE2"


def _swap32(b: bytes) -> bytes:
    return b"".join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


def bf_le(key: bytes):
    """Blowfish-ECB with little-endian 32-bit halves, like the PS2 code."""
    bf = Blowfish.new(key, Blowfish.MODE_ECB)

    class _BF:
        @staticmethod
        def encrypt(data: bytes) -> bytes:
            return _swap32(bf.encrypt(_swap32(data)))

        @staticmethod
        def decrypt(data: bytes) -> bytes:
            return _swap32(bf.decrypt(_swap32(data)))

    return _BF


def handshake_blob(session_key: bytes) -> bytes:
    """The 16 bytes the server sends first; the client will decrypt to session_key."""
    assert len(session_key) == 16
    return bf_le(HANDSHAKE_KEY).encrypt(session_key)


class K2Stream:
    def __init__(self, key16: bytes):
        k = struct.unpack("<4I", key16)

        def lcg(x):
            return (x * 0x19660D + 0x3C6EF35F) & M32

        t, x = [], k[0]
        for _ in range(32):
            x = lcg(x)
            t.append(x)
        u5 = lcg(x)
        u7 = u5
        e = []
        for _ in range(55):
            u7 = lcg(u7)
            u2 = t[u5 >> 27]
            t[u5 >> 27] = u7
            u7 = lcg(u7)
            u5 = t[u2 >> 27]
            t[u2 >> 27] = u7
            e.append(((u2 ^ k[1]) << 32) | (u5 ^ k[2]))
        e[t[u5 >> 27] % 55] |= 1
        self.e, self.i, self.j = e, 0x36, 0x17
        for _ in range(k[3] % 255 + 255):
            self.next()

    def next(self) -> int:
        v = (self.e[self.i] + self.e[self.j]) & M64
        self.e[self.i] = v
        self.j = self.j - 1 if self.j > 0 else 0x36
        self.i = self.i - 1 if self.i > 0 else 0x36
        return ((v & M32) % 255 + 1) & 0xFF

    def xor(self, data: bytes) -> bytes:
        return bytes(b ^ self.next() for b in data)


def checksum(payload: bytes) -> int:
    c = 0xFF
    for b in payload:
        c = (b * (c ^ b)) & 0xFF
    return c


def build_packet(ptype: int, payload: bytes = b"", flags: int = 0, pid: int = 0, seq: int = 0) -> bytes:
    """Plain (not yet encrypted) packet."""
    word0 = (ptype & 0xFF) | (len(payload) & 0xFFFFF) << 8 | (flags & 0xF) << 28
    return struct.pack("<IHBB", word0, pid, seq, checksum(payload)) + payload


def parse_header(hdr: bytes):
    word0, pid, seq, csum = struct.unpack("<IHBB", hdr[:8])
    return {"type": word0 & 0xFF, "len": (word0 >> 8) & 0xFFFFF, "flags": word0 >> 28,
            "id": pid, "seq": seq, "csum": csum}


class Reader:
    def __init__(self, data: bytes):
        self.d, self.p = data, 0

    def u8(self):
        self.p += 1
        return self.d[self.p - 1]

    def u16(self):
        self.p += 2
        return struct.unpack_from("<H", self.d, self.p - 2)[0]

    def u32(self):
        self.p += 4
        return struct.unpack_from("<I", self.d, self.p - 4)[0]

    def raw(self, n):
        self.p += n
        return self.d[self.p - n:self.p]

    def cstr(self):
        end = self.d.index(b"\0", self.p)
        s = self.d[self.p:end]
        self.p = end + 1
        return s.decode("latin-1")

    def wstr(self):
        """UTF-16LE string terminated by 00 00 (FUN_001f1108)."""
        end = self.p
        while self.d[end:end + 2] != bytes(2):
            end += 2
        s = self.d[self.p:end].decode("utf-16-le")
        self.p = end + 2
        return s

    def rest(self):
        return self.d[self.p:]


class Writer:
    def __init__(self):
        self.b = bytearray()

    def u8(self, v):
        self.b += struct.pack("<B", v)
        return self

    def u16(self, v):
        self.b += struct.pack("<H", v)
        return self

    def u32(self, v):
        self.b += struct.pack("<I", v & M32)
        return self

    def raw(self, v):
        self.b += v
        return self

    def cstr(self, s):
        self.b += s.encode("latin-1") + b"\0"
        return self

    def wstr(self, s):
        self.b += s.encode("utf-16-le") + bytes(2)
        return self

    def bytes(self):
        return bytes(self.b)


def challenge_responses(password: str, challenge: bytes):
    """Possible answers of the client to a 0x83 challenge (SHA1 byte order not yet verified)."""
    h = hashlib.sha1(password.encode("latin-1") + CHALLENGE_SALT).digest()
    out = {}
    for name, key in (("sha1-be", h), ("sha1-le", _swap32(h))):
        plain = bf_le(key).decrypt(challenge)
        out[name] = hashlib.md5(plain).digest()
    return out


if __name__ == "__main__":
    # self-test: a simulated client/server pair must agree.
    import os
    sk = os.urandom(16)
    blob = handshake_blob(sk)
    assert bf_le(HANDSHAKE_KEY).decrypt(blob) == sk
    cli_send, srv_recv = K2Stream(sk), K2Stream(sk)
    pkt = build_packet(1, Writer().u32(0x20040615).cstr("abc").u32(0).u32(0).bytes(), flags=4, seq=1)
    wire = cli_send.xor(pkt)
    plain = srv_recv.xor(wire)
    h = parse_header(plain)
    assert h["type"] == 1 and h["flags"] == 4 and plain[8:] == pkt[8:]
    print("ok", h, "first stream bytes", K2Stream(bytes(16)).xor(bytes(8)).hex())
