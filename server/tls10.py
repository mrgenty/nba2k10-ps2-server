"""
tls10.py - Minimal TLS 1.0 *server* for 2004-era PS2 clients.

Modern OpenSSL builds no longer offer RC4 / 3DES, which is all the PS2 SSL
stack (DNAS and the game's own SSLeay) speaks. This module implements just
enough of TLS 1.0 (RFC 2246) server-side:

  * SSLv2-compatible ClientHello (what the PS2 sends) or a normal TLS ClientHello
  * RSA key exchange, cipher suites RC4-MD5 (0x0004) and RC4-SHA (0x0005)
  * no resumption, no client certificates, no renegotiation

Needs pycryptodome.
"""
import hashlib
import hmac
import os
import struct
import base64
import re

from Crypto.Cipher import ARC4, PKCS1_v1_5
from Crypto.PublicKey import RSA

RC4_MD5, RC4_SHA = 0x0004, 0x0005
SUITES = {RC4_MD5: hashlib.md5, RC4_SHA: hashlib.sha1}
VERSION = b"\x03\x01"

CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA = 20, 21, 22, 23
HS_CLIENT_HELLO, HS_SERVER_HELLO, HS_CERTIFICATE, HS_SERVER_DONE = 1, 2, 11, 14
HS_CLIENT_KEX, HS_FINISHED = 16, 20


class TLSError(Exception):
    pass


def _p_hash(hfn, secret, seed, n):
    out, a = b"", seed
    while len(out) < n:
        a = hmac.new(secret, a, hfn).digest()
        out += hmac.new(secret, a + seed, hfn).digest()
    return out[:n]


def prf(secret, label, seed, n):
    half = (len(secret) + 1) // 2
    s1, s2 = secret[:half], secret[len(secret) - half :]
    md5 = _p_hash(hashlib.md5, s1, label + seed, n)
    sha = _p_hash(hashlib.sha1, s2, label + seed, n)
    return bytes(a ^ b for a, b in zip(md5, sha))


def load_pem_certs(*paths):
    ders = []
    for p in paths:
        text = open(p, encoding="ascii").read()
        for m in re.finditer(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S):
            ders.append(base64.b64decode("".join(m.group(1).split())))
    return ders


class _Dir:
    """One direction of the record layer."""

    def __init__(self):
        self.cipher = None
        self.mac_key = None
        self.hfn = None
        self.seq = 0

    def protect(self, ctype, data):
        if self.cipher is None:
            return data
        mac = hmac.new(self.mac_key, struct.pack(">QB2sH", self.seq, ctype, VERSION, len(data)) + data, self.hfn).digest()
        self.seq += 1
        return self.cipher.encrypt(data + mac)

    def unprotect(self, ctype, data):
        if self.cipher is None:
            return data
        plain = self.cipher.decrypt(data)
        n = self.hfn().digest_size
        body, mac = plain[:-n], plain[-n:]
        want = hmac.new(self.mac_key, struct.pack(">QB2sH", self.seq, ctype, VERSION, len(body)) + body, self.hfn).digest()
        self.seq += 1
        if not hmac.compare_digest(mac, want):
            raise TLSError("bad record MAC")
        return body


class TLS10Connection:
    def __init__(self, sock, cert_ders, rsa_key, log=print):
        self.sock = sock
        self.certs = cert_ders
        self.key = rsa_key
        self.log = log
        self.rx, self.tx = _Dir(), _Dir()
        self.transcript = b""
        self.hs_buf = b""
        self.app_buf = b""
        self.suite = None

    # ---------------------------------------------------------------- record I/O
    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise TLSError("connection closed")
            buf += chunk
        return buf

    def _read_record(self):
        hdr = self._recv_exact(5)
        ctype, ver, length = hdr[0], hdr[1:3], struct.unpack(">H", hdr[3:5])[0]
        body = self.rx.unprotect(ctype, self._recv_exact(length))
        if ctype == CT_ALERT:
            raise TLSError(f"client alert level={body[0]} desc={body[1]}")
        return ctype, body

    def _write_record(self, ctype, data):
        for i in range(0, max(len(data), 1), 16384):
            frag = self.tx.protect(ctype, data[i : i + 16384])
            self.sock.sendall(struct.pack(">B2sH", ctype, VERSION, len(frag)) + frag)

    def _send_hs(self, htype, body):
        msg = struct.pack(">B", htype) + struct.pack(">I", len(body))[1:] + body
        self.transcript += msg
        return msg

    def _read_hs(self):
        while True:
            if len(self.hs_buf) >= 4:
                n = struct.unpack(">I", b"\0" + self.hs_buf[1:4])[0]
                if len(self.hs_buf) >= 4 + n:
                    msg, self.hs_buf = self.hs_buf[: 4 + n], self.hs_buf[4 + n :]
                    return msg[0], msg[4:], msg
            ctype, body = self._read_record()
            if ctype != CT_HANDSHAKE:
                raise TLSError(f"expected handshake, got record type {ctype}")
            self.hs_buf += body

    # ---------------------------------------------------------------- handshake
    def _read_client_hello(self):
        first = self._recv_exact(2)
        if first[0] & 0x80 and first[0] != CT_HANDSHAKE:  # SSLv2-compatible ClientHello
            length = ((first[0] & 0x7F) << 8) | first[1]
            msg = self._recv_exact(length)
            if msg[0] != 1:
                raise TLSError("not an SSLv2 CLIENT-HELLO")
            cs_len, sid_len, ch_len = struct.unpack(">HHH", msg[3:9])
            specs = msg[9 : 9 + cs_len]
            challenge = msg[9 + cs_len + sid_len : 9 + cs_len + sid_len + ch_len]
            suites = [int.from_bytes(specs[i : i + 3], "big") for i in range(0, cs_len, 3)]
            suites = [s for s in suites if s <= 0xFFFF]
            self.transcript += msg
            self.client_random = challenge.rjust(32, b"\0")[-32:]
            self.log(f"  SSLv2-style ClientHello, version {msg[1]}.{msg[2]}")
            return suites
        # regular TLS record
        rest = self._recv_exact(3)
        length = struct.unpack(">H", rest[1:3])[0]
        self.hs_buf += self._recv_exact(length)
        htype, body, _raw = self._read_hs()
        if htype != HS_CLIENT_HELLO:
            raise TLSError("expected ClientHello")
        self.transcript += _raw
        self.client_random = body[2:34]
        p = 34
        p += 1 + body[p]
        cs_len = struct.unpack(">H", body[p : p + 2])[0]
        return [struct.unpack(">H", body[p + 2 + i : p + 4 + i])[0] for i in range(0, cs_len, 2)]

    def handshake(self):
        offered = self._read_client_hello()
        suite = next((s for s in (RC4_MD5, RC4_SHA) if s in offered), None)
        if suite is None:
            raise TLSError(f"no common cipher in {[hex(s) for s in offered]}")
        self.suite = suite
        self.server_random = struct.pack(">I", 0) + os.urandom(28)

        out = self._send_hs(HS_SERVER_HELLO, VERSION + self.server_random + b"\x00" + struct.pack(">HB", suite, 0))
        chain = b"".join(struct.pack(">I", len(c))[1:] + c for c in self.certs)
        out += self._send_hs(HS_CERTIFICATE, struct.pack(">I", len(chain))[1:] + chain)
        out += self._send_hs(HS_SERVER_DONE, b"")
        self._write_record(CT_HANDSHAKE, out)

        htype, body, raw = self._read_hs()
        if htype != HS_CLIENT_KEX:
            raise TLSError(f"expected ClientKeyExchange, got {htype}")
        self.transcript += raw
        enc = body[2:] if struct.unpack(">H", body[:2])[0] == len(body) - 2 else body
        pre = PKCS1_v1_5.new(self.key).decrypt(enc, None)
        if not pre or len(pre) != 48:
            raise TLSError("could not decrypt premaster secret")

        self.master = prf(pre, b"master secret", self.client_random + self.server_random, 48)
        hfn = SUITES[suite]
        mac_len = hfn().digest_size
        kb = prf(self.master, b"key expansion", self.server_random + self.client_random, 2 * mac_len + 32)
        c_mac, s_mac = kb[:mac_len], kb[mac_len : 2 * mac_len]
        c_key, s_key = kb[2 * mac_len : 2 * mac_len + 16], kb[2 * mac_len + 16 :]

        ctype, body = self._read_record()
        if ctype != CT_CCS:
            raise TLSError("expected ChangeCipherSpec")
        self.rx.cipher, self.rx.mac_key, self.rx.hfn = ARC4.new(c_key), c_mac, hfn

        expected = self._finished(b"client finished")
        htype, body, raw = self._read_hs()
        if htype != HS_FINISHED or body != expected:
            raise TLSError("client Finished mismatch")
        self.transcript += raw

        self._write_record(CT_CCS, b"\x01")
        self.tx.cipher, self.tx.mac_key, self.tx.hfn = ARC4.new(s_key), s_mac, hfn
        fin = self._finished(b"server finished")
        self._write_record(CT_HANDSHAKE, self._send_hs(HS_FINISHED, fin))
        return {RC4_MD5: "RC4-MD5", RC4_SHA: "RC4-SHA"}[suite]

    def _finished(self, label):
        h = hashlib.md5(self.transcript).digest() + hashlib.sha1(self.transcript).digest()
        return prf(self.master, label, h, 12)

    # ---------------------------------------------------------------- app data
    def recv(self, n=65536):
        while not self.app_buf:
            try:
                ctype, body = self._read_record()
            except TLSError as e:
                if "closed" in str(e) or "alert" in str(e):
                    return b""
                raise
            if ctype == CT_APPDATA:
                self.app_buf += body
        out, self.app_buf = self.app_buf[:n], self.app_buf[n:]
        return out

    def sendall(self, data):
        self._write_record(CT_APPDATA, data)

    def close(self):
        try:
            self._write_record(CT_ALERT, b"\x01\x00")  # close_notify
        except OSError:
            pass
        self.sock.close()


def load_server_identity(cert_pem, key_pem, *chain_pems):
    return load_pem_certs(cert_pem, *chain_pems), RSA.import_key(open(key_pem).read())
