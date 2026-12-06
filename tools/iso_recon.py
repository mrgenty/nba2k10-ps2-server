#!/usr/bin/env python3
"""
iso_recon.py - First-pass reconnaissance of a PS2 game ISO (no dependencies).

What it does:
  1. Reads the ISO9660 filesystem and lists every file.
  2. Reads SYSTEM.CNF to find the boot executable (SLUS_xxx.xx / SLES_xxx.xx).
  3. Extracts the boot ELF, all IRX modules and small text/config files to <out>/extracted.
  4. Scans the extracted executables for network-related strings
     (hostnames, URLs, IPs, GameSpy / DNAS markers, ports) and writes <out>/report.md.
  5. With --full it also streams the whole ISO looking for hostnames/URLs
     (catches names hidden in data archives).

Usage:
  python tools/iso_recon.py path/to/NBA2K10.iso [--out recon] [--full]
"""
import argparse
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

SECTOR = 2048

# --------------------------------------------------------------------------- ISO9660


def read_sector(f, lba, count=1):
    f.seek(lba * SECTOR)
    return f.read(SECTOR * count)


def parse_dir_records(data):
    i = 0
    while i < len(data):
        length = data[i]
        if length == 0:
            # Records do not cross sector boundaries: jump to the next sector.
            i = (i // SECTOR + 1) * SECTOR
            continue
        rec = data[i : i + length]
        lba = struct.unpack_from("<I", rec, 2)[0]
        size = struct.unpack_from("<I", rec, 10)[0]
        flags = rec[25]
        name_len = rec[32]
        name = rec[33 : 33 + name_len]
        i += length
        if name in (b"\x00", b"\x01"):
            continue
        name = name.decode("ascii", "replace").split(";")[0]
        yield name, lba, size, bool(flags & 0x02)


def walk_iso(f):
    pvd = read_sector(f, 16)
    if pvd[1:6] != b"CD001":
        sys.exit("Not an ISO9660 image (no CD001 at sector 16).")
    root = pvd[156:190]
    root_lba = struct.unpack_from("<I", root, 2)[0]
    root_size = struct.unpack_from("<I", root, 10)[0]
    files = []
    stack = [("", root_lba, root_size)]
    seen = set()
    while stack:
        path, lba, size = stack.pop()
        if lba in seen:
            continue
        seen.add(lba)
        data = read_sector(f, lba, (size + SECTOR - 1) // SECTOR)[:size]
        for name, clba, csize, is_dir in parse_dir_records(data):
            full = f"{path}/{name}"
            if is_dir:
                stack.append((full, clba, csize))
            else:
                files.append((full, clba, csize))
    return sorted(files)


def read_file(f, lba, size):
    f.seek(lba * SECTOR)
    return f.read(size)


# --------------------------------------------------------------------------- string scanning

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
HOST_RE = re.compile(
    rb"(?i)\b(?:[a-z0-9-]+\.)+(?:com|net|org|jp|co\.uk|eu|info|biz|us|tv)\b"
)
URL_RE = re.compile(rb"(?i)\b(?:https?|ftp)://[\x21-\x7e]+")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")

KEYWORDS = {
    "gamespy": rb"(?i)gamespy|gsmsalg|natneg|peerchat|gpcm|gpsp|\\gamename\\|\\secretkey\\|master\.|available\.",
    "dnas": rb"(?i)dnas|gate1|auth[-_]?file|\.dnas",
    "2k / vc": rb"(?i)2ksports|2k sports|visual ?concepts|take-?two|2kgames|vcnet|2k\.com",
    "ea / other middleware": rb"(?i)fesl|theater|ea\.com|dirtysock|quazal|rendez-?vous|ubi\.com|sce-?net|lobby",
    "network calls": rb"(?i)\b(?:connect|sendto|recvfrom|gethostbyname|inet_addr|socket|ps2ip|dns)\b",
    "http": rb"(?i)HTTP/1\.[01]|GET /|POST /|User-Agent|Content-Length|Host: ",
    "ssl / crypto": rb"(?i)\bssl\b|tls|rsa|rc4|md5|sha1|certificate|BEGIN CERT",
    "online ui": rb"(?i)online|leaderboard|ranked|matchmak|buddy|friend list|login|password|account",
}
KEYWORD_RES = {k: re.compile(v) for k, v in KEYWORDS.items()}


UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def iter_strings(blob):
    """ASCII strings plus UTF-16LE strings (the game keeps its UI text and
    server hostname in UTF-16), all returned as ASCII bytes."""
    for m in ASCII_RE.finditer(blob):
        yield m.group()
    for m in UTF16_RE.finditer(blob):
        yield m.group()[::2]


def scan_strings(blob):
    hits = defaultdict(set)
    for s in iter_strings(blob):
        text = s.decode("ascii")
        for h in HOST_RE.findall(s):
            hits["hostnames"].add(h.decode().lower())
        for u in URL_RE.findall(s):
            hits["urls"].add(u.decode())
        for ip in IP_RE.findall(s):
            parts = [int(p) for p in ip.split(b".")]
            if all(p <= 255 for p in parts) and parts[0] not in (0,):
                hits["ip addresses"].add(ip.decode())
        for cat, rx in KEYWORD_RES.items():
            if rx.search(s):
                hits[cat].add(text[:200])
    return hits


def stream_scan_hosts(f, total):
    """Scan the whole image in chunks for hostnames / URLs."""
    hosts, urls = Counter(), Counter()
    chunk = 8 * 1024 * 1024
    overlap = 256
    f.seek(0)
    prev = b""
    done = 0
    while True:
        data = f.read(chunk)
        if not data:
            break
        buf = prev + data
        for h in HOST_RE.findall(buf):
            hosts[h.decode().lower()] += 1
        for u in URL_RE.findall(buf):
            urls[u.decode()] += 1
        prev = buf[-overlap:]
        done += len(data)
        print(f"\r  full scan {done * 100 // max(total, 1):3d}%", end="", file=sys.stderr)
    print(file=sys.stderr)
    return hosts, urls


# --------------------------------------------------------------------------- main

TEXT_EXT = {".CNF", ".CFG", ".INI", ".TXT", ".XML", ".DAT_TXT"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("iso", type=Path)
    ap.add_argument("--out", type=Path, default=Path("recon"))
    ap.add_argument("--full", action="store_true", help="also stream-scan the whole ISO for hostnames/URLs")
    args = ap.parse_args()

    out = args.out
    ext_dir = out / "extracted"
    ext_dir.mkdir(parents=True, exist_ok=True)

    with args.iso.open("rb") as f:
        files = walk_iso(f)
        listing = "\n".join(f"{size:>12,}  {path}" for path, _, size in files)
        (out / "files.txt").write_text(listing + "\n", encoding="utf-8")
        print(f"{len(files)} files in image -> {out / 'files.txt'}")

        by_upper = {p.upper(): (p, lba, size) for p, lba, size in files}
        boot = None
        cnf = by_upper.get("/SYSTEM.CNF")
        if cnf:
            text = read_file(f, cnf[1], cnf[2]).decode("ascii", "replace")
            (ext_dir / "SYSTEM.CNF").write_text(text, encoding="utf-8")
            m = re.search(r"BOOT2\s*=\s*cdrom0:\\?([^;\s]+)", text, re.I)
            if m:
                boot = "/" + m.group(1).replace("\\", "/").upper()
        print(f"boot executable: {boot or 'NOT FOUND'}")

        targets = []
        executables = set()
        for path, lba, size in files:
            up = path.upper()
            ext = Path(up).suffix
            # NBA 2K10 keeps the real game ELFs in extensionless files (ENGLISH., ITALIAN., ...),
            # so detect ELFs by magic number, not by name.
            is_elf = size < 64_000_000 and read_file(f, lba, 4) == b"\x7fELF"
            if is_elf or up == boot or ext == ".IRX":
                executables.add(path)
                targets.append((path, lba, size))
            elif ext in TEXT_EXT and size < 1_000_000:
                targets.append((path, lba, size))

        report = ["# ISO recon report", "", f"Image: `{args.iso.name}`", f"Boot ELF: `{boot}`", ""]
        all_hits = defaultdict(lambda: defaultdict(set))
        for path, lba, size in targets:
            data = read_file(f, lba, size)
            dest = ext_dir / path.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            if path in executables:
                for cat, vals in scan_strings(data).items():
                    for v in vals:
                        all_hits[cat][v].add(path)

        report.append("## Extracted executables / modules")
        report += [f"- `{p}` ({s:,} bytes)" for p, _, s in targets]
        report.append("")

        order = ["hostnames", "urls", "ip addresses"] + list(KEYWORDS)
        for cat in order:
            vals = all_hits.get(cat)
            if not vals:
                continue
            report.append(f"## {cat} ({len(vals)})")
            report.append("```")
            for v in sorted(vals)[:400]:
                srcs = ", ".join(sorted(Path(s).name for s in vals[v]))
                report.append(f"{v}    [{srcs}]")
            if len(vals) > 400:
                report.append(f"... {len(vals) - 400} more")
            report.append("```")
            report.append("")

        if args.full:
            total = args.iso.stat().st_size
            hosts, urls = stream_scan_hosts(f, total)
            report.append("## Full-image scan: hostnames")
            report.append("```")
            report += [f"{n:>6}  {h}" for h, n in hosts.most_common(300)]
            report.append("```")
            report.append("## Full-image scan: URLs")
            report.append("```")
            report += [f"{n:>6}  {u}" for u, n in urls.most_common(300)]
            report.append("```")

    (out / "report.md").write_text("\n".join(report) + "\n", encoding="utf-8")
    print(f"report -> {out / 'report.md'}")
    hosts = sorted(all_hits.get("hostnames", {}))
    if hosts:
        print("hostnames found in executables:")
        for h in hosts:
            print("  ", h)


if __name__ == "__main__":
    main()
