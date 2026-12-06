"""Small helpers to load the NBA 2K10 game ELF (incl. the .dnas overlay) and disassemble it."""
import struct
import capstone

class Elf:
    def __init__(self, path):
        self.d = open(path, "rb").read()
        d = self.d
        shoff, = struct.unpack_from("<I", d, 0x20)
        shnum, shstrndx = struct.unpack_from("<HH", d, 0x30)
        shs = [struct.unpack_from("<IIIIIIIIII", d, shoff + i * 40) for i in range(shnum)]
        st = shs[shstrndx]
        self.sections = {}
        for s in shs:
            name = d[st[4] + s[0]:].split(b"\0")[0].decode()
            if s[1] == 1 and s[3]:
                self.sections[name] = (s[3], s[4], s[5])  # vaddr, fileoff, size
        self.md = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64 + capstone.CS_MODE_LITTLE_ENDIAN)
        self.md.skipdata = True
        self.md.detail = False

    def sec_of(self, va):
        for n, (a, o, s) in self.sections.items():
            if a <= va < a + s:
                return n, a, o
        return None

    def read(self, va, n):
        _, a, o = self.sec_of(va)
        return self.d[o + va - a:o + va - a + n]

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]

    def dis(self, va, n_insn):
        return list(self.md.disasm(self.read(va, n_insn * 4), va))

    def words(self, name):
        a, o, s = self.sections[name]
        for i in range(0, s - 3, 4):
            yield a + i, struct.unpack_from("<I", self.d, o + i)[0]

    def utf16(self, va, maxlen=200):
        b = self.read(va, maxlen * 2)
        return b.decode("utf-16le", "replace").split("\0")[0]

    def cstr(self, va, maxlen=200):
        return self.read(va, maxlen).split(b"\0")[0].decode("latin1")
