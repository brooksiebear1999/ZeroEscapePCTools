#!/usr/bin/env python3
"""
ze_archive.py - inspect and repack ze1_data.bin (Zero Escape: The Nonary Games, 999),
including edited files that are BIGGER than the originals.

Usage:
    python ze_archive.py info   ze1_data.bin
    python ze_archive.py get    ze1_data.bin 0x9f13 out.sir          # decrypt one entry (compare with QuickBMS's output)
    python ze_archive.py repack ze1_data.bin edited_folder new_ze1_data.bin

The format (read from aluigi's zero_escape_nonary.bms):
  * Everything is XOR-"encrypted" with a keystream:  byte p of a region = ((rel + p) & 0xFF) ^ keybyte[p % 4]
    where rel is the position the keystream starts at and key is a 32-bit value.
  * Header, 0x20 bytes at file start (key 0xFABACEDA, rel 0): "bin.", u32 o1, u32 o2, u64 o3, u64 o4 (o3 == o4).
  * Index = file bytes [o2, o4), key 0xFABACEDA, rel = o2.  Inside it: u32 table_offset, u32 file_count, and at
    table_offset one 32-byte entry per file:  u64 offset, u32 key, u32 size, u32 xsize, u32 id, u32 flags, u32 dummy
  * File data is at (o4 + offset), `size` bytes, encrypted with that entry's own key, rel 0. xsize != 0 means compressed.
  * QuickBMS names the extracted files by entry number in hex: 00009f13.sir is entry 0x9f13.

repack never touches the original: it copies it to the new file name, then writes your edited files into the copy.
A file that is not bigger than its original goes in place; a bigger one is appended at the end of the archive and
its index entry is pointed at the new location. The index is re-encrypted and written back.
"""
import math
import os
import re
import shutil
import struct
import sys

KEY_ZE1 = 0xFABACEDA
ENTRY = struct.Struct("<QIIIIII")        # offset, key, size, xsize, id, flags, dummy  (32 bytes)


def xor_stream(data: bytes, key: int, rel: int) -> bytes:
    """XOR data with the Nonary Games keystream (the same call encrypts and decrypts)."""
    n = len(data)
    if n == 0:
        return b""
    kb = key.to_bytes(4, "little")
    block = bytes(((rel + p) & 0xFF) ^ kb[p & 3] for p in range(256))   # pattern repeats every 256 bytes
    s = (block * (n // 256 + 1))[:n]
    return (int.from_bytes(data, "little") ^ int.from_bytes(s, "little")).to_bytes(n, "little")


class Archive:
    def __init__(self, path, key=KEY_ZE1):
        self.path, self.key = path, key
        with open(path, "rb") as f:
            hdr = xor_stream(f.read(0x20), key, 0)
            if hdr[:4] != b"bin.":
                raise ValueError("not a Nonary Games archive (or wrong key): header did not decrypt to 'bin.'")
            self.o1, self.o2 = struct.unpack_from("<II", hdr, 4)
            self.o3, self.o4 = struct.unpack_from("<QQ", hdr, 12)
            f.seek(self.o2)
            self.index = bytearray(xor_stream(f.read(self.o4 - self.o2), key, self.o2))
        self.table_off, self.count = struct.unpack_from("<II", self.index, 0)
        if self.table_off + 32 * self.count > len(self.index):
            raise ValueError("index table does not fit in the index region")

    def entry(self, i):
        return list(ENTRY.unpack_from(self.index, self.table_off + 32 * i))

    def set_entry(self, i, e):
        ENTRY.pack_into(self.index, self.table_off + 32 * i, *e)

    def read(self, i):
        off, key, size, xsize, *_ = self.entry(i)
        if xsize:
            raise ValueError("entry 0x%x is compressed (xsize=%d); not supported" % (i, xsize))
        with open(self.path, "rb") as f:
            f.seek(self.o4 + off)
            return xor_stream(f.read(size), key, 0)


# ------------------------------------------------------------------ commands
def cmd_info(path):
    a = Archive(path)
    print("header: o1=0x%x o2=0x%x o3=0x%x o4=0x%x (o3==o4: %s)" % (a.o1, a.o2, a.o3, a.o4, a.o3 == a.o4))
    print("entries:", a.count)
    es = [a.entry(i) for i in range(a.count)]
    comp = sum(1 for e in es if e[3])
    print("compressed entries (xsize != 0):", comp)
    offs = [e[0] for e in es if e[2]]
    g = 0
    for o in offs:
        g = math.gcd(g, o)
    print("offset alignment (gcd of all offsets): 0x%x" % g)
    fsize = os.path.getsize(path)
    spans = sorted((e[0], e[0] + e[2]) for e in es if e[2])
    overlaps = sum(1 for x, y in zip(spans, spans[1:]) if y[0] < x[1])
    gaps = sum(y[0] - x[1] for x, y in zip(spans, spans[1:]) if y[0] > x[1])
    print("overlapping entries:", overlaps, "| total gap bytes between entries:", gaps)
    print("last entry ends at file offset 0x%x, file size is 0x%x (%+d)" % (
        a.o4 + spans[-1][1], fsize, fsize - (a.o4 + spans[-1][1])))
    for i in (0, 1, 0x9ec3, 0x9f13):
        if i < a.count:
            e = a.entry(i)
            print("entry 0x%x: offset=0x%x size=%d xsize=%d id=0x%x flags=0x%x" % (i, e[0], e[2], e[3], e[4], e[5]))
    for i in (0x9f13,):
        if i < a.count and not a.entry(i)[3]:
            print("entry 0x%x starts with %r" % (i, a.read(i)[:4]))


def cmd_get(path, num, out):
    a = Archive(path)
    i = int(num, 16) if num.lower().startswith("0x") or re.fullmatch(r"[0-9a-fA-F]+", num) and not num.isdigit() else int(num)
    data = a.read(i)
    open(out, "wb").write(data)
    print("wrote %s (%d bytes), starts with %r" % (out, len(data), data[:4]))


def cmd_repack(src, folder, dst):
    a = Archive(src)
    changes = []
    for fn in sorted(os.listdir(folder)):
        m = re.fullmatch(r"([0-9a-fA-F]{1,8})(\..*)?", fn)
        if not m:
            print("skipping %s (name is not <hex number>.<ext>)" % fn)
            continue
        i = int(m.group(1), 16)
        if i >= a.count:
            raise SystemExit("%s: entry number 0x%x is beyond the archive's %d entries" % (fn, i, a.count))
        new = open(os.path.join(folder, fn), "rb").read()
        e = a.entry(i)
        if e[3]:
            raise SystemExit("%s: entry is compressed in the archive; not supported" % fn)
        old_magic = a.read(i)[:4]
        if old_magic != new[:4]:
            raise SystemExit("%s: starts with %r but entry 0x%x in the archive starts with %r - wrong file?" % (
                fn, new[:4], i, old_magic))
        changes.append((i, new))
    if not changes:
        raise SystemExit("no usable files found in " + folder)
    # alignment for appended files: what the archive already uses
    g = 0
    for i in range(a.count):
        e = a.entry(i)
        if e[2]:
            g = math.gcd(g, e[0])
    align = g if 1 < g <= 0x1000 else 16
    print("copying %s -> %s ..." % (src, dst))
    shutil.copyfile(src, dst)
    with open(dst, "r+b") as f:
        for i, new in changes:
            e = a.entry(i)
            enc = xor_stream(new, e[1], 0)
            if len(new) <= e[2]:
                f.seek(a.o4 + e[0])
                f.write(enc)
                where = "in place"
            else:
                f.seek(0, os.SEEK_END)
                end = f.tell()
                start = -(-(end - a.o4) // align) * align + a.o4
                f.write(b"\0" * (start - end))
                f.write(enc)
                e[0] = start - a.o4
                where = "appended at 0x%x" % start
            e[2] = len(new)
            a.set_entry(i, e)
            print("entry 0x%x: %d bytes, %s" % (i, len(new), where))
        f.seek(a.o2)
        f.write(xor_stream(bytes(a.index), a.key, a.o2))
    # verify
    b = Archive(dst)
    for i, new in changes:
        if b.read(i) != new:
            raise SystemExit("verification FAILED for entry 0x%x" % i)
    print("verified: %d edited file(s) read back correctly from %s" % (len(changes), dst))


def main(argv):
    try:
        if len(argv) >= 3 and argv[1] == "info":
            return cmd_info(argv[2]) or 0
        if len(argv) >= 5 and argv[1] == "get":
            return cmd_get(argv[2], argv[3], argv[4]) or 0
        if len(argv) >= 5 and argv[1] == "repack":
            return cmd_repack(argv[2], argv[3], argv[4]) or 0
    except (ValueError, OSError) as e:
        print("Error:", e)
        return 1
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
