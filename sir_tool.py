#!/usr/bin/env python3
"""
sir_tool.py - extract and rebuild the text in Zero Escape: The Nonary Games
"SIR1" script files (e.g. 00009f13.sir from ze1_data.bin).

Usage:
    python sir_tool.py check   00009f13.sir               # self-test: parse + rebuild, must be identical
    python sir_tool.py extract 00009f13.sir script.tsv    # make an editable text file
    python sir_tool.py build   script.tsv   new.sir       # rebuild a .sir from the edited text file
    python sir_tool.py build   script.tsv   new.sir --original old.sir   # ...and report size change

File layout (worked out from the sample file, see notes at the bottom):
    0x00  "SIR1"
    0x04  u64  o1   offset of the pointer table
    0x0C  u64  o2   offset of the relocation list
    0x14  string block: null-terminated strings, back to back (0xAA padding to 4 bytes)
    o1    pointer table: one u64 per string (absolute file offset),
          then 16 zero bytes, a u64 "root" pointer (= o1), 24 zero bytes, 0xAA padding to 16
    o2    relocation list: the file position of every pointer (4, 12, each table
          entry, the root pointer) stored as gaps between positions, each gap as a
          7-bit variable-length number (high bit = "more bytes follow"), ended by 0x00,
          then 0xAA padding up to a multiple of 16 bytes.
Strings come in groups of four: ID, type (Talk/Narration/Select), speaker, text.
"""
import re
import struct
import sys

FIELDS = 4
SPECIAL = {b"\x82\x72": "'", b"\x82\x63": '"'}   # engine's apostrophe / quote glyphs (inferred from context)
SPECIAL_REV = {v: k for k, v in SPECIAL.items()}
TAG_RE = re.compile(r"<([0-9a-fA-F]{4}|[0-9a-fA-F]{2})>")


# ---------------------------------------------------------------- text codec
def decode_text(raw: bytes) -> str:
    out, i = [], 0
    while i < len(raw):
        b = raw[i]
        if b < 0x80:
            if 0x20 <= b < 0x7F and chr(b) not in "<'\"":
                out.append(chr(b))
            else:
                out.append("<%02x>" % b)          # control chars, <, and literal ' "
            i += 1
            continue
        n = 2 if (0x81 <= b <= 0x9F or 0xE0 <= b <= 0xFC) and i + 1 < len(raw) else 1
        chunk = raw[i:i + n]
        i += n
        if chunk in SPECIAL:
            out.append(SPECIAL[chunk])
        elif chunk[0] == 0x87:                    # engine control codes (colour/font/pause...)
            out.append("<%s>" % chunk.hex())
        else:
            try:
                ch = chunk.decode("cp932")
                if ch.encode("cp932") != chunk or not ch.isprintable():
                    raise ValueError
                out.append(ch)
            except (UnicodeDecodeError, ValueError):
                out.append("".join("<%02x>" % c for c in chunk))
    return "".join(out)


def encode_text(s: str) -> bytes:
    out, pos = bytearray(), 0
    while pos < len(s):
        m = TAG_RE.match(s, pos)
        if m:
            out += bytes.fromhex(m.group(1))
            pos = m.end()
            continue
        ch = s[pos]
        pos += 1
        if ch in SPECIAL_REV:
            out += SPECIAL_REV[ch]
        elif ord(ch) < 0x80:
            if ch == "<" or not (0x20 <= ord(ch) < 0x7F):
                raise ValueError("write '<' as <3c> and other control chars as <xx>: %r" % ch)
            out.append(ord(ch))
        else:
            try:
                out += ch.encode("cp932")
            except UnicodeEncodeError:
                raise ValueError("character %r cannot be stored in this game's text encoding" % ch)
    return bytes(out)


# ---------------------------------------------------------------- SIR parse/build
def read_varint_list(tail: bytes):
    pos = i = 0
    locs = []
    while tail[i] != 0:
        v = 0
        while True:
            b = tail[i]
            i += 1
            v = (v << 7) | (b & 0x7F)
            if not b & 0x80:
                break
        pos += v
        locs.append(pos)
    return locs


def write_varint(v: int) -> bytes:
    parts = [v & 0x7F]
    v >>= 7
    while v:
        parts.append((v & 0x7F) | 0x80)
        v >>= 7
    return bytes(reversed(parts))


def parse_sir(d: bytes):
    if d[:4] != b"SIR1":
        raise ValueError("not a SIR1 file")
    o1, o2 = struct.unpack_from("<QQ", d, 4)
    locs = read_varint_list(d[o2:])
    if locs[:2] != [4, 12]:
        raise ValueError("unexpected relocation list")
    ptr_locs = locs[2:-1]
    ptrs = [struct.unpack_from("<Q", d, p)[0] for p in ptr_locs]
    strings = [d[p:d.index(b"\0", p)] for p in ptrs]
    if len(strings) % FIELDS:
        raise ValueError("string count is not a multiple of %d" % FIELDS)
    return [strings[i:i + FIELDS] for i in range(0, len(strings), FIELDS)]


def build_sir(records) -> bytes:
    strings = [s for r in records for s in r]
    body = bytearray()
    ptrs = []
    for s in strings:
        ptrs.append(20 + len(body))
        body += s + b"\0"
    body += b"\xaa" * (-(20 + len(body)) % 4)
    o1 = 20 + len(body)
    table = b"".join(struct.pack("<Q", p) for p in ptrs)
    root_loc = o1 + len(table) + 16
    table += b"\0" * 16 + struct.pack("<Q", o1) + b"\0" * 24
    o2 = (o1 + len(table) + 15) // 16 * 16
    table += b"\xaa" * (o2 - o1 - len(table))
    locs = [4, 12] + [o1 + 8 * k for k in range(len(ptrs))] + [root_loc]
    tail, prev = bytearray(), 0
    for l in locs:
        tail += write_varint(l - prev)
        prev = l
    tail += b"\0"
    out = bytearray(b"SIR1" + struct.pack("<QQ", o1, o2)) + body + table + tail
    out += b"\xaa" * (-len(out) % 16)
    return bytes(out)


# ---------------------------------------------------------------- TSV
HEADER = ("# id<TAB>type<TAB>speaker<TAB>text  -- edit ONLY the text column (and speaker if you must).\n"
          "# Keep every line, keep the 3 tabs. <xxxx>/<xx> are raw engine codes: leave them as they are.\n")


def to_tsv(records) -> str:
    lines = [HEADER]
    for r in records:
        lines.append("\t".join(decode_text(f) for f in r) + "\n")
    return "".join(lines)


def from_tsv(text: str):
    recs = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) != FIELDS:
            raise ValueError("line %d: expected %d tab-separated columns, found %d" % (n, FIELDS, len(cols)))
        try:
            recs.append([encode_text(c) for c in cols])
        except ValueError as e:
            raise ValueError("line %d (%s): %s" % (n, cols[0], e))
    return recs


# ---------------------------------------------------------------- CLI
def main(argv):
    if len(argv) < 3 or argv[1] not in ("check", "extract", "build"):
        print(__doc__)
        return 1
    cmd = argv[1]
    if cmd == "build":
        recs = from_tsv(open(argv[2], encoding="utf-8").read())
        data = build_sir(recs)
        parse_sir(data)                          # sanity check: our own output must parse
        open(argv[3], "wb").write(data)
        print("wrote %s: %d records, %d bytes" % (argv[3], len(recs), len(data)))
        if "--original" in argv:                 # compare size with the untouched file
            orig = len(open(argv[argv.index("--original") + 1], "rb").read())
            delta = len(data) - orig
            print("original is %d bytes -> new file is %s%d bytes %s" % (
                orig, "+" if delta >= 0 else "", delta,
                "(BIGGER than the original)" if delta > 0 else "(same size or smaller)"))
        return 0
    d = open(argv[2], "rb").read()
    recs = parse_sir(d)
    if cmd == "extract":
        open(argv[3], "w", encoding="utf-8", newline="\n").write(to_tsv(recs))
        print("wrote %s: %d records" % (argv[3], len(recs)))
        return 0
    # check
    same_raw = build_sir(recs) == d
    same_tsv = build_sir(from_tsv(to_tsv(recs))) == d
    print("records:", len(recs))
    print("rebuild from parsed data is byte-identical:", same_raw)
    print("rebuild after text round-trip is byte-identical:", same_tsv)
    return 0 if same_raw and same_tsv else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
