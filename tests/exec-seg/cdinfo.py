#!/usr/bin/env python3
"""Print the executable segment fields of a Mach-O code signature.

Usage: cdinfo.py FILE...

Stdlib only, independent of signapple. For each architecture slice it finds
LC_CODE_SIGNATURE and prints the CodeDirectory fields next to the __TEXT
segment and file type they are derived from.
"""
import struct
import sys

LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
MH_MAGIC_64 = 0xFEEDFACF
MH_EXECUTE = 2
FAT_MAGIC = 0xCAFEBABE
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CD_VERSION_EXEC_SEG = 0x20400
# Byte range of execSegBase, execSegLimit and execSegFlags in a CodeDirectory.
EXEC_SEG_FIELDS = slice(64, 88)
FILETYPES = {2: "MH_EXECUTE", 6: "MH_DYLIB", 8: "MH_BUNDLE"}
CPUS = {0x01000007: "x86_64", 0x0100000C: "arm64"}


def slices(data):
    """Yield each architecture slice of a thin or universal Mach-O file."""
    (magic_be,) = struct.unpack(">I", data[:4])
    if magic_be != FAT_MAGIC:
        yield data
        return
    (count,) = struct.unpack(">I", data[4:8])
    for i in range(count):
        _, _, offset, size, _ = struct.unpack(">5I", data[8 + 20 * i : 28 + 20 * i])
        yield data[offset : offset + size]


def code_directory(macho, sig_offset, sig_size):
    """Return the first CodeDirectory blob of an embedded signature, or None."""
    blob = macho[sig_offset : sig_offset + sig_size]
    magic, _, count = struct.unpack(">3I", blob[:12])
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise ValueError(f"unexpected signature magic {magic:#x}")
    for i in range(count):
        _, offset = struct.unpack(">2I", blob[12 + 8 * i : 20 + 8 * i])
        blob_magic, length = struct.unpack(">2I", blob[offset : offset + 8])
        if blob_magic == CSMAGIC_CODEDIRECTORY:
            return blob[offset : offset + length]
    return None


def parse(macho):
    """Return cpu, filetype, __TEXT (fileoff, filesize) and CodeDirectory of a slice."""
    magic, cputype, _, filetype, ncmds, _, _, _ = struct.unpack("<8I", macho[:32])
    if magic != MH_MAGIC_64:
        raise ValueError("not a 64-bit little-endian Mach-O")
    text = sig = None
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<2I", macho[pos : pos + 8])
        if cmd == LC_SEGMENT_64:
            if macho[pos + 8 : pos + 24].rstrip(b"\0") == b"__TEXT":
                text = struct.unpack("<2Q", macho[pos + 40 : pos + 56])
        elif cmd == LC_CODE_SIGNATURE:
            sig = struct.unpack("<2I", macho[pos + 8 : pos + 16])
        pos += cmdsize
    return {
        "cpu": CPUS.get(cputype, hex(cputype)),
        "filetype": filetype,
        "text": text,
        "cd": code_directory(macho, *sig) if sig else None,
    }


def exec_seg(cd):
    """Return (execSegBase, execSegLimit, execSegFlags), or None if the version lacks them."""
    (version,) = struct.unpack(">I", cd[8:12])
    if version < CD_VERSION_EXEC_SEG:
        return None
    return struct.unpack(">3Q", cd[EXEC_SEG_FIELDS])


def describe(info):
    out = f"{info['cpu']} {FILETYPES.get(info['filetype'], info['filetype'])}"
    text = info["text"]
    out += f" | __TEXT fileoff={text[0]} filesize={text[1]}" if text else " | no __TEXT"
    cd = info["cd"]
    if cd is None:
        return out + " | unsigned"
    version, flags = struct.unpack(">2I", cd[8:16])
    out += f" | CodeDirectory v={version:#x} flags={flags:#x}"
    fields = exec_seg(cd)
    if fields is None:
        return out + " (no exec seg fields in this version)"
    return out + " execSegBase={} execSegLimit={} execSegFlags={:#x}".format(*fields)


if __name__ == "__main__":
    for path in sys.argv[1:]:
        with open(path, "rb") as f:
            data = f.read()
        for macho in slices(data):
            print(f"{path.rsplit('/', 1)[-1]}: {describe(parse(macho))}")
