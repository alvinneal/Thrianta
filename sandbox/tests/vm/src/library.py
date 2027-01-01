"""A shared library that says so when its code runs, which is as soon as it is loaded.
Made byte by byte, as the test systems have no compiler."""
import os, struct

SAYS = "AGENT CODE RAN"


def library(only_in_memory=False):
    """`only_in_memory`: no part of the file is mapped as code. Its second part is empty
    in the file, writable and executable. The loader makes it out of nothing, and then
    writes the code there itself, as relocations."""
    said = (SAYS + "\n").encode()
    # write(1, said, len(said))
    X86 = os.uname().machine == "x86_64"
    code = (b"\xb8\x01\0\0\0\xbf\x01\0\0\0\x48\x8d\x35\x08\0\0\0\xba" + struct.pack("<I", len(said))
            + b"\x0f\x05\xc3" + said)
    if not X86:  # mov x0, 1; adr x1, said; mov x2, len; mov x8, 64; svc 0; ret
        code = struct.pack("<6I", 0xD2800020, 0x100000A1, 0xD2800002 | len(said) << 5, 0xD2800808, 0xD4000001, 0xD65F03C0) + said
    code += bytes(-len(code) % 8)
    at, symbols, strings, table, moves, dynamic = 0x1000, 0x200, 0x240, 0x250, 0x280, 0x800
    words = struct.unpack(f"<{len(code) // 8}Q", code) if only_in_memory else ()
    out = bytearray(at)

    def put(where, form, *values):
        struct.pack_into("<" + form, out, where, *values)

    put(0, "16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 3, 62 if X86 else 183, 1, 0, 64, 0, 0, 64, 56, 4, 0, 0, 0)
    size = 0 if only_in_memory else len(code)
    entries = [(12, at), (4, table), (5, strings), (6, symbols), (10, 1), (11, 24)]
    if words:
        entries += [(7, moves), (8, 24 * len(words)), (9, 24)]
    for n, part in enumerate((
        (1, 6, 0, 0, 0, at, at, 0x1000),
        (1, 7 if only_in_memory else 5, at, at, at, size, len(code), 0x1000),
        (2, 6, dynamic, dynamic, dynamic, 16 * (len(entries) + 1), 16 * (len(entries) + 1), 8),
        (0x6474E551, 6, 0, 0, 0, 0, 0, 16),
    )):
        put(64 + 56 * n, "IIQQQQQQ", *part)
    put(symbols + 24, "IBBHQQ", 0, 0, 0, 0xFFF1, 0, 0)  # the number 0
    put(table, "IIIII", 1, 2, 0, 0, 0)
    for n, word in enumerate(words):
        put(moves + 24 * n, "QQQ", at + 8 * n, 1 << 32 | (1 if X86 else 257), word)
    for n, entry in enumerate(entries):
        put(dynamic + 16 * n, "QQ", *entry)
    return bytes(out) + (b"" if only_in_memory else code)
