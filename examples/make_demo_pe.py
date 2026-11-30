#!/usr/bin/env python3
"""Build a synthetic 'UPX-like' PE sample for demos and tests.

The file is completely inert: it only contains PE headers, pseudo-random
padding and a few decoy strings. It is NOT malware and it does nothing.

Usage:
    python examples/make_demo_pe.py [output_path]
"""

import os
import random
import struct
import sys

FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
IMAGE_BASE = 0x400000

DECOY_STRINGS = (
    b"UPX!"
    + b"\x00"
    + b"https://malware.example.com/c2/gate.php?key=abc123"
    + b"\x00"
    + b"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
    + b"\x00"
    + b"powershell.exe -enc SQBFAFgAIABuAGUAdAA="
    + b"\x00"
    + b"cmd.exe /c vssadmin delete shadows /all /quiet"
    + b"\x00"
    + b"192.168.13.37:4444"
    + b"\x00"
    + b"operator@evil.example.com"
    + b"\x00"
    + b"13CMQxcsWnsueD9TGBHA5ojr1cDXpuRVEL"
    + b"\x00"
)


def dos_header(lfanew=0x40):
    """64-byte DOS header with a minimal but valid layout."""
    header = struct.pack(
        "<2s13H",  # e_magic + e_cblp..e_ovno
        b"MZ",
        0x90,  # e_cblp
        0x03,  # e_cp
        0x00,  # e_crlc
        0x04,  # e_cparhdr
        0x0000,  # e_minalloc
        0xFFFF,  # e_maxalloc
        0x0000,  # e_ss
        0x00B8,  # e_sp
        0x0000,  # e_csum
        0x0000,  # e_ip
        0x0000,  # e_cs
        0x0040,  # e_lfarlc
        0x0000,  # e_ovno
    )
    header += b"\x00" * 32  # e_res[4], e_oemid, e_oeminfo, e_res2[10]
    header += struct.pack("<I", lfanew)  # e_lfanew
    assert len(header) == 64
    return header


def section_header(name, vsize, va, rawsize, rawptr, chars):
    return struct.pack(
        "<8sIIIIIIHHI", name.encode(), vsize, va, rawsize, rawptr, 0, 0, 0, 0, chars
    )


def build_optional_header(entry_rva, size_of_image):
    """224-byte PE32 optional header."""
    fmt = "<HBB" + "I" * 9 + "HHHHHH" + "IIII" + "HH" + "IIIIII"
    fields = struct.pack(
        fmt,
        0x10B,  # Magic
        1, 0,  # linker version
        0x400,  # SizeOfCode
        0x200,  # SizeOfInitializedData
        0x3000,  # SizeOfUninitializedData
        entry_rva,  # AddressOfEntryPoint
        0x1000,  # BaseOfCode
        0x4000,  # BaseOfData
        IMAGE_BASE,  # ImageBase
        SECTION_ALIGNMENT,
        FILE_ALIGNMENT,
        4, 0,  # OS version 4.0
        0, 0,  # image version
        4, 0,  # subsystem version
        0,  # Win32VersionValue
        size_of_image,
        0x200,  # SizeOfHeaders
        0,  # CheckSum
        2,  # Subsystem: GUI
        0,  # DllCharacteristics
        0x100000, 0x1000,  # stack reserve/commit
        0x100000, 0x1000,  # heap reserve/commit
        0,  # LoaderFlags
        16,  # NumberOfRvaAndSizes
    )
    assert len(fields) == 96, len(fields)  # PE32 fixed portion before data directories
    return fields + b"\x00" * (16 * 8)  # + 128 bytes of empty data dirs = 224


def build_pe(entry_rva=0x4100, timestamp=1700000000, seed=42):
    """Return the full synthetic PE image as bytes."""
    rng = random.Random(seed)
    payload = (
        bytes(rng.randrange(256) for _ in range(0x300))
        + DECOY_STRINGS
        + bytes(rng.randrange(256) for _ in range(0x80))
    )

    coff = struct.pack(
        "<HHIIIHH",
        0x014C,  # Machine i386
        2,  # NumberOfSections
        timestamp,
        0, 0,  # symbol table
        224,  # SizeOfOptionalHeader
        0x0102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE
    )

    upx0 = section_header("UPX0", 0x3000, 0x1000, 0, 0, 0xE0000080)
    upx1 = section_header("UPX1", 0x600, 0x4000, len(payload), 0x200, 0xE0000040)

    nt = dos_header() + b"PE\x00\x00" + coff + build_optional_header(entry_rva, 0x6000)
    headers = (nt + upx0 + upx1).ljust(0x200, b"\x00")

    aligned_end = ((0x200 + len(payload) + FILE_ALIGNMENT - 1) // FILE_ALIGNMENT) * FILE_ALIGNMENT
    blob = bytearray(headers + b"\x00" * (aligned_end - len(headers)))
    blob[0x200 : 0x200 + len(payload)] = payload
    return bytes(blob)


def main():
    default_out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_sample.exe")
    out = sys.argv[1] if len(sys.argv) > 1 else default_out
    blob = build_pe()
    with open(out, "wb") as fh:
        fh.write(blob)
    print("wrote %s (%d bytes)" % (out, len(blob)))


if __name__ == "__main__":
    main()
