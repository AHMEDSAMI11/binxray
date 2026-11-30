"""Tests for disassembly and hex dump helpers."""

import pytest

from binxray.core import disasm

X86_PROLOGUE = b"\x31\xed\x49\x89\xd1\x5e\x48\x89\xe2\x48\x83\xe4\xf0\x50"  # _start


def test_hexdump_format():
    lines = disasm.hexdump(b"UPX!payload", start_offset=0x500, width=16)
    assert lines[0].startswith("00000500")
    assert "|UPX!payload|" in lines[0]


def test_hexdump_multiple_rows():
    data = bytes(range(48))
    lines = disasm.hexdump(data, start_offset=0, width=16)
    assert len(lines) == 3
    assert lines[2].startswith("00000020")


def test_resolve_arch_pe():
    arch = disasm.resolve_arch_pe(0x8664, 0x20B)
    assert arch is not None
    arch32 = disasm.resolve_arch_pe(0x014C, 0x10B)
    assert arch32 is not None
    assert disasm.resolve_arch_pe(0xFFFF, 0x10B) is None


def test_resolve_arch_elf():
    capstone = pytest.importorskip("capstone")
    arch = disasm.resolve_arch_elf("x64", 64, "ELFDATA2LSB")
    assert arch == (capstone.CS_ARCH_X86, capstone.CS_MODE_64 | capstone.CS_MODE_LITTLE_ENDIAN)
    assert disasm.resolve_arch_elf("EM_UNKNOWN", 64, "ELFDATA2LSB") is None


def test_disassemble_x86_prologue():
    capstone = pytest.importorskip("capstone")
    instructions, note = disasm.disassemble(
        X86_PROLOGUE, 0, count=4, arch=capstone.CS_ARCH_X86, mode=capstone.CS_MODE_64
    )
    assert note is None
    assert instructions[0]["mnemonic"] == "xor"
    assert instructions[0]["op_str"] == "ebp, ebp"
    assert len(instructions) >= 4


def test_disassemble_garbage_returns_note():
    capstone = pytest.importorskip("capstone")
    instructions, note = disasm.disassemble(
        b"\x00\x00\x00\x00",
        0,
        count=4,
        arch=capstone.CS_ARCH_X86,
        mode=capstone.CS_MODE_64,
    )
    assert note is None or isinstance(note, str)


def test_disassemble_report_fields():
    capstone = pytest.importorskip("capstone")
    report = disasm.disassemble_report(
        X86_PROLOGUE,
        (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        0,
        0x1000,
        count=5,
    )
    assert report["arch"] == "x86-64"
    assert report["start_va"] == 0x1000
    assert len(report["instructions"]) <= 5


def test_hexdump_empty():
    assert disasm.hexdump(b"") == []
