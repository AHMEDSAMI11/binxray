"""Disassembly (via Capstone) and hex dump helpers."""

try:
    import capstone as _cs

    _HAS_CAPSTONE = True
except ImportError:  # pragma: no cover
    _cs = None
    _HAS_CAPSTONE = False


def resolve_arch_pe(machine_raw, bitness):
    """Map a PE machine type to a Capstone (arch, mode)."""
    if not _HAS_CAPSTONE:
        return None
    if machine_raw in (0x014C,):
        return (_cs.CS_ARCH_X86, _cs.CS_MODE_32)
    if machine_raw == 0x8664:
        return (_cs.CS_ARCH_X86, _cs.CS_MODE_64)
    if machine_raw in (0x01C0, 0x01C4):
        return (_cs.CS_ARCH_ARM, _cs.CS_MODE_ARM | _cs.CS_MODE_LITTLE_ENDIAN)
    if machine_raw == 0xAA64:
        return (_cs.CS_ARCH_ARM64, _cs.CS_MODE_LITTLE_ENDIAN)
    return None


def resolve_arch_elf(machine_arch, bitness, endianness):
    """Map an ELF machine (pyelftools ``get_machine_arch()`` name) to Capstone."""
    if not _HAS_CAPSTONE:
        return None
    endian = (
        _cs.CS_MODE_LITTLE_ENDIAN if str(endianness).endswith("LSB") else _cs.CS_MODE_BIG_ENDIAN
    )
    machine = str(machine_arch)
    if machine in ("x86", "x32"):
        return (_cs.CS_ARCH_X86, (_cs.CS_MODE_64 if bitness == 64 else _cs.CS_MODE_32) | endian)
    if machine in ("x86_64", "x64", "AMD64"):
        return (_cs.CS_ARCH_X86, _cs.CS_MODE_64 | endian)
    if machine == "ARM":
        return (_cs.CS_ARCH_ARM, _cs.CS_MODE_ARM | endian)
    if machine == "AArch64":
        return (_cs.CS_ARCH_ARM64, endian)
    if machine == "MIPS":
        mode = _cs.CS_MODE_MIPS64 if bitness == 64 else _cs.CS_MODE_MIPS32
        return (_cs.CS_ARCH_MIPS, mode | endian)
    return None


def hexdump(data, start_offset=0, width=16):
    """Classic hexdump: ``offset | hex bytes | ascii``.

    Returns a list of formatted line strings.
    """
    lines = []
    for base in range(0, len(data), width):
        chunk = data[base : base + width]
        hex_part = " ".join("%02X" % b for b in chunk)
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append("%08X  %-*s  |%s|" % (start_offset + base, width * 3 - 1, hex_part, ascii_part))
    return lines


def disassemble(data, offset, count=50, arch=None, mode=None, base_va=0):
    """Disassemble *count* instructions from file *offset*.

    Returns ``(instructions, note)`` where each instruction is a dict with
    ``va``, ``offset``, ``bytes``, ``mnemonic``, ``op_str``.
    """
    if not _HAS_CAPSTONE:
        return [], "capstone is not installed"
    if arch is None:
        arch, mode = _cs.CS_ARCH_X86, _cs.CS_MODE_64
    md = _cs.Cs(arch, mode)
    md.detail = False
    blob = data[offset : offset + count * 16]
    if not blob:
        return [], "offset 0x%X is beyond end of file" % offset
    instructions = []
    note = None
    for insn in md.disasm(blob, base_va):
        instructions.append(
            {
                "va": int(insn.address),
                "offset": offset + insn.size * len(instructions),  # refined below
                "raw_offset": None,  # filled after loop
                "bytes": insn.bytes.hex(),
                "mnemonic": insn.mnemonic,
                "op_str": insn.op_str,
            }
        )
        if len(instructions) >= count:
            break
    # recompute file offsets accurately
    cursor = offset
    for insn in instructions:
        size = len(insn["bytes"]) // 2
        insn["raw_offset"] = cursor
        insn["offset"] = cursor
        cursor += size
    if not instructions:
        note = "no valid instructions decoded (encrypted or data region?)"
    return instructions, note


def disassemble_report(data, arch_tuple, offset, base_va, count=50):
    """Wrapper used by the CLI that also annotates the architecture name."""
    if not _HAS_CAPSTONE:
        return {"error": "capstone not installed", "instructions": []}
    arch, mode = arch_tuple
    instructions, note = disassemble(data, offset, count=count, arch=arch, mode=mode, base_va=base_va)
    arch_name = {
        _cs.CS_ARCH_X86: "x86",
        _cs.CS_ARCH_ARM: "ARM",
        _cs.CS_ARCH_ARM64: "ARM64",
        _cs.CS_ARCH_MIPS: "MIPS",
    }.get(arch, str(arch))
    if _cs.CS_MODE_64 & mode and arch == _cs.CS_ARCH_X86:
        arch_name = "x86-64"
    return {
        "arch": arch_name,
        "mode": "64-bit" if _cs.CS_MODE_64 & mode else "32-bit",
        "start_offset": offset,
        "start_va": base_va,
        "note": note,
        "instructions": instructions,
    }
