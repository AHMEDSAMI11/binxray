"""File identification: hashes, magic, PE details and ELF details."""

import hashlib
import struct
import zlib
from datetime import datetime, timezone

PE_MACHINE = {
    0x014C: "x86 (32-bit)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0x01C4: "ARM Thumb/NT",
    0xAA64: "ARM64",
    0x01F0: "PowerPC",
    0x0200: "IA-64",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
}

PE_SUBSYSTEM = {
    0: "Unknown",
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console",
    5: "OS/2 Console",
    7: "POSIX Console",
    9: "Windows CE GUI",
    10: "EFI Application",
    14: "EFI Boot Service Driver",
}

ELF_MACHINE = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    40: "ARM",
    62: "x86-64",
    183: "AArch64 (ARM64)",
    243: "RISC-V",
}

ELF_MACHINE_NAMES = {
    "EM_X86_64": "x86-64",
    "EM_386": "x86",
    "EM_ARM": "ARM",
    "EM_AARCH64": "AArch64 (ARM64)",
    "EM_MIPS": "MIPS",
    "EM_RISCV": "RISC-V",
    "EM_PPC": "PowerPC",
    "EM_PPC64": "PowerPC64",
    "EM_S390": "IBM S/390",
}

# pyelftools get_machine_arch() -> friendly name
ELF_ARCH_NAMES = {
    "x86": "x86",
    "x64": "x86-64",
    "x86_64": "x86-64",
    "AMD64": "x86-64",
    "ARM": "ARM",
    "AArch64": "AArch64 (ARM64)",
    "MIPS": "MIPS",
    "RISC-V": "RISC-V",
    "PowerPC": "PowerPC",
    "64-bit PowerPC": "PowerPC64",
    "IBM S/390": "IBM S/390",
}

ELF_TYPE = {
    "ET_NONE": "None",
    "ET_REL": "Relocatable (.o)",
    "ET_EXEC": "Executable (no PIE)",
    "ET_DYN": "PIE / Shared object",
    "ET_CORE": "Core dump",
}


def compute_hashes(data):
    """Return a dict of common file hashes for *data* (bytes)."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "crc32": "%08X" % (zlib.crc32(data) & 0xFFFFFFFF),
    }


def detect_file_type(data):
    """Identify a file by its magic bytes.

    Returns ``{"kind": "pe"|"elf"|"other", "subtype": str}``.
    """
    if data[:2] == b"MZ":
        kind = "pe"
        subtype = "PE executable (DOS MZ header)"
        # Validate the PE signature if possible.
        if len(data) >= 0x40:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if 0 < e_lfanew < len(data) - 4 and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                subtype = "PE executable (valid PE signature)"
    elif data[:4] == b"\x7fELF":
        kind = "elf"
        subtype = "ELF executable"
        if len(data) >= 17:
            bits = "32-bit" if data[4] == 1 else "64-bit" if data[4] == 2 else "?"
            endian = "LE" if data[5] == 1 else "BE" if data[5] == 2 else "?"
            subtype = "ELF %s %s" % (bits, endian)
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        kind = "other"
        subtype = "Mach-O binary (not analyzed in depth)"
    elif data[:2] == b"PK":
        kind = "other"
        subtype = "ZIP archive (maybe APK/JAR)"
    else:
        kind = "other"
        subtype = "Unknown / non-executable"
    return {"kind": kind, "subtype": subtype}


def _pe_hardening(pe):
    """Extract ASLR/DEP/CFG/SafeSEH flags from a pefile object."""
    flags = int(pe.OPTIONAL_HEADER.DllCharacteristics)
    return {
        "aslr": bool(flags & 0x0040),
        "dep": bool(flags & 0x0100),
        "cfg": bool(flags & 0x4000),
        "high_entropy_va": bool(flags & 0x0020),
        "safeseh": None if pe.FILE_HEADER.Machine == 0x8664 else bool(flags & 0x0400),
    }


def get_pe_details(path):
    """Parse a PE file with pefile and return an overview dict."""
    import pefile

    pe = pefile.PE(path, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        ]
    )

    ts = pe.FILE_HEADER.TimeDateStamp
    try:
        compiled = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        if ts == 0:
            compiled += " (zeroed — reproducible build or fake)"
    except (OverflowError, OSError, ValueError):
        compiled = "invalid timestamp"

    sections = []
    for i, sec in enumerate(pe.sections):
        name = sec.Name.rstrip(b"\x00").decode("utf-8", "replace")
        chars = int(sec.Characteristics)
        sections.append(
            {
                "index": i,
                "name": name,
                "virtual_address": int(sec.VirtualAddress),
                "virtual_size": int(sec.Misc_VirtualSize),
                "raw_offset": int(sec.PointerToRawData),
                "raw_size": int(sec.SizeOfRawData),
                "entropy": float(sec.get_entropy()),
                "characteristics": chars,
                "writable": bool(chars & 0x80000000),
                "executable": bool(chars & 0x20000000),
                "readable": bool(chars & 0x40000000),
            }
        )

    entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    entry_section = None
    for sec in sections:
        if sec["virtual_address"] <= entry_rva < sec["virtual_address"] + max(
            sec["virtual_size"], sec["raw_size"], 1
        ):
            entry_section = sec["name"]
            break

    tls_callbacks = 0
    tls_dir = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls_dir is not None:
        try:
            addr = tls_dir.struct.AddressOfCallBacks
            if addr:
                rva = addr - pe.OPTIONAL_HEADER.ImageBase
                off = pe.get_offset_from_rva(rva)
                blob = pe.__data__
                while off + 8 <= len(blob):
                    (ptr,) = struct.unpack_from("<Q" if pe.OPTIONAL_HEADER.Magic == 0x20B else "<I", blob, off)
                    if ptr == 0:
                        break
                    tls_callbacks += 1
                    off += 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
        except Exception:
            tls_callbacks = -1  # unreadable -> flag as suspicious but unknown

    overlay_offset = pe.get_overlay_data_start_offset()

    imports_count = 0
    dlls = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("utf-8", "replace") if entry.dll else "?"
        funcs = [imp.name.decode("utf-8", "replace") if imp.name else "#%d" % imp.ordinal for imp in entry.imports]
        dlls.append({"dll": dll, "functions": funcs})
        imports_count += len(funcs)

    exports = []
    exp_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if exp_dir is not None:
        for sym in getattr(exp_dir, "symbols", []):
            exports.append(sym.name.decode("utf-8", "replace") if sym.name else "#%d" % sym.ordinal)

    return {
        "format": "PE",
        "machine": PE_MACHINE.get(pe.FILE_HEADER.Machine, "0x%04X" % pe.FILE_HEADER.Machine),
        "machine_raw": pe.FILE_HEADER.Machine,
        "bitness": 64 if pe.OPTIONAL_HEADER.Magic == 0x20B else 32,
        "compile_time": compiled,
        "compile_ts": ts,
        "subsystem": PE_SUBSYSTEM.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem)),
        "entry_rva": entry_rva,
        "entry_section": entry_section,
        "image_base": int(pe.OPTIONAL_HEADER.ImageBase),
        "checksum": int(pe.OPTIONAL_HEADER.CheckSum),
        "size_of_image": int(pe.OPTIONAL_HEADER.SizeOfImage),
        "n_sections": len(sections),
        "sections": sections,
        "tls_callbacks": tls_callbacks,
        "overlay_offset": overlay_offset,
        "has_overlay": overlay_offset is not None,
        "dlls": dlls,
        "n_imports": imports_count,
        "n_dlls": len(dlls),
        "exports": exports,
        "n_exports": len(exports),
        "hardening": _pe_hardening(pe),
    }


def _elf_hardening(elffile):
    """Inspect GNU_STACK/GNU_RELRO/DT_FLAGS and symbols for hardening marks."""
    hardening = {"pie": None, "nx": None, "relro": "None", "canary": False, "fortify": False}

    e_type = elffile.header["e_type"]
    hardening["pie"] = e_type == "ET_DYN"

    has_interp = any(seg["p_type"] == "PT_INTERP" for seg in elffile.iter_segments())
    hardening["pie"] = hardening["pie"] and has_interp

    gnu_stack = None
    has_relro = False
    for seg in elffile.iter_segments():
        if seg["p_type"] == "PT_GNU_STACK":
            gnu_stack = seg
        elif seg["p_type"] == "PT_GNU_RELRO":
            has_relro = True
    if gnu_stack is None:
        hardening["nx"] = None  # unknown (kernel default)
    else:
        hardening["nx"] = not bool(gnu_stack["p_flags"] & 0x1)  # PF_X

    bind_now = False
    dyn = elffile.get_section_by_name(".dynamic")
    if dyn is not None:
        for tag in dyn.iter_tags():
            if tag.entry.d_tag == "DT_BIND_NOW":
                bind_now = True
            elif tag.entry.d_tag == "DT_FLAGS" and int(tag.entry.d_val) & 0x8:
                bind_now = True
    if has_relro and bind_now:
        hardening["relro"] = "Full"
    elif has_relro:
        hardening["relro"] = "Partial"

    dynsym = elffile.get_section_by_name(".dynsym")
    if dynsym is not None:
        for sym in dynsym.iter_symbols():
            name = sym.name
            if name == "__stack_chk_fail":
                hardening["canary"] = True
            if name.startswith("__") and "_chk" in name:
                hardening["fortify"] = True
    return hardening


def get_elf_details(path):
    """Parse an ELF file with pyelftools and return an overview dict."""
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as fh:
        elffile = ELFFile(fh)

        header = elffile.header
        machine_id = header["e_machine"]
        entry = int(header["e_entry"])
        machine_arch = elffile.get_machine_arch()

        sections = []
        section_names = []
        for i, sec in enumerate(elffile.iter_sections()):
            name = sec.name
            section_names.append(name)
            if sec["sh_type"] == "SHT_NOBITS" or sec["sh_size"] == 0:
                ents = 0.0
            else:
                data = sec.data()
                from binxray.core.entropy import shannon_entropy

                ents = shannon_entropy(data)
            flags = int(sec["sh_flags"])
            sections.append(
                {
                    "index": i,
                    "name": name,
                    "type": str(sec["sh_type"]),
                    "virtual_address": int(sec["sh_addr"]),
                    "virtual_size": int(sec["sh_size"]),
                    "raw_offset": int(sec["sh_offset"]),
                    "raw_size": int(sec["sh_size"]) if sec["sh_type"] != "SHT_NOBITS" else 0,
                    "entropy": ents,
                    "writable": bool(flags & 0x1),
                    "executable": bool(flags & 0x4),
                    "readable": True,
                }
            )

        segments = []
        for seg in elffile.iter_segments():
            segments.append({"type": str(seg["p_type"]), "flags": int(seg["p_flags"]), "vaddr": int(seg["p_vaddr"])})

        needed = []
        imported = []
        exported = []
        dynsym = elffile.get_section_by_name(".dynsym")
        if dynsym is not None:
            for sym in dynsym.iter_symbols():
                if not sym.name:
                    continue
                if sym["st_shndx"] == "SHN_UNDEF":
                    imported.append(sym.name)
                else:
                    exported.append(sym.name)
        dyn = elffile.get_section_by_name(".dynamic")
        if dyn is not None:
            for tag in dyn.iter_tags():
                if tag.entry.d_tag == "DT_NEEDED":
                    needed.append(tag.needed)

        stripped = elffile.get_section_by_name(".symtab") is None
        hardening = _elf_hardening(elffile)

        entry_section = None
        for sec in sections:
            if sec["virtual_address"] <= entry < sec["virtual_address"] + sec["virtual_size"]:
                entry_section = sec["name"]
                break

        return {
            "format": "ELF",
            "bitness": 64 if header["e_ident"]["EI_CLASS"] == "ELFCLASS64" else 32,
            "endianness": header["e_ident"]["EI_DATA"],
            "machine": ELF_MACHINE_NAMES.get(
                machine_id, ELF_MACHINE.get(machine_id, ELF_ARCH_NAMES.get(machine_arch, str(machine_id)))
            ),
            "machine_raw": machine_arch,
            "machine_tag": machine_id,
            "type": ELF_TYPE.get(str(header["e_type"]), str(header["e_type"])),
            "entry_va": entry,
            "entry_section": entry_section,
            "n_sections": len(sections),
            "sections": sections,
            "section_names": section_names,
            "n_segments": len(segments),
            "segments": segments,
            "needed_libs": needed,
            "imported_symbols": imported,
            "exported_symbols": exported,
            "n_exports": len(exported),
            "stripped": stripped,
            "hardening": hardening,
            "interpreter": None,
        }
