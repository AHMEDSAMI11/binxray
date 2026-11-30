"""Packer / protector / framework detection.

Detection combines three signals:

1. Well-known section names (UPX0/UPX1, .vmp0, .themida, ...).
2. Byte markers inside the file (``UPX!``, ``FSG!`` ...).
3. Heuristics (high entropy + very few imports + entry in last section).
"""

PACKER_SECTION_NAMES = {
    "UPX": ["upx0", "upx1", "upx2", "upx!"],
    "ASPack": ["aspack", "adata"],
    "PECompact": ["pec", "pec2", "pec4mo", "pecompact.net"],
    "Petite": [".petite", ".velte"],
    "MPRESS": [".mpress1", ".mpress2"],
    "NsPack": ["nsp0", "nsp1", "nsp2", ".nsp0", ".nsp1", ".nsp2"],
    "MEW": [".mew", "mew"],
    "Themida / WinLicense": [".themida", ".winlice", "themidia", ".boom"],
    "VMProtect": [".vmp0", ".vmp1", ".vmp2"],
    "Enigma Protector": [".enigma1", ".enigma2"],
    "FSG": ["fsg", ".fsg"],
    "ExePack": ["!epack"],
    "tELock": [".taz", ".tbz", ".tcz"],
    "Obsidium": [".obsidium"],
    "MoleBox": [".molebox", ".box"],
    "ACProtect": [".acprotect"],
    "PCGuard": [".pcguard", ".pcg1"],
    "StarForce": [".sforce", ".sf1"],
}

FILE_MARKERS = {
    "UPX": [b"UPX!"],
    "FSG": [b"FSG!"],
    "PyInstaller": [b"MEI\x0c\x0b\x0a\x0b\x0e", b"pyi-", b"PyInstaller"],
    "Nuitka": [b"__compiled_nuitka", b"Nuitka"],
    "Go (compiled language)": [b"Go build ID:", b"go.buildid"],
    "AutoIt": [b"AU3!EA06", b"AU3!EA05"],
}

FRAMEWORK_HINTS = {
    b"mscoree.dll": ".NET assembly (managed code)",
    b"KERNEL32.dll": "Windows runtime (normal for native PE)",
    b"libpython": "Python extension (CPython ABI)",
    b"frida": "Frida references (instrumentation traces)",
}

_HEURISTIC_NOTES = {
    "high_entropy": "Section entropy >= 7.2 — compressed or encrypted payload likely",
    "few_imports": "Very few imports (<10) — typical of packed executables",
    "entry_last_section": "Entry point lives in the last section — typical of packers",
    "writable_code": "Executable and writable section(s) present — self-modifying code possible",
}


def _norm(section_name):
    return section_name.strip().lstrip(".").lower()


def detect_packers(section_names, data):
    """Match section names and file markers against known signatures.

    *section_names* is a list of strings, *data* the raw file bytes.
    Returns a list of ``{"name", "confidence", "evidence"}`` dicts.
    """
    detections = []
    lowered = [s.lower() for s in section_names]
    joined = b" ".join(name.encode("utf-8", "replace").lower() for name in section_names)

    for packer, names in PACKER_SECTION_NAMES.items():
        evidence = []
        for known in names:
            norm = _norm(known)
            for sec_name in lowered:
                if norm and sec_name.lstrip(".") == norm:
                    evidence.append("section '%s'" % sec_name)
        if evidence:
            detections.append(
                {
                    "name": packer,
                    "confidence": "high" if packer != "MEW" else "medium",
                    "evidence": "; ".join(sorted(set(evidence))),
                }
            )

    for packer, markers in FILE_MARKERS.items():
        for marker in markers:
            if marker in data:
                detections.append(
                    {
                        "name": packer,
                        "confidence": "high" if packer == "UPX" else "medium",
                        "evidence": "byte marker %r" % marker,
                    }
                )
                break

    # VMProtect sometimes renames sections; a vmp hint in the name list is still strong.
    if any(".vmp" in s for s in lowered) and not any(d["name"] == "VMProtect" for d in detections):
        detections.append({"name": "VMProtect", "confidence": "medium", "evidence": "'.vmp' section name hint"})
    if any("upx" in s for s in joined.decode("utf-8", "replace").split()) and not any(
        d["name"] == "UPX" for d in detections
    ):
        detections.append({"name": "UPX", "confidence": "medium", "evidence": "'upx' hint in section names"})

    # Deduplicate by name, keeping highest confidence occurrence.
    best = {}
    for det in detections:
        name = det["name"]
        rank = {"high": 3, "medium": 2, "low": 1}[det["confidence"]]
        if name not in best or rank > {"high": 3, "medium": 2, "low": 1}[best[name]["confidence"]]:
            best[name] = det
    return list(best.values())


def framework_indicators(data):
    """Detect runtimes/packers that are only visible as byte markers."""
    found = []
    for marker, label in FRAMEWORK_HINTS.items():
        if marker.lower() in data.lower() and label not in found:
            found.append(label)
    for packer, markers in FILE_MARKERS.items():
        if packer in ("UPX", "FSG"):
            continue  # already covered by detect_packers
        for marker in markers:
            if marker in data:
                found.append(packer)
                break
    return sorted(set(found))


def heuristic_checks(sections, n_imports, entry_section_name=None):
    """Run packing heuristics on PE section data.

    *sections* is the list produced by :mod:`binxray.core.file_info`.
    Returns a list of ``{"finding", "detail"}`` dicts.
    """
    results = []
    raw_sections = [s for s in sections if s["raw_size"] > 0]
    if raw_sections:
        max_ent = max(s["entropy"] for s in raw_sections)
        if max_ent >= 7.2:
            worst = max(raw_sections, key=lambda s: s["entropy"])
            results.append(
                {"finding": "high_entropy", "detail": "max section entropy %.2f ('%s')" % (max_ent, worst["name"])}
            )

    if 0 < n_imports < 10:
        results.append({"finding": "few_imports", "detail": "only %d imported functions" % n_imports})

    if entry_section_name and raw_sections and entry_section_name == raw_sections[-1]["name"] and len(raw_sections) > 1:
        results.append({"finding": "entry_last_section", "detail": "entry in '%s'" % entry_section_name})

    rwx = [s["name"] for s in sections if s["executable"] and s["writable"]]
    if rwx:
        results.append({"finding": "writable_code", "detail": "RWX sections: %s" % ", ".join(rwx[:4])})

    return results
