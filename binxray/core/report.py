"""Full analysis orchestrator + risk scoring engine."""

import os

from binxray.core import disasm, entropy, file_info, imports, packer, strings, yara_scan

# ----------------------------- risk scoring -------------------------------

CATEGORY_CAPS = {
    "injection": (8, 24),
    "anti_analysis": (5, 15),
    "keylog": (6, 12),
    "network": (3, 12),
    "persistence": (4, 12),
    "execution": (3, 12),
    "dynamic": (3, 6),
    "crypto": (2, 6),
    "evasion": (3, 8),
    "screen": (3, 6),
    "clipboard": (4, 4),
}

VERDICTS = [
    (15, "Low risk", "green"),
    (40, "Suspicious", "yellow"),
    (70, "High risk", "red"),
    (101, "Malicious (likely)", "bold red"),
]


def score_verdict(score):
    """Return ``(verdict, color)`` for a numeric score."""
    for threshold, label, color in VERDICTS:
        if score < threshold:
            return label, color
    return "Malicious (likely)", "bold red"


def score_findings(findings):
    """Pure scoring function: findings dict -> (score 0-100, breakdown list).

    Breakdown is a list of ``(reason, points)`` tuples.
    """
    score = 0.0
    breakdown = []

    def add(reason, points):
        nonlocal score
        if points > 0:
            score += points
            breakdown.append((reason, int(points)))

    packers = findings.get("packers", [])
    if packers:
        add("Packer detected: %s" % packers[0]["name"], 20)
        if len(packers) > 1:
            add("+%d additional packer indicators" % (len(packers) - 1), min(5 * (len(packers) - 1), 10))

    max_entropy = findings.get("max_section_entropy", 0.0)
    if max_entropy >= 7.2:
        add("Very high section entropy (%.2f)" % max_entropy, 10)
    elif max_entropy >= 6.8:
        add("High section entropy (%.2f)" % max_entropy, 6)
    elif max_entropy >= 6.0:
        add("Elevated section entropy (%.2f)" % max_entropy, 2)

    # Dangerous imports, capped per category.
    per_category = {}
    for _name, category, weight, _why in findings.get("dangerous_apis", []):
        weight_cap, cap = CATEGORY_CAPS.get(category, (2, 8))
        per_category[category] = min(per_category.get(category, 0) + weight_cap, cap)
    for category, points in sorted(per_category.items()):
        add("Dangerous imports: %s" % imports.CATEGORY_LABELS.get(category, category), points)

    suspicious = findings.get("suspicious_strings", 0)
    if suspicious:
        add("Suspicious command strings (%d)" % suspicious, min(suspicious * 2, 10))

    urls = findings.get("urls", 0)
    if urls:
        add("Embedded URLs (%d)" % urls, min(urls, 8))
    ips = findings.get("ips", 0)
    if ips:
        add("Embedded IP addresses (%d)" % ips, min(ips * 2, 6))

    yara_matches = findings.get("yara_matches", [])
    yara_points = 0
    for match in yara_matches:
        severity = match.get("severity", "medium")
        yara_points += {"high": 15, "medium": 8, "info": 2}.get(severity, 8)
    if yara_points:
        add("YARA rule matches (%d)" % len(yara_matches), min(yara_points, 30))

    if findings.get("has_overlay"):
        add("Overlay data appended to file", 3)
    if findings.get("tls_callbacks", 0) > 0:
        add("TLS callbacks present (%d)" % findings["tls_callbacks"], 6)
    rwx = findings.get("rwx_sections", 0)
    if rwx:
        add("RWX sections (%d)" % rwx, min(rwx * 4, 8))
    if findings.get("no_aslr"):
        add("ASLR disabled (no DYNAMIC_BASE)", 4)

    total = int(min(max(score, 0), 100))
    return total, breakdown


# --------------------------- full analysis --------------------------------

def analyze_file(path, deep=True):
    """Run every analyzer over *path* and return one big result dict."""
    with open(path, "rb") as fh:
        data = fh.read()

    hashes = file_info.compute_hashes(data)
    ftype = file_info.detect_file_type(data)
    overall_entropy = entropy.shannon_entropy(data)

    result = {
        "tool": "BinXray",
        "version": "1.0.0",
        "file": os.path.abspath(path),
        "file_size": len(data),
        "hashes": hashes,
        "type": ftype,
        "overall_entropy": overall_entropy,
        "sections_entropy": [],
        "packers": [],
        "frameworks": packer.framework_indicators(data),
        "heuristics": [],
        "imports": None,
        "exports_count": 0,
        "strings": None,
        "yara": None,
        "hardening": None,
        "tls_callbacks": 0,
        "has_overlay": False,
        "rwx_sections": 0,
        "no_aslr": False,
        "entry_info": None,
        "max_section_entropy": 0.0,
        "dangerous_apis": [],
        "risk_score": 0,
        "risk_breakdown": [],
        "verdict": "Unknown",
        "verdict_color": "white",
        "errors": [],
    }

    details = None
    if ftype["kind"] == "pe":
        try:
            details = file_info.get_pe_details(path)
        except Exception as exc:  # malformed PE
            result["errors"].append("PE parsing failed: %s" % exc)
    elif ftype["kind"] == "elf":
        try:
            details = file_info.get_elf_details(path)
        except Exception as exc:
            result["errors"].append("ELF parsing failed: %s" % exc)

    if details is not None:
        result["details"] = details
        result["sections_entropy"] = [
            {
                "name": s["name"],
                "raw_size": s["raw_size"],
                "entropy": s["entropy"],
                "executable": s["executable"],
                "writable": s["writable"],
            }
            for s in details["sections"]
            if s["name"] and s.get("type") != "SHT_NULL" and (s["raw_size"] > 0 or details["format"] == "ELF")
        ]
        raw_sections = [s for s in result["sections_entropy"]]
        if raw_sections:
            result["max_section_entropy"] = max(s["entropy"] for s in raw_sections)

        section_names = [s["name"] for s in details["sections"]]
        result["packers"] = packer.detect_packers(section_names, data)
        result["heuristics"] = packer.heuristic_checks(
            details["sections"],
            details.get("n_imports", 0),
            details.get("entry_section"),
        )
        result["rwx_sections"] = sum(
            1 for s in details["sections"] if s.get("executable") and s.get("writable")
        )
        result["entry_info"] = {
            "value": details.get("entry_rva", details.get("entry_va", 0)),
            "section": details.get("entry_section"),
            "key": "entry_rva" if details["format"] == "PE" else "entry_va",
        }
        result["hardening"] = details.get("hardening")

        if details["format"] == "PE":
            result["imports"] = imports.pe_import_report(details)
            result["exports_count"] = details["n_exports"]
            result["dangerous_apis"] = [
                (name, cat, w, why) for name, _dll, cat, w, why in result["imports"]["dangerous"]
            ]
            result["tls_callbacks"] = details["tls_callbacks"]
            result["has_overlay"] = details["has_overlay"]
            result["no_aslr"] = not details["hardening"]["aslr"]
        else:
            result["imports"] = imports.elf_symbol_report(details)
            result["exports_count"] = details["n_exports"]
            result["dangerous_apis"] = result["imports"]["dangerous"]

    # Strings always work, even for unknown formats.
    result["strings"] = strings.string_report(data)
    result["suspicious_strings"] = len(result["strings"]["dangerous_tokens"])
    cats = result["strings"]["categories"]
    result["urls"] = len(cats.get("urls", []))
    result["ips"] = len(cats.get("ips", []))

    if deep:
        result["yara"] = yara_scan.scan_file(path)
        if not result["yara"]["available"]:
            result["errors"].append(result["yara"]["error"])
        elif result["yara"]["errors"]:
            result["errors"].extend("YARA: %s" % e for e in result["yara"]["errors"])
    else:
        result["yara"] = {"available": False, "skipped": True, "matches": [], "n_matches": 0}

    findings = {
        "packers": result["packers"],
        "max_section_entropy": result["max_section_entropy"],
        "dangerous_apis": result["dangerous_apis"],
        "suspicious_strings": result["suspicious_strings"],
        "urls": result["urls"],
        "ips": result["ips"],
        "yara_matches": result["yara"].get("matches", []) if result["yara"] else [],
        "has_overlay": result["has_overlay"],
        "tls_callbacks": result["tls_callbacks"],
        "rwx_sections": result["rwx_sections"],
        "no_aslr": result["no_aslr"],
    }
    total, breakdown = score_findings(findings)
    result["risk_score"] = total
    result["risk_breakdown"] = breakdown
    verdict, color = score_verdict(total)
    result["verdict"] = verdict
    result["verdict_color"] = color
    return result


def quick_disasm(path, details, ftype_kind, count=30):
    """Disassemble from the entry point using *details* from analyze_file."""
    with open(path, "rb") as fh:
        data = fh.read()
    if ftype_kind == "pe":
        import pefile

        pe = pefile.PE(path, fast_load=True)
        rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        offset = pe.get_offset_from_rva(rva)
        base_va = pe.OPTIONAL_HEADER.ImageBase + rva
        arch_tuple = disasm.resolve_arch_pe(pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic)
    elif ftype_kind == "elf":
        entry = details["entry_va"]
        offset = _va_to_offset(details, entry)
        if offset is None:
            return {"error": "cannot map entry VA 0x%X to a file offset" % entry}
        base_va = entry
        arch_tuple = disasm.resolve_arch_elf(
            details["machine_raw"], details["bitness"], details["endianness"]
        )
    else:
        return {"error": "unsupported format for disassembly"}
    if arch_tuple is None:
        return {"error": "unsupported architecture"}
    return disasm.disassemble_report(data, arch_tuple, offset, base_va, count=count)


def _va_to_offset(details, vaddr):
    """Map an ELF virtual address to a file offset via section headers."""
    for sec in details["sections"]:
        if sec["virtual_address"] <= vaddr < sec["virtual_address"] + sec["virtual_size"]:
            if sec["type"] == "SHT_NOBITS":
                return None
            delta = vaddr - sec["virtual_address"]
            if delta < sec["raw_size"]:
                return sec["raw_offset"] + delta
    return None
