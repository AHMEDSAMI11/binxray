"""Tests for binxray.core.packer."""

from binxray.core.packer import detect_packers, framework_indicators, heuristic_checks


def _section(name, entropy=5.0, executable=True, writable=False):
    return {
        "name": name,
        "virtual_address": 0x1000,
        "virtual_size": 0x1000,
        "raw_offset": 0x200,
        "raw_size": 0x800,
        "entropy": entropy,
        "characteristics": 0,
        "writable": writable,
        "executable": executable,
        "readable": True,
    }


def test_upx_detected_by_sections():
    data = b"nothing" * 10
    detections = detect_packers(["UPX0", "UPX1"], data)
    names = [d["name"] for d in detections]
    assert "UPX" in names
    assert any(d["confidence"] == "high" for d in detections if d["name"] == "UPX")


def test_upx_detected_by_marker():
    data = b"\x00" * 100 + b"UPX!" + b"\x00" * 100
    detections = detect_packers([".text"], data)
    assert any(d["name"] == "UPX" for d in detections)


def test_vmprotect_detected():
    detections = detect_packers([".vmp0", ".vmp1"], b"abc")
    assert any(d["name"] == "VMProtect" for d in detections)


def test_clean_file_has_no_detections():
    assert detect_packers([".text", ".data", ".rdata"], b"normal binary") == []


def test_heuristic_high_entropy():
    sections = [_section(".text", entropy=7.8), _section(".rdata", entropy=4.0)]
    findings = heuristic_checks(sections, n_imports=50)
    assert any(f["finding"] == "high_entropy" for f in findings)


def test_heuristic_few_imports():
    findings = heuristic_checks([_section(".text", entropy=3.0)], n_imports=3)
    assert any(f["finding"] == "few_imports" for f in findings)


def test_heuristic_entry_in_last_section():
    sections = [_section(".text"), _section(".packed")]
    findings = heuristic_checks(sections, n_imports=50, entry_section_name=".packed")
    assert any(f["finding"] == "entry_last_section" for f in findings)


def test_heuristic_rwx_sections():
    sections = [_section(".text", writable=True)]
    findings = heuristic_checks(sections, n_imports=50)
    assert any(f["finding"] == "writable_code" for f in findings)


def test_framework_indicators():
    assert "PyInstaller" in framework_indicators(b"junk" + b"MEI\x0c\x0b\x0a\x0b\x0e" + b"junk")
    assert any(".NET" in f for f in framework_indicators(b"\x00mscoree.dll\x00"))
