"""Tests for binxray.core.imports."""

from binxray.core.imports import (
    category_totals,
    elf_symbol_report,
    flag_apis,
    flag_api,
    flag_symbol,
    flag_symbols,
    pe_import_report,
)


def test_flag_known_injection_api():
    hit = flag_api("WriteProcessMemory")
    assert hit is not None
    category, weight, why = hit
    assert category == "injection"
    assert weight >= 5
    assert why


def test_benign_api_not_flagged():
    assert flag_api("MessageBoxA") is None
    assert flag_api("CreateFileW") is None


def test_flag_libc_symbols():
    assert flag_symbol("system")[0] == "execution"
    assert flag_symbol("ptrace")[0] == "anti_analysis"
    assert flag_symbol("memcpy") is None


def test_flag_apis_sorted_by_weight():
    flagged = flag_apis(["GetProcAddress", "CreateRemoteThread", "VirtualAllocEx"])
    weights = [w for _n, _c, w, _why in flagged]
    assert weights == sorted(weights, reverse=True)
    assert flagged[0][0] == "CreateRemoteThread"


def test_category_totals():
    flagged = flag_apis(["VirtualAllocEx", "WriteProcessMemory"])
    totals = category_totals(flagged)
    assert totals["injection"] == 16


def test_pe_import_report_no_imports(demo_pe_file):
    from binxray.core.file_info import get_pe_details

    details = get_pe_details(demo_pe_file)
    report = pe_import_report(details)
    assert report["n_imports"] == 0
    assert report["dangerous"] == []


def test_elf_symbol_report(real_elf_path):
    from binxray.core.file_info import get_elf_details

    details = get_elf_details(real_elf_path)
    report = elf_symbol_report(details)
    assert report["n_imported"] > 0
    assert isinstance(report["dangerous"], list)
    assert report["needed_libs"]


def test_flag_symbols_list():
    flagged = flag_symbols(["system", "socket", "safe_func"])
    names = [n for n, _c, _w, _why in flagged]
    assert "system" in names and "socket" in names
