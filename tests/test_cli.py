"""End-to-end CLI tests."""

import json

from binxray import cli


def test_analyze_demo_exit_zero(demo_pe_file):
    assert cli.main(["analyze", demo_pe_file, "-q"]) == 0


def test_analyze_json_output(demo_pe_file, capsys):
    code = cli.main(["analyze", demo_pe_file, "-q", "--json"])
    assert code == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["type"]["kind"] == "pe"
    assert data["risk_score"] >= 40


def test_info_real_elf(real_elf_path):
    assert cli.main(["info", real_elf_path, "-q"]) == 0


def test_strings_filters(demo_pe_file):
    assert cli.main(["strings", demo_pe_file, "--urls", "-q"]) == 0
    assert cli.main(["strings", demo_pe_file, "--dangerous", "-q"]) == 0


def test_missing_file_exit_one():
    assert cli.main(["analyze", "/nonexistent/file.exe", "-q"]) == 1


def test_report_writes_json(demo_pe_file, tmp_path):
    out = tmp_path / "report.json"
    assert cli.main(["report", demo_pe_file, "-o", str(out), "-q"]) == 0
    data = json.loads(out.read_text())
    assert data["risk_score"] >= 0
    assert data["verdict"]


def test_yara_command(demo_pe_file):
    assert cli.main(["yara", demo_pe_file, "-q"]) == 0


def test_hexdump_command(demo_pe_file):
    assert cli.main(["hexdump", demo_pe_file, "--offset", "0x500", "--size", "32", "-q"]) == 0


def test_disasm_entry_demo(demo_pe_file):
    assert cli.main(["disasm", demo_pe_file, "--entry", "--count", "5", "-q"]) == 0


def test_entropy_command(real_elf_path):
    assert cli.main(["entropy", real_elf_path, "-q", "--json"]) == 0


def test_packer_command(demo_pe_file):
    assert cli.main(["packer", demo_pe_file, "-q", "--json"]) == 0


def test_imports_real_elf(real_elf_path):
    assert cli.main(["imports", real_elf_path, "-q", "--json"]) == 0


def test_vt_without_key_fails_gracefully(demo_pe_file):
    assert cli.main(["vt", demo_pe_file, "-q"]) == 1
