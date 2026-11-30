"""Tests for binxray.core.file_info."""

import pytest

from binxray.core.file_info import compute_hashes, detect_file_type, get_pe_details


def test_known_hashes():
    hashes = compute_hashes(b"abc")
    assert hashes["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert hashes["sha1"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert hashes["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_detect_pe_and_elf():
    assert detect_file_type(b"MZ\x00\x00")["kind"] == "pe"
    assert detect_file_type(b"\x7fELF\x02\x01\x01")["kind"] == "elf"
    assert detect_file_type(b"PK\x03\x04")["kind"] == "other"
    assert detect_file_type(b"just text")["kind"] == "other"


def test_pe_details_on_demo_sample(demo_pe_file):
    details = get_pe_details(demo_pe_file)
    assert details["format"] == "PE"
    assert details["machine"] == "x86 (32-bit)"
    assert details["bitness"] == 32
    assert details["entry_rva"] == 0x4100
    assert details["n_sections"] == 2
    names = [s["name"] for s in details["sections"]]
    assert names == ["UPX0", "UPX1"]
    assert details["entry_section"] == "UPX1"
    assert details["n_imports"] == 0
    assert details["hardening"]["aslr"] is False


def test_pe_details_entropy_of_upx1(demo_pe_file):
    details = get_pe_details(demo_pe_file)
    upx1 = [s for s in details["sections"] if s["name"] == "UPX1"][0]
    assert upx1["entropy"] > 7.0  # random padding must look packed


def test_elf_details(real_elf_path):
    from binxray.core.file_info import get_elf_details

    details = get_elf_details(real_elf_path)
    assert details["format"] == "ELF"
    assert details["n_sections"] > 0
    assert "libc" in " ".join(details["needed_libs"]) or details["needed_libs"] == []
    assert details["hardening"]["pie"] is not None


def test_detect_real_elf(real_elf_path):
    with open(real_elf_path, "rb") as fh:
        assert detect_file_type(fh.read())["kind"] == "elf"


@pytest.mark.parametrize(
    "data,kind",
    [
        (b"MZ" + b"\x90\x00\x03\x00", "pe"),
        (b"\x7fELF", "elf"),
    ],
)
def test_parametrized_detection(data, kind):
    assert detect_file_type(data)["kind"] == kind
