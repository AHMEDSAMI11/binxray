"""Shared fixtures: a synthetic UPX-like PE built in memory."""

import os
import sys

import pytest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(TESTS_DIR, "..", "examples"))

from make_demo_pe import build_pe  # noqa: E402


@pytest.fixture(scope="session")
def demo_pe_bytes():
    return build_pe()


@pytest.fixture(scope="session")
def demo_pe_file(tmp_path_factory, demo_pe_bytes):
    path = tmp_path_factory.mktemp("samples") / "demo.exe"
    path.write_bytes(demo_pe_bytes)
    return str(path)


@pytest.fixture(scope="session")
def real_elf_path():
    """A real system ELF to exercise the ELF parser (skipped if missing)."""
    import shutil

    elf = shutil.which("true") or "/bin/true"
    if not os.path.exists(elf):
        pytest.skip("no system ELF available")
    return elf
