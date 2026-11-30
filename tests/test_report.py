"""Tests for the risk scoring engine and full analysis pipeline."""

import pytest

from binxray.core.report import analyze_file, score_findings, score_verdict


def test_verdict_thresholds():
    assert score_verdict(0)[0] == "Low risk"
    assert score_verdict(20)[0] == "Suspicious"
    assert score_verdict(50)[0] == "High risk"
    assert score_verdict(90)[0] == "Malicious (likely)"


def test_clean_findings_score_zero():
    score, breakdown = score_findings({})
    assert score == 0
    assert breakdown == []


def test_score_increases_with_findings():
    base, _ = score_findings({"urls": 1})
    more, _ = score_findings({"urls": 1, "ips": 2, "packers": [{"name": "UPX"}]})
    assert more > base


def test_score_is_capped_at_100():
    findings = {
        "packers": [{"name": "UPX"}],
        "max_section_entropy": 7.9,
        "dangerous_apis": [("CreateRemoteThread", "injection", 8, "x") for _ in range(10)],
        "suspicious_strings": 50,
        "urls": 30,
        "ips": 20,
        "yara_matches": [{"severity": "high"} for _ in range(6)],
        "has_overlay": True,
        "tls_callbacks": 3,
        "rwx_sections": 5,
        "no_aslr": True,
    }
    score, breakdown = score_findings(findings)
    assert score == 100
    assert breakdown  # reasons recorded


def test_analyze_demo_sample(demo_pe_file):
    result = analyze_file(demo_pe_file, deep=True)
    assert result["type"]["kind"] == "pe"
    assert result["details"]["format"] == "PE"
    packer_names = [d["name"] for d in result["packers"]]
    assert "UPX" in packer_names
    assert result["max_section_entropy"] > 7.0
    assert result["risk_score"] >= 40
    assert result["verdict"] in ("High risk", "Malicious (likely)")
    assert result["yara"]["n_matches"] >= 1
    assert any(m["rule"] == "Packer_UPX_Marker" for m in result["yara"]["matches"])
    assert any("malware.example.com" in u for u in result["strings"]["categories"]["urls"])
    assert result["hashes"]["sha256"]


def test_analyze_real_elf(real_elf_path):
    result = analyze_file(real_elf_path, deep=False)
    assert result["type"]["kind"] == "elf"
    assert result["imports"] is not None
    assert result["imports"]["needed_libs"]


def test_analyze_garbage_is_graceful(tmp_path):
    garbage = tmp_path / "blob.bin"
    garbage.write_bytes(b"\x01\x02\x03" * 100)
    result = analyze_file(str(garbage), deep=False)
    assert result["type"]["kind"] == "other"
    assert result["imports"] is None
    assert result["strings"]["total_extracted"] >= 0  # must not crash


def test_yara_builtin_rules_compile():
    pytest.importorskip("yara")
    import yara

    from binxray.core.yara_scan import BUILTIN_RULES_PATH

    rules = yara.compile(filepath=BUILTIN_RULES_PATH)
    assert rules is not None
