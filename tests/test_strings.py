"""Tests for binxray.core.strings."""

from binxray.core.strings import (
    classify_strings,
    extract_ascii_strings,
    extract_utf16_strings,
    find_dangerous_tokens,
    string_report,
)


def test_ascii_extraction_min_length():
    data = b"ok\x00this_is_long_enough\x00\x01ab\xffshort_but_fine"
    strings = extract_ascii_strings(data, min_length=5)
    assert "this_is_long_enough" in strings
    assert "short_but_fine" in strings
    assert "ok" not in strings


def test_utf16_extraction():
    data = "https://example.com/x".encode("utf-16-le")
    strings = extract_utf16_strings(data, min_length=5)
    assert any("https://example.com/x" in s for s in strings)


def test_classification_buckets():
    blob = (
        b"https://c2.example.com/gate\x00"
        b"10.20.30.40\x00"
        b"user@host.example.com\x00"
        b"Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
        b"C:\\Users\\victim\\AppData\\Roaming\\drop.exe\x00"
        b"%APPDATA%\\svc\x00"
        b"/etc/rc.local\x00"
        b"powershell.exe\x00"
        b"cmd.exe /c vssadmin delete shadows /all\x00"
        b"192.168.13.37:4444\x00"
    )
    report = classify_strings([s.strip(b"\x00").decode() for s in blob.split(b"\x00") if s])
    assert any("c2.example.com" in u for u in report["urls"])
    assert "10.20.30.40" in report["ips"] and "192.168.13.37" in report["ips"]
    assert any("@host.example.com" in e for e in report["emails"])
    assert any("CurrentVersion\\Run" in r for r in report["run_keys"])
    assert report["win_paths"]
    assert report["env_paths"]
    assert report["unix_paths"]
    assert "powershell.exe" in report["shell_commands"]


def test_ip_validation_rejects_bad_octets():
    report = classify_strings(["999.888.777.666"])
    assert "ips" not in report


def test_dangerous_tokens():
    hits = find_dangerous_tokens(["powershell.exe -enc AAAA", "run vssadmin delete shadows"])
    tokens = [t for t, _c, _e in hits]
    assert "powershell" in tokens
    assert "vssadmin delete shadows" in tokens


def test_string_report_summary():
    data = b"url=http://x.example.com and powershell -enc AAAA" + b"\x00" * 8
    report = string_report(data, min_length=5)
    assert report["total_extracted"] >= 1
    assert report["dangerous_tokens"]
    assert "urls" in report["categories"]
