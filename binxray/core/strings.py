"""String extraction and classification for binaries."""

import re

DEFAULT_MIN_LENGTH = 5

_URL_RE = re.compile(rb"(?:https?|ftp)://[^\s\x00\"'<>|]{4,120}")
_IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(rb"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_REGISTRY_RE = re.compile(rb"(?i)(?:hkey_[a-z_]+|hkcu|hklm|hkcr)\\[^\x00\"'|]{2,90}")
_RUNKEY_RE = re.compile(rb"(?i)software\\microsoft\\windows\\currentversion\\run\b")
_WINPATH_RE = re.compile(rb"[A-Za-z]:\\[^\x00\"'|<>*]{2,90}")
_ENVVAR_RE = re.compile(
    rb"(?i)%(?:appdata|temp|systemroot|windir|programfiles(?:\(x86\))?|public|startup)%(?:\\[^\x00\"'|]{0,80})?"
)
_UNIXPATH_RE = re.compile(rb"/(?:usr|etc|tmp|var|bin|sbin|opt|home|root|proc|sys)/[^\x00\"'|]{2,80}")
_CMD_RE = re.compile(
    rb"(?i)(?:cmd\.exe|powershell(?:\.exe)?|pwsh|/bin/(?:ba|z|da)?sh|nc\s+-[a-z]*e|ncat|certutil|bitsadmin|"
    rb"mshta|rundll32|regsvr32|wscript(?:\.exe)?|cscript(?:\.exe)?|schtasks|vssadmin|bcdedit|taskkill|netsh|"
    rb"attrib\s+\+h|icacls|wevtutil|cl.exe|/dev/tcp/)"
)
_CRYPTO_RE = re.compile(
    rb"(?i)\b(?:aes|rsa|des3?|3des|rc4|blowfish|chacha20|salsa20|twofish|base64|encrypt|decrypt|crypt[a-z]*)\b"
)
_B64_RE = re.compile(rb"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_BTC_RE = re.compile(rb"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{20,59})\b")
_ETH_RE = re.compile(rb"\b0x[a-fA-F0-9]{40}\b")

DANGEROUS_TOKENS = [
    ("powershell", "Scripting / LOLBin"),
    ("-enc ", "Encoded PowerShell command"),
    ("-encodedcommand", "Encoded PowerShell command"),
    ("vssadmin delete shadows", "Anti-recovery (shadow copies)"),
    ("bcdedit", "Boot config tampering"),
    ("schtasks /create", "Persistence via scheduled task"),
    ("reg add", "Registry tampering"),
    ("currentversion\\run", "Persistence via Run key"),
    ("cmd.exe /c", "Command execution"),
    ("wget ", "Downloader"),
    ("curl ", "Downloader"),
    ("/bin/sh -c", "Shell execution"),
    ("chmod +x", "Unix permission tampering"),
    ("base64 -d", "Encoded payload decoding"),
    ("iptables -f", "Firewall flushing"),
    ("history -c", "Anti-forensics (history clear)"),
    ("nohup ", "Background persistence (Unix)"),
    ("crontab", "Unix persistence"),
    ("/etc/rc.local", "Unix persistence"),
    ("taskkill /f", "Process killing"),
    ("net stop", "Service tampering"),
    ("whoami", "Privilege discovery"),
    ("net user", "Account discovery"),
    ("mimikatz", "Credential dumping tool"),
    ("lsass", "Credential access (LSASS)"),
    ("procdump", "Process dumping"),
]

CLASSIFIER_LABELS = {
    "urls": "URLs",
    "ips": "IP addresses",
    "emails": "Email addresses",
    "registry": "Registry keys",
    "run_keys": "Run-key persistence paths",
    "win_paths": "Windows paths",
    "env_paths": "Shell-folder variables",
    "unix_paths": "Unix paths",
    "shell_commands": "Shell / LOLBin commands",
    "crypto_refs": "Crypto references",
    "base64_candidates": "Base64 candidates",
    "wallets": "Crypto wallet addresses",
}


def _printable_ascii(byte):
    return 0x20 <= byte <= 0x7E


def extract_ascii_strings(data, min_length=DEFAULT_MIN_LENGTH):
    """Extract contiguous printable-ASCII strings from *data*."""
    strings = []
    buf = bytearray()
    for byte in data:
        if _printable_ascii(byte):
            buf.append(byte)
        else:
            if len(buf) >= min_length:
                strings.append(buf.decode("ascii", "replace"))
            buf.clear()
    if len(buf) >= min_length:
        strings.append(buf.decode("ascii", "replace"))
    return strings


def extract_utf16_strings(data, min_length=DEFAULT_MIN_LENGTH):
    """Extract little-endian UTF-16 strings (common in PE binaries)."""
    strings = []
    buf = bytearray()
    i = 0
    n = len(data)
    while i + 1 < n:
        lo, hi = data[i], data[i + 1]
        if _printable_ascii(lo) and hi == 0:
            buf.append(lo)
            i += 2
        else:
            if len(buf) >= min_length:
                strings.append(buf.decode("ascii", "replace"))
            buf.clear()
            i += 1
    if len(buf) >= min_length:
        strings.append(buf.decode("ascii", "replace"))
    return strings


def _valid_ip(value):
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def classify_strings(strings):
    """Bucket *strings* into semantic categories.

    Returns ``{category: [unique strings sorted by length desc]}``.
    Only non-empty categories are present in the result.
    """
    out = {key: set() for key in CLASSIFIER_LABELS}
    for s in strings:
        blob = s.encode("utf-8", "replace")
        for m in _URL_RE.findall(blob):
            out["urls"].add(m.decode("ascii", "replace"))
        for m in _IP_RE.findall(blob):
            ip = m.decode("ascii", "replace")
            if _valid_ip(ip) and not ip.startswith(("0.", "255.255.255.255")):
                out["ips"].add(ip)
        for m in _EMAIL_RE.findall(blob):
            out["emails"].add(m.decode("ascii", "replace"))
        for m in _REGISTRY_RE.findall(blob):
            out["registry"].add(m.decode("ascii", "replace"))
        if _RUNKEY_RE.search(blob):
            for m in _RUNKEY_RE.findall(blob):
                out["run_keys"].add(m.decode("ascii", "replace"))
        for m in _WINPATH_RE.findall(blob):
            out["win_paths"].add(m.decode("ascii", "replace"))
        for m in _ENVVAR_RE.findall(blob):
            out["env_paths"].add(m.decode("ascii", "replace"))
        for m in _UNIXPATH_RE.findall(blob):
            out["unix_paths"].add(m.decode("ascii", "replace"))
        for m in _CMD_RE.findall(blob):
            out["shell_commands"].add(m.decode("ascii", "replace"))
        for m in _CRYPTO_RE.findall(blob):
            out["crypto_refs"].add(m.decode("ascii", "replace"))
        for m in _B64_RE.findall(blob):
            out["base64_candidates"].add(m.decode("ascii", "replace"))
        for m in _BTC_RE.findall(blob):
            out["wallets"].add(m.decode("ascii", "replace"))
        for m in _ETH_RE.findall(blob):
            out["wallets"].add(m.decode("ascii", "replace"))

    result = {}
    for key, values in out.items():
        if values:
            result[key] = sorted(values, key=len, reverse=True)
    return result


def find_dangerous_tokens(strings):
    """Return ``[(token, category, example)]`` for dangerous substrings found."""
    hits = {}
    for s in strings:
        low = s.lower()
        for token, category in DANGEROUS_TOKENS:
            if token.lower() in low:
                entry = (token, category)
                if entry not in hits:
                    hits[entry] = s[:100]
    return [(t, c, ex) for (t, c), ex in hits.items()]


def string_report(data, min_length=DEFAULT_MIN_LENGTH, encodings="all"):
    """Extract + classify strings from raw bytes.

    Returns a summary dict with per-category findings and counts.
    """
    ascii_strings = []
    utf16_strings = []
    if encodings in ("all", "ascii"):
        ascii_strings = extract_ascii_strings(data, min_length)
    if encodings in ("all", "utf16"):
        utf16_strings = extract_utf16_strings(data, min_length)
    everything = ascii_strings + utf16_strings
    unique = len(set(everything))
    classified = classify_strings(everything)
    dangerous = find_dangerous_tokens(everything)
    return {
        "total_extracted": len(everything),
        "unique_strings": unique,
        "ascii_count": len(ascii_strings),
        "utf16_count": len(utf16_strings),
        "min_length": min_length,
        "categories": classified,
        "dangerous_tokens": dangerous,
    }
