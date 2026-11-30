# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a vulnerability

If you find a security vulnerability in BinXray itself (e.g. a parser flaw that lets a crafted binary crash the tool or execute code), please **do not open a public issue**. Open a private security advisory via GitHub ("Security" → "Report a vulnerability") or contact the maintainer directly.

Include: affected version, reproduction steps, and a synthetic (non-malicious) trigger file if possible.

## Scope notes

- BinXray parses untrusted binaries. The tool **never executes** the samples it analyzes — all analysis is static. Still, run it on samples inside a VM if you are handling hostile files, following normal malware-analysis hygiene.
- Third-party analyzers (`pefile`, `pyelftools`, `capstone`, `yara-python`) are trusted dependencies; keep them updated (`pip install -U binxray` pulls fresh pins from requirements).
- The VirusTotal lookup sends only the file's SHA-256 hash — never the file contents.

## Safe-use reminder

BinXray is intended for defensive security work: malware triage, incident response, CTFs and education. Do not use it to develop, test or distribute malicious software.
