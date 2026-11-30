# Changelog

All notable changes to BinXray are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-01

First public release.

### Added

- **Core analysis engine** for Windows PE (pefile) and Linux ELF (pyelftools): hashes (MD5/SHA1/SHA256/SHA512/CRC32), magic-based type detection, architecture, compile timestamp, subsystem, entry point and section parsing.
- **Entropy module**: Shannon entropy per section and whole-file with interpretation levels.
- **Packer detection**: 17 packer/protector section-name signatures (UPX, ASPack, PECompact, Petite, MPRESS, NsPack, MEW, Themida, VMProtect, Enigma, FSG, tELock, Obsidium, MoleBox, ACProtect, PCGuard, StarForce), byte markers (UPX!, FSG!, PyInstaller, Nuitka, Go, AutoIt) and 4 packing heuristics (high entropy, few imports, entry in last section, RWX sections).
- **String extraction & classification**: ASCII + UTF-16, bucketed into URLs, IPs, emails, registry keys, Run-key persistence, Windows/Unix paths, shell-folder variables, LOLBin/shell commands, crypto references, base64 candidates and crypto wallet addresses.
- **Dangerous import analysis**: curated database of ~100 Windows APIs + ~25 libc symbols across 11 categories (injection, anti-analysis, keylogging, network, persistence, execution, dynamic loading, crypto, evasion, screen capture, clipboard) with per-category weights.
- **YARA scanning**: 15 built-in triage rules, custom rule files, severity-ranked matches with string offsets.
- **VirusTotal v3 lookup** by file hash with detections table and graceful error handling (404/401/429).
- **Disassembly** via Capstone (x86, x64, ARM, AArch64, MIPS) from entry point, file offset or virtual address, plus a classic hexdump viewer.
- **Binary hardening checks**: PE ASLR/DEP/CFG/SafeSEH, ELF PIE/NX/RELRO/canary/fortify/strip status.
- **Malice risk score** 0-100 with verdict and full breakdown.
- **CLI** with 11 subcommands (`analyze`, `info`, `entropy`, `packer`, `strings`, `imports`, `disasm`, `hexdump`, `yara`, `vt`, `report`), rich colored tables and `--json` on every command.
- **Synthetic demo sample** (`examples/demo_sample.exe`, fully inert) + example custom YARA rules.
- **Test suite** (65+ tests) and CI on Python 3.8-3.13 with ruff linting.
