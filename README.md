# 🔬 BinXray

> **X-ray vision for your binaries.** A fast, colorful static-analysis CLI for Windows PE and Linux ELF executables — built for malware triage, CTF forensics and everyday reverse engineering.

![CI](https://github.com/AHMEDSAMI11/binxray/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.8%20%7C%203.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-261230)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macOS-lightgrey)

---

## What is BinXray?

BinXray rips a binary apart **without ever executing it** and gives you a complete static picture in one command: file hashes, architecture, compiler metadata, per-section entropy, packer/protector fingerprints, dangerous API usage, classified strings (C2 URLs, IPs, run-key persistence, LOLBins, wallets...), YARA matches, anti-analysis indicators, binary-hardening state (ASLR/DEP/CFG, PIE/NX/RELRO/canary), entry-point disassembly — all rolled into a **0–100 malice risk score** with a human-readable verdict.

**Why BinXray?**

- **One command triage** — `binxray analyze sample.exe` answers "how suspicious is this file?" in seconds.
- **No sandbox needed** — pure static analysis; run it on your analyst box, in CI, or over SSH.
- **Machine-readable** — every command has `--json`, so you can pipe it into your SIEM or pipeline.
- **Tested** — 65+ pytest tests, linted with ruff, CI across Python 3.8 → 3.13.

## Features

| Area | What you get |
| --- | --- |
| **Identification** | MD5/SHA1/SHA256/SHA512/CRC32, magic, arch, compile timestamp, subsystem, entry point |
| **Entropy** | Shannon entropy per section + whole file, colored bars, interpretation |
| **Packers** | UPX, ASPack, PECompact, Petite, MPRESS, NsPack, MEW, Themida, VMProtect, Enigma, FSG, tELock, Obsidium, MoleBox, ACProtect, StarForce + heuristics (high entropy, few imports, entry in last section, RWX) |
| **Runtimes** | PyInstaller, Nuitka, .NET (mscoree), Go, AutoIt indicators |
| **Imports** | Per-DLL imports (PE) / DT_NEEDED + dynamic symbols (ELF) flagged against a curated database of ~100 dangerous APIs with categories and weights |
| **Strings** | ASCII + UTF-16 extraction, classified into URLs / IPs / emails / registry / Run-key persistence / paths / shell & LOLBin commands / crypto refs / base64 / crypto wallets |
| **YARA** | 15 built-in triage rules + your own rule files, severity-ranked matches with offsets |
| **VirusTotal** | v3 API lookup by file hash with detections table (bring your own API key) |
| **Disassembly** | Capstone-powered x86/x64/ARM/AArch64/MIPS at entry point, file offset or VA |
| **Hex viewer** | Classic hexdump for any region |
| **Hardening** | PE: ASLR/DEP/CFG/SafeSEH — ELF: PIE/NX/RELRO/canary/fortify/stripped |
| **Risk score** | Weighted 0–100 score + verdict (`Low risk` → `Malicious (likely)`) with full breakdown |

## Installation

```bash
# From the repository
git clone https://github.com/AHMEDSAMI11/binxray.git
cd binxray
pip install .

# Or directly with pip
pip install git+https://github.com/AHMEDSAMI11/binxray.git

# Development mode (editable + test/lint tools)
pip install -e ".[dev]"
```

Requires Python 3.8+. Works on Windows, Linux and macOS.

## Quick start

```bash
$ binxray analyze samples/malware.bin
```

```
  BinXray v1.0.0 - X-ray vision for your binaries
  Static analysis for PE & ELF | github.com/AHMEDSAMI11/binxray

                                File information
┌──────────────┬──────────────────────────────────────────────────────┐
│ Path         │ samples/malware.bin                                  │
│ Type         │ PE executable (valid PE signature)                   │
│ Architecture │ x86 (32-bit)                                         │
│ Compiled     │ 2023-11-14 22:13:20 UTC                              │
│ Mitigations  │ ASLR:off DEP:off CFG:off                             │
│ Hashes       │ SHA256 bb6378146e81d7da07c7b6f27e3e50c...            │
└──────────────┴──────────────────────────────────────────────────────┘

            Packer / protector detections
┏━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Name ┃ Confidence ┃ Evidence                        ┃
┡━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ UPX  │ high       │ section 'upx0'; section 'upx1'  │
└──────┴────────────┴─────────────────────────────────┘

                            YARA matches
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Rule                         ┃ Severity ┃ Matched strings         ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ PowerShell_Encoded_Command   │ high     │ $ps@0x566, $enc1@0x575  │
│ Registry_Run_Key_Persistence │ high     │ $run@0x538              │
│ Shadow_Copy_Deletion         │ high     │ $a@0x59a, $b@0x5a3      │
│ Packer_UPX_Marker            │ medium   │ $upx@0x500              │
└──────────────────────────────┴──────────┴─────────────────────────┘

╭────────────────────── Malice risk assessment ──────────────────────╮
│  Risk score  88 / 100  ███████████████████████████████░░░░░         │
│  Verdict     Malicious (likely)                                    │
│    +20  Packer detected: UPX                                       │
│    +10  Very high section entropy (7.65)                           │
│    +10  Suspicious command strings (5)                             │
│    +30  YARA rule matches (6)                                      │
╰────────────────────────────────────────────────────────────────────╯
```

*(That's the bundled synthetic sample — try it yourself: `binxray analyze examples/demo_sample.exe`. It is 100% inert; it only contains headers and decoy strings.)*

### All commands

| Command | Purpose |
| --- | --- |
| `binxray analyze <file>` | Full report + risk score (`--quick` skips YARA) |
| `binxray info <file>` | Hashes, type, arch, mitigations, entry point |
| `binxray entropy <file>` | Per-section Shannon entropy with bars |
| `binxray packer <file>` | Packer/protector/framework detection only |
| `binxray strings <file>` | Classified strings — filter with `--urls` `--ips` `--emails` `--dangerous` `--all` `--regex` `--min-len` |
| `binxray imports <file>` | Dangerous APIs, per-DLL summary (`--exports` for export table) |
| `binxray disasm <file>` | Disassemble: `--entry` (default), `--offset 0x...`, `--va 0x...`, `--count N` |
| `binxray hexdump <file>` | Hexdump: `--offset 0x... --size N --width N` |
| `binxray yara <file>` | YARA scan: `--rules file.yar` (built-in rules by default, `--no-builtin` to disable) |
| `binxray vt <file>` | VirusTotal lookup (`--id <sha256>` to query by hash, `--api-key` / env `BINXRAY_VT_KEY`) |
| `binxray report <file> -o out.json` | Full analysis as machine-readable JSON |

Add `--json` to **any** command for clean JSON output instead of the pretty tables.

### More examples

```bash
# Just the suspicious IOCs from a sample
binxray strings suspicious.bin --urls --ips

# Which dangerous APIs does it import?
binxray imports sample.exe

# Disassemble 40 instructions at the entry point
binxray disasm packed.exe --entry --count 40

# Disassemble at an arbitrary virtual address
binxray disasm packed.exe --va 0x401000 --count 20

# Scan with your own YARA rules
binxray yara sample.exe --rules my_rules.yar

# VirusTotal verdict (set BINXRAY_VT_KEY first)
export BINXRAY_VT_KEY=your-key-here
binxray vt unknown.exe

# JSON report for your pipeline
binxray report unknown.bin -o report.json
```

## Risk scoring model

The score aggregates weighted findings (capped per category so one noisy signal can't dominate):

| Signal | Weight | Cap |
| --- | --- | --- |
| Packer/protector detected | +20 | +30 |
| Section entropy ≥ 7.2 / ≥ 6.8 / ≥ 6.0 | +10 / +6 / +2 | — |
| Process-injection APIs | 8 each | 24 |
| Anti-analysis APIs | 5 each | 15 |
| Keylogging APIs | 6 each | 12 |
| Network / C2 APIs | 3 each | 12 |
| Persistence APIs | 4 each | 12 |
| Dynamic-loading APIs | 3 each | 6 |
| Suspicious command strings | 2 each | 10 |
| URLs / IPs embedded | 1 / 2 each | 8 / 6 |
| YARA match (high/medium/info) | 15 / 8 / 2 | 30 |
| Overlay / TLS callbacks / RWX / no-ASLR | 3 / 6 / 8 / 4 | — |

| Score | Verdict |
| --- | --- |
| 0–14 | `Low risk` |
| 15–39 | `Suspicious` |
| 40–69 | `High risk` |
| 70–100 | `Malicious (likely)` |

It's a triage signal, not a verdict — always confirm in a sandbox.

## Using your own YARA rules

```yara
rule Suspicious_C2_Path
{
    meta:
        description = "HTTP request to a C2/gate path"
        severity = "high"
    strings:
        $a = /https?:\/\/[a-z0-9.]{4,40}\/(gate|c2|panel)/ nocase
    condition:
        $a
}
```

```bash
binxray yara sample.bin --rules my_rules.yar
binxray yara sample.bin --rules rules_a.yar rules_b.yar --no-builtin
```

A working example lives in [`examples/custom_rules.yar`](examples/custom_rules.yar).

## Project structure

```
binxray/
├── binxray/
│   ├── cli.py            # argparse CLI, 11 subcommands
│   ├── display.py        # rich tables/panels rendering
│   ├── core/
│   │   ├── file_info.py  # hashes, magic, PE/ELF parsers
│   │   ├── entropy.py    # Shannon entropy
│   │   ├── packer.py     # packer signatures + heuristics
│   │   ├── strings.py    # extraction + classification
│   │   ├── imports.py    # dangerous API/symbol database
│   │   ├── disasm.py     # capstone + hexdump
│   │   ├── yara_scan.py  # rule loading + scanning
│   │   ├── vt.py         # VirusTotal v3 client
│   │   └── report.py     # orchestrator + risk scoring
│   └── rules/builtin.yar # 15 built-in triage rules
├── tests/                # 65+ pytest tests
├── examples/             # synthetic demo sample + custom rules
├── .github/workflows/    # CI (3.8→3.13, lint, tests, smoke)
└── pyproject.toml
```

## Roadmap

- [ ] Mach-O support
- [ ] Rich TUI browser mode
- [ ] Diff mode (`binxray diff a.exe b.exe`)
- [ ] Export to SARIF / MISP
- [ ] Authenticode signature validation
- [ ] Fuzzy hash (SSDEEP/TLSH) similarity

## Contributing

PRs are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md). Quick rules: add tests for new features, keep `ruff check` green, and stay in the defensive-analysis lane.

## Disclaimer

BinXray is a **defensive** analysis tool for security research, incident response and education. Analyze only files you are authorized to inspect. The risk score is heuristic — it can produce false positives and negatives. You are responsible for how you use it.

## License

[MIT](LICENSE) © 2026 AHMEDSAMI11
