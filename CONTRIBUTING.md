# Contributing to BinXray

Thanks for your interest in improving BinXray! This document explains how to set up a development environment and submit changes.

## Development setup

```bash
git clone https://github.com/AHMEDSAMI11/binxray.git
cd binxray
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
make test    # or: pytest -v
make lint    # or: ruff check binxray tests
```

## Ground rules

1. **One feature or fix per PR.** Keep diffs focused and readable.
2. **Tests are mandatory.** New features need new tests; bug fixes need a regression test that reproduces the bug.
3. **Lint must pass.** `ruff check binxray tests examples` with no errors.
4. **Python 3.8+ compatible.** No 3.9+-only syntax (no `dict |` merge, no `str.removeprefix`).
5. **Stay defensive.** BinXray is a static *analysis* tool. PRs that add offensive capability, live exploitation, or evasion features will be rejected.
6. **No real malware samples.** Tests use synthetic files (see `examples/make_demo_pe.py`) or system binaries.

## Adding a dangerous API / packer signature

- APIs live in `binxray/core/imports.py` (`DANGEROUS_APIS` / `DANGEROUS_LIBC`): `name -> (category, weight 1-8, why)`. Update `CATEGORY_CAPS` in `report.py` if you add a category, and add a test.
- Packer section-name signatures live in `binxray/core/packer.py` (`PACKER_SECTION_NAMES`, `FILE_MARKERS`). Include the evidence source (e.g. official docs / VirusTotal behavior labels) in the PR description.

## Adding a built-in YARA rule

Add it to `binxray/rules/builtin.yar` with `meta` fields `description`, `severity` (`high`/`medium`/`info`) and `author`. Rules must compile cleanly (`pytest tests/test_report.py::test_yara_builtin_rules_compile`) and must not depend on specific malware sample bytes — write for behavior patterns, not single samples.

## Commit messages

Use short imperative subjects, optionally with a scope: `imports: add BCrypt* APIs`, `strings: fix UTF-16 extraction on odd-length buffers`.

## Reporting bugs

Open an issue with: BinXray version (`binxray --version`), Python version, OS, the exact command, expected vs actual behavior. Attach the JSON report (`binxray report file -o out.json`) if the file is safe to share — never attach malware that would violate your local laws or GitHub policy.
