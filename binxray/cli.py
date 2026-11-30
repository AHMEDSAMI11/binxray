"""BinXray command line interface."""

import argparse
import json
import sys

from binxray import __version__
from binxray.core import disasm, entropy, file_info, report, strings, vt
from binxray.core.utils import console, fmt_size, print_banner, print_error, print_warning
from binxray import display


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="output machine-readable JSON")
    common.add_argument("-q", "--quiet", action="store_true", help="suppress the banner")

    parser = argparse.ArgumentParser(
        prog="binxray",
        parents=[common],
        description="BinXray %s - static analysis for PE & ELF executables" % __version__,
        epilog="Examples: binxray analyze sample.exe | binxray strings dump.bin --urls",
    )
    parser.add_argument("--version", action="version", version="binxray %s" % __version__)
    sub = parser.add_subparsers(dest="command", metavar="command")
    sub.required = True

    p = sub.add_parser("analyze", parents=[common], help="full analysis + risk score")
    p.add_argument("file", help="path to the sample")
    p.add_argument("--quick", action="store_true", help="skip the YARA scan")

    p = sub.add_parser("info", parents=[common], help="file info: hashes, type, mitigations")
    p.add_argument("file")

    p = sub.add_parser("entropy", parents=[common], help="entropy of file and sections")
    p.add_argument("file")

    p = sub.add_parser("packer", parents=[common], help="packer / protector detection")
    p.add_argument("file")

    p = sub.add_parser("strings", parents=[common], help="extract + classify strings")
    p.add_argument("file")
    p.add_argument("--min-len", type=int, default=strings.DEFAULT_MIN_LENGTH)
    p.add_argument("--encoding", choices=["all", "ascii", "utf16"], default="all")
    p.add_argument("--urls", action="store_true", help="only URLs")
    p.add_argument("--ips", action="store_true", help="only IP addresses")
    p.add_argument("--emails", action="store_true", help="only emails")
    p.add_argument("--dangerous", action="store_true", help="only dangerous tokens")
    p.add_argument("--all", action="store_true", help="show every category in full")
    p.add_argument("--regex", help="filter results with a custom regex")

    p = sub.add_parser("imports", parents=[common], help="imports/exports + dangerous APIs")
    p.add_argument("file")
    p.add_argument("--exports", action="store_true", help="also list exports")
    p.add_argument("--dll", help="filter by DLL name (PE only)")

    p = sub.add_parser("disasm", parents=[common], help="disassemble with Capstone")
    p.add_argument("file")
    p.add_argument("--entry", action="store_true", help="disassemble from the entry point (default)")
    p.add_argument("--offset", type=lambda x: int(x, 0), help="file offset (0x...)")
    p.add_argument("--va", type=lambda x: int(x, 0), help="virtual address (0x...)")
    p.add_argument("--count", type=int, default=50, help="instruction count (default 50)")

    p = sub.add_parser("hexdump", parents=[common], help="hex dump a file region")
    p.add_argument("file")
    p.add_argument("--offset", type=lambda x: int(x, 0), default=0)
    p.add_argument("--size", type=lambda x: int(x, 0), default=256)
    p.add_argument("--width", type=int, default=16)

    p = sub.add_parser("yara", parents=[common], help="scan with built-in + custom YARA rules")
    p.add_argument("file")
    p.add_argument("--rules", nargs="+", help="extra .yar rule files")
    p.add_argument("--no-builtin", action="store_true", help="disable built-in rules")

    p = sub.add_parser("vt", parents=[common], help="VirusTotal lookup by hash")
    p.add_argument("file", nargs="?", help="path to the sample")
    p.add_argument("--id", help="lookup by sha256/md5 instead of a file")
    p.add_argument("--api-key", help="VirusTotal API key (or env BINXRAY_VT_KEY)")
    p.add_argument("--timeout", type=int, default=30)

    p = sub.add_parser("report", parents=[common], help="export the full analysis as JSON")
    p.add_argument("file")
    p.add_argument("-o", "--output", help="write JSON to this path (default: stdout)")

    return parser


def load(path):
    with open(path, "rb") as fh:
        return fh.read()


def emit_json(data):
    console.print_json(json.dumps(data, default=str))


def cmd_analyze(args):
    try:
        res = report.analyze_file(args.file, deep=not args.quick)
    except FileNotFoundError:
        print_error("file not found: %s" % args.file)
        return 1
    except PermissionError:
        print_error("permission denied: %s" % args.file)
        return 1
    if args.json:
        emit_json(res)
        return 0
    print_banner(args.quiet)
    for block in display.show_analysis(res):
        if isinstance(block, list):
            for sub_block in block:
                console.print(sub_block)
        else:
            console.print(block)
        console.print()
    return 0


def cmd_info(args):
    try:
        data = load(args.file)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1
    ftype = file_info.detect_file_type(data)
    res = {
        "file": args.file,
        "file_size": len(data),
        "type": ftype,
        "hashes": file_info.compute_hashes(data),
        "overall_entropy": entropy.shannon_entropy(data),
    }
    details = None
    if ftype["kind"] == "pe":
        try:
            details = file_info.get_pe_details(args.file)
        except Exception as exc:
            print_warning("PE parsing failed: %s" % exc)
    elif ftype["kind"] == "elf":
        try:
            details = file_info.get_elf_details(args.file)
        except Exception as exc:
            print_warning("ELF parsing failed: %s" % exc)
    if details is not None:
        res["details"] = {k: v for k, v in details.items() if k in (
            "format", "machine", "bitness", "compile_time", "subsystem", "type", "endianness",
            "entry_rva", "entry_va", "entry_section", "n_sections", "n_dlls", "n_imports",
            "n_exports", "hardening", "stripped", "tls_callbacks", "has_overlay")}
        res["details"]["sections"] = details.get("sections")
    if args.json:
        emit_json(res)
        return 0
    print_banner(args.quiet)
    console.print(display.show_basic_info(res))
    console.print(display.show_entropy(res))
    if details is not None and details.get("format") == "PE" and details.get("n_dlls"):
        console.print(
            "[bold]Imports:[/bold] %d functions across %d DLLs; exports: %d"
            % (details["n_imports"], details["n_dlls"], details["n_exports"])
        )
    if details is not None and details.get("format") == "ELF":
        libs = details.get("needed_libs") or []
        console.print(
            "[bold]Libraries:[/bold] %s; imported symbols: %d; exported: %d%s"
            % (
                ", ".join(libs) or "none",
                len(details.get("imported_symbols") or []),
                details.get("n_exports", 0),
                "; [yellow]binary is stripped[/yellow]" if details.get("stripped") else "",
            )
        )
    return 0


def cmd_entropy(args):
    try:
        res = report.analyze_file(args.file, deep=False)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1
    if args.json:
        emit_json({k: res[k] for k in ("file", "overall_entropy", "sections_entropy")})
        return 0
    print_banner(args.quiet)
    console.print(display.show_entropy(res))
    return 0


def cmd_packer(args):
    try:
        res = report.analyze_file(args.file, deep=False)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1
    if args.json:
        emit_json({k: res.get(k) for k in ("file", "packers", "heuristics", "frameworks")})
        return 0
    print_banner(args.quiet)
    out = display.show_packers(res)
    if isinstance(out, list):
        for block in out:
            console.print(block)
    else:
        console.print(out)
    return 0


def cmd_strings(args):
    try:
        data = load(args.file)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1
    report_data = strings.string_report(data, min_length=args.min_len, encodings=args.encoding)
    if args.regex:
        import re

        try:
            rx = re.compile(args.regex)
        except re.error as exc:
            print_error("bad regex: %s" % exc)
            return 1
        flat = []
        for values in report_data["categories"].values():
            flat.extend(values)
        flat.extend(v for v in strings.extract_ascii_strings(data, args.min_len))
        matches = sorted(set(m for m in (rx.search(s) and s for s in flat) if m))
        report_data["regex_matches"] = matches[:500]
        report_data["regex_pattern"] = args.regex

    if args.json:
        emit_json(report_data)
        return 0
    print_banner(args.quiet)

    if args.urls or args.ips or args.emails:
        cats = report_data["categories"]
        wanted = []
        if args.urls:
            wanted.append(("urls", "URLs"))
        if args.ips:
            wanted.append(("ips", "IP addresses"))
        if args.emails:
            wanted.append(("emails", "Emails"))
        for key, label in wanted:
            console.print("[bold cyan]%s (%d):[/bold cyan]" % (label, len(cats.get(key, []))))
            for value in cats.get(key, []):
                console.print("  %s" % value)
        return 0
    if args.dangerous:
        console.print(
            "[bold red]Dangerous tokens (%d):[/bold red]" % len(report_data["dangerous_tokens"])
        )
        for token, category, example in report_data["dangerous_tokens"]:
            console.print("  [red]%s[/red] [dim](%s)[/dim] e.g. %.80s" % (token, category, example))
        return 0
    if args.regex:
        console.print(
            "[bold cyan]Regex '%s' → %d matches:[/bold cyan]"
            % (args.regex, len(report_data.get("regex_matches", [])))
        )
        for value in report_data.get("regex_matches", []):
            console.print("  %s" % value)
        return 0

    blocks = display.show_strings(res={"strings": report_data}, full=args.all)
    for block in blocks:
        console.print(block)
    return 0


def cmd_imports(args):
    try:
        res = report.analyze_file(args.file, deep=False)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1
    if res.get("imports") is None:
        print_error("no import table (not a PE/ELF, or parsing failed)")
        return 1
    if args.json:
        emit_json(res["imports"])
        return 0
    print_banner(args.quiet)
    out = display.show_imports(res, show_dlls=True)
    if isinstance(out, list):
        for block in out:
            console.print(block)
    else:
        console.print(out)
    if args.exports:
        details = res.get("details") or {}
        exports = details.get("exports") or details.get("exported_symbols") or []
        console.print("[bold]Exports (%d):[/bold]" % len(exports))
        for i, name in enumerate(exports[:80]):
            console.print("  %s" % name)
        if len(exports) > 80:
            console.print("  [dim]… %d more[/dim]" % (len(exports) - 80))
    return 0


def _disasm_context(path, data):
    """Resolve format + Capstone arch for a file (or None if unknown)."""
    ftype = file_info.detect_file_type(data)
    if ftype["kind"] == "pe":
        import pefile

        pe = pefile.PE(path, fast_load=True)
        return {
            "kind": "pe",
            "arch": disasm.resolve_arch_pe(pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic),
            "pe": pe,
            "elf_details": None,
        }
    if ftype["kind"] == "elf":
        details = file_info.get_elf_details(path)
        return {
            "kind": "elf",
            "arch": disasm.resolve_arch_elf(
                details["machine_raw"], details["bitness"], details["endianness"]
            ),
            "pe": None,
            "elf_details": details,
        }
    return None


def _va_to_offset_any(ctx, va):
    if ctx["kind"] == "pe":
        pe = ctx["pe"]
        try:
            return pe.get_offset_from_rva(va - pe.OPTIONAL_HEADER.ImageBase)
        except Exception:
            return None
    return report._va_to_offset(ctx["elf_details"], va)


def _entry_any(ctx):
    if ctx["kind"] == "pe":
        pe = ctx["pe"]
        rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        return pe.get_offset_from_rva(rva), pe.OPTIONAL_HEADER.ImageBase + rva
    details = ctx["elf_details"]
    return report._va_to_offset(details, details["entry_va"]), details["entry_va"]


def cmd_disasm(args):
    try:
        data = load(args.file)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1

    ctx = _disasm_context(args.file, data)
    fallback_note = None
    if args.offset is not None:
        if ctx is None or ctx["arch"] is None:
            import capstone

            ctx_arch = (capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            fallback_note = "unknown format — assuming x86-64"
        else:
            ctx_arch = ctx["arch"]
        result = disasm.disassemble_report(data, ctx_arch, args.offset, args.offset, args.count)
        if fallback_note:
            result["note"] = fallback_note
    elif ctx is None:
        print_error("cannot determine entry point (not PE/ELF) — use --offset")
        return 1
    elif ctx["arch"] is None:
        print_error("unsupported CPU architecture")
        return 1
    else:
        if args.va is not None:
            offset = _va_to_offset_any(ctx, args.va)
            va = args.va
            if offset is None:
                print_error("VA 0x%X cannot be mapped to a file offset" % args.va)
                return 1
        else:
            offset, va = _entry_any(ctx)
            if offset is None:
                print_error("entry point cannot be mapped to a file offset")
                return 1
        result = disasm.disassemble_report(data, ctx["arch"], offset, va, args.count)

    if args.json:
        emit_json(result)
        return 0
    print_banner(args.quiet)
    out = display.show_disasm(result)
    if isinstance(out, list):
        for block in out:
            console.print(block)
    else:
        console.print(out)
    return 0


def cmd_hexdump(args):
    try:
        data = load(args.file)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1
    end = min(args.offset + args.size, len(data))
    if args.offset >= len(data):
        print_error("offset 0x%X beyond file size (%s)" % (args.offset, fmt_size(len(data))))
        return 1
    lines = disasm.hexdump(data[args.offset : end], start_offset=args.offset, width=args.width)
    if args.json:
        emit_json({"file": args.file, "offset": args.offset, "size": end - args.offset, "lines": lines})
        return 0
    print_banner(args.quiet)
    console.print(display.show_hexdump(lines))
    console.print("[dim]%s bytes dumped from offset 0x%X[/dim]" % (end - args.offset, args.offset))
    return 0


def cmd_yara(args):
    from binxray.core import yara_scan

    if not yara_scan.is_available():
        print_error("yara-python is not installed: pip install yara-python")
        return 1
    result = yara_scan.scan_file(args.file, extra_paths=args.rules, builtin=not args.no_builtin)
    if args.json:
        emit_json(result)
        return 0
    print_banner(args.quiet)
    out = display.show_yara({"yara": result})
    if isinstance(out, list):
        for block in out:
            console.print(block)
    else:
        console.print(out)
    return 0


def cmd_vt(args):
    if not args.file and not args.id:
        print_error("provide a FILE or --id <sha256>")
        return 1
    try:
        if args.id:
            file_hash = args.id.lower()
            payload = vt.fetch_report(file_hash, args.api_key, args.timeout)
        else:
            data = load(args.file)
            file_hash = file_info.compute_hashes(data)["sha256"]
            payload = vt.fetch_report(file_hash, args.api_key, args.timeout)
        parsed = vt.parse_report(payload)
        parsed["queried_hash"] = file_hash
    except vt.VTError as exc:
        print_error(str(exc))
        return 1
    if args.json:
        emit_json(parsed)
        return 0
    print_banner(args.quiet)
    console.print(display.show_vt(parsed))
    detections = parsed["detections"]
    if detections:
        console.print("[bold red]Top detections (%d shown):[/bold red]" % min(len(detections), 10))
        for det in detections[:10]:
            console.print("  [red]%-28s[/red] %s" % (det["engine"], det["result"]))
    return 0


def cmd_report(args):
    try:
        res = report.analyze_file(args.file, deep=True)
    except (FileNotFoundError, PermissionError) as exc:
        print_error(str(exc))
        return 1
    payload = json.dumps(res, default=str, indent=2)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(payload)
        except OSError as exc:
            print_error("cannot write output: %s" % exc)
            return 1
        print_banner(args.quiet)
        console.print(
            "[green]Report written:[/green] %s [dim](risk %d/100 — %s)[/dim]"
            % (args.output, res["risk_score"], res["verdict"])
        )
    else:
        emit_json(res)
    return 0


COMMANDS = {
    "analyze": cmd_analyze,
    "info": cmd_info,
    "entropy": cmd_entropy,
    "packer": cmd_packer,
    "strings": cmd_strings,
    "imports": cmd_imports,
    "disasm": cmd_disasm,
    "hexdump": cmd_hexdump,
    "yara": cmd_yara,
    "vt": cmd_vt,
    "report": cmd_report,
}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = COMMANDS.get(args.command)
    if handler is None:
        parser.print_help()
        return 2
    try:
        return handler(args)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        print_warning("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
