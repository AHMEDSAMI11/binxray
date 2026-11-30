"""Rich terminal rendering for all BinXray analysis results."""

from binxray.core.entropy import entropy_label
from binxray.core.imports import CATEGORY_LABELS
from binxray.core.utils import entropy_bar, fmt_size


def _t():
    from rich.table import Table

    return Table


def show_basic_info(res):
    from rich.table import Table

    details = res.get("details") or {}
    hardening = res.get("hardening") or details.get("hardening") or {}
    table = Table(title="File information", show_header=False, border_style="dim")
    table.add_column(style="bold cyan", width=18)
    table.add_column(style="white", overflow="fold")
    table.add_row("Path", res["file"])
    table.add_row("Type", res["type"]["subtype"])
    table.add_row("Size", "%s (%d bytes)" % (fmt_size(res["file_size"]), res["file_size"]))
    table.add_row("Format", details.get("format", "unknown"))
    if res["type"]["kind"] == "pe":
        table.add_row("Architecture", details.get("machine", "?"))
        table.add_row("Compiled", str(details.get("compile_time", "?")))
        table.add_row("Subsystem", str(details.get("subsystem", "?")))
        h = hardening
        table.add_row(
            "Mitigations",
            "ASLR:%s DEP:%s CFG:%s" % (yn(h.get("aslr")), yn(h.get("dep")), yn(h.get("cfg"))),
        )
    elif res["type"]["kind"] == "elf":
        table.add_row("Architecture", "%s (%d-bit %s)" % (
            details.get("machine", "?"), details.get("bitness", "?"),
            "LE" if str(details.get("endianness", "")).endswith("LSB") else "BE"))
        table.add_row("Kind", str(details.get("type", "?")))
        h = hardening
        table.add_row(
            "Mitigations",
            "PIE:%s NX:%s RELRO:%s canary:%s" % (
                yn(h.get("pie")), yn(h.get("nx")), h.get("relro", "?"), yn(h.get("canary"))),
        )
        if details.get("stripped"):
            table.add_row("Symbols", "stripped")
    table.add_row(
        "Hashes",
        "MD5  [dim]%s[/dim]\nSHA1 [dim]%s[/dim]\nSHA256 [dim]%s[/dim]"
        % (res["hashes"]["md5"], res["hashes"]["sha1"], res["hashes"]["sha256"]),
    )
    table.add_row("CRC32", res["hashes"]["crc32"])
    return table


def yn(value):
    if value is True:
        return "[green]on[/green]"
    if value is False:
        return "[red]off[/red]"
    return "[dim]?[/dim]"


def show_entropy(res):
    from rich.table import Table

    table = Table(title="Entropy analysis", border_style="dim")
    table.add_column("Section", style="cyan")
    table.add_column("Size", justify="right")
    table.add_column("Entropy (bits/byte)")
    table.add_column("Interpretation", style="dim")

    table.add_row(
        "<whole file>",
        fmt_size(res["file_size"]),
        entropy_bar(res["overall_entropy"]),
        entropy_label(res["overall_entropy"]),
    )
    for section in res.get("sections_entropy", []):
        flags = ""
        if section.get("executable"):
            flags += "X"
        if section.get("writable"):
            flags += "W"
        table.add_row(
            "%s %s" % (section["name"], "[red](%s)[/red]" % flags if flags == "XW" else ""),
            fmt_size(section["raw_size"]) if section["raw_size"] else "-",
            entropy_bar(section["entropy"]),
            entropy_label(section["entropy"]),
        )
    return table


def show_packers(res):
    from rich.table import Table

    rows = []
    packers = res.get("packers", [])
    if packers:
        table = Table(title="Packer / protector detections", border_style="dim")
        table.add_column("Name", style="bold yellow")
        table.add_column("Confidence")
        table.add_column("Evidence", style="dim", overflow="fold")
        for det in packers:
            color = {"high": "red", "medium": "yellow", "low": "dim"}.get(det["confidence"], "white")
            table.add_row(det["name"], "[%s]%s[/]" % (color, det["confidence"]), det["evidence"])
        rows.append(table)
    if res.get("heuristics"):
        table = Table(title="Packing heuristics", border_style="dim")
        table.add_column("Finding", style="yellow")
        table.add_column("Detail", style="dim")
        notes = {
            "high_entropy": "Section entropy >= 7.2 — compressed or encrypted payload likely",
            "few_imports": "Very few imports — typical of packed executables",
            "entry_last_section": "Entry point in the last section — typical of packers",
            "writable_code": "Executable + writable section — self-modifying code possible",
        }
        for item in res["heuristics"]:
            table.add_row(item["finding"], item.get("detail", notes.get(item["finding"], "")))
        rows.append(table)
    if res.get("frameworks"):
        rows.append(
            "[bold]Framework/runtime indicators:[/bold] " + ", ".join(res["frameworks"])
        )
    if not rows:
        return "[green]No packers, heuristics or framework indicators detected.[/green]"
    return rows


def show_strings(res, full=False, limit=25):
    from rich.table import Table

    report = res["strings"]
    header = (
        "[bold]Strings:[/bold] %d extracted (%d ASCII, %d UTF-16), %d unique, min-len %d"
        % (
            report["total_extracted"],
            report["ascii_count"],
            report["utf16_count"],
            report["unique_strings"],
            report["min_length"],
        )
    )
    blocks = [header]

    if report["dangerous_tokens"]:
        table = Table(title="Dangerous string tokens", border_style="dim", title_style="bold red")
        table.add_column("Token", style="bold red")
        table.add_column("Category", style="yellow")
        table.add_column("Example", style="dim", overflow="fold", max_width=60)
        for token, category, example in report["dangerous_tokens"][:15]:
            table.add_row(token, category, example.replace("\n", " "))
        blocks.append(table)

    cats = report["categories"]
    labels = {
        "urls": "URLs", "ips": "IP addresses", "emails": "Emails",
        "registry": "Registry keys", "run_keys": "Run-key persistence",
        "win_paths": "Windows paths", "env_paths": "Shell-folder vars",
        "unix_paths": "Unix paths", "shell_commands": "Shell/LOLBin commands",
        "crypto_refs": "Crypto refs", "base64_candidates": "Base64 candidates",
        "wallets": "Wallet addresses",
    }
    for key, label in labels.items():
        values = cats.get(key)
        if not values:
            continue
        hot = key in ("urls", "ips", "run_keys", "shell_commands")
        show_all = full or hot
        shown = values if show_all else values[:limit]
        body = "\n".join("  • %s" % v for v in shown[: 40 if show_all else limit])
        if len(values) > len(shown):
            body += "\n  [dim]… %d more[/dim]" % (len(values) - len(shown))
        color = "red" if hot else "cyan"
        blocks.append("[bold %s]%s (%d):[/bold %s]\n%s" % (color, label, len(values), color, body))
    return blocks


def show_imports(res, dangerous_only=False, show_dlls=False):
    from rich.table import Table

    report = res.get("imports")
    if report is None:
        return "[yellow]No import information for this file type.[/yellow]"

    blocks = []
    if res["type"]["kind"] == "elf":
        blocks.append(
            "[bold]Dynamic libraries (DT_NEEDED):[/bold] "
            + (", ".join(report["needed_libs"]) or "[dim]none[/dim]")
        )
        blocks.append(
            "[dim]%d imported symbols (undefined), %d exported[/dim]"
            % (report["n_imported"], report["n_exported"])
        )
    else:
        blocks.append(
            "[bold]Imports:[/bold] %d functions across %d DLLs"
            % (report["n_imports"], report["n_dlls"])
        )

    dangerous = report["dangerous"]
    if dangerous:
        table = Table(title="Dangerous APIs / symbols", border_style="dim", title_style="bold red")
        table.add_column("Name", style="bold red")
        if res["type"]["kind"] == "pe":
            table.add_column("DLL", style="cyan")
        table.add_column("Category", style="yellow")
        table.add_column("Weight", justify="right")
        table.add_column("Why it matters", style="dim")
        for item in dangerous[:40]:
            if res["type"]["kind"] == "pe":
                name, dll, cat, weight, why = item
                table.add_row(name, dll, CATEGORY_LABELS.get(cat, cat), str(weight), why)
            else:
                name, cat, weight, why = item
                table.add_row(name, CATEGORY_LABELS.get(cat, cat), str(weight), why)
        if len(dangerous) > 40:
            table.caption = "… %d more (use --json for the full list)" % (len(dangerous) - 40)
        blocks.append(table)
    else:
        blocks.append("[green]No dangerous APIs/symbols flagged.[/green]")

    if show_dlls and res["type"]["kind"] == "pe":
        table = Table(title="DLL summary", border_style="dim")
        table.add_column("DLL", style="cyan")
        table.add_column("Functions", justify="right")
        for dll, count in report["dlls"]:
            table.add_row(dll, str(count))
        blocks.append(table)
    return blocks


def show_disasm(report):
    from rich.table import Table

    if report.get("error"):
        return "[red]%s[/red]" % report["error"]
    table = Table(
        title="Disassembly @ file offset 0x%X (VA 0x%X) — %s %s"
        % (report["start_offset"], report["start_va"], report["arch"], report["mode"]),
        border_style="dim",
        header_style="bold",
    )
    table.add_column("Address", style="cyan", justify="right")
    table.add_column("Bytes", style="dim")
    table.add_column("Instruction", style="white")
    for insn in report["instructions"]:
        table.add_row("0x%08X" % insn["va"], insn["bytes"], "%s %s" % (insn["mnemonic"], insn["op_str"]))
    blocks = [table]
    if report.get("note"):
        blocks.append("[yellow]%s[/yellow]" % report["note"])
    return blocks


def show_hexdump(lines):
    from rich.text import Text

    return Text("\n".join(lines), style="dim")


def show_yara(res):
    from rich.table import Table

    yara = res.get("yara") or {}
    if not yara.get("available"):
        if yara.get("skipped"):
            return "[dim]YARA scan skipped (--quick).[/dim]"
        return "[yellow]%s[/yellow]" % yara.get("error", "YARA unavailable")

    blocks = []
    if yara.get("errors"):
        for err in yara["errors"]:
            blocks.append("[yellow]YARA rule warning: %s[/yellow]" % err)
    matches = yara.get("matches", [])
    if not matches:
        blocks.append("[green]No YARA rule matches (%d rulesets loaded).[/green]" % yara["rulesets_loaded"])
        return blocks
    table = Table(title="YARA matches", border_style="dim", title_style="bold red")
    table.add_column("Rule", style="bold red")
    table.add_column("Severity")
    table.add_column("Matched strings", style="dim", overflow="fold")
    for match in matches:
        color = {"high": "red", "medium": "yellow", "info": "dim"}.get(match["severity"], "white")
        strs = ", ".join(
            "%s@%s" % (s["id"], hex(s["offsets"][0]) if s["offsets"] else "?") for s in match["strings"][:4]
        )
        table.add_row(match["rule"], "[%s]%s[/]" % (color, match["severity"]), strs)
    blocks.append(table)
    return blocks


def show_risk(res):
    from rich.panel import Panel
    from rich.table import Table

    score = res["risk_score"]
    verdict = res["verdict"]
    color = res["verdict_color"]
    filled = int(round(score / 100 * 40))
    bar = "[bold red]" + "█" * filled + "[/bold red][dim]" + "░" * (40 - filled) + "[/dim]"

    table = Table(show_header=False, box=None, border_style="dim")
    table.add_column(width=14)
    table.add_column()
    table.add_row("Risk score", "[%s]%d / 100[/%s]  %s" % (color, score, color, bar))
    table.add_row("Verdict", "[%s][bold]%s[/bold][/%s]" % (color, verdict, color))
    for reason, points in res["risk_breakdown"]:
        table.add_row("  +%d" % points, "[dim]%s[/dim]" % reason)
    return Panel(table, title="Malice risk assessment", border_style=color, expand=False)


def show_analysis(res):
    """Compose the full 'analyze' view; returns a list of renderables."""
    blocks = [show_basic_info(res), show_entropy(res)]
    packers = show_packers(res)
    if isinstance(packers, list):
        blocks.extend(packers)
    else:
        blocks.append(packers)
    imports_blocks = show_imports(res)
    if isinstance(imports_blocks, list):
        blocks.extend(imports_blocks)
    else:
        blocks.append(imports_blocks)
    blocks.extend(show_strings(res))
    yara_blocks = show_yara(res)
    if isinstance(yara_blocks, list):
        blocks.extend(yara_blocks)
    else:
        blocks.append(yara_blocks)
    blocks.append(show_risk(res))
    if res.get("errors"):
        blocks.append("[yellow]Notes:[/yellow] " + "; ".join(res["errors"]))
    blocks.append(
        "[dim]Next: binxray report <file> -o report.json | binxray vt <file> | binxray disasm <file> --entry[/dim]"
    )
    return blocks


def show_vt(res):
    from rich.table import Table

    stats = res["stats"]
    ratio = "%d/%d" % (stats["malicious"] + stats["suspicious"], sum(stats.values()))
    table = Table(title="VirusTotal report", show_header=False, border_style="dim")
    table.add_column(style="bold cyan", width=16)
    table.add_column()
    table.add_row("SHA256", res.get("sha256") or "-")
    table.add_row("Detections", "[bold]%s[/bold]" % ratio)
    table.add_row(
        "Stats",
        "malicious:%d suspicious:%d undetected:%d harmless:%d"
        % (stats["malicious"], stats["suspicious"], stats["undetected"], stats["harmless"]),
    )
    if res.get("type"):
        table.add_row("Type", res["type"])
    if res.get("names"):
        table.add_row("Names", ", ".join(res["names"]))
    return table
