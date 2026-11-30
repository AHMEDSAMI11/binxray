"""Shared helpers: formatting, entropy bars and the banner."""

from binxray import __version__

try:
    from rich.console import Console

    console = Console(highlight=False)
except ImportError:  # pragma: no cover - rich is a hard dependency
    console = None

APP_NAME = "BinXray"
TAGLINE = "X-ray vision for your binaries"


def fmt_size(num_bytes):
    """Return a human readable size string (e.g. ``1.2 MB``)."""
    size = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            if unit == "B":
                return "%d %s" % (int(size), unit)
            return "%.2f %s" % (size, unit)
        size /= 1024.0
    return "%d B" % num_bytes


def entropy_level(value):
    """Classify a Shannon entropy value (0-8 bits/byte)."""
    if value < 4.0:
        return "low"
    if value < 6.0:
        return "normal"
    if value < 7.0:
        return "elevated"
    if value < 7.5:
        return "high"
    return "very-high (packed/encrypted?)"


def entropy_bar(value, width=14):
    """Render a colored ASCII bar for an entropy value (no level text)."""
    frac = max(0.0, min(8.0, value)) / 8.0
    filled = int(round(frac * width))
    level = entropy_level(value)
    colors = {
        "low": "dim",
        "normal": "green",
        "elevated": "yellow",
        "high": "dark_orange",
        "very-high (packed/encrypted?)": "bold red",
    }
    color = colors.get(level, "white")
    bar = "#" * filled + "." * (width - filled)
    return "[%s]%s[/%s] %.2f" % (color, bar, color, value)


def short_hash(value, width=16):
    """Return a shortened hash for compact tables."""
    return value[:width]


def print_banner(quiet=False):
    """Print the BinXray banner unless quiet mode is on."""
    if quiet or console is None:
        return
    console.print()
    console.print(
        "[bold cyan]  BinXray[/bold cyan] [dim]v%s[/dim] - %s" % (__version__, TAGLINE),
        justify="left",
    )
    console.print(
        "[dim]  Static analysis for PE & ELF | github.com/AHMEDSAMI11/binxray[/dim]"
    )
    console.print()


def print_error(message):
    if console:
        console.print("[bold red]Error:[/bold red] %s" % message)
    else:
        print("Error: %s" % message)


def print_warning(message):
    if console:
        console.print("[bold yellow]Warning:[/bold yellow] %s" % message)
    else:
        print("Warning: %s" % message)
