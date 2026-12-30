"""NIGHTFALL terminal banner."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from core import __version__

BANNER_LINES = [
    r" _   _ ___ ____ _   _ _____ _____ _        _    ",
    r"| \ | |_ _/ ___| | | |  ___|  ___| |      / \   ",
    r"|  \| || | |  _| |_| | |_  | |_  | |     / _ \  ",
    r"| |\  || | |_| |  _  |  _| |  _| | |___ / ___ \ ",
    "|_| \\_|___\\____|_| |_|_|   |_|   |_____/_/   \\_\\",
]

TAGLINE = "Advanced Web Reconnaissance & Security Assessment Framework"
USAGE_NOTICE = "Authorized security testing only. Every target must be listed in your scope file."


def render_banner(console: Console) -> None:
    """Print the branded banner to the given Rich console."""

    console.print()
    for index, line in enumerate(BANNER_LINES):
        style = "nf.brand" if index < 2 else "nf.accent"
        console.print(Text(line, style=style))
    console.print(Text(f"  {TAGLINE}", style="bold white"))
    console.print(Text(f"  v{__version__}  |  {USAGE_NOTICE}", style="nf.muted"))
    console.print()
