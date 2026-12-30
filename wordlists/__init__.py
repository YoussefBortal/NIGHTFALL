"""Bundled wordlists shipped with NIGHTFALL."""

from __future__ import annotations

from pathlib import Path

WORDLIST_DIR = Path(__file__).resolve().parent
DIRECTORY_WORDLIST = WORDLIST_DIR / "directories.txt"
SUBDOMAIN_WORDLIST = WORDLIST_DIR / "subdomains.txt"

__all__ = ["DIRECTORY_WORDLIST", "SUBDOMAIN_WORDLIST", "WORDLIST_DIR"]
