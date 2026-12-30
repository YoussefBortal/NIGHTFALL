"""External scanner integrations (Nmap, Nuclei, Nikto, WPScan)."""

from scanners.base import (
    CommandResult,
    require_tool,
    run_command,
    tool_available,
)

__all__ = ["CommandResult", "require_tool", "run_command", "tool_available"]
