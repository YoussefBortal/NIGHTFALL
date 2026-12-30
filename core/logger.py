"""Logging setup: Rich console output plus optional per-session log files."""

from __future__ import annotations

import logging
from pathlib import Path

from rich.console import Console
from rich.logging import RichHandler
from rich.theme import Theme

from utils.colors import THEME

LOGGER_NAME = "nightfall"
_FILE_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"


def get_logger(name: str = LOGGER_NAME) -> logging.Logger:
    """Return a logger under the ``nightfall`` namespace."""

    if name in {"", LOGGER_NAME}:
        return logging.getLogger(LOGGER_NAME)
    if not name.startswith(LOGGER_NAME + "."):
        name = f"{LOGGER_NAME}.{name}"
    return logging.getLogger(name)


def _new_console_handler(level: int) -> RichHandler:
    console = Console(stderr=True, theme=Theme(THEME.styles), highlight=False)
    handler = RichHandler(
        console=console,
        show_time=False,
        show_level=True,
        show_path=False,
        markup=False,
        rich_tracebacks=True,
    )
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter("%(message)s"))
    handler._nightfall_owned = True  # type: ignore[attr-defined]
    return handler


def _new_file_handler(log_file: Path, level: int) -> logging.Handler:
    log_file = Path(log_file).expanduser()
    log_file.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(log_file, encoding="utf-8")
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(_FILE_FORMAT))
    handler._nightfall_owned = True  # type: ignore[attr-defined]
    return handler


def _remove_owned_handlers(logger: logging.Logger, *, files_only: bool = False) -> None:
    for handler in list(logger.handlers):
        if not getattr(handler, "_nightfall_owned", False):
            continue
        if files_only and not isinstance(handler, logging.FileHandler):
            continue
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:  # pragma: no cover - defensive cleanup
            pass


def setup_logging(
    *,
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG,
    log_file: Path | None = None,
) -> logging.Logger:
    """Configure the NIGHTFALL logger idempotently."""

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    _remove_owned_handlers(logger)
    logger.addHandler(_new_console_handler(console_level))
    if log_file is not None:
        logger.addHandler(_new_file_handler(log_file, file_level))
    return logger


def add_file_handler(log_file: Path, *, level: int = logging.DEBUG) -> logging.Handler:
    """Attach a session log file to the NIGHTFALL logger and return it."""

    logger = logging.getLogger(LOGGER_NAME)
    handler = _new_file_handler(log_file, level)
    logger.addHandler(handler)
    return handler


def remove_file_handler(handler: logging.Handler | None) -> None:
    """Detach and close a file handler previously returned by add_file_handler."""

    if handler is None:
        return
    logger = logging.getLogger(LOGGER_NAME)
    logger.removeHandler(handler)
    try:
        handler.close()
    except Exception:  # pragma: no cover - defensive cleanup
        pass
