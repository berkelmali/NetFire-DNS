"""
NetFire DNS — File logging

Everything the app logs, plus every line shown in the in-app log and the full
traceback of any unexpected error, goes to a small rotating file:

    %APPDATA%\\NetFireDNS\\logs\\netfire.log   (+ .1 … .4, 1 MB each)

The packaged exe has no console, so before this an error simply vanished and a
user reporting a problem had nothing to attach. The file stays on the machine;
nothing is uploaded.
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import sys
import threading
from typing import Optional

LOG_FILE_NAME = "netfire.log"
MAX_BYTES = 1_000_000
BACKUP_COUNT = 4
FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"

# Shown in shareable text (the diagnostics report): the real path contains the
# Windows user name, this form does not.
DISPLAY_PATH = "%APPDATA%\\NetFireDNS\\logs\\" + LOG_FILE_NAME

_handler: Optional[logging.Handler] = None
_lock = threading.Lock()


def default_log_dir() -> str:
    base = os.environ.get("APPDATA", os.path.expanduser("~"))
    return os.path.join(base, "NetFireDNS", "logs")


def log_dir() -> str:
    """Folder the active log file lives in (the default until setup() runs)."""
    if _handler is not None:
        return os.path.dirname(_handler.baseFilename)
    return default_log_dir()


def setup(directory: Optional[str] = None, level: int = logging.INFO) -> Optional[str]:
    """
    Attach the rotating file handler to the root logger and hook unhandled
    exceptions. Safe to call more than once. Returns the log file path, or
    None if the file could not be opened (logging then stays off — the app
    must never fail to start because of its log).
    """
    global _handler
    with _lock:
        if _handler is not None:
            return _handler.baseFilename
        folder = directory or default_log_dir()
        try:
            os.makedirs(folder, exist_ok=True)
            handler = logging.handlers.RotatingFileHandler(
                os.path.join(folder, LOG_FILE_NAME), maxBytes=MAX_BYTES,
                backupCount=BACKUP_COUNT, encoding="utf-8", delay=False)
        except OSError:
            return None
        handler.setFormatter(logging.Formatter(FORMAT))
        root = logging.getLogger()
        root.addHandler(handler)
        if root.level > level or root.level == logging.NOTSET:
            root.setLevel(level)
        _handler = handler
        _install_exception_hooks()
        return handler.baseFilename


def shutdown() -> None:
    """Detach and close the handler (used by tests and on exit)."""
    global _handler
    with _lock:
        if _handler is None:
            return
        logging.getLogger().removeHandler(_handler)
        _handler.close()
        _handler = None


# ─── Unhandled exceptions ────────────────────────────────────────────────────────

_crash_log = logging.getLogger("Crash")
_previous_excepthook = None
_previous_thread_hook = None


def _install_exception_hooks() -> None:
    global _previous_excepthook, _previous_thread_hook
    if _previous_excepthook is None:
        _previous_excepthook = sys.excepthook
        sys.excepthook = _excepthook
    if _previous_thread_hook is None:
        _previous_thread_hook = threading.excepthook
        threading.excepthook = _thread_excepthook


def _excepthook(exc_type, exc, tb) -> None:
    if not issubclass(exc_type, KeyboardInterrupt):
        _crash_log.critical("Yakalanmamış hata", exc_info=(exc_type, exc, tb))
    if _previous_excepthook is not None:
        _previous_excepthook(exc_type, exc, tb)


def _thread_excepthook(args) -> None:
    if args.exc_type is not SystemExit:
        name = args.thread.name if args.thread is not None else "?"
        _crash_log.error("Arka plan iş parçacığında hata (%s)", name,
                         exc_info=(args.exc_type, args.exc_value, args.exc_traceback))
    if _previous_thread_hook is not None:
        _previous_thread_hook(args)


def log_ui_exception(exc_type, exc, tb) -> None:
    """For Tk's report_callback_exception: errors inside button/timer callbacks."""
    _crash_log.error("Arayüz geri çağrısında hata", exc_info=(exc_type, exc, tb))
