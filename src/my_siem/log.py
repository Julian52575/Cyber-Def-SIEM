"""What the siem says about itself, on stderr: one `[INFO]`, `[WARN]` or `[ERROR]` per line."""

import logging
import sys
import threading

_NAMES = {logging.WARNING: "WARN", logging.CRITICAL: "ERROR"}


class _Headed(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        name = _NAMES.get(record.levelno, record.levelname)
        # Tracebacks too, so that every line can be searched by level.
        return "\n".join(f"[{name}] {x}" for x in super().format(record).splitlines())


def setup() -> None:
    """Everything goes through it, the libraries' messages and uncaught errors included."""
    handler = logging.StreamHandler()
    handler.setFormatter(_Headed())
    root = logging.getLogger()
    root.handlers = [handler]
    logging.getLogger("my_siem").setLevel(logging.INFO)
    logging.captureWarnings(True)
    sys.excepthook = lambda *error: root.error("unexpected error", exc_info=error)
    threading.excepthook = lambda e: root.error(
        "unexpected error",
        exc_info=(e.exc_type, e.exc_value or e.exc_type(), e.exc_traceback),
    )


def adopt_scapy() -> None:
    """To call before anything else imports Scapy, which brings its own format."""
    from scapy.error import log_scapy

    log_scapy.handlers.clear()
    log_scapy.propagate = True
