"""How values read on the page."""

from datetime import datetime

from my_siem.clock import TZ, local


def fmt_number(n: float) -> str:
    return f"{n:,.0f}" if n == int(n) else f"{n:,.2f}".rstrip("0")


def fmt_duration(seconds: float) -> str:
    s = max(0, int(seconds))
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s % 60}s"
    return f"{s}s"


def fmt_bytes(n: float) -> str:
    units = ["B", "KB", "MB", "GB"]
    i = 0
    while n >= 1024 and i < len(units) - 1:
        n /= 1024
        i += 1
    return f"{n:.0f} {units[i]}" if i == 0 else f"{n:.1f} {units[i]}"


def fmt_at(at: str | float) -> str:
    """Date and time in Paris, like the log files and counts."""
    t = datetime.fromisoformat(at) if isinstance(at, str) else local(at)
    return t.astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
