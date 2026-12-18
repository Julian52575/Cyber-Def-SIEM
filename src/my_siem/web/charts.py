"""Chart geometry, computed here so the templates only place what they are given."""

import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

type Fmt = Callable[[float], str]


def nice_ticks(top: float, count: int = 4) -> list[float]:
    """Clean steps (1, 2, 5 x 10^k) from 0 to at least `top`, so the axis reads at a glance."""
    top = max(top, 1)
    raw = top / count
    mag = 10 ** math.floor(math.log10(raw))
    step = next(s for s in (f * mag for f in (1, 2, 5, 10)) if s >= raw)
    ticks: list[float] = []
    v = 0.0
    while v < top + step:
        ticks.append(round(v, 6))
        v += step
    return ticks


@dataclass(frozen=True)
class Series:
    name: str
    color: str
    values: Sequence[float | None]


def line_chart(
    title: str, subtitle: str, labels: list[str], series: list[Series], fmt: Fmt
) -> dict[str, Any]:
    """A line chart in a 0-100 viewBox, stretched to its box by the SVG.

    Axis labels stay in HTML so they keep their size at any width.
    """
    n = len(labels)
    values = [v for s in series for v in s.values if v is not None]
    ticks = nice_ticks(max(values, default=0))
    top = ticks[-1]

    def x(i: int) -> float:
        return 50.0 if n <= 1 else i * 100 / (n - 1)

    def y(v: float) -> float:
        return 100 - v / top * 100

    def path(vals: Sequence[float | None]) -> str:
        d = []
        for i, v in enumerate(vals):
            if v is None:
                continue
            start = i == 0 or vals[i - 1] is None
            d.append(f"{'M' if start else 'L'}{x(i):.2f},{y(v):.2f}")
            # A lone point has no segment to draw; a zero-length one shows as a dot.
            if start and (i == len(vals) - 1 or vals[i + 1] is None):
                d.append(f"L{x(i):.2f},{y(v):.2f}")
        return "".join(d)

    def cell(v: float | None) -> str:
        return "–" if v is None else fmt(v)

    width = 100 / max(n - 1, 1)
    columns = [
        {
            "x": x(i) - width / 2,
            "width": width,
            "title": "\n".join(
                [labels[i]] + [f"{s.name}: {cell(s.values[i])}" for s in series]
            ),
        }
        for i in range(n)
    ]
    x_ticks = [labels[i] for i in sorted({0, (n - 1) // 2, n - 1})] if n else []
    return {
        "title": title,
        "subtitle": subtitle,
        "empty": n == 0,
        "series": [
            {"name": s.name, "color": s.color, "d": path(s.values)} for s in series
        ],
        "y_ticks": [{"label": fmt(t), "pct": t / top * 100, "y": y(t)} for t in ticks],
        "x_ticks": x_ticks,
        "columns": columns,
        "table": {
            "head": [s.name for s in series],
            "rows": [
                [labels[i], *(cell(s.values[i]) for s in series)] for i in range(n)
            ],
        },
    }
