"""Entry counts per minute, hour and day, so a 100-day chart costs a few KB to read.

They outlive the flogs they count, which are deleted to free space.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from my_siem.flogs.window import TIERS, Tier


@dataclass(frozen=True)
class Bucket:
    start: int
    counts: dict[str, int]


class Rollup:
    def __init__(self) -> None:
        self._tiers: dict[str, dict[int, Counter[str]]] = {name: {} for name in TIERS}

    def add(self, keys: Iterable[str], at: float, now: float) -> None:
        for tier in TIERS.values():
            start = tier.start(at)
            if start >= tier.oldest(now):
                self._tiers[tier.name].setdefault(start, Counter()).update(keys)

    def at_least(
        self, counts: Mapping[tuple[str, int], Mapping[str, int]], now: float
    ) -> None:
        """Raise the buckets, given as (tier, start), that hold less than `counts`."""
        for (tier, start), found in counts.items():
            if start >= TIERS[tier].oldest(now):
                saved = self._tiers[tier].setdefault(start, Counter())
                saved |= Counter(found)
                self._tiers[tier][start] = saved

    def buckets(self, tier: Tier, since: float, now: float) -> list[Bucket]:
        """Every bucket of `tier` from the one holding `since` to now, empty ones too."""
        saved = self._tiers[tier.name]
        start = max(tier.start(since), tier.oldest(now))
        out = []
        while start <= now:
            out.append(Bucket(start, dict(saved.get(start, {}))))
            start = tier.shift(start, 1)
        return out

    def to_json(self, now: float) -> dict[str, Any]:
        """Without the buckets too old for any time filter, which are dropped."""
        data = {}
        for tier in TIERS.values():
            oldest = tier.oldest(now)
            kept = {s: c for s, c in self._tiers[tier.name].items() if s >= oldest}
            self._tiers[tier.name] = kept
            data[tier.name] = {str(s): dict(c) for s, c in sorted(kept.items())}
        return data

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "Rollup":
        rollup = cls()
        for name in TIERS:
            rollup._tiers[name] = {
                int(start): Counter({str(k): int(v) for k, v in counts.items()})
                for start, counts in data.get(name, {}).items()
            }
        return rollup
