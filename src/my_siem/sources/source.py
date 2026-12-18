"""What the backend and the import need of a system log, whatever holds it."""

from abc import ABC, abstractmethod
from collections.abc import Iterator, Sequence
from collections.abc import Set as AbstractSet
from typing import Any


class History(ABC):
    """What a source holds of a past period."""

    @property
    @abstractmethod
    def generations(self) -> AbstractSet[str]:
        """The start of the positions its entries have."""

    @abstractmethod
    def batches(self) -> Iterator[Sequence[Any]]:
        """Oldest first, ending with an empty one."""

    @abstractmethod
    def done(self) -> None:
        """Everything was imported."""


class Source(ABC):
    # Time of the last entry read.
    last_at: float | None
    # Entries up to here are already known.
    skip_until: float | None

    @abstractmethod
    def read(self, limit: int) -> Sequence[Any]:
        """The next entries, oldest first; fewer than `limit` once caught up."""

    @abstractmethod
    def check(self) -> str | None:
        """What happened to the source, once, when it was tampered with."""

    @abstractmethod
    def state(self) -> dict[str, Any]:
        """Where to resume."""

    @abstractmethod
    def status(self) -> tuple[str, str]:
        """Status and detail, for the status page."""

    @abstractmethod
    def history(self, since: float, until: float) -> History:
        """May hold entries outside of the period: the import checks each one."""

    @abstractmethod
    def close(self) -> None: ...
