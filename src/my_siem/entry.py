"""What parsers hand to the backend: a record, and the metric it belongs to."""

from typing import NamedTuple

from my_siem.flogs.record import Record


class Entry(NamedTuple):
    metric: str
    record: Record
