"""kern.log: processes the kernel killed for lack of memory."""

import re

from my_siem.entry import Entry
from my_siem.flogs.record import WARN, make
from my_siem.sources.syslog import Message

# Also matches "Memory cgroup out of memory", the limit of a container.
_KILLED = re.compile(r"out of memory: Killed process (\d+) \((.*?)\)", re.IGNORECASE)


def parse_kernel(m: Message) -> list[Entry]:
    found = _KILLED.search(m.text) if m.tag == "kernel" else None
    if found is None:
        return []
    pid, name = int(found[1]), found[2]
    attributes = {"process.pid": pid, "process.executable.name": name}
    body = f"the kernel killed {name} ({pid}): out of memory"
    record = make("siem.process.oom_killed", m.at, body, attributes, WARN)
    return [Entry("processes", record)]
