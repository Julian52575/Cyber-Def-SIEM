# Inside the siem

How the code is organised. For the architecture chart, usage and config keys, see the
[main README](../../README.md); for the requirements, the [ADR](../../docs/adr/siem.md).

## From a log line to the page

1. A **source** gives lines with their position, and a parser turns each into entries
   (`Entry`: a metric and a record).
2. `Backend` (`backend.py`) drops the entries already written, passes the others to the
   `Detector`, which may add alerts, and buffers them all.
3. At the end of each turn the entries are appended to the **flogs**, and counted.
4. The frontend, another process, reads the flogs for each request.

The backend is one loop in one thread, about once a second when idle (`Backend.step`). Only
the packet capture and the journald reader have their own threads, and hand their results
over through a queue. The check that the frontend still answers also runs in a thread, which
only sets a counter. The loop also copies the capture's open connections to list them. Nothing
else is shared, so there are no locks.

## Modules

| Module | Role |
| ------ | ---- |
| `main.py` | Arguments, and the check of the service user |
| `config.py` | `Config`, the paths under the root (`Layout`), the prototype's settings |
| `metrics.py` | `METRICS`: each metric's title, activities and filters |
| `alerts.py` | `ALERTS`: each alert's metric, severity and popup text |
| `detect.py` | `Detector`: one entry in, its alerts out. `RateDetector` counts hits per key |
| `backend.py` | `Backend` (the loop), `Frontend` (starts it and watches it), `run` |
| `frontend.py` | Binds the port, loads everything (`warm_up`), then gives up root |
| `log.py` | The `[INFO]`, `[WARN]` and `[ERROR]` lines on stderr. Use `logging`, never `print` |
| `parsers.py` | `Parsers`: the parser of each system log, and what they remember between lines |
| `importer.py` | `Importer`: reads the logs again when the status page asks for it |
| `active.py` | `Sessions`: the logins without a logout yet |
| `state.py` | What the backend remembers across restarts, and `ActiveFile`: what is active, for the frontend |
| `clock.py` | Paris hours and days, DST included |

`sources/`, what is read:

| Module | Role |
| ------ | ---- |
| `tail.py` | `LogFile`: follows a file through rotation, and notices tampering |
| `journal.py` | `Journal`: the same from journald, for hosts without rsyslog |
| `syslog.py` | Splits a syslog line into time, program, PID and message |
| `auth.py` | sshd, PAM, sudo and account lines; links the lines of an ssh connection |
| `access_log.py`, `audit.py`, `kern.py` | The other system logs. `AuditdWatch` looks for auditd in `/proc` |
| `proc.py` | `Processes`: what runs right now, from `/proc` |
| `packets.py` | `Capture` sniffs, `PacketReader` turns packets into records |

`flogs/`, what is written:

| Module | Role |
| ------ | ---- |
| `record.py` | The record format, and the names of the siem's own attributes |
| `files.py` | `FlogStore`: hourly files, compression, freeing space |
| `rollup.py`, `window.py` | Counts per minute, hour and day, for the charts |
| `search.py` | `Searcher`: newest first, within a time budget |
| `migrate.py` | The prototype's logs |

`wire/` parses HTTP, TLS and TCP, and knows the attack patterns (`wire/http.py`). `web/`
holds the pages: `app.py` (routes), `filters.py`, `rows.py` (the columns of each metric),
`charts.py`, the templates, and `live.js`, which fetches the page's `fragment` every 5 s.
`safe.js` inserts it, with only the tags and attributes it lists: add those a template needs.
Pages work without JavaScript, except for the refresh.

## Nothing lost, nothing twice

- A line's **position** is a hash of its file's first line, then its offset. It stays the
  same when the file is renamed or compressed, so a rotated copy is recognised.
- Flogs are written before the state. After a crash, the lines read since the last save are
  read again, and dropped if their position is already in the flogs (`_read_before`).
- If the state is lost, everything is read again, and compared to the flogs in the same way.
- A migrated record and a system log line can describe the same event. They are matched on
  their content (`Claims` in `migrate.py`), and kept once.
- The prototype read `auth.log` again at each restart. Its ssh records repeated to the
  microsecond are migrated once.
- When a write fails, such as on a full disk, the entries wait in memory and reading stops
  until it works again.

A followed file that shrinks or disappears is given 10 seconds (`GRACE`) for its rotated copy
to show up, then raises `system_log_tampered`.

## What is active

Every 3 seconds the backend writes `state/active.json`: the open sessions, the processes and
the open connections, as records like those of the flogs. The frontend filters them with the
same `Query`.

- The file's modification time says when the list was made, so a list that did not change is
  only touched.
- `Sessions` is saved with the reading positions, so the logouts read after a crash still find
  their login. A state from an older version has none: they are then found in the flogs.
- A crash or a reboot logs no logout. A session whose PID no longer runs, or was started again
  after the login, is forgotten.

## Imports

The status page cannot write, so it asks. `POST /import` writes one JSON line on the pipe that
was the frontend's stdout; `Importer.ask` checks it again, as the frontend is not trusted. The
answer comes through `state/import.json`, which the page polls.

- An import is a generator, run one batch per turn of the backend's loop: it never delays live
  entries, and there is still a single writer.
- It has its own parsers and detectors, so it does not disturb the live ones.
- It stops where the live reading is: what comes after is not its to read.
- An entry is known by its position. When its file is not among those read (migrated, or
  edited since), it is known by its content. A rate alert is known when the same one exists
  within its window, as counting may have started at another line.
- The days it adds to are counted again from the flogs, as their counts may have outlived them.
- The page's token stops other sites from starting an import.

## Search

Files are chosen by hour, newest first, and lines are filtered as bytes before any JSON is
parsed: `fragment("user.name", "bob")` is the exact text a record with that user contains.
Quotes inside a value are escaped, so logged text cannot pass for a field. Closed hours are
immutable, so a page that refreshes only reads what was added to the current one.

## Security

- Logged text comes from attackers. Parsers are anchored on the program that wrote the line
  and read addresses from its end, so a user named `x from 8.8.8.8 port 1` cannot forge one.
- Templates are autoescaped, and the Content-Security-Policy allows no inline script.
- The page answers only to `allowed_hosts`, only to `GET` and `HEAD` (and `POST /import`), only on `host` (`127.0.0.1` by default).
- Every table keyed by an address or a connection has a maximum size.

## Adding to it

**An alert**: add an `AlertKind` in `alerts.py`, raise it in `Detector.feed`, and test it in
`tests/test_detect.py`. The popup and the filter follow.

**An activity**: produce the record in a parser, name it in `METRICS`, and test the parser
with a real line.

**A metric**: add it to `METRICS` and its columns to `COLUMNS` in `web/rows.py` (and to `ACTIVE_COLUMNS`,
with a list in `Backend._write_active`, if it has `has_active`), then give it
a source in `Backend._make_feeds`. The pages, filters, folder and retention follow.
