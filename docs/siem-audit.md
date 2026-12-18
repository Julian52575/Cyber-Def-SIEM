# Audit of the siem against its ADR

2026-12-18, on branch `feat/refactor`. The prototype (commit `b52c834`) was compared to the
[ADR](adr/siem.md), then refactored to match it. "Checked by" is a test file in `tests/`
unless stated otherwise.

## Requirements

| Requirement | Prototype | Now | Checked by |
| ----------- | --------- | --- | ---------- |
| Listens on `127.0.0.1` by default | Configurable with `api_host` | `host` setting, with a warning at startup for any other address | `test_config`, `test_log` |
| 2 processes, read-only frontend | One root process for everything | Backend writes, frontend runs as `my_siem` without capabilities | Run as root in a container |
| WCAG 2.2 AA | Badge contrast too low in dark theme, refresh could not be paused | Fixed | axe-core on every page in both themes, `test_web` |
| 1 section per metric, logs and alerts | Tabs per command, no user or processes | 6 metrics, 2 pages each, 1 template | `test_web` |
| Filters: time, user, IP | Time only | All, in the URL | `test_web` |
| Alert details, usable with the keyboard | None, no severity | Popup on each alert, with the configured thresholds | `test_web`, browser with the keyboard only |
| Overview linking entries of an event | None | Search over every metric, "Same event" link | `test_web`, `test_backend` |
| Status panel | None | CPU, running time, flogs size, sources | `test_web` |
| Own copy of the system logs | auth.log only; others by hand from the admin tab | auth, access, audit and kernel logs | `test_auth`, `test_audit`, `test_backend` |
| Folders by date, `.flog.jsonl[.gz]` | One folder, `.jsonl` | Done | `test_flogs` |
| Deleted for space only, 1024 to 900 MB | Deleted after 100 days | Done, per metric | `test_flogs` |
| Migration of the prototype's logs | – | Once, originals untouched, no duplicate with the system logs | `test_backend`, and three weeks of the prototype's real logs with the real `auth.log` |
| Catch-up after a restart, without duplicates | ssh only | Every system log, rotated copies included, also after a crash | `test_tail`, `test_backend` |
| Mode `0640`, one writer | `0640`, files of root's group | `0640`, group `my_siem`, a lock against a second backend | `test_flogs`, run as root in a container |
| auditd detected without systemd | – | Through `/proc`, every 10 s | `test_audit`, `test_web` |
| 17 alerts | 6 | 17 | `test_detect` |
| Light on the CPU | Not measured | See below | Measured |

## Bugs found in the prototype

- Alerts needed an IP address, which `sudo` entries do not have.
- `sshd[…]` was searched anywhere in a line, so any program logging that text could forge a
  login. A user named `x from 8.8.8.8 port 1` could forge its address.
- An attempt with an invalid user was counted twice, by its two sshd lines.
- Lines written to a log just after its rotation were lost.
- The tables of addresses and connections grew without limit during a flood.
- Log files named by an older version (`ssh.2026-11-27T14Z.jsonl`) were not read.
- With no interface set, only the default route's was captured, not all as documented.

## CPU usage

The ADR leaves the maximum to be set after measuring the first build. Idle, with one page not
open and no packet capture, over 20 s on a development machine (WSL2):

- backend: 0.05 % of one core, 47 MB of memory;
- frontend: 0.15 % of one core, 52 MB of memory.

This does not include capturing busy traffic, which costs the most. Measure it on the bastion
before setting the maximum.

## Interpretations

1. `http_*` alerts raised by https requests are filed under **http**, as in the ADR's alerts
   table (confirmed on 2026-12-18). The https alerts page is therefore always empty, and
   links to them.
2. `ssh_forbidden_login` is off until `ssh.allowed_users` or `ssh.allowed_groups` is set:
   with both empty, every login would raise an alert of severity 10.
3. Removed, as the ADR does not mention them or replaces them: the `dummy` command, the
   flow diagram, the per-command flags and `--stdout`. The admin tab's log import is back, on
   the status page.
4. The frontend still cannot write any file, but can ask the backend for an import of logs. This
   is the only thing it can ask, and it goes beyond the ADR's "read-only frontend".

## Not verified

- The migration run as root, its entries in the web pages, and the overlap of failed ssh
  logins on real logs: the `auth.log` used had none.
- `audit.log` from a running auditd, and journald: tested with made-up lines.
- Packet capture on a real network: only on a container's loopback.
- Screen readers: axe-core finds a part of WCAG issues, not all.
- The bastion itself, and nginx with the new `log_format`.
