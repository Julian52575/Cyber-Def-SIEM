# Siem

Security Information and Event Management: it turns a Linux host's system logs and network
traffic into entries and alerts that can be searched from one webpage. Its requirements are
in the [ADR](docs/adr/siem.md), and how the code meets them in the
[audit](docs/siem-audit.md).

## Architecture

```mermaid
flowchart LR
    subgraph host["Host, only read"]
        auth["auth.log<br/>(or journald)"]
        access["access.log<br/>(nginx, Apache)"]
        audit["audit.log<br/>(auditd)"]
        kern["kern.log<br/>(or journald)"]
        net["Network traffic<br/>(ssh, http, https ports)"]
        old["Prototype logs<br/>(logs/*.jsonl)"]
    end

    subgraph backend["Backend process (root): the only writer"]
        follow["Follow the logs,<br/>rotated copies included"]
        capture["Capture packets<br/>(Scapy)"]
        migrate["Migrate once"]
        convert["Convert to entries"]
        detect["Detect alerts"]
        store["Write, compress,<br/>free space"]
    end

    subgraph disk["/etc/my_siem (group: read)"]
        flogs[("flogs/<br/>metric / date / hour")]
        state[("state/<br/>positions, counts, status,<br/>what is active")]
    end

    subgraph frontend["Frontend process (my_siem user): read-only"]
        search["Search and filter"]
        pages["Pages and JSON<br/>127.0.0.1:8080"]
    end

    proxy["Proxy<br/>(login)"]
    user(["User"])

    auth & access & audit & kern --> follow --> convert
    net --> capture --> convert
    old --> migrate --> store
    convert --> detect --> store
    convert --> store
    store --> flogs & state
    flogs --> search --> pages
    state --> pages
    pages --> proxy --> user
    backend -. "starts, and restarts if it stops" .-> frontend
    frontend -. "asks for an import of logs" .-> backend
```

- The **backend** reads the host's logs, converts each line into an entry of a *metric*,
  raises the alerts, and writes both as *flogs* (formatted logs). It is the only writer.
- The **frontend** serves the webpage. It runs as an unprivileged user that can read the
  flogs but not change them, so a flaw in the webpage cannot erase an entry.
- They share files, never memory. The frontend can ask the backend for one thing, an
  [import of logs](#importing-logs), through a pipe between the two.

### Processes

`my_siem` is one program that runs as two processes. Only the backend has to be started:

1. `my_siem` starts as root and becomes the backend. It stays root, to read the logs and
   capture packets.
2. The backend starts the same program again, as `my_siem frontend`. This one opens the port,
   then switches to the `my_siem` user for good before it serves any page.

| When | Then |
| ---- | ---- |
| The frontend stops or crashes | The backend keeps recording, and starts it again after about 5 seconds |
| The frontend hangs | The same, once it missed 3 checks in a row: the backend asks it for `/healthz` every 10 seconds |
| The backend stops, even killed with `kill -9` | The frontend stops too, so nothing keeps the port |
| A second backend starts on the same folder | It stops with an error: only one may write |
| The siem is not started as root | Both processes run as the current user |

The standalone binary shows a third process in `ps`: PyInstaller's launcher, which unpacks
the program and waits for it to end.

```
root     my_siem              launcher (standalone binary only)
root     my_siem              backend
my_siem  my_siem frontend     frontend
```

`my_siem frontend` can also be run alone, to browse the existing flogs without recording.

How each part works inside: [src/my_siem/README.md](src/my_siem/README.md).

## Quick start

### Prerequisites

- [uv](https://docs.astral.sh/uv/) (it installs Python 3.12 for you if needed)
- [just](https://github.com/casey/just)

Without them installed, run through Nix: `nix-shell -p uv just`.

### Try it from the repo

```sh
git clone <repo-url> && cd Cyber-Def-SIEM
just sync            # create .venv and install dependencies, dev tools included
just set-githooks    # enable the repo's git hooks
just check           # lint, type-check and test
just run --path .    # config, flogs and state in the repo (git-ignored)
```

Then open <http://localhost:8080/>. Without root, the siem runs as you: it reads only the
logs you can read (most need the `adm` group), and packet capture shows as failed on the
*Siem status* page.

### Install it on a server

1. Build and copy the binary: `just install user@host:/opt/bin`. It only runs on systems
   with the build machine's glibc version or a newer one: build it on the server's
   distribution, or an older one. Each GitHub release also carries a prebuilt x86-64 binary,
   `my_siem-linux-x86_64`: copy it to `/opt/bin/my_siem` and make it executable.
2. On the server, create the user that runs the webpage. Started as root without it, the
   siem stops with an error rather than serve a page as root:

   ```sh
   sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin my_siem
   ```

3. Give nginx [the siem's log format](#nginx), and install [auditd](#auditd) if the host
   allows it.
4. Run `sudo /opt/bin/my_siem`. The first run creates `/etc/my_siem/config/siem.json`, then
   reads the existing logs and their rotated copies.
5. Set `ssh.allowed_users` or `ssh.allowed_groups` in that file, then restart the siem:
   **until then, `ssh_forbidden_login` cannot be raised**.
6. Put the proxy that handles the login in front of `127.0.0.1:8080`, and add the host name
   it sends to `allowed_hosts`. Other `Host` headers get `400`.

> [!WARNING]
> The webpage has no login of its own, and shows users, addresses and commands. By default
> it listens on `127.0.0.1` only, where any local user of the host can still open it. With
> another `host`, such as `0.0.0.0`, whoever reaches the port skips the proxy's login:
> restrict the port with a firewall.

To let someone read the flogs from a shell, add them to the `my_siem` group.

### Usage

```
my_siem [-h] [--version] [--path PATH] [backend | frontend]
```

| Argument      | Description |
| ------------- | ----------- |
| `backend`     | Default. Reads the logs, writes the flogs, and starts the frontend |
| `frontend`    | Only serves the webpage, from the flogs already there |
| `--path PATH` | Root folder of `config/`, `flogs/` and `state/` (default: `/etc/my_siem`) |

Everything else is in the [config](#configuration). Only one backend can run per root
folder. Stop it with Ctrl+C or `SIGTERM`.

Both processes report on stderr, each line headed by its level:

```
[INFO] watching, webpage on http://127.0.0.1:8080/
[WARN] the frontend stopped (exit -9)
[ERROR] no user 'my_siem': the frontend must not run as root. Create it with
```

`[INFO]` is normal, `[WARN]` is a problem the siem works around, and `[ERROR]` one that stops
the process. These messages are about the siem itself: the alerts are on the webpage.

## Preparing the host

### nginx

nginx's default format has neither the requested host nor the scheme. Without them **every
request is filed under HTTP**, and the pages say so. In the `http` block:

```nginx
log_format siem '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                '"$http_referer" "$http_user_agent" "$host" "$scheme"';
access_log /var/log/nginx/access.log siem;
```

Requests logged before the change stay under HTTP. Behind another proxy, `$remote_addr` is
that proxy: set nginx's `real_ip` module up, or the alerts will count everyone as one address.

### auditd

Linux does not log processes by default. Install `auditd`, put these rules in
`/etc/audit/rules.d/siem.rules`, then run `sudo augenrules --load`:

```
-a always,exit -F arch=b64 -S execve,execveat -k siem_exec
-a always,exit -F arch=b64 -S kill,tkill,tgkill -F a1!=0 -k siem_kill
```

Add the same with `arch=b32` to cover 32-bit programs. While `auditd` is not running, the
processes logs and alerts pages are disabled, and user activity lists only the commands run through `sudo`.
The siem checks every 10 seconds, so the pages recover without a restart. `auditd` normally
cannot run in a container, such as the bastion.

## The webpage

Every section has a **Logs** and an **Alerts** page, with the same layout: filters, a chart
and a table, newest first. Between them, most have an [**Active**](#active) page. Pages refresh every 5 seconds: **Refresh every** changes the delay,
from 1 to 60 seconds, and the browser remembers it. **Pause refresh** stops it.

| Section | Entries | From |
| ------- | ------- | ---- |
| Overview | Every metric together | The flogs of all metrics |
| User activity | Logins, logouts, commands, failed `sudo`, account changes | `auth.log`, `audit.log` |
| SSH | Logins, failed logins, logouts | `auth.log` |
| HTTP, HTTPS | Requests with their reply | `access.log` |
| Processes | Processes started, killed, or killed for lack of memory | `audit.log`, `kern.log` |
| Packet | Connections, plaintext HTTP, TLS handshakes | Packet capture |
| Siem status | CPU usage, running time, flogs size, state of each source, [import of logs](#importing-logs) | The backend |

- **Same event** next to an entry opens the overview on every entry of the same event, such
  as an ssh connection and the user's login.
- **Details** next to an alert says how severe it is, what is monitored, why, and how, with
  the thresholds in use.
- A search that reads for too long stops, and says how far back it went. Narrow the time to
  see further.

### Active

What is open or running right now, rather than what happened:

| Section | Lists | From |
| ------- | ----- | ---- |
| Overview | All of the below | |
| User activity, SSH | Sessions: logins without a logout, whose process still runs | The flogs and `/proc` |
| Processes | Running processes, without kernel threads. Works without `auditd` | `/proc` |
| Packet | Open connections that the server answered | Packet capture |

- HTTP and HTTPS have none, as the web server only logs a request once it is over. Their open
  connections are in Packet.
- The list is made every 3 seconds or so. The page says when, and warns past 5 seconds.
- The time filter applies to the start, and is empty by default.
- Connections opened before the siem started are unknown, so a restart empties that list.
- Each section lists the newest 2,000 at most, and says when there are more.
- The siem only sees the processes of the machine or container it runs in. Not as root, it
  may not see those of other users, if `/proc` is mounted with `hidepid`.

### Importing logs

The siem reads the system logs on its own, at startup and as they grow. **Import logs**, on the
*Siem status* page, reads them again over the last hours (up to 24) or days (up to 100). Use it:

- after putting old rotated copies back next to the log, such as `auth.log.5.gz`;
- after flogs were deleted to free space, while the system logs still exist;
- after changing a setting, to raise its alerts on past entries: once `ssh.allowed_users` is
  set, for example.

**Estimate** reads everything and says how many entries are new, without writing. **Import**
then adds them. Entries already there are skipped, so an import can be run again, and live
entries are still recorded meanwhile. It reads `auth.log`, `access.log`, `audit.log` and
`kern.log`, or journald, where `sources` points. Captured packets cannot be imported.

Old copies that were put back are also read when the siem restarts, unless they were imported.

### Filters and JSON

The filters are in the URL, so a search can be bookmarked or shared. `/api/<section>/<view>`
runs the same search as the page `/<section>/<view>`, and answers JSON:

```sh
curl 'localhost:8080/api/ssh/alerts?period=7d&ip=10.0.0.5'
curl 'localhost:8080/api/overview/logs?user=bob&from=2026-12-18T09:00&to=2026-12-18T10:00'
```

Sections are `overview`, `user`, `ssh`, `http`, `https`, `processes` and `packet`; views are
`logs`, `active` (not for `http` and `https`) and `alerts`.

| Parameter | Value |
| --------- | ----- |
| `period` | `15m`, `1h`, `6h`, `24h` (default), `7d`, `30d` or `100d`, in whole minutes, hours or days. No default for `active` |
| `from`, `to` | Exact times in Paris time, such as `2026-12-18T14:30`. They replace `period` |
| `user` | A user name, or its start followed by `*`. Not for `http`, `https` and `packet` |
| `ip` | An IP address, or its start followed by `*`. Not for `processes` |
| `metric` | Overview only: one metric |
| `activity` | Logs only: an [event name](#flogs) |
| `alert`, `severity` | Alerts only: an [alert](#alerts), a severity from 1 to 10 |
| `event` | A `siem.event.id`: the entries of one event |
| `page` | 100 entries per page, from 1 |

The answer holds `entries` (the records, plus their `metric`), `more` (whether there is
another page) and `searched_back_to` (set when the search stopped early). For `active`, `as_of`
replaces the latter: when the list was made. A wrong filter gets
`422`. `GET /healthz` answers `{"status": "ok"}`. Only `GET` and `HEAD` are allowed, but for
`POST /import`, used by the status page.

## Alerts

Thresholds are the defaults; the **Details** popup shows the configured ones.

| Section | Alert | Severity | Raised when |
| ------- | ----- | -------- | ----------- |
| SSH | `ssh_bruteforce` | 7 | An address fails 5 logins in 60 s |
| SSH | `ssh_forbidden_login` | 10 | A user who is not in the allowed users or groups logs in |
| SSH | `ssh_login_after_bruteforce` | 9 | An address logs in within an hour of its `ssh_bruteforce` |
| HTTP | `http_suspicious_request` | 6 | A request matches an attack pattern or a scanner's user agent |
| HTTP | `http_request_flood` | 5 | An address sends 100 requests in 60 s |
| HTTP | `http_error_scan` | 4 | An address gets 20 replies with a 4xx status in 60 s |
| HTTP | `http_attack_succeeded` | 8 | A request matching an attack pattern gets a 200 reply |
| User activity | `sudo_failed_commands` | 6 | A user has 3 failed sudo commands in 60 s |
| User activity | `sudo_failed_passwords` | 7 | A user types 2 wrong sudo passwords in 5 minutes |
| User activity | `sudo_not_in_sudoers` | 8 | A user who is not in sudoers tries `sudo` |
| User activity | `system_log_tampered` | 10 | A system log shrinks or disappears without a rotated copy |
| User activity | `account_changed` | 9 | An account is created, or added to an admin group |
| User activity | `sudo_sensitive_command` | 9 | A sudo command touches a sensitive file or opens a root shell |
| Processes | `web_shell_started` | 10 | The web server's user starts a shell |
| Packet | `ssh_conn_flood` | 5 | An address opens 20 ssh connections in 60 s |
| Packet | `https_conn_flood` | 5 | An address opens 100 https connections in 60 s |
| Packet | `https_legacy_tls` | 2 | A client offers nothing newer than TLS 1.1 |

The `http_*` alerts cover https requests too, as both come from the same access log. They are
all listed under HTTP and in the overview, and the HTTPS alerts page links to them.

## Configuration

`<path>/config/siem.json` is read at startup. A missing file is created with the defaults,
keys left out keep theirs, unknown keys are warned about, and a wrong value stops the siem
with an error.

| Key | Default | Description |
| --- | ------- | ----------- |
| `host` | `"127.0.0.1"` | IPv4 address the webpage listens on. `"0.0.0.0"` for every interface: see the [warning](#install-it-on-a-server) |
| `port` | `8080` | Port of the webpage |
| `allowed_hosts` | `["localhost", "127.0.0.1"]` | Host names and addresses the webpage answers to (against DNS rebinding). Add the one you browse to |
| `user` | `"my_siem"` | Runs the webpage, and its group can read the flogs. Used when started as root |
| `flog_max_mb` | `1024` | Size of a metric's flogs past which the oldest are deleted |
| `flog_keep_mb` | `900` | Size left after that |

`sources`: a file path. For the first two, also `"journald"`, or `"auto"` for the file if it
exists, else journald.

| Key | Default | Description |
| --- | ------- | ----------- |
| `auth_log` | `"auto"` | `/var/log/auth.log` |
| `kern_log` | `"auto"` | `/var/log/kern.log` |
| `access_log` | `"auto"` | nginx's access log, else Apache's |
| `audit_log` | `"/var/log/audit/audit.log"` | auditd's log |

`ssh`, `http` (which also covers https) and `user_activity`. Windows are in seconds:

| Key | Default | Description |
| --- | ------- | ----------- |
| `ssh.fail_threshold`, `ssh.window` | `5`, `60` | `ssh_bruteforce` |
| `ssh.bruteforce_memory` | `3600` | How long a login after a brute force raises an alert |
| `ssh.allowed_users`, `ssh.allowed_groups` | `[]` | Who may use ssh. A user in either is allowed. With both empty, `ssh_forbidden_login` is off |
| `http.request_threshold` | `100` | `http_request_flood` |
| `http.error_threshold` | `20` | `http_error_scan` |
| `http.window` | `60` | For both |
| `user_activity.login_services` | `["sshd", "login"]` | PAM services whose sessions are logins |
| `user_activity.admin_groups` | `["adm", "admin", "docker", "root", "sudo", "wheel"]` | Groups that raise `account_changed` |
| `user_activity.failed_commands_threshold`, `…_window` | `3`, `60` | `sudo_failed_commands` |
| `user_activity.failed_passwords_threshold`, `…_window` | `2`, `300` | `sudo_failed_passwords` |
| `user_activity.sensitive_commands` | sudoers, `authorized_keys`, `/var/log`, `my_siem` | Regular expressions that raise `sudo_sensitive_command`. Root shells always do |

`processes` and `packet`:

| Key | Default | Description |
| --- | ------- | ----------- |
| `processes.web_users` | `["www-data"]` | The web server's users |
| `processes.shells` | `["sh", "bash", "dash", …]` | Programs that raise `web_shell_started` |
| `packet.enabled` | `true` | Capture packets (needs root or `CAP_NET_RAW`) |
| `packet.interface` | `null` | One interface, or `null` for all. Name one if containers publish the same ports as the host, or their connections count twice |
| `packet.ssh_ports`, `http_ports`, `https_ports` | `[22]`, `[80]`, `[443]` | A list, or a string such as `"22,221-229"` |
| `packet.ssh_conn_threshold`, `https_conn_threshold` | `20`, `100` | Connection floods |
| `packet.window` | `60` | For both floods and `https_legacy_tls` |

## Flogs

```
<path>/
├── config/siem.json
├── flogs/<metric>/<YYYY-MM-DD>/
│   ├── <metric>.<YYYY-MM-DDTHH±hhmm>.flog.jsonl      the current hour
│   └── <metric>.<YYYY-MM-DDTHH±hhmm>.flog.jsonl.gz   a closed hour
└── state/            how far each source was read, the counts, the backend's status, what is active
```

One JSON line per entry, following the
[OpenTelemetry log data model](https://opentelemetry.io/docs/specs/otel/logs/data-model/).
Files are cut in Paris time (`Europe/Paris`); timestamps are in UTC:

```json
{"timestamp":"2026-12-18T11:00:00.000000Z","severity_number":9,"severity_text":"INFO","event_name":"siem.ssh.login_success","body":"…","attributes":{"user.name":"bob","client.address":"10.0.0.5","siem.event.id":"sshd-7-1797591600","siem.source.position":"…"}}
```

| Metric | Event names |
| ------ | ----------- |
| `user` | `siem.user.login`, `logout`, `command`, `sudo_failed`, `account_changed` |
| `ssh` | `siem.ssh.login_success`, `login_failure`, `invalid_user`, `logout` |
| `http` | `siem.http.request`, and `siem.http.reply` for migrated replies without their request |
| `https` | `siem.https.request` |
| `processes` | `siem.process.started`, `killed`, `oom_killed` |
| `packet` | `siem.packet.opened`, `closed`, `http_request`, `http_reply`, `tls_hello`, `not_tls` |
| any | `siem.alert.<alert>`, with `siem.alert.severity` |

```sh
zcat -f /etc/my_siem/flogs/ssh/2026-12-*/* | jq -c 'select(.attributes."user.name" == "bob")'
```

- **Permissions**: files are `0640` and folders `0750`, owned by root, readable by the
  `my_siem` group.
- **Space**: nothing is deleted for its age. Past `flog_max_mb`, a metric's oldest files go
  until `flog_keep_mb` are left, but never the current hour's.
- **Restarts**: the siem resumes each log where it stopped, through the rotated copies, and
  writes no entry twice, even after a crash. Packets sent while it was stopped are lost.

## Upgrading from the prototype

Start the new version on the same `--path`. On its first run it:

- takes over the prototype's thresholds, ports and log paths into `siem.json`. The old config
  files are then ignored;
- converts the prototype's logs (`logs/ssh`, `logs/http`, `logs/https`) into flogs with their
  original timestamps. The old files are never changed: delete them when you are satisfied.

What changed for users and scripts:

- The `ssh`, `http`, `https` and `dummy` commands, their flags, `--stdout`, `--no-log` and the
  `--api*` flags are gone. The webpage is always served.
- `api_host` is now `host`. It is not taken over: the webpage listens on `127.0.0.1` until you
  set it.
- `/ssh`, `/ui/…` and `/admin/…` are replaced by `/api/<section>/<view>` and
  `/<section>/<view>`.
- The admin tab is replaced by the *Siem status* page, with its [log import](#importing-logs).
- As root, the `my_siem` user must exist.

## Development

### Project layout

```
src/my_siem/   the package (entry point: my_siem.main:main)
  sources/     what is read: one parser per system log, the packet capture
  flogs/       what is written: files, counts, search, migration of the prototype's logs
  web/         the pages: filters, tables, chart, Jinja2 templates
  wire/        HTTP, TLS and TCP parsing
  backend.py   the process that writes
  frontend.py  the process that serves the pages
config/, flogs/, state/   written when run with --path . (git-ignored)
tests/         pytest suite
docs/          ADR, audit, server inventory
.githooks/     local git hooks
.sast/         SAST scripts, settings and notes (Semgrep, SonarQube)
.github/       CI workflows, issue/PR templates, rulesets
```

### Justfile bindings

| Command                | Description                                         |
| ---------------------- | --------------------------------------------------- |
| `just`                 | List available recipes                              |
| `just sync`            | Install dependencies (incl. dev group) into `.venv` |
| `just run [args...]`   | Run the SIEM CLI, forwarding any arguments          |
| `just fmt`             | Format `src` and `tests` with ruff                  |
| `just lint`            | Lint `src` and `tests` with ruff                    |
| `just check`           | Run the lint, type and test checks, in order        |
| `just check-lint`      | Lint `src` and `tests` with ruff, auto-fixing       |
| `just check-typecheck` | Type-check `src` with mypy                          |
| `just check-test`      | Run the pytest suite                                |
| `just check-coverage`  | Run the tests and write their coverage to `coverage.xml`, for SonarQube |
| `just check-sast [tool]` | Scan the repo with [Semgrep](#security-scan) (`tool`: `docker` by default, or `podman`) |
| `just check-sast-report` | Print the last Semgrep report again                |
| `just set-githooks`    | Use `.githooks/` as the git hooks directory         |
| `just codetags`        | List the code's [annotations](#code-annotations) (`TODO`, `FIXME`, `HACK`, `PERF`, `SECURITY`) |
| `just build`           | Build a standalone binary at `dist/my_siem`, skipped when no source changed |
| `just install DEST`    | Build, then install the binary into `DEST`: a local folder or an ssh target like `user@host:/opt/bin` |

### Quality Assurance

Run `just check` before every commit. It runs three checks in order and stops at the
first failure, so fix that one and run it again. Each check can also be run on its own.

| Check | Tool | What it catches |
| ----- | ---- | --------------- |
| `just check-lint` | [ruff](https://docs.astral.sh/ruff/) | Syntax errors, undefined names, unused imports and variables |
| `just check-typecheck` | [mypy](https://mypy.readthedocs.io/) | Type mismatches, wrong call arguments, missing attributes |
| `just check-test` | [pytest](https://docs.pytest.org/) | Code that runs but does the wrong thing |

**Why**: lint catches mistakes cheaply before anything runs; type-checking catches
whole classes of bugs that tests might miss; tests prove the behaviour.

#### Fixing errors

**`check-lint`** fixes what it safely can and edits files in place, so review the diff.
Each remaining error names a rule, e.g. `F841 Local variable 'x' is assigned to but never used`.
Look the code up with `uv run ruff rule F841`, then fix the code.
Silence a deliberate exception on that line only, with `# noqa: F841`.
Run `just fmt` for formatting; lint does not reformat.

**`check-typecheck`** reports `file:line: error: message [code]`:

- `Incompatible types` / `Argument 1 has incompatible type`: the value does not match
  the annotation. Fix the value or the annotation, whichever is wrong.
- `Module "x" has no attribute "y"` on a third-party import: the library re-exports it
  dynamically. Import from the module that defines it
  (e.g. `scapy.layers.inet`, not `scapy.all`).
- `Skipping analyzing "x": module is installed, but missing library stubs`: install
  the stubs (`uv add --dev types-x`) if they exist, otherwise add
  `# type: ignore[import-untyped]` on that import.

Use `# type: ignore[code]` only as a last resort, always with the specific code.

**`check-test`** prints the failing assertion with the values on each side.
Rerun just that test with `uv run pytest tests/test_x.py::test_name -x`, and add `-s`
to see `print` output. Fix the code, not the test, unless the expected
behaviour changed. Exit code 5 means no test was collected: check file and function
names start with `test_`. See [tests/README.md](tests/README.md) for writing tests.

#### Security scan

`just check-sast` scans the repo with [Semgrep](https://semgrep.dev/docs/), using the same image
and script as the `ci-sast` workflow. It needs Docker and network access, so `just check` and
the git hooks leave it out. An error fails it; a warning is only reported. See
[.sast/README.md](.sast/README.md) for what is scanned and how to silence a false positive.

## Contributing

Once `just set-githooks` has run, the hooks check every commit and push:

- **Quality checks**: every commit runs `just check` and is rejected if it fails, or if
  ruff auto-fixed files (stage the fixes and commit again). It checks the working tree,
  so unstaged changes count. Opt out with `git config hooks.runChecks false`.
- **Conventional Commits**: messages must look like `type(scope): subject`, where type is one of
  `feat fix docs style refactor perf test build ci chore revert`.
- **Signed commits**: commit with `git commit -sS` (sign-off trailer plus a signature).
  Opt out locally with `git config hooks.requireSignature false`; the `main` ruleset still requires signatures.
- **No shadow merges**: pushing a branch that carries another open PR's commits is rejected.
  Opt out with `git config hooks.preventShadowMerge false`.

Hooks give local feedback only; CI and the branch rulesets are the real gates.

### Code annotations

Code that will need more work says so where it lives, with a tag comment that names the
kind of work, so `just codetags` lists everything that is pending:

```python
# HACK(web): the theme is a cookie, as the proxy drops the header that tells it.
# Ends when the proxy forwards Sec-CH-Prefers-Color-Scheme; then drop the cookie. #42
```

- **Shape**: `TAG(scope): what is wrong or missing.` then why it is so, and **what would
  end it** (the condition to remove the comment). Add an issue number (`#42`) when one exists.
- **Scope** is the area (`web`, `flogs`, `sources`...), not a person: `git blame`
  already names the author.
- **One tag per comment**, on the line above the code it is about. The same tags go in
  JavaScript, CSS and templates, in their own comment syntax (`//`, `/* */`, `{# #}`).
- Fix the cause or delete the tag in the change that ends it; a tag no longer true is a bug.

| Tag        | Means | Typical next step |
| ---------- | ----- | ----------------- |
| `TODO`     | Planned work not done yet: a missing case, feature or test | Implement |
| `FIXME`    | Known wrong behaviour, left for now | Fix the bug |
| `HACK`     | Works, but is a workaround or temporary: shaped by a constraint outside the code, or by haste | Refactor once the constraint is gone |
| `PERF`     | Known performance limit, fine at today's scale | Optimize when it shows |
| `SECURITY` | Accepted security trade-off, to revisit | Remove the trade-off |

These are the codetags most tools know: editors highlight them (VS Code's Todo Tree,
JetBrains' TODO view), and the scope-in-parentheses form is Google's style guide one.
A plain comment still explains *why* code is the way it is; tags are only for work left.
