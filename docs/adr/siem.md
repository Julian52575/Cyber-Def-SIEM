# Siem ADR

2026-12-18 09:11

> [!NOTE]
> For the agent doing the audit: the ADR holds the requirements, but not everything we learned about the prototype:
>
> - Its alert code requires an IP address, and the `sudo` alerts don't have one.
> - nginx must use the new `log_format` before http and https can be told apart.

## Context

The current prototype was made on-the-fly, without much thought. Now that we have experience using the siem, we want to clearly define its specifications and audit the prototype against them. The siem must match this ADR by the time the refactor's PR is ready for merging.

## Glossary

| term                    | meaning                                                                                                                                                                                                                                 |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| siem                    | our python tool. Exposes logs to the user in an accessible way.                                                                                                                                                                         |
| metric                  | a category of information.                                                                                                                                                                                                              |
| logs                    | linux system logs                                                                                                                                                                                                                       |
| alerts                  | warnings raised depending on the system activity. generated from logs viewing                                                                                                                                                           |
| formatted logs or flogs | the linux system logs converted to a format that the siem handles more easily                                                                                                                                                           |
| event                   | any activity on the linux system that resulted in a linux system log. Have correlation between multiple log files, such as ssh user connection being 1 event composed of 2 entries: 1 ssh + 1 user entries. 1 log event = 1 flogs event |
| (f)logs entry           | one activity logged in one metric. An event is made of one or more entries.                                                                                                                                                             |
| active                  | what is open or running right now, such as a connected ssh user. A current state, not a log: it is not written to the flogs                                                                                                             |
| overview page           | a page allowing the user to perform search on different metrics at once                                                                                                                                                                 |

## Philosophy

### accessibility

The Philosophy of our siem is accessibility over the system's logs. This accessibility surfaces from the ease of use and the pages styles.
Information is split between precise metrics such that a user can easily find a precise ssh connection, that connection is an entry. The overview page then links the ssh connection entry to the entries of other metrics that belong to the same event, like the user login.

### log files

The siem operations are optimised by using flogs instead of the system logs. It offers another layer of security as the siem is the only process allowed to edit these flogs.
The siem has 2 processes: 1 read-only frontend that serves the http webpage, and the backend that writes the files.

## Specifications

- The siem must serve a webpage.
  - The webpage must listen on `127.0.0.1` by default. Another address can be set with `host`, and the siem then warns at startup: anyone reaching the port bypasses the login.
  - Login is out of scope: the hospital page already provides it, in front of the siem.
- The siem must be easy to use.
  - The webpage must comply with WCAG 2.2 level AA.
  - Features and information can be clearly distinguished.
- The siem must have 1 section per metrics for focused view:
  - All metrics will be split in 3, in this order: log browsing, [active](#active) and alert browsing. A metric whose source cannot tell what is active has no active sub-section.
  - Each metric page follow the same template.
  - The page must offer a filter widget that changes what entries are displayed on the table.
  - The page must expose the entries as a table.
  - The page must expose different fields depending on the metric.
  - Each alert must have a detail popup, usable with the keyboard alone, that gives:
    - Severity: a score from 1 to 10, with the severity scale displayed as a helper text.
    - What: what is monitored.
    - Why: which attacker actions it can catch.
    - How: how it is monitored.
- The siem must have a overview section that can perform search over the different tracked metrics:
  - The overview page follows the same template as the metric page. Its active sub-section gathers those of the metrics that have one.
  - The overview must be able to link event from different entries of different metrics: like the event's user ssh connection example.
  - Entries of an ssh connection are linked by sshd PID, user and time.
- Each section must support filters:
  - Time, for all sections
  - User, for all relevant sections
  - IP address, for all relevant sections
- The siem must be lightweight on cpu usage, unless the user asks to retrieve or perform search on a wide scope.
- The siem should have a panel that exposes information about the siem process:
  - cpu usage (a maximum will be set after measuring the first build)
  - running time
  - total formatted logs size
- The siem must listen to and convert linux logs entries into its own logs.
- The siem must own a copy of the system logs in its own flogs format. The packet metric is the exception: its flogs come from network capture.
- The siem must listen to the system log files update to append entries to its own files.
- The siem must store its own files in folders separated by dates.
- The siem's log files must use the `.flog.jsonl` extension (`.flog.jsonl.gz` once compressed).
- The flogs keep the prototype's record format:
  - One JSON line per record, following the OpenTelemetry log data model: `timestamp`, `severity_number`, `severity_text`, `event_name`, `body`, `attributes`.
  - Timestamps are in UTC. Files and counts are cut in Paris time (`Europe/Paris`).
- Flogs are only deleted to free space, per metric:
  - Nothing is deleted, whatever its age, while the metric's flogs take 1024 MB or less.
  - Past 1024 MB, the oldest files are deleted first, until about 900 MB are left. This frees about 124 MB.
  - The file being written is never deleted.
  - Both sizes are configurable.
- The siem must take over the prototype's logs (`.jsonl` and `.jsonl.gz`), as captured traffic and entries older than the system logs' rotation exist nowhere else:
  - Records are converted to flogs once, keeping their original timestamps. Running the migration again must not create duplicates.
  - ssh logins and logouts go to the ssh metric, and http records imported from the access log (those with `siem.import.source`) go to the http metric.
  - Captured records go to the packet metric: ssh connections, other http records and all https records.
  - Alerts go to the metric they have in the [alerts table](#alerts).
  - The prototype's files are never modified or deleted by the migration.
- After a restart, the siem must catch up from the system logs, rotated copies included, without duplicating entries already in the flogs.
- The siem process must be the only one, except for root, to have write access to its logs. Read access is limited to the siem's group (mode `0640`).

## Tracked metrics

> [!NOTE]
> Remember: 1 section per metric, that section has 3 sub-sections being log browsing, active (when the metric has one) and alert browsing.

Paths are the Debian/Ubuntu defaults. Each log is read together with its rotated copies (`<file>.1`, `<file>.2.gz`...).

### user activity

system log file: `/var/log/auth.log`, and `/var/log/audit/audit.log` for commands run without `sudo`

| activity        | system log file            | entry to look for                                                                                                                     |
| --------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Login           | `/var/log/auth.log`        | `pam_unix(<service>:session): session opened for user <user>`                                                                         |
| Logout          | `/var/log/auth.log`        | `pam_unix(<service>:session): session closed for user <user>`                                                                         |
| Commands run    | `/var/log/auth.log`        | `sudo: <user> : ... COMMAND=<command>` (commands run through `sudo` only)                                                             |
| Commands run    | `/var/log/audit/audit.log` | `type=SYSCALL` + `type=EXECVE` with the same event id; `auid` is the login user                                                       |
| Account changed | `/var/log/auth.log`        | `useradd: new user: name=<user>`, `usermod: add '<user>' to group '<group>'`, `gpasswd: user <user> added by <user> to group <group>` |
| Failed sudo     | `/var/log/auth.log`        | wrong password: `sudo: <user> : <n> incorrect password attempt(s) ; ... COMMAND=<command>`                                            |
| Failed sudo     | `/var/log/auth.log`        | not allowed: `sudo: <user> : user NOT in sudoers ; ...` or `sudo: <user> : command not allowed ; ...`                                 |

`sudo` and `cron` also open PAM sessions: filter on `<service>` to keep only real logins (`sshd`, `login`).

Failed sudo entries also contain `COMMAND=`, but that command did not run: they must not be counted as "Commands run".

### http

system log file: `/var/log/nginx/access.log` (Apache: `/var/log/apache2/access.log`), entries with the `http` scheme

| activity | system log file             | entry to look for                                                   |
| -------- | --------------------------- | ------------------------------------------------------------------- |
| requests | `/var/log/nginx/access.log` | client IP, time, request line, referer, user agent, host and scheme |
| replies  | `/var/log/nginx/access.log` | status code and size, on the same line as the request               |

nginx's default format has neither the requested host nor the scheme. The siem needs this format, which adds them at the end of the default one:

```nginx
log_format siem '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                '"$http_referer" "$http_user_agent" "$host" "$scheme"';
access_log /var/log/nginx/access.log siem;
```

### https

system log file: same as http, entries with the `https` scheme

| activity | system log file             | entry to look for |
| -------- | --------------------------- | ----------------- |
| requests | `/var/log/nginx/access.log` | same as http      |
| replies  | `/var/log/nginx/access.log` | same as http      |

### ssh

system log file: `/var/log/auth.log`

| activity     | system log file     | entry to look for (from `sshd` or `sshd-session`)                                                              |
| ------------ | ------------------- | -------------------------------------------------------------------------------------------------------------- |
| login        | `/var/log/auth.log` | `Accepted <method> for <user> from <ip> port <port>`                                                           |
| failed login | `/var/log/auth.log` | `Failed <method> for <user> from <ip> port <port>`, `Invalid user <user> from <ip> port <port>`                |
| logout       | `/var/log/auth.log` | `pam_unix(sshd:session): session closed for user <user>` (has no IP: take it from the login with the same PID) |

### processes

system log file: `/var/log/audit/audit.log`

| activity               | system log file            | entry to look for                                                                          |
| ---------------------- | -------------------------- | ------------------------------------------------------------------------------------------ |
| started                | `/var/log/audit/audit.log` | `type=SYSCALL` for `execve`, with `pid`, `ppid`, `auid` and `exe`                          |
| killed                 | `/var/log/audit/audit.log` | `type=SYSCALL` for `kill`, `tkill` or `tgkill` (the sender), + `type=OBJ_PID` (the target) |
| killed (out of memory) | `/var/log/kern.log`        | `Out of memory: Killed process <pid> (<name>)`                                             |

Linux does not log processes by default. `auditd` must be installed, with these rules in `/etc/audit/rules.d/siem.rules` (add the `arch=b32` equivalents to cover 32-bit programs):

```
-a always,exit -F arch=b64 -S execve,execveat -k siem_exec
-a always,exit -F arch=b64 -S kill,tkill,tgkill -F a1!=0 -k siem_kill
```

### packet

system log file: none. The siem captures the traffic itself, live, with Scapy.

| activity              | source                     | fields                                                                            |
| --------------------- | -------------------------- | --------------------------------------------------------------------------------- |
| connection opened     | TCP SYN to a watched port  | client and server IP and port                                                     |
| connection closed     | TCP FIN or RST             | same, + duration, packets, bytes                                                  |
| http request          | plaintext HTTP/1.x payload | method, target, host, user agent                                                  |
| http reply            | plaintext HTTP/1.x payload | status code                                                                       |
| TLS connection opened | TLS ClientHello            | server name (SNI), TLS version, ALPN. Non-TLS traffic on an https port is flagged |

- Only the configured ssh, http and https ports are captured.
- The ssh, http and https metrics read the system logs only. Everything captured from the network belongs to this metric.
- Captured traffic is converted to flogs like the other metrics, but cannot be caught up after a restart.
- A request proxied by nginx can be captured twice: from the client to nginx, then from nginx to the internal server.

### Active

The prototype listed the active connections. This sub-section brings them back, for every metric that can have them.

| metric        | active sub-section | what is listed                            | source                                                       | fields                                                                                |
| ------------- | ------------------ | ----------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------- |
| user activity | yes                | open sessions                             | logins without a logout in the flogs, confirmed with `/proc` | user, service, IP address (ssh only), PID, start, duration                            |
| ssh           | yes                | logged in ssh connections                 | logins without a logout in the flogs, confirmed with `/proc` | user, client IP and port, method, PID, start, duration                                |
| http          | no                 | -                                         | nginx only logs a request once it is over                    | -                                                                                     |
| https         | no                 | -                                         | same as http                                                 | -                                                                                     |
| processes     | yes                | running processes, without kernel threads | `/proc`                                                      | PID, parent PID, user, login user, command, start, duration                           |
| packet        | yes                | open connections to the watched ports     | packet capture: connections opened and not closed yet        | protocol, client and server IP and port, start, duration, last packet, packets, bytes |

- The open http and https connections are listed in the packet metric.
- The entries are exposed as a table, with the same filter widget as the other sub-sections. The time filter applies to the start, and is empty by default so that a long-lived connection is not hidden.
- The page shows when the list was made. It must be at most 5 seconds old while the backend runs, and the page must show a warning when it is older.
- The backend makes the list and the frontend only reads it. The list has the same access rights as the flogs.
- A crash or a reboot leaves logins without a logout: a session is only listed while the process with the login's PID runs and started before the login.
- Packet: connections opened before the siem started are unknown, and the page must say so. A connection whose end was not captured stays listed, which the last packet field makes visible. A SYN that the server did not answer is not listed, so that a scan or a flood does not fill the table.

### When auditd is not enabled

The siem must detect whether `auditd` is running on the machine, without relying on systemd (the bastion does not have it), and keep checking so that the pages recover without a restart. While it is not running:

- processes: the log and alert pages show a warning saying that `auditd` is not enabled, and their filters and tables are disabled. The active page stays enabled, as it does not need `auditd`.
- user activity: the page shows a warning saying that only commands run through `sudo` are listed. Its filters and tables stay enabled, as the other activities come from `auth.log`.
- overview: the log and alert pages show a warning saying that processes are not included in the search.

### Alerts

The prototype's alerts with their default thresholds, plus the new ones. Unless stated otherwise, rates are counted per client IP over 60 seconds.

| metric        | alert                        | raised when                                                         | source          |
| ------------- | ---------------------------- | ------------------------------------------------------------------- | --------------- |
| ssh           | `ssh_bruteforce`             | 5 failed logins                                                     | `auth.log`      |
| ssh           | `ssh_forbidden_login`        | a user who is not allowed to use ssh logs in                        | `auth.log`      |
| ssh           | `ssh_login_after_bruteforce` | an IP that raised `ssh_bruteforce` in the last hour logs in         | `auth.log`      |
| http          | `http_suspicious_request`    | a request matches an attack pattern or a scanner user agent         | `access.log`    |
| http          | `http_request_flood`         | 100 requests                                                        | `access.log`    |
| http          | `http_error_scan`            | 20 replies with a 4xx status                                        | `access.log`    |
| http          | `http_attack_succeeded`      | a request matching an attack pattern gets a 200 reply               | `access.log`    |
| user activity | `sudo_failed_commands`       | 3 failed sudo commands by the same user within 60 seconds           | `auth.log`      |
| user activity | `sudo_failed_passwords`      | 2 wrong sudo passwords by the same user within 5 minutes            | `auth.log`      |
| user activity | `sudo_not_in_sudoers`        | a user who is not in sudoers tries `sudo` (immediate)               | `auth.log`      |
| user activity | `system_log_tampered`        | a system log file shrinks or disappears outside rotation            | the file itself |
| user activity | `account_changed`            | an account is created or added to an admin group                    | `auth.log`      |
| user activity | `sudo_sensitive_command`     | a sudo command touches a sensitive file or opens a root shell       | `auth.log`      |
| processes     | `web_shell_started`          | the web server's user starts a shell                                | `audit.log`     |
| packet        | `ssh_conn_flood`             | 20 new ssh connections                                              | packet capture  |
| packet        | `https_conn_flood`           | 100 new https connections                                           | packet capture  |
| packet        | `https_legacy_tls`           | a client offers nothing newer than TLS 1.1 (once per IP per window) | packet capture  |

Attack patterns: path traversal, SQL injection, XSS, command injection, Log4Shell, sensitive files and admin pages.

The prototype raises the http alerts from packet capture. They move to `access.log`, so that one request does not raise the same alert in two metrics.

How failed sudo is counted:

- `sudo_failed_commands` counts `auth.log` entries: each wrong password or command not allowed entry is 1, however many password attempts it reports.
- `sudo_failed_passwords` counts the attempts reported by the wrong password entries: `3 incorrect password attempts` is 3.
- `user NOT in sudoers` entries only raise `sudo_not_in_sudoers`.

#### Severity scale

| severity | meaning                                                        |
| -------- | -------------------------------------------------------------- |
| 1-3      | unusual, rarely harmful                                        |
| 4-6      | scouting or attack attempt                                     |
| 7-8      | targeted attempt on an account or on root, or possible success |
| 9        | likely break-in, check now                                     |
| 10       | break-in or cover-up, act now                                  |

#### Alert details

Content of each alert's detail popup. The how field must show the configured thresholds, not the defaults below.

| alert                        | severity | what                                                                                    | why                                                                                                                                         | how                                                                                                                 |
| ---------------------------- | -------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `ssh_bruteforce`             | 7        | failed ssh logins                                                                       | it catches password guessing and user name guessing over ssh                                                                                | sshd entries in `auth.log`, 5 per IP within 60 seconds                                                              |
| `ssh_forbidden_login`        | 10       | successful ssh logins by users who are not allowed to use ssh                           | it catches an attacker who got in by changing the ssh configuration or using a forgotten account                                            | `Accepted` sshd entries in `auth.log`, compared to the configured allowed users and groups                          |
| `ssh_login_after_bruteforce` | 9        | successful ssh logins following a brute force                                           | it catches password guessing that worked                                                                                                    | `Accepted` sshd entries in `auth.log`, from an IP that raised `ssh_bruteforce` within the last hour                 |
| `http_suspicious_request`    | 6        | content of http requests                                                                | it catches attempts to exploit a web service, and vulnerability scanners                                                                    | request line and user agent in `access.log`, compared to attack patterns                                            |
| `http_request_flood`         | 5        | number of http requests                                                                 | it catches denial of service attempts and automated tools                                                                                   | entries in `access.log`, 100 per IP within 60 seconds                                                               |
| `http_error_scan`            | 4        | http replies with a 4xx status                                                          | it catches the search for hidden pages and files                                                                                            | status codes in `access.log`, 20 per IP within 60 seconds                                                           |
| `http_attack_succeeded`      | 8        | replies to http attack requests                                                         | it catches attacks that may have worked                                                                                                     | status codes in `access.log`, for requests matching an attack pattern (scanner user agents alone do not count)      |
| `sudo_failed_commands`       | 6        | failed sudo commands                                                                    | it catches a user, or a stolen account, testing which commands it can run as root                                                           | sudo entries in `auth.log`, 3 per user within 60 seconds                                                            |
| `sudo_failed_passwords`      | 7        | sudo password failures                                                                  | it catches unauthorized sudo tries, such as password guessing from a stolen session                                                         | sudo entries in `auth.log`, 2 wrong passwords per user within 5 minutes                                             |
| `sudo_not_in_sudoers`        | 8        | sudo used by a user who is not in sudoers                                               | it catches privilege escalation tries from an account that should never use sudo                                                            | sudo entries in `auth.log`, on the first one                                                                        |
| `system_log_tampered`        | 10       | size and presence of the system log files                                               | it catches an attacker erasing their tracks                                                                                                 | the followed system log files, when one shrinks or disappears without a matching rotated copy                       |
| `account_changed`            | 9        | new accounts and members of admin groups                                                | it catches an attacker giving themselves a lasting access                                                                                   | `useradd`, `usermod` and `gpasswd` entries in `auth.log`, with a configurable list of admin groups                  |
| `sudo_sensitive_command`     | 9        | sudo commands on `sudoers`, `authorized_keys`, system logs or the siem, and root shells | it catches an attacker keeping root access, erasing their tracks or stopping the siem. Commands typed in a root shell are not in `auth.log` | `COMMAND=` of successful sudo entries in `auth.log`                                                                 |
| `web_shell_started`          | 10       | shells started by the web server's user                                                 | it catches a web service that was exploited to run commands                                                                                 | `execve` entries in `audit.log` for a shell run by the web server's user (`www-data` by default). Requires `auditd` |
| `ssh_conn_flood`             | 5        | new ssh connections                                                                     | it catches ssh scans, brute force tools and denial of service attempts, even without a login try                                            | packet capture on the ssh ports, 20 per IP within 60 seconds                                                        |
| `https_conn_flood`           | 5        | new https connections                                                                   | it catches denial of service attempts and automated tools, even though the content is encrypted                                             | packet capture on the https ports, 100 per IP within 60 seconds                                                     |
| `https_legacy_tls`           | 2        | TLS version offered by https clients                                                    | it catches old scanners and tools, and outdated clients whose traffic is easier to attack                                                   | TLS ClientHello in packet capture, at most one alert per IP per 60 seconds                                          |

### Constraints

- Packet capture requires root or `CAP_NET_RAW`. Only the backend process needs it.
- The active sub-sections of user activity, ssh and processes only see the processes of the machine or container that the siem runs in.
- `auth.log` and `kern.log` are written by `rsyslog`. On hosts without it, the same entries are in journald.
- Reading `auth.log`, `kern.log` and nginx's logs requires root or the `adm` group. `audit.log` is readable by root only by default.
- The bastion is a Docker container without systemd: there is no journald, and `auditd` normally cannot run in a container, because the kernel's audit system belongs to the host. On 2026-12-18, `sudo auditd` exited with status 1 there.

> [!WARNING]
> As long as `auditd` does not run on the bastion, its processes log and alert pages are disabled there, and commands run without `sudo` are not tracked.

---

Copyright (c) 2026 Author. All Rights Reserved.
