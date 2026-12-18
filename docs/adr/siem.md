# Siem ADR

2026-12-18 09:11

## Glossary

| term                    | meaning                                                                                                                                                                                                                                |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| siem                    | our python tool. Exposes logs to the user in an accessible way.                                                                                                                                                                        |
| metric                  | a category of information.                                                                                                                                                                                                             |
| logs                    | linux system logs                                                                                                                                                                                                                      |
| alerts                  | warnings raised depending on the system activity. generated from logs viewing                                                                                                                                                          |
| formatted logs or flogs | the linux system logs converted to a format that the siem handles more easily                                                                                                                                                          |
| event                   | any activity on the linux system that resulted in a linux system log. Have correlation between multiple log files, such as ssh user connexion being 1 event composed of 2 entries: 1 ssh + 1 user entries. 1 log event = 1 flogs event |
| (f)logs entry           | an activity logged.                                                                                                                                                                                                                    |
| overview page           | a page allowing the user to perform search on different metrics at once                                                                                                                                                                |

## Philosophy

### accessibility

The Philosophy of our siem is accessibility over the system's logs. This accessibility surfaces from the ease of use and the pages styles.
Informations are split between precise metrics such that a user can easily find a precise ssh connexion, that connexion is an entry. The overview page then offers the user a correlation between the ssh connexion entry and the events it shared with other metric's entries like the user connexion.

### log files

The siem operations are optimised by using flogs instead of the system logs. It offers another layer of security as the siem is the only process allowed to edit these flogs.
The siem has 2 processes: 1 read-only frontend that serves the http webpage, and the backend that writes the files.

## Specifications

- The siem must serve a webpage.
- The siem must be easy to use.
  - The webpage must comply with accessibility norms.
  - Features and informations can be clearly distinguished.
- The siem must have 1 section per metrics for focused view:
  - All metrics will be split in 2: log and alert browsing.
  - Each metric page follow the same template.
  - The page must offer a filter widget that changes what entries are displayed on the table.
  - The page must expose the entries as a table.
  - The page must expose different fields depending on the metric.
- The siem must have a overview section that can perform search over the different tracked metrics:
  - The overview page follows the same template as the metric page.
  - The overview page is
  - The overview must be able to link event from different entries of different metrics: like the event's user ssh connexion example.
- Each section must support filters:
  - Time, for all sections
  - User, for all sections
  - IP address, for all relevant sections
- The siem must be lightweight on cpu usage, unless the user asks to retrieve or perform search on a wide scope.
- The siem should have a panel that exposes information about the siem process:
  - cpu usage
  - running time
  - total formatted logs size
- The siem must listen to and convert linux logs entries into its own logs.
- The siem must own a copy of the system logs in its own flogs format.
- The siem must listen to the system log files update to append entries to its own files.
- The siem must store its own files in folders separated by dates.
- The siem process must be the only one, except for root, to have rights access to its logs. Read access is allowed for all.

## Tracked metrics

> [!NOTE]
> Remember: 1 section per metric, that section has 2 sub-sections being log browsing and alert browsing.

Paths are the Debian/Ubuntu defaults. Each log is read together with its rotated copies (`<file>.1`, `<file>.2.gz`...).

### user activity

system log file: `/var/log/auth.log`, and `/var/log/audit/audit.log` for commands ran without `sudo`

| activity     | system log file            | entry to look for                                                                                     |
| ------------ | -------------------------- | ----------------------------------------------------------------------------------------------------- |
| Login        | `/var/log/auth.log`        | `pam_unix(<service>:session): session opened for user <user>`                                         |
| Logout       | `/var/log/auth.log`        | `pam_unix(<service>:session): session closed for user <user>`                                         |
| Commands ran | `/var/log/auth.log`        | `sudo: <user> : ... COMMAND=<command>` (commands ran through `sudo` only)                             |
| Commands ran | `/var/log/audit/audit.log` | `type=SYSCALL` + `type=EXECVE` with the same event id; `auid` is the login user                       |
| Failed sudo  | `/var/log/auth.log`        | wrong password: `sudo: <user> : <n> incorrect password attempt(s) ; ... COMMAND=<command>`            |
| Failed sudo  | `/var/log/auth.log`        | not allowed: `sudo: <user> : user NOT in sudoers ; ...` or `sudo: <user> : command not allowed ; ...` |

`sudo` and `cron` also open PAM sessions: filter on `<service>` to keep only real logins (`sshd`, `login`).

Failed sudo entries also contain `COMMAND=`, but that command did not run: they must not be counted as "Commands ran".

### http

system log file: `/var/log/nginx/access.log` (Apache: `/var/log/apache2/access.log`)

| activity | system log file             | entry to look for                                     |
| -------- | --------------------------- | ----------------------------------------------------- |
| requests | `/var/log/nginx/access.log` | client IP, time, request line, referer and user agent |
| replies  | `/var/log/nginx/access.log` | status code and size, on the same line as the request |

### https

system log file: `/var/log/nginx/https_access.log` (to be configured, see below)

| activity | system log file                   | entry to look for |
| -------- | --------------------------------- | ----------------- |
| requests | `/var/log/nginx/https_access.log` | same as http      |
| replies  | `/var/log/nginx/https_access.log` | same as http      |

By default, nginx logs http and https to the same `access.log`, and its format does not tell them apart. The https `server` blocks must set their own file: `access_log /var/log/nginx/https_access.log combined;`.

### ssh

system log file: `/var/log/auth.log`

| activity     | system log file     | entry to look for (from `sshd` or `sshd-session`)                                               |
| ------------ | ------------------- | ----------------------------------------------------------------------------------------------- |
| login        | `/var/log/auth.log` | `Accepted <method> for <user> from <ip> port <port>`                                            |
| failed login | `/var/log/auth.log` | `Failed <method> for <user> from <ip> port <port>`, `Invalid user <user> from <ip> port <port>` |
| logout       | `/var/log/auth.log` | `Disconnected from user <user> <ip> port <port>`                                                |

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

### Constraints

- `auth.log` and `kern.log` are written by `rsyslog`. On hosts without it, the same entries are in journald.
- Reading `auth.log`, `kern.log` and nginx's logs requires root or the `adm` group. `audit.log` is readable by root only by default.
- The bastion is a Docker container without systemd: there is no journald, and `auditd` normally cannot run in a container, because the kernel's audit system belongs to the host.

> [!WARNING]
> Open point: unless `auditd` can run on the bastion's Docker host and its log be mounted in the container, process activity and commands ran without `sudo` have no system log file on the bastion.

---

Copyright (c) 2026 Author. All Rights Reserved.
