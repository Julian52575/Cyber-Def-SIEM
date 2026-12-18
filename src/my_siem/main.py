"""Entry point: `my_siem` runs the backend, which starts the frontend in its own process."""

import argparse
import os
import pwd
import signal
import sys
import threading
from pathlib import Path
from typing import NoReturn

from my_siem.config import DEFAULT_ROOT, Config, ConfigError, Layout, load_config
from my_siem.version import VERSION


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="my_siem", description="Security Information and Event Management"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument(
        "process",
        nargs="?",
        choices=("backend", "frontend"),
        default="backend",
        help="backend (default) reads the logs, writes the flogs and starts the "
        "frontend; frontend only serves the webpage",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=DEFAULT_ROOT,
        help=f"root folder of config/, flogs/ and state/ (default: {DEFAULT_ROOT})",
    )
    # Set by the backend: stop when it does.
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    return parser


def _fail(message: str) -> NoReturn:
    sys.exit(f"my_siem: error: {message}")


def _warn(message: str) -> None:
    print(f"my_siem: warning: {message}", file=sys.stderr, flush=True)


def service_account(config: Config) -> pwd.struct_passwd | None:
    """Who runs the frontend and whose group reads the flogs; None when not root, as
    everything then belongs to the current user."""
    if os.geteuid() != 0:
        return None
    try:
        account = pwd.getpwnam(config.user)
    except KeyError:
        raise ConfigError(
            f"no user {config.user!r}: the frontend must not run as root. Create it with\n"
            "  useradd --system --user-group --no-create-home "
            f"--shell /usr/sbin/nologin {config.user}"
        ) from None
    if account.pw_uid == 0 or account.pw_gid == 0:
        raise ConfigError(f"'user' cannot be {config.user!r}: it has root's rights")
    return account


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    layout = Layout(args.path.resolve())
    try:
        # Only the backend's warnings: both read the same file.
        warn = _warn if args.process == "backend" else lambda _: None
        config = load_config(layout, warn)
        account = service_account(config)
    except ConfigError as e:
        _fail(str(e))

    if args.process == "frontend":
        from my_siem.frontend import serve

        try:
            serve(layout, config, account, args.child)
        except OSError as e:
            _fail(f"cannot serve the webpage on port {config.port}: {e}")
        return

    # Imported here: the frontend has no use for Scapy.
    from my_siem.backend import run

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    print(
        f"my_siem: watching, webpage on http://127.0.0.1:{config.port}/",
        file=sys.stderr,
        flush=True,
    )
    try:
        run(layout, config, account.pw_gid if account else None, stop)
    except (OSError, RuntimeError) as e:
        _fail(f"{e}; try --path or run as root")


if __name__ == "__main__":
    main()
