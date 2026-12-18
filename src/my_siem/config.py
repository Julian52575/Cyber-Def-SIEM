"""On-disk layout under one root, and the settings read from config/siem.json."""

import ipaddress
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_ROOT = Path("/etc/my_siem")
AUTO = "auto"
JOURNALD = "journald"
LOCALHOST = "127.0.0.1"


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Layout:
    root: Path

    @property
    def config(self) -> Path:
        return self.root / "config" / "siem.json"

    @property
    def flogs(self) -> Path:
        return self.root / "flogs"

    @property
    def state(self) -> Path:
        """Counts, and how far each source was read."""
        return self.root / "state" / "state.json"

    @property
    def status(self) -> Path:
        """What the backend is doing, for the frontend."""
        return self.root / "state" / "status.json"

    @property
    def active(self) -> Path:
        """What is open or running right now."""
        return self.root / "state" / "active.json"

    @property
    def imports(self) -> Path:
        """The last import of logs asked from the webpage."""
        return self.root / "state" / "import.json"

    @property
    def lock(self) -> Path:
        return self.root / "state" / "backend.lock"

    @property
    def prototype_config(self) -> Path:
        return self.root / "config"

    @property
    def prototype_logs(self) -> Path:
        return self.root / "logs"


def parse_ports(spec: str) -> frozenset[int]:
    """Parse "22,221-229" into a set of ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        low, _, high = part.partition("-")
        start, end = int(low), int(high or low)
        if not 0 < start <= end <= 65535:
            raise ValueError(f"invalid port range: {part!r}")
        ports.update(range(start, end + 1))
    if not ports:
        raise ValueError("no port given")
    return frozenset(ports)


def ports_from_json(value: Any, default: frozenset[int]) -> frozenset[int]:
    """The `ports` config key: a list of ints or a string like "22,221-229"."""
    if value is None:
        return default
    if isinstance(value, str):
        return parse_ports(value)
    if isinstance(value, list) and all(type(p) is int for p in value):
        return parse_ports(",".join(map(str, value)))
    raise ValueError(
        f'ports must be a list of ints or a string like "22,221-229", got {value!r}'
    )


def _positive(config: Any, *names: str) -> None:
    for name in names:
        if getattr(config, name) <= 0:
            raise ValueError(f"{name!r} must be positive")


@dataclass(frozen=True)
class SourcesConfig:
    """A path, "journald", or "auto": the usual file if it exists, else journald."""

    auth_log: str = AUTO
    kern_log: str = AUTO
    # "auto": nginx's, else Apache's.
    access_log: str = AUTO
    audit_log: str = "/var/log/audit/audit.log"

    def __post_init__(self) -> None:
        for f in fields(self):
            if not getattr(self, f.name):
                raise ValueError(f"{f.name!r} cannot be empty")


@dataclass(frozen=True)
class SshConfig:
    fail_threshold: int = 5
    window: float = 60.0
    # How long a brute force makes a later login from the same address suspicious.
    bruteforce_memory: float = 3600.0
    # Who may use ssh. With both empty, `ssh_forbidden_login` cannot be evaluated.
    allowed_users: tuple[str, ...] = ()
    allowed_groups: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _positive(self, "fail_threshold", "window", "bruteforce_memory")


@dataclass(frozen=True)
class HttpConfig:
    """Shared by http and https: both are read from the same access log."""

    request_threshold: int = 100
    error_threshold: int = 20
    window: float = 60.0

    def __post_init__(self) -> None:
        _positive(self, "request_threshold", "error_threshold", "window")


@dataclass(frozen=True)
class UserConfig:
    # PAM services that open real logins; sudo and cron open sessions too.
    login_services: tuple[str, ...] = ("sshd", "login")
    admin_groups: tuple[str, ...] = ("adm", "admin", "docker", "root", "sudo", "wheel")
    failed_commands_threshold: int = 3
    failed_commands_window: float = 60.0
    failed_passwords_threshold: int = 2
    failed_passwords_window: float = 300.0
    # Regular expressions searched in the commands run through sudo.
    sensitive_commands: tuple[str, ...] = (
        r"/etc/sudoers|\bvisudo\b",
        r"\bauthorized_keys\b",
        r"/var/log(/|\s|$)",
        r"\bmy_siem\b",
    )

    def __post_init__(self) -> None:
        _positive(
            self,
            "failed_commands_threshold",
            "failed_commands_window",
            "failed_passwords_threshold",
            "failed_passwords_window",
        )


@dataclass(frozen=True)
class ProcessesConfig:
    web_users: tuple[str, ...] = ("www-data",)
    shells: tuple[str, ...] = ("sh", "bash", "dash", "zsh", "ksh", "ash", "fish")


@dataclass(frozen=True)
class PacketConfig:
    enabled: bool = True
    # None: every interface.
    interface: str | None = None
    ssh_ports: frozenset[int] = frozenset({22})
    http_ports: frozenset[int] = frozenset({80})
    https_ports: frozenset[int] = frozenset({443})
    ssh_conn_threshold: int = 20
    https_conn_threshold: int = 100
    window: float = 60.0

    def __post_init__(self) -> None:
        _positive(self, "ssh_conn_threshold", "https_conn_threshold", "window")


@dataclass(frozen=True)
class Config:
    # The webpage has no login of its own: any other address also serves it to whoever
    # can reach the port, without the proxy's login.
    host: str = LOCALHOST
    port: int = 8080
    # Host names the page answers to (against DNS rebinding): add the proxy's.
    allowed_hosts: tuple[str, ...] = ("localhost", "127.0.0.1")
    # Runs the frontend, and its group reads the flogs. Only used when started as root.
    user: str = "my_siem"
    # Per metric: past `flog_max_mb`, the oldest files go until `flog_keep_mb` are left.
    flog_max_mb: int = 1024
    flog_keep_mb: int = 900
    sources: SourcesConfig = field(default_factory=SourcesConfig)
    ssh: SshConfig = field(default_factory=SshConfig)
    http: HttpConfig = field(default_factory=HttpConfig)
    user_activity: UserConfig = field(default_factory=UserConfig)
    processes: ProcessesConfig = field(default_factory=ProcessesConfig)
    packet: PacketConfig = field(default_factory=PacketConfig)

    def __post_init__(self) -> None:
        try:
            ipaddress.IPv4Address(self.host)
        except ValueError:
            raise ValueError(
                f"'host' must be an IPv4 address such as {LOCALHOST} or 0.0.0.0, "
                f"got {self.host!r}"
            ) from None
        if not 1 <= self.port <= 65535:
            raise ValueError(f"invalid port: {self.port}")
        _positive(self, "flog_max_mb", "flog_keep_mb")
        if self.flog_keep_mb > self.flog_max_mb:
            raise ValueError("'flog_keep_mb' cannot be above 'flog_max_mb'")

    @property
    def exposed(self) -> bool:
        """Whether other machines can open the webpage directly."""
        return not ipaddress.IPv4Address(self.host).is_loopback


def to_json(config: Any) -> dict[str, Any]:
    data: dict[str, Any] = {}
    for f in fields(config):
        value = getattr(config, f.name)
        if is_dataclass(value):
            value = to_json(value)
        elif isinstance(value, (tuple, frozenset)):
            value = sorted(value) if isinstance(value, frozenset) else list(value)
        data[f.name] = value
    return data


def _convert(name: str, value: Any, default: Any) -> Any:
    """`value` as the type of `default`, or ValueError."""
    if isinstance(default, frozenset):
        return ports_from_json(value, default)
    if isinstance(default, tuple):
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return tuple(value)
        raise ValueError(f"{name!r} must be a list of strings, got {value!r}")
    if default is None:  # the only optional setting is a name
        if value is None or isinstance(value, str):
            return value
        raise ValueError(f"{name!r} must be a string or null, got {value!r}")
    if type(default) is float and type(value) is int:
        return float(value)
    # By exact type: bool is a subclass of int, but true is not a valid threshold.
    if type(value) is not type(default):
        raise ValueError(f"{name!r} must be {type(default).__name__}, got {value!r}")
    return value


def from_json[C](
    default: C, data: Any, unknown: Callable[[str], None], prefix: str = ""
) -> C:
    """`default` with the keys of `data` applied; ValueError on a wrong one."""
    if not isinstance(data, dict):
        raise ValueError(f"{prefix.rstrip('.') or 'the file'} must be a JSON object")  # noqa: TRY004 -- reported with the other bad values
    known = {f.name: getattr(default, f.name) for f in fields(default)}  # type: ignore[arg-type]
    values: dict[str, Any] = {}
    for key, value in data.items():
        if key not in known:
            unknown(prefix + key)
        elif is_dataclass(known[key]):
            values[key] = from_json(known[key], value, unknown, f"{prefix}{key}.")
        else:
            values[key] = _convert(prefix + key, value, known[key])
    return type(default)(**{**known, **values})


# Prototype file -> setting -> where it lives now.
_PROTOTYPE_KEYS: dict[str, dict[str, tuple[str, ...]]] = {
    "config.json": {
        "api_port": ("port",),
        "api_allowed_hosts": ("allowed_hosts",),
    },
    "ssh/config.json": {
        "auth_log": ("sources", "auth_log"),
        "fail_threshold": ("ssh", "fail_threshold"),
        "window": ("ssh", "window"),
        "ports": ("packet", "ssh_ports"),
        "interface": ("packet", "interface"),
        "conn_threshold": ("packet", "ssh_conn_threshold"),
    },
    "http/config.json": {
        "access_log": ("sources", "access_log"),
        "request_threshold": ("http", "request_threshold"),
        "error_threshold": ("http", "error_threshold"),
        "window": ("http", "window"),
        "ports": ("packet", "http_ports"),
    },
    "https/config.json": {
        "ports": ("packet", "https_ports"),
        "conn_threshold": ("packet", "https_conn_threshold"),
        "window": ("packet", "window"),
    },
}


def _prototype_file(path: Path) -> dict[str, Any]:
    try:
        old = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return old if isinstance(old, dict) else {}


def prototype_settings(folder: Path) -> dict[str, Any]:
    """The prototype's settings that still exist, under their new names."""
    data: dict[str, Any] = {}
    for name, keys in _PROTOTYPE_KEYS.items():
        old = _prototype_file(folder / name)
        for key, target in keys.items():
            if old.get(key) is not None:
                section = data
                for part in target[:-1]:
                    section = section.setdefault(part, {})
                section[target[-1]] = old[key]
    return data


def load_config(layout: Layout) -> Config:
    """Read config/siem.json; when missing, write it, taking over the prototype's."""
    path = layout.config

    def unknown(key: str) -> None:
        logger.warning("%s: ignoring unknown key %r", path, key)

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        try:
            config = from_json(
                Config(), prototype_settings(layout.prototype_config), unknown
            )
        except ValueError as e:
            raise ConfigError(f"prototype settings: {e}") from e
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # "x": never clobber a file created between the read and this write.
            with path.open("x", encoding="utf-8") as out:
                out.write(json.dumps(to_json(config), indent=2) + "\n")
            logger.info("no config at %s, created it", path)
        except OSError as e:
            logger.warning(
                "no config at %s and cannot create it (%s), using defaults", path, e
            )
        return config
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path}: invalid JSON: {e}") from e
    try:
        return from_json(Config(), data, unknown)
    except ValueError as e:
        raise ConfigError(f"{path}: {e}") from e
