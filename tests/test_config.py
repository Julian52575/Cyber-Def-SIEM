import json
import logging
from pathlib import Path

import pytest

from my_siem import main
from my_siem.config import Config, ConfigError, Layout, load_config


def load(root: Path, data: object | None = None) -> tuple[Config, list[str]]:
    layout = Layout(root)
    if data is not None:
        layout.config.parent.mkdir(parents=True, exist_ok=True)
        layout.config.write_text(data if isinstance(data, str) else json.dumps(data))
    messages: list[str] = []
    handler = logging.Handler()
    handler.emit = lambda r: messages.append(r.getMessage())  # type: ignore[method-assign]
    logger = logging.getLogger("my_siem.config")
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        return load_config(layout), messages
    finally:
        logger.removeHandler(handler)


def test_a_missing_config_is_written_then_read_back(tmp_path: Path) -> None:
    config, warnings = load(tmp_path)
    assert config == Config()
    assert "created" in warnings[0]
    assert load(tmp_path) == (config, [])


def test_the_prototype_settings_are_taken_over(tmp_path: Path) -> None:
    for name, data in {
        "config.json": {"api_port": 9000, "api_host": "0.0.0.0"},
        "ssh/config.json": {"ports": "22,221-222", "fail_threshold": 3},
        "http/config.json": {"access_log": "/x.log"},
    }.items():
        path = tmp_path / "config" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
    config, _ = load(tmp_path)
    assert config.port == 9000
    assert config.host == "127.0.0.1"  # exposing the page is never inherited
    assert config.packet.ssh_ports == {22, 221, 222}
    assert (config.ssh.fail_threshold, config.sources.access_log) == (3, "/x.log")


def test_partial_sections_keep_their_other_defaults(tmp_path: Path) -> None:
    config, warnings = load(tmp_path, {"ssh": {"window": 30, "nope": 1}})
    assert (config.ssh.window, config.ssh.fail_threshold) == (30.0, 5)
    assert "'ssh.nope'" in warnings[0]


@pytest.mark.parametrize(
    "data",
    [
        "{",
        [],
        {"host": "bastion"},
        {"host": ""},
        {"port": "80"},
        {"port": True},
        {"port": 0},
        {"port": 70000},
        {"ssh": {"window": 0}},
        {"ssh": {"allowed_users": "bob"}},
        {"packet": {"ssh_ports": "0"}},
        {"flog_keep_mb": 2000},
    ],
)
def test_bad_values_are_errors(tmp_path: Path, data: object) -> None:
    with pytest.raises(ConfigError):
        load(tmp_path, data)


@pytest.mark.parametrize("user", ["no_such_user_here", "root"])
def test_the_frontend_never_runs_as_root(
    monkeypatch: pytest.MonkeyPatch, user: str
) -> None:
    monkeypatch.setattr("os.geteuid", lambda: 0)
    with pytest.raises(ConfigError):
        main.service_account(Config(user=user))
