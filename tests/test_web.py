import re
from pathlib import Path

import pytest
from conftest import NOW, Siem, access, syslog
from fastapi.testclient import TestClient

from my_siem.alerts import ALERTS, SEVERITY_SCALE
from my_siem.config import SshConfig
from my_siem.metrics import METRICS
from my_siem.sources.audit import AuditdWatch
from my_siem.web.app import create_app
from my_siem.web.filters import Filters
from my_siem.web.rows import COLUMNS

SAFE_JS = Path(__file__).parent.parent / "src/my_siem/web/static/safe.js"
CSS = Path(__file__).parent.parent / "src/my_siem/web/static/style.css"
LOGIN = "Accepted password for bob from 10.0.0.5 port 5022 ssh2"
OPENED = "pam_unix(sshd:session): session opened for user bob(uid=1000) by (uid=0)"


def client(siem: Siem) -> TestClient:
    siem.start()
    siem.clock.now += 6
    siem.turn()  # saves the state and status
    app = create_app(siem.layout, ["testserver"], siem.clock)
    return TestClient(app, raise_server_exceptions=True)


def rows(html: str) -> list[str]:
    body = html.split('id="results-title"')[1].split("<tbody>")[1].split("</tbody>")[0]
    text = [re.sub(r"<[^>]+>", " ", r) for r in body.split("</tr>")[:-1]]
    return [" ".join(t.split()) for t in text]


def test_every_metric_has_a_section_and_columns() -> None:
    assert set(COLUMNS) == set(METRICS)
    assert {a.metric for a in ALERTS.values()} <= set(METRICS)
    assert all(a.metric != "https" for a in ALERTS.values())


def test_every_page_has_the_same_template(siem: Siem) -> None:
    c = client(siem)
    for section in ("overview", *METRICS):
        for view in ("logs", "alerts"):
            html = c.get(f"/{section}/{view}").text
            for part in (
                "<h1>",
                "<legend>Filters",
                'name="period"',
                "<table",
                "Skip to",
            ):
                assert part in html, (section, view, part)


def test_user_and_ip_filters_are_where_they_make_sense(siem: Siem) -> None:
    c = client(siem)
    for m in METRICS.values():
        html = c.get(f"/{m.id}/logs").text
        assert ('name="user"' in html) == m.has_user
        assert ('name="ip"' in html) == m.has_ip


def test_filters_by_user_address_and_time(siem: Siem) -> None:
    siem.append(
        "auth.log",
        syslog(NOW - 7200, "sshd[1]", LOGIN),
        syslog(NOW, "sshd[2]", LOGIN.replace("bob", "eve").replace("10.0", "10.1")),
    )
    c = client(siem)
    assert len(rows(c.get("/ssh/logs").text)) == 2
    for query, user in (
        ("user=bob", "bob"),
        ("user=e*", "eve"),
        ("ip=10.0.0.5", "bob"),
        ("ip=10.1.*", "eve"),
        ("period=15m", "eve"),
        ("to=2026-12-18T11:00", "bob"),  # Paris time
        ("from=2026-12-18T11:00", "eve"),
    ):
        [row] = rows(c.get(f"/ssh/logs?{query}").text)
        assert user in row, query


def test_wrong_filters_are_explained_next_to_the_field(siem: Siem) -> None:
    c = client(siem)
    html = c.get("/ssh/logs?ip=nope&from=x").text
    assert 'role="alert"' in html
    assert 'name="ip" value="nope"' in html
    assert 'aria-describedby="ip-error"' in html
    assert c.get("/api/ssh/logs?ip=nope").status_code == 422


def test_the_overview_links_the_entries_of_an_event(siem: Siem) -> None:
    siem.append(
        "auth.log",
        syslog(NOW, "sshd[7]", LOGIN),
        syslog(NOW + 0.5, "sshd[7]", OPENED),
        syslog(NOW + 1, "sshd[8]", LOGIN),
    )
    c = client(siem)
    html = c.get("/ssh/logs").text
    links = re.findall(r'href="\.\./overview/logs\?([^"]+)"', html)
    found = rows(c.get(f"/overview/logs?{links[-1].replace('&amp;', '&')}").text)
    assert ["User activity" in r for r in found] == [True, False]


def test_every_alert_has_its_details(siem: Siem) -> None:
    siem.config = siem.config.__class__(
        sources=siem.config.sources,
        packet=siem.config.packet,
        ssh=SshConfig(fail_threshold=12),
    )
    html = client(siem).get("/overview/alerts").text
    for kind in ALERTS.values():
        popup = html.split(f'id="alert-{kind.name}"')[1].split("</button>")[0]
        assert f"{kind.severity} out of 10" in popup
        for term in ("Severity", "What", "Why", "How"):
            assert f"<dt>{term}</dt>" in popup
        for _, _, meaning in SEVERITY_SCALE:
            assert meaning in popup
    # The configured threshold, not the default one.
    assert "12 per IP within 60 seconds" in html


def test_alerts_filter_by_kind_and_severity(siem: Siem) -> None:
    siem.append("access.log", access(NOW, "/.env"))
    c = client(siem)
    assert len(rows(c.get("/http/alerts").text)) == 2
    assert len(rows(c.get("/http/alerts?severity=7").text)) == 1
    assert len(rows(c.get("/http/alerts?alert=http_suspicious_request").text)) == 1
    html = c.get("/http/alerts").text
    assert 'popovertarget="alert-http_attack_succeeded"' in html


def test_without_auditd_processes_are_disabled_then_recover(
    siem: Siem, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(AuditdWatch, "running", lambda _: False)
    c = client(siem)
    for view in ("logs", "alerts"):
        html = c.get(f"/processes/{view}").text
        assert "auditd is not enabled" in html
        assert "<fieldset disabled>" in html
        assert " inert>" in html
    user, overview = c.get("/user/logs").text, c.get("/overview/logs").text
    assert "only commands run through sudo" in user
    assert "<fieldset>" in user
    assert "processes are not included" in overview
    assert "<fieldset>" in overview

    monkeypatch.setattr(AuditdWatch, "running", lambda _: True)
    siem.clock.now += 11
    siem.turn()
    assert "<fieldset>" in c.get("/processes/logs").text


def test_what_is_logged_is_escaped(siem: Siem) -> None:
    siem.append("access.log", access(NOW, "/<script>alert(1)</script>", agent="<b>x"))
    c = client(siem)
    for page in ("/http/logs", "/http/alerts", "/overview/logs"):
        r = c.get(page)
        assert "<script>alert" not in r.text
        assert "<b>x" not in r.text
        assert "script-src 'self'" in r.headers["content-security-policy"]


def test_links_survive_a_proxy_prefix(siem: Siem) -> None:
    c = client(siem)
    for page in ("/", "/ssh/logs", "/status"):
        links = re.findall(r'(?:href|src|action)="([^"]+)"', c.get(page).text)
        assert all(x.startswith(("./", "../", "#")) for x in links), page


def test_the_page_is_read_only_and_answers_to_known_hosts(siem: Siem) -> None:
    c = client(siem)
    assert c.post("/ssh/logs").status_code == 405
    assert c.delete("/status").status_code == 405
    assert c.get("/", headers={"host": "evil.example"}).status_code == 400
    assert c.get("/ssh/nope").status_code == 404
    assert c.get("/static/../app.py").status_code == 404


def test_the_status_page_shows_the_process(siem: Siem) -> None:
    html = client(siem).get("/status").text
    for text in ("Backend CPU usage", "Running time", "Flogs size", "auth.log"):
        assert text in html


def test_a_stopped_backend_is_reported(siem: Siem) -> None:
    c = client(siem)
    assert "not running: no new entry" not in c.get("/ssh/logs").text
    siem.clock.now += 120
    assert "not running: no new entry" in c.get("/ssh/logs").text


def test_pages_lead_to_older_entries(siem: Siem) -> None:
    siem.append("access.log", *[access(NOW + i / 10, f"/{i}") for i in range(150)])
    c = client(siem)
    first, second = c.get("/http/logs").text, c.get("/http/logs?page=2").text
    assert len(rows(first)) == 100
    assert len(rows(second)) == 50
    assert ">Older</a>" in first
    assert ">Older</a>" not in second


def test_the_chart_counts_entries(siem: Siem) -> None:
    siem.append("access.log", *[access(NOW)] * 7)
    c = client(siem)
    assert "7 in total" in c.get("/http/logs").text
    assert "in total" not in c.get("/http/logs?ip=10.0.0.1").text


def test_a_period_is_the_default_and_exact_times_replace_it() -> None:
    f = Filters.read("ssh", "logs", {"period": "bogus"}, NOW)
    assert f.window is not None
    assert f.describe() == "Last 24 hours"
    f = Filters.read("ssh", "logs", {"from": "2026-12-18T12:00"}, NOW)
    assert f.window is None
    assert f.query().since == NOW


# --- contrast (WCAG 2.2, 1.4.3 and 1.4.11) ---------------------------------------


def tokens(theme: str) -> dict[str, str]:
    css = CSS.read_text()
    dark = css.split(":root {")[1].split("}")[0]
    light = css.split(':root[data-theme="light"] {')[1].split("}")[0]
    found = dict(re.findall(r"--([\w-]+): (#\w{6})", dark))
    if theme == "light":
        found |= dict(re.findall(r"--([\w-]+): (#\w{6})", light))
    return found


def luminance(color: str) -> float:
    parts = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    r, g, b = (
        c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in parts
    )
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


@pytest.mark.parametrize("theme", ["dark", "light"])
@pytest.mark.parametrize(
    ("front", "back", "least"),
    [
        *(
            (f, b, 4.5)
            for f in ("text", "text-muted", "accent", "error")
            for b in ("page", "surface")
        ),
        ("on-primary", "primary", 4.5),
        ("on-warning", "warning", 4.5),
        ("on-critical", "critical", 4.5),
        ("control", "surface", 3.0),
        ("series", "surface", 3.0),
    ],
)
def test_contrast(theme: str, front: str, back: str, least: float) -> None:
    t = tokens(theme)
    low, high = sorted((luminance(t[front]), luminance(t[back])))
    assert (high + 0.05) / (low + 0.05) >= least


# --- refresh and imports ---------------------------------------------------------


def test_the_refresh_delay_can_be_chosen(siem: Siem) -> None:
    html = client(siem).get("/ssh/logs").text
    select = html.split('id="live-every"')[1].split("</select>")[0]
    assert re.findall(r'value="(\d+)"', select) == [
        "1",
        "2",
        "5",
        "10",
        "15",
        "30",
        "60",
    ]
    assert re.findall(r'value="(\d+)" selected', select) == ["5"]


def importing(siem: Siem) -> tuple[TestClient, str]:
    """A page whose requests reach the backend."""
    client(siem)
    assert siem.backend is not None
    ask = siem.backend.importer.ask
    c = TestClient(create_app(siem.layout, ["testserver"], siem.clock, ask))
    token = re.findall(r'data-token="([^"]+)"', c.get("/status").text)[0]
    return c, token


@pytest.mark.parametrize("by_get", [False, True])
def test_logs_are_estimated_then_imported(siem: Siem, by_get: bool) -> None:
    siem.append("auth.log", syslog(NOW, "sshd[1]", LOGIN))
    c, token = importing(siem)
    (siem.var / "auth.log.1").write_text(syslog(NOW - 60, "sshd[2]", LOGIN))

    def ask(**data: object) -> str:
        if by_get:
            r = c.get("/import/ask", params={"token": token, **data})  # type: ignore[arg-type]
        else:
            r = c.post("/import", json={"token": token, **data})
        assert r.status_code == 200, r.text
        assert "waiting" in c.get("/import/job").text
        # One at a time.
        again = c.post("/import", json={"token": token, **data})
        assert again.status_code == 409
        siem.turn()
        return str(r.json()["id"])

    first = ask(sources=["auth_log"], unit="day", count=1)
    html = c.get("/import/job").text
    assert f'data-job="{first}" data-state="estimated"' in html
    assert "Import 1 new entry" in html
    ask(estimate=first)
    assert 'data-state="done"' in c.get("/status").text
    assert len(rows(c.get("/ssh/logs").text)) == 2


def test_an_import_needs_the_token_of_the_page(siem: Siem) -> None:
    c, token = importing(siem)
    good = {"sources": ["auth_log"], "unit": "day", "count": 1}
    assert c.post("/import", json=good).status_code == 403
    assert c.post("/import", json={**good, "token": "é"}).status_code == 403
    assert c.get("/import/ask", params=good).status_code == 403  # type: ignore[arg-type]
    for wrong in ({"count": 0}, {"count": "1"}, {"sources": ["x"]}, {"unit": "year"}):
        r = c.post("/import", json={**good, **wrong, "token": token})
        assert r.status_code == 422, wrong
        assert r.json()["detail"], wrong
    r = c.post("/import", json={"token": token, "estimate": "0" * 16})
    assert r.status_code == 409
    assert c.put("/import", json=good).status_code == 405
    siem.clock.now += 120  # the backend went silent
    assert c.post("/import", json={**good, "token": token}).status_code == 503


def test_a_page_without_backend_offers_no_import(siem: Siem) -> None:
    html = client(siem).get("/status").text
    assert "Not available" in html
    assert 'id="import-form"' not in html


def test_the_logo_is_the_icon(siem: Siem) -> None:
    c = client(siem)
    [url] = re.findall(r'rel="icon".*? href="([^"]+)"', c.get("/status").text)
    r = c.get(url.removeprefix("."))
    assert (r.status_code, r.headers["content-type"]) == (200, "image/png")


def test_refreshed_parts_only_use_what_safe_js_keeps() -> None:
    """It drops the rest, so a template using more would lose it on the first refresh."""
    script = SAFE_JS.read_text()
    kept = {
        name: set(re.findall(r'"([^"]+)"', listed))
        for name, listed in re.findall(
            r"const (\w+) = new Set\(\[(.*?)\]\)", script, re.DOTALL
        )
    }
    templates = SAFE_JS.parent.parent / "templates"
    for name in ("results.html", "import.html", "chart.html", "notices.html"):
        text = re.sub(r"\{#.*?#\}", "", (templates / name).read_text(), flags=re.DOTALL)
        # What Jinja prints is never a tag or an attribute name.
        text = re.sub(r"\{\{.*?\}\}", "x", text, flags=re.DOTALL)
        text = re.sub(r"\{%.*?%\}", " ", text, flags=re.DOTALL)
        for tag, inside in re.findall(r"<([a-z][a-z0-9]*)([^>]*)>", text):
            assert tag in kept["TAGS"], name
            names = set(re.findall(r"([\w-]+)", re.sub(r'"[^"]*"', "", inside)))
            assert names <= kept["ATTRIBUTES"] | {"href", "style"}, name


def test_scripts_are_only_cached_under_their_version(siem: Siem) -> None:
    c = client(siem)
    assert c.get("/static/safe.js").headers["cache-control"] == "no-cache"
    assert "max-age" in c.get("/static/safe.js?v=1").headers["cache-control"]
