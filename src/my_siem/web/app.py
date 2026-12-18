"""The webpage's routes. It opens no file to write: an import is asked from the backend."""

import json
import mimetypes
import re
import secrets
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from jinja2 import DictLoader, Environment
from starlette.datastructures import QueryParams

from my_siem.alerts import ALERTS, SEVERITY_SCALE
from my_siem.clock import local
from my_siem.config import Config, Layout, from_json
from my_siem.flogs.files import MB
from my_siem.flogs.record import Record, at_of, dumps
from my_siem.flogs.rollup import Rollup
from my_siem.flogs.search import PAGE, Found, Searcher
from my_siem.flogs.window import Window
from my_siem.importer import ACTIVE, SOURCES, UNITS, ImportRefused, check_request
from my_siem.metrics import METRICS
from my_siem.state import State
from my_siem.version import VERSION
from my_siem.web.charts import Series, line_chart
from my_siem.web.filters import OVERVIEW, PERIODS, VIEWS, Filters, local_input
from my_siem.web.format import fmt_at, fmt_bytes, fmt_duration, fmt_number
from my_siem.web.rows import DURATION, active_columns, active_row, columns, row

HERE = Path(__file__).parent
REFRESH_SECONDS = 5
REFRESH_CHOICES = (1, 2, 5, 10, 15, 30, 60)
# The backend reports every 5 seconds; silent for longer, it is stopped or stuck.
STALE = 60.0
# The list of what is active is made again more often than this.
ACTIVE_STALE = 5.0
THEME_COOKIE = "my_siem_theme"
THEMES = ("dark", "light")
SOURCE_NAMES = {
    "auth_log": "auth.log",
    "access_log": "access.log",
    "audit_log": "audit.log",
    "kern_log": "kern.log",
    "packets": "Packet capture",
    "flogs": "Flog files",
}

# Log contents are attacker-controlled: autoescape everything, run no inline script.
HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def _assets() -> dict[str, tuple[bytes, str]]:
    """Read once, before root is given up: the installation may be out of reach after."""
    return {
        p.name: (p.read_bytes(), mimetypes.guess_type(p.name)[0] or "text/plain")
        for p in sorted((HERE / "static").iterdir())
        if p.is_file()
    }


def _templates(assets: dict[str, tuple[bytes, str]]) -> Environment:
    pages = {p.name: p.read_text("utf-8") for p in (HERE / "templates").glob("*.html")}
    # Not Flask, and autoescape is on.
    # nosemgrep: python.flask.security.xss.audit.direct-use-of-jinja2.direct-use-of-jinja2
    env = Environment(
        loader=DictLoader(pages), autoescape=True, trim_blocks=True, lstrip_blocks=True
    )
    digest = sha256(b"".join(data for data, _ in assets.values())).hexdigest()
    env.globals.update(
        version=VERSION,
        # Changes whenever a file does, so browsers drop their cached copy.
        asset_version=digest[:12],
        sections=[(OVERVIEW, "Overview"), *((m.id, m.title) for m in METRICS.values())],
        refresh_seconds=REFRESH_SECONDS,
        refresh_choices=REFRESH_CHOICES,
    )
    for name in pages:
        env.get_template(name)
    return env


type Responses = dict[int | str, dict[str, Any]]

NOT_FOUND: Responses = {404: {"description": "No such page or file"}}
IMPORT_REFUSED: Responses = {
    403: {"description": "Without the token of the page"},
    409: {"description": "Another import is running, or it was not estimated"},
    422: {"description": "A wrong source or period"},
    503: {"description": "The backend is not running"},
}


class _JsonFile[T]:
    """A file the backend rewrites, parsed again only when it changed."""

    def __init__(self, path: Path, parse: Callable[[Path], T], missing: T) -> None:
        self._path, self._parse, self._value = path, parse, missing
        self._lock = threading.Lock()
        self._version: tuple[int, int] | None = None

    def get(self) -> T:
        with self._lock:
            try:
                st = self._path.stat()
                if (st.st_ino, st.st_mtime_ns) != self._version:
                    self._value = self._parse(self._path)
                    self._version = (st.st_ino, st.st_mtime_ns)
            except (OSError, ValueError, KeyError):
                pass  # not written yet: keep what we have
            return self._value


@dataclass(frozen=True)
class ActiveList:
    """What is open or running, when the backend last looked (0: never)."""

    at: float = 0.0
    metrics: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def read(cls, path: Path) -> "ActiveList":
        return cls(path.stat().st_mtime, dict(json.loads(path.read_text("utf-8"))))


@dataclass
class FoundActive:
    rows: list[tuple[str, Record]]
    total: int
    at: float


@dataclass(frozen=True)
class Notice:
    text: str
    link: tuple[str, str] | None = None  # text, path


class Pages:
    def __init__(
        self,
        layout: Layout,
        clock: Callable[[], float] = time.time,
        ask: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._ask = ask
        # Only the pages hold it, so another site cannot ask for an import.
        self._token = secrets.token_urlsafe(16)
        self._import: _JsonFile[dict[str, Any]] = _JsonFile(
            layout.imports, lambda p: dict(json.loads(p.read_text("utf-8"))), {}
        )
        self.assets = _assets()
        self._env = _templates(self.assets)
        self._clock = clock
        self._searcher = Searcher(layout.flogs)
        self._status: _JsonFile[dict[str, Any]] = _JsonFile(
            layout.status, lambda p: dict(json.loads(p.read_text("utf-8"))), {}
        )
        self._counts: _JsonFile[dict[str, Rollup]] = _JsonFile(
            layout.state, lambda p: State.load(p).counts, State().counts
        )
        self._active = _JsonFile(layout.active, ActiveList.read, ActiveList())
        self._cpu = (time.monotonic(), time.process_time())
        self._cpu_percent = 0.0

    # --- what the backend says ------------------------------------------------

    def _alive(self, status: dict[str, Any]) -> bool:
        return self._clock() - status.get("at", 0.0) < STALE

    def _auditd(self) -> bool:
        return bool(self._status.get().get("auditd"))

    def _disabled(self, f: Filters) -> bool:
        # What runs right now is read from /proc, not from auditd.
        return f.section == "processes" and not f.active and not self._auditd()

    def _available(self) -> list[str]:
        return [m for m in METRICS if m != "processes" or self._auditd()]

    def _notices(self, section: str, view: str) -> list[Notice]:
        status = self._status.get()
        notices = []
        if not self._alive(status):
            notices.append(
                Notice("The siem's backend is not running: no new entry is recorded.")
            )
        elif status["activity"] != "running":
            notices.append(
                Notice(
                    f"The siem is {status['activity']}: recent entries may be missing."
                )
            )
        if view == "active":
            return notices + self._active_notices(section, status)
        if not self._auditd():
            text = {
                "processes": "auditd is not enabled on this machine: processes are not "
                "recorded, and this page is disabled until it runs.",
                "user": "auditd is not enabled on this machine: only commands run "
                "through sudo are listed.",
                OVERVIEW: "auditd is not enabled on this machine: processes are not "
                "included in the search.",
            }.get(section)
            if text:
                notices.append(Notice(text))
        if section in {"http", "https"} and status.get("access_log_scheme") is False:
            notices.append(
                Notice(
                    "The web server's log does not tell http from https: every request "
                    "is listed under HTTP until it uses the siem log format (see the "
                    "README)."
                )
            )
        if section == "https" and view == "alerts":
            notices.append(
                Notice(
                    "Alerts on https requests are raised with the http ones, and alerts "
                    "on TLS connections with the packets: ",
                    ("see both in the overview", "overview/alerts"),
                )
            )
        return notices

    def _active_notices(self, section: str, status: dict[str, Any]) -> list[Notice]:
        found, notices = self._active.get(), []
        if not found.at:
            notices.append(Notice("The siem's backend has not listed anything yet."))
        elif (age := self._clock() - found.at) > ACTIVE_STALE:
            notices.append(
                Notice(f"This list is {fmt_duration(age)} old: it may have changed.")
            )
        sections = [m for m in METRICS if section in (OVERVIEW, m)]
        for m in sections:
            listed = found.metrics.get(m, {"total": 0, "entries": []})
            if listed["total"] > len(listed["entries"]):
                notices.append(
                    Notice(
                        f"{METRICS[m].title}: only the newest "
                        f"{fmt_number(len(listed['entries']))} of "
                        f"{fmt_number(listed['total'])} are listed and searched."
                    )
                )
        if "packet" in sections:
            capture = status.get("sources", {}).get("packets", {}).get("status")
            if capture != "running":
                notices.append(
                    Notice("Packets are not captured: open connections are not listed.")
                )
        return notices

    # --- a section ------------------------------------------------------------

    def search(self, f: Filters) -> Found:
        if f.errors or self._disabled(f):
            return Found()
        return self._searcher.search(
            f.metrics(self._available()), f.query(), skip=(f.page - 1) * PAGE
        )

    def search_active(self, f: Filters) -> FoundActive:
        listed, query = self._active.get(), f.query() if not f.errors else None
        if query is None:
            return FoundActive([], 0, listed.at)
        found = []
        for m in f.metrics([m.id for m in METRICS.values() if m.has_active]):
            for r in listed.metrics.get(m, {}).get("entries", []):
                # The same match as in the flogs, whose lines are written this way.
                start = at_of(r)
                if query.since <= start < query.until and query.holds(
                    dumps(r).encode()
                ):
                    lasts = round(max(0.0, listed.at - start), 3)
                    attributes = {**r["attributes"], DURATION: lasts}
                    found.append((m, {**r, "attributes": attributes}))
        found.sort(key=lambda x: str(x[1]["timestamp"]), reverse=True)
        skip = (f.page - 1) * PAGE
        return FoundActive(found[skip : skip + PAGE], len(found), listed.at)

    def search_json(self, f: Filters) -> dict[str, Any]:
        """The same search as the page, as JSON."""
        if f.active:
            active = self.search_active(f)
            return {
                "entries": [{"metric": m, **r} for m, r in active.rows],
                "more": f.page * PAGE < active.total,
                "as_of": local(active.at).isoformat() if active.at else None,
            }
        found = self.search(f)
        return {
            "entries": [{"metric": m, **r} for m, r in found.rows],
            "more": found.more,
            "searched_back_to": found.reached and local(found.reached).isoformat(),
        }

    def _active_fragment(self, f: Filters, root: str) -> str:
        found = self.search_active(f)
        first = (f.page - 1) * PAGE + 1
        return self._env.get_template("results.html").render(
            f=f,
            root=root,
            view=f.view,
            notices=self._notices(f.section, f.view),
            columns=active_columns(f.section),
            rows=[active_row(f.section, m, r) for m, r in found.rows],
            first=first,
            last=first + len(found.rows) - 1,
            total=fmt_number(found.total),
            more=first + len(found.rows) <= found.total,
            updated=fmt_at(found.at) if found.at else "never",
            event_url=self._event_url,
            packets=f.section in (OVERVIEW, "packet"),
        )

    def _chart(self, f: Filters) -> dict[str, Any] | None:
        """Entries over time, from the counts: only exact when time alone is filtered."""
        window = f.window
        if window is None or f.narrowed or f.errors:
            return None
        counts = self._counts.get()
        tier = window.tier
        per_metric = [
            counts[m].buckets(tier, window.since(f.now), f.now)
            for m in f.metrics(self._available())
        ]
        names = {name for m in METRICS.values() for name in m.activities}
        wanted = {"alerts"} if f.alerts else names
        totals = [
            float(sum(n for b in same for k, n in b.counts.items() if k in wanted))
            for same in zip(*per_metric, strict=True)
        ]
        if not any(totals):
            return None
        fmt = {"minute": "%H:%M", "hour": "%H:00", "day": "%a %d %b"}[window.unit]
        labels = [local(b.start).strftime(fmt) for b in per_metric[0]]
        what = "Alerts" if f.alerts else "Entries"
        return line_chart(
            f"{what} per {window.unit}",
            f"{fmt_number(sum(totals))} in total. {f.describe()}, Paris time.",
            labels,
            [Series(what, "var(--series)", totals)],
            fmt_number,
        )

    def fragment(self, f: Filters, root: str) -> str:
        """The part of the page that is refreshed."""
        if f.active:
            return self._active_fragment(f, root)
        disabled = self._disabled(f)
        found = self.search(f)
        first = (f.page - 1) * PAGE + 1
        older = None
        if found.reached is not None:
            older = f.url(to=local_input(found.reached - 60), page="1")
        return self._env.get_template("results.html").render(
            f=f,
            root=root,
            view=f.view,
            notices=self._notices(f.section, f.view),
            disabled=disabled,
            chart=None if disabled else self._chart(f),
            columns=columns(f.section, f.alerts),
            rows=[row(f.section, f.alerts, m, r) for m, r in found.rows],
            first=first,
            last=first + len(found.rows) - 1,
            more=found.more,
            reached=found.reached and fmt_at(float(found.reached)),
            older=older,
            updated=fmt_at(f.now),
            event_url=self._event_url,
        )

    @staticmethod
    def _event_url(event: str) -> str:
        """The overview of one event, from its first entry on."""
        found = re.match(r"^(?:sshd-\d+-(\d+)|audit-(\d+)-\d+)$", event)
        at = float(found[1] or found[2]) if found else 0.0
        return Filters(
            OVERVIEW,
            "logs",
            {"event": event, "from": local_input(at), "page": "1"},
        ).url()

    def page(self, f: Filters, root: str, theme: str | None) -> str:
        titles = dict(self._env.globals["sections"])  # type: ignore[call-overload]
        metric = METRICS.get(f.section)
        kinds = [a for a in ALERTS.values() if metric is None or a.metric == metric.id]
        activities = [
            (f"{m.title}: {label}" if metric is None else label, name)
            for m in METRICS.values()
            if metric is None or m is metric
            for name, label in m.activities.items()
        ]
        config = self._config()
        return self._env.get_template("section.html").render(
            **self._layout(root, theme, f.section),
            title=f"{titles[f.section]}: {f.view}",
            f=f,
            view=f.view,
            views=[v for v in VIEWS if _has_view(f.section, v)],
            disabled=self._disabled(f),
            periods=[(k, label) for k, (label, _) in PERIODS.items()],
            metrics=[m for m in METRICS.values() if m.has_active or not f.active]
            if metric is None
            else None,
            has_user=metric is None or metric.has_user,
            has_ip=metric is None or metric.has_ip,
            activities=activities,
            kinds=kinds,
            details=[(a, a.how(config)) for a in kinds] if f.alerts else [],
            scale=SEVERITY_SCALE,
            results=self.fragment(f, root),
            live=f.page == 1 and not f.values["to"] and not self._disabled(f),
            fragment_url=f"{root}{f.section}/{f.view}/fragment?{f.url()}",
        )

    def _config(self) -> Config:
        """The backend's, as it runs: the file may have changed since."""
        try:
            return from_json(
                Config(), self._status.get().get("config", {}), lambda _: None
            )
        except ValueError:
            return Config()

    def _layout(self, root: str, theme: str | None, current: str) -> dict[str, Any]:
        """`root` leads from the page back to the app's root, so the links survive a
        proxy that mounts it under a prefix."""
        theme = theme if theme in THEMES else THEMES[0]
        return {"root": root, "theme": theme, "current": current}

    # --- imports --------------------------------------------------------------

    def import_job(self) -> str:
        job = self._import.get()
        reports = [
            {
                **r,
                "name": SOURCE_NAMES[r["source"]],
                "read": fmt_number(r["read"]),
                "new": fmt_number(r["new"]),
                "size": fmt_bytes(r["bytes"]),
            }
            for r in job.get("reports", [])
        ]
        return self._env.get_template("import.html").render(
            job=job,
            active=job.get("state") in ACTIVE,
            reports=reports,
            new=sum(r["new"] for r in job.get("reports", [])),
            span=f"{fmt_at(job['since'])} to {fmt_at(job['until'])}" if job else "",
            packed=fmt_bytes(job.get("packed", 0)),
        )

    def ask_import(self, data: dict[str, Any]) -> str:
        """The id of the job to wait for."""
        token = data.get("token")
        if not isinstance(token, str) or not secrets.compare_digest(
            token.encode(), self._token.encode()
        ):
            raise HTTPException(403, "The siem restarted: reload the page.")
        if self._ask is None or not self._alive(self._status.get()):
            raise HTTPException(503, "The siem's backend is not running.")
        job = self._import.get()
        if job.get("state") in ACTIVE:
            raise HTTPException(409, "Another one is running.")
        request: dict[str, Any] = {"id": secrets.token_hex(8)}
        if data.get("estimate") is not None:
            if job.get("state") != "estimated" or job["id"] != data["estimate"]:
                raise HTTPException(409, "Estimate it again first.")
            request |= {"action": "import", "estimate": job["id"]}
        else:
            try:
                request |= {"action": "estimate", **check_request(data)}
            except ImportRefused as e:
                raise HTTPException(422, str(e)) from e
        self._ask(request)
        return str(request["id"])

    # --- the siem's own status ------------------------------------------------

    def status(self, root: str, theme: str | None) -> str:
        status, now = self._status.get(), self._clock()
        wall, cpu = time.monotonic(), time.process_time()
        if wall - self._cpu[0] >= 1:
            self._cpu_percent = 100 * (cpu - self._cpu[1]) / (wall - self._cpu[0])
            self._cpu = (wall, cpu)
        sizes = status.get("flog_bytes", {})
        cap = self._config().flog_max_mb * MB
        alive = self._alive(status)
        started = status.get("started_at", now)
        return self._env.get_template("status.html").render(
            **self._layout(root, theme, "status"),
            title="Siem status",
            notices=self._notices("status", ""),
            updated=fmt_at(now),
            tiles=[
                (
                    "Backend CPU usage",
                    f"{status.get('cpu_percent', 0):.1f}%" if alive else "stopped",
                    "of one core, over the last seconds",
                ),
                (
                    "Frontend CPU usage",
                    f"{self._cpu_percent:.1f}%",
                    "of one core, since this page was last opened",
                ),
                (
                    "Running time",
                    fmt_duration(now - started) if alive else "stopped",
                    f"since {fmt_at(started)}" if alive else "",
                ),
                ("Flogs size", fmt_bytes(sum(sizes.values())), "all sections"),
            ],
            sizes=[
                (
                    m.title,
                    fmt_bytes(sizes.get(m.id, 0)),
                    f"{100 * sizes.get(m.id, 0) / cap:.1f}%",
                )
                for m in METRICS.values()
            ],
            cap=fmt_bytes(cap),
            can_import=self._ask is not None,
            token=self._token,
            importable=[
                (name, SOURCE_NAMES[name], status.get("sources", {}).get(name, {}))
                for name in SOURCES
            ],
            units=[(u, Window(u, 1).max) for u in UNITS],
            import_job=self.import_job(),
            sources=[
                (SOURCE_NAMES.get(name, name), s["status"], s["detail"])
                for name, s in status.get("sources", {}).items()
            ],
        )


def _has_view(section: str, view: str) -> bool:
    if section != OVERVIEW and section not in METRICS:
        return False
    if view == "active":
        return section == OVERVIEW or METRICS[section].has_active
    return view in VIEWS


def _import_query(q: QueryParams) -> dict[str, Any]:
    """The query string as the JSON body it stands for."""
    count = q.get("count", "")
    return {
        **q,
        "sources": q.getlist("sources"),
        "count": int(count) if count.isdecimal() and len(count) < 5 else None,
    }


def create_app(
    layout: Layout,
    allowed_hosts: Sequence[str],
    clock: Callable[[], float] = time.time,
    ask: Callable[[dict[str, Any]], None] | None = None,
) -> FastAPI:
    """`ask` sends a request to the backend; without it, nothing can be imported."""
    pages = Pages(layout, clock, ask)
    # No docs page: it loads its scripts from another site.
    app = FastAPI(title="my_siem", docs_url=None, redoc_url=None, openapi_url=None)
    # Against DNS rebinding: a page whose name resolves to this host would otherwise
    # be same-origin with it and could read the logs.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))

    # Added last so it runs first.
    @app.middleware("http")
    async def read_only(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        importing = request.method == "POST" and request.url.path == "/import"
        if request.method not in {"GET", "HEAD"} and not importing:
            headers = {"Allow": "GET, HEAD"}
            return JSONResponse({"detail": "read-only"}, 405, headers)
        return await call_next(request)

    def filters(request: Request, section: str, view: str) -> Filters:
        if not _has_view(section, view):
            raise HTTPException(404, "no such page")
        return Filters.read(section, view, request.query_params, clock())

    def html(text: str) -> HTMLResponse:
        return HTMLResponse(text, headers=HEADERS)

    @app.get("/")
    def index(request: Request) -> HTMLResponse:
        # Served in place: a redirect behind a proxy can lose the port.
        theme = request.cookies.get(THEME_COOKIE)
        f = Filters.read(OVERVIEW, "logs", request.query_params, clock())
        return html(pages.page(f, "./", theme))

    @app.get("/status")
    def status(request: Request) -> HTMLResponse:
        return html(pages.status("./", request.cookies.get(THEME_COOKIE)))

    @app.get("/import/job")
    def import_job() -> HTMLResponse:
        return html(pages.import_job())

    @app.post("/import", responses=IMPORT_REFUSED)
    def ask_import(data: dict[str, Any]) -> dict[str, str]:
        return {"id": pages.ask_import(data)}

    # HACK(web): a GET that starts an import, for a proxy that forwards GET only.
    # Ends when the proxy forwards POST; then drop this route and its use in import.js.
    @app.get("/import/ask", responses=IMPORT_REFUSED)
    def ask_import_by_get(request: Request) -> JSONResponse:
        job = pages.ask_import(_import_query(request.query_params))
        return JSONResponse({"id": job}, headers={"Cache-Control": "no-store"})

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/static/{name}", responses=NOT_FOUND)
    def static(name: str, v: str = "") -> Response:
        if name not in pages.assets:
            raise HTTPException(404, "no such file")
        data, kind = pages.assets[name]
        headers = {
            # A script imported by another has no version: it must never be a stale one.
            "Cache-Control": "max-age=86400" if v else "no-cache",
            "X-Content-Type-Options": "nosniff",
        }
        return Response(data, media_type=kind, headers=headers)

    @app.get("/api/{section}/{view}", responses=NOT_FOUND)
    def api(request: Request, section: str, view: str) -> JSONResponse:
        f = filters(request, section, view)
        if f.errors:
            return JSONResponse({"errors": f.errors}, 422)
        headers = {"Cache-Control": "no-store"}
        return JSONResponse(pages.search_json(f), headers=headers)

    @app.get("/{section}/{view}", responses=NOT_FOUND)
    def section(request: Request, section: str, view: str) -> HTMLResponse:
        theme = request.cookies.get(THEME_COOKIE)
        return html(pages.page(filters(request, section, view), "../", theme))

    @app.get("/{section}/{view}/fragment", responses=NOT_FOUND)
    def fragment(request: Request, section: str, view: str) -> HTMLResponse:
        # Its links are relative to the page that shows it, not to this URL.
        root = "./" if request.query_params.get("at") == "index" else "../"
        return html(pages.fragment(filters(request, section, view), root))

    return app
