"""Packet capture: connections, plaintext HTTP and TLS handshakes on the watched ports."""

import queue
import threading
from collections import deque
from pathlib import Path
from typing import Any

from scapy.interfaces import get_working_ifaces
from scapy.layers.inet import TCP
from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer

from my_siem.config import PacketConfig
from my_siem.flogs.record import (
    INFO,
    URL_PATH,
    WARN,
    Record,
    make,
    timestamp,
)
from my_siem.wire.http import parse_request, parse_response
from my_siem.wire.net import (
    Connection,
    ConnKind,
    ConnTracker,
    bpf_filter,
    conn_attributes,
    ip_of,
)
from my_siem.wire.tls import Handshake, HelloAssembler, Opening

# Records waiting for the backend's main loop; past this they are dropped, and counted.
MAX_WAITING = 200_000


class PacketReader:
    """Turns packets into records."""

    def __init__(self, cfg: PacketConfig) -> None:
        self._apps = {
            **dict.fromkeys(cfg.https_ports, "https"),
            **dict.fromkeys(cfg.http_ports, "http"),
            **dict.fromkeys(cfg.ssh_ports, "ssh"),
        }
        self.ports = frozenset(self._apps)
        self._tracker = ConnTracker(self.ports)
        self._hellos = HelloAssembler()

    def read(self, pkt: Packet, now: float) -> list[Record]:
        if TCP not in pkt:
            return []
        records = []
        payload = bytes(pkt[TCP].payload)
        # Before the tracker, which forgets the flow on a FIN that carries data.
        if payload:
            if "http" in (
                self._apps.get(pkt[TCP].dport),
                self._apps.get(pkt[TCP].sport),
            ):
                records += self._http(pkt, payload, now)
            records += self._tls(pkt, payload, now)
        event = self._tracker.handle(pkt, now)
        if event is None:
            return records
        c = event.conn
        attributes = self._attributes(c)
        app = attributes["network.protocol.name"]
        if event.kind is ConnKind.OPENED:
            body = f"{app} connection {_flow(c)}"
            return [*records, make("siem.packet.opened", now, body, attributes)]
        self._hellos.forget(c.key)
        attributes |= {
            "siem.packet.duration": round(event.duration, 3),
            "siem.packet.packets": c.packets,
            "siem.packet.bytes": c.bytes,
            "siem.packet.reset": event.reset,
        }
        body = f"{app} connection {_flow(c)} closed after {event.duration:.1f}s"
        return [*records, make("siem.packet.closed", now, body, attributes)]

    def active(self) -> list[Record]:
        """The open connections. Called from another thread than `read`, hence the copy."""
        records = []
        for c in self._tracker.flows.copy().values():
            if not c.answered:
                continue
            attributes = self._attributes(c) | {
                "siem.packet.last": timestamp(c.last),
                "siem.packet.packets": c.packets,
                "siem.packet.bytes": c.bytes,
            }
            body = f"{attributes['network.protocol.name']} connection {_flow(c)}"
            records.append(make("siem.packet.open", c.started, body, attributes))
        return records

    def _attributes(self, c: Connection) -> dict[str, Any]:
        app = self._apps.get(c.server_port)
        return conn_attributes(c) | {"network.protocol.name": app}

    def _http(self, pkt: Packet, payload: bytes, now: float) -> list[Record]:
        ip, tcp = ip_of(pkt), pkt[TCP]
        if ip is None:
            return []
        if self._apps.get(tcp.dport) == "http":
            req = parse_request(payload)
            if req is None:
                return []
            c = Connection(ip.src, tcp.sport, ip.dst, tcp.dport, now)
            attributes = self._attributes(c) | {
                "http.request.method": req.method,
                URL_PATH: req.path,
                "url.query": req.target.partition("?")[2] or None,
                "http.request.header.host": req.host,
                "user_agent.original": req.user_agent,
                "network.protocol.version": req.version,
            }
            body = f"{req.method} {req.target} from {c.client_ip}:{c.client_port}"
            return [make("siem.packet.http_request", now, body, attributes)]
        status = parse_response(payload)
        if status is None:
            return []
        c = Connection(ip.dst, tcp.dport, ip.src, tcp.sport, now)
        attributes = self._attributes(c) | {"http.response.status_code": status}
        body = f"{status} to {c.client_ip}:{c.client_port}"
        severity = WARN if status >= 400 else INFO
        return [make("siem.packet.http_reply", now, body, attributes, severity)]

    def _tls(self, pkt: Packet, payload: bytes, now: float) -> list[Record]:
        key = self._tracker.client_flow(pkt)
        if key is None or self._apps.get(key[3]) != "https":
            return []
        seen = self._hellos.feed(key, payload)
        if seen is None:
            return []
        return [self._opening(seen, self._tracker.flows[key], now)]

    def _opening(self, seen: Handshake, c: Connection, now: float) -> Record:
        attributes = self._attributes(c)
        hello = seen.hello
        if hello is None:
            plaintext = seen.kind is Opening.PLAINTEXT_HTTP
            what = "plaintext http" if plaintext else "non-tls traffic"
            attributes["siem.packet.plaintext_http"] = plaintext
            body = f"{what} on {_flow(c)}"
            return make("siem.packet.not_tls", now, body, attributes, WARN)
        attributes |= {
            "tls.server_name": hello.server_name,
            "tls.protocol.name": "ssl" if hello.version < 0x0301 else "tls",
            "tls.protocol.version": hello.version_name.split()[-1],
            "tls.client.supported_alpn": list(hello.alpn) or None,
            "siem.packet.legacy_tls": hello.legacy or None,
        }
        body = (
            f"tls handshake for {hello.server_name or '(no server name)'} "
            f"offering {hello.version_name} on {_flow(c)}"
        )
        severity = WARN if hello.legacy else INFO
        return make("siem.packet.tls_hello", now, body, attributes, severity)


def _flow(c: Connection) -> str:
    return f"{c.client_ip}:{c.client_port} -> {c.server_ip}:{c.server_port}"


def interfaces(sys_net: Path = Path("/sys/class/net")) -> list[str]:
    """Every interface that is up: left to itself, Scapy only takes the default route's.

    Not the ports of a bridge, whose packets are seen on the bridge too.
    """
    names = [str(i.name) for i in get_working_ifaces()]
    return [n for n in names if not (sys_net / n / "master").exists()]


class Loopback:
    """Skips the second copy of loopback packets, captured when sent and when received."""

    def __init__(self) -> None:
        self._recent: deque[bytes] = deque(maxlen=256)

    def repeats(self, pkt: Packet) -> bool:
        if pkt.sniffed_on != "lo":
            return False
        raw = pkt.original
        if raw in self._recent:
            self._recent.remove(raw)
            return True
        self._recent.append(raw)
        return False


class Capture:
    """Sniffs in a thread; the backend's main loop takes the records with `drain`."""

    def __init__(self, cfg: PacketConfig) -> None:
        self._cfg = cfg
        self._reader = PacketReader(cfg)
        self._loopback = Loopback()
        self._waiting: queue.Queue[Record] = queue.Queue(MAX_WAITING)
        self._started = threading.Event()
        self._sniffer: AsyncSniffer | None = None
        self._interfaces = [cfg.interface] if cfg.interface else []
        self.dropped = 0

    def start(self) -> None:
        if not self._cfg.enabled:
            return
        self._interfaces = self._interfaces or interfaces()
        self._sniffer = AsyncSniffer(
            # An empty list would listen to nothing, without an error.
            iface=self._interfaces or None,
            filter=bpf_filter(self._reader.ports),
            prn=self._take,
            store=False,
            started_callback=self._started.set,
        )
        self._sniffer.start()

    def _take(self, pkt: Packet) -> None:
        if self._loopback.repeats(pkt):
            return
        for record in self._reader.read(pkt, float(pkt.time)):
            try:
                self._waiting.put_nowait(record)
            except queue.Full:
                self.dropped += 1

    def drain(self, limit: int) -> list[Record]:
        records: list[Record] = []
        while len(records) < limit:
            try:
                records.append(self._waiting.get_nowait())
            except queue.Empty:
                break
        return records

    def active(self) -> list[Record]:
        return self._reader.active()

    def status(self) -> tuple[str, str]:
        if self._sniffer is None:
            return "off", "disabled in the config"
        error = getattr(self._sniffer, "exception", None)
        if error is not None:
            return "failed", f"needs root or CAP_NET_RAW: {error}"
        if not self._started.is_set():
            return "starting", ""
        ports = ",".join(map(str, sorted(self._reader.ports)))
        lost = f", {self.dropped} entries dropped" if self.dropped else ""
        return "running", f"ports {ports} on {', '.join(self._interfaces)}{lost}"
