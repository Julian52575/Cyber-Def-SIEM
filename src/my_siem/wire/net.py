"""TCP connections seen on the wire, tracked from packets with Scapy.

Sees every server reachable through the interface, including ones whose logs
are not on this host (containers, other machines on a mirrored port).
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from my_siem.flogs.record import CLIENT_IP, CLIENT_PORT

_SYN = 0x02
_ACK = 0x10
_FIN = 0x01
_RST = 0x04

# Connections followed at once; past this the oldest is forgotten (a SYN flood never closes any).
MAX_FLOWS = 65536

type FlowKey = tuple[str, int, str, int]


class ConnKind(StrEnum):
    OPENED = "conn_opened"
    CLOSED = "conn_closed"


@dataclass
class Connection:
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    started: float
    packets: int = 0
    bytes: int = 0
    last: float = 0.0
    # Whether the server sent anything: a scan or a flood may never get an answer.
    answered: bool = False

    @property
    def key(self) -> FlowKey:
        return (self.client_ip, self.client_port, self.server_ip, self.server_port)


@dataclass(frozen=True)
class ConnEvent:
    kind: ConnKind
    conn: Connection
    at: float
    reset: bool = False

    @property
    def duration(self) -> float:
        return self.at - self.conn.started


class ConnTracker:
    def __init__(self, ports: frozenset[int]) -> None:
        self.ports = ports
        self.flows: dict[FlowKey, Connection] = {}

    def handle(self, pkt: Packet, now: float) -> ConnEvent | None:
        if TCP not in pkt:
            return None
        ip = ip_of(pkt)
        if ip is None:
            return None
        tcp = pkt[TCP]
        flags = int(tcp.flags)
        src: tuple[str, int] = (ip.src, tcp.sport)
        dst: tuple[str, int] = (ip.dst, tcp.dport)

        # Flows are keyed client-first, so look up both directions.
        key: FlowKey = (*src, *dst)
        conn = self.flows.get(key)
        if conn is None:
            key = (*dst, *src)
            conn = self.flows.get(key)

        if conn is None:
            if flags & (_SYN | _ACK) == _SYN and tcp.dport in self.ports:
                conn = Connection(*src, *dst, started=now)
                if len(self.flows) >= MAX_FLOWS:
                    del self.flows[next(iter(self.flows))]
                self.flows[(*src, *dst)] = conn
                self._count(conn, pkt, now)
                return ConnEvent(ConnKind.OPENED, conn, now)
            return None

        self._count(conn, pkt, now)
        conn.answered |= key[:2] != src
        if flags & (_FIN | _RST):
            del self.flows[key]
            return ConnEvent(ConnKind.CLOSED, conn, now, reset=bool(flags & _RST))
        return None

    def client_flow(self, pkt: Packet) -> FlowKey | None:
        """The key of the tracked connection `pkt` goes from client to server on."""
        ip = ip_of(pkt)
        if TCP not in pkt or ip is None:
            return None
        key: FlowKey = (ip.src, pkt[TCP].sport, ip.dst, pkt[TCP].dport)
        return key if key in self.flows else None

    @staticmethod
    def _count(conn: Connection, pkt: Packet, now: float) -> None:
        conn.packets += 1
        conn.bytes += len(pkt)
        conn.last = now


def bpf_filter(ports: frozenset[int]) -> str:
    return " or ".join(f"tcp port {p}" for p in sorted(ports))


def ip_of(pkt: Packet) -> Any:
    return pkt[IP] if IP in pkt else pkt.getlayer(IPv6)


def conn_attributes(c: Connection) -> dict[str, Any]:
    return {
        CLIENT_IP: c.client_ip,
        CLIENT_PORT: c.client_port,
        "server.address": c.server_ip,
        "server.port": c.server_port,
        "network.transport": "tcp",
        "network.type": "ipv6" if ":" in c.client_ip else "ipv4",
    }
