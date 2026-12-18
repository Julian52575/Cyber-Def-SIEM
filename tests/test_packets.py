from pathlib import Path
from types import SimpleNamespace

import pytest
from scapy.layers.inet import IP, TCP
from scapy.packet import Packet, Raw
from test_tls import legacy_client_hello, real_client_hello

from my_siem.config import PacketConfig
from my_siem.sources import packets
from my_siem.sources.packets import PacketReader


def packet(dport: int, flags: str, payload: bytes = b"", back: bool = False) -> Packet:
    ends = [("203.0.113.9", 50000), ("10.0.0.1", dport)]
    (src, sport), (dst, dport) = reversed(ends) if back else ends
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    return pkt / Raw(payload) if payload else pkt


def names(reader: PacketReader, *packets: Packet) -> list[str]:
    return [
        r["event_name"].removeprefix("siem.packet.")
        for i, p in enumerate(packets)
        for r in reader.read(p, 100.0 + i)
    ]


@pytest.mark.parametrize("port", [22, 80, 443])
def test_connections_open_and_close_on_every_watched_port(port: int) -> None:
    reader = PacketReader(PacketConfig())
    assert names(reader, packet(port, "S"), packet(port, "F")) == ["opened", "closed"]


def test_other_ports_are_not_captured() -> None:
    assert names(PacketReader(PacketConfig()), packet(8443, "S")) == []


def test_plaintext_http() -> None:
    request = packet(80, "PA", b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n")
    reply = packet(80, "PA", b"HTTP/1.1 404 Not Found\r\n\r\n", back=True)
    reader = PacketReader(PacketConfig())
    assert names(reader, request, reply) == ["http_request", "http_reply"]


@pytest.mark.parametrize(
    ("payload", "name"),
    [
        (real_client_hello("example.org", ["h2"]), "tls_hello"),
        (legacy_client_hello(), "tls_hello"),
        (b"GET / HTTP/1.1\r\n\r\n", "not_tls"),
        (b"SSH-2.0-x\r\n", "not_tls"),
    ],
)
def test_tls_openings(payload: bytes, name: str) -> None:
    reader = PacketReader(PacketConfig())
    assert names(reader, packet(443, "S"), packet(443, "PA", payload)) == [
        "opened",
        name,
    ]


def test_every_interface_is_captured_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "veth0" / "master").mkdir(parents=True)
    up = [SimpleNamespace(name=n) for n in ("lo", "eth0", "br0", "veth0")]
    monkeypatch.setattr(packets, "get_working_ifaces", lambda: up)
    assert packets.interfaces(tmp_path) == ["lo", "eth0", "br0"]


def test_loopback_packets_are_read_once() -> None:
    def captured(interface: str, seq: int = 1) -> Packet:
        pkt = IP(bytes(IP() / TCP(dport=80, seq=seq)))
        pkt.sniffed_on = interface
        return pkt

    copies = [captured("lo"), captured("lo", 2), captured("lo"), captured("lo", 2)]
    loopback = packets.Loopback()
    assert [loopback.repeats(p) for p in copies] == [False, False, True, True]
    assert [loopback.repeats(captured("eth0")) for _ in range(2)] == [False, False]
