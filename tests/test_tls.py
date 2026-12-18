import ssl

import pytest

from my_siem.wire.tls import ClientHello, HelloAssembler, Opening, parse_client_hello

KEY = ("203.0.113.9", 50122, "10.0.0.1", 443)


def real_client_hello(server_name: str | None, alpn: list[str]) -> bytes:
    """A ClientHello as Python's own TLS stack sends it."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.set_alpn_protocols(alpn)
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=server_name)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def legacy_client_hello() -> bytes:
    """A minimal TLS 1.0 ClientHello with no extension at all."""
    body = b"\x03\x01" + bytes(32) + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    handshake = b"\x01" + len(body).to_bytes(3) + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2) + handshake


def test_reads_server_name_version_and_alpn_from_a_real_hello() -> None:
    hello = parse_client_hello(real_client_hello("example.org", ["h2", "http/1.1"]))

    assert hello == ClientHello(0x0304, "example.org", ("h2", "http/1.1"))
    assert hello.version_name == "TLS 1.3"
    assert not hello.legacy


def test_a_hello_without_extensions_is_legacy() -> None:
    hello = parse_client_hello(legacy_client_hello())

    assert hello == ClientHello(0x0301)
    assert hello.legacy


@pytest.mark.parametrize(
    "record", [b"", b"\x16\x03\x01\x00\x05hello", b"\x17\x03\x03\x00\x01x"]
)
def test_other_records_are_no_hello(record: bytes) -> None:
    assert parse_client_hello(record) is None


def test_a_hello_split_across_segments_is_reassembled() -> None:
    record = real_client_hello("example.org", [])
    assembler = HelloAssembler()

    assert assembler.feed(KEY, record[:3]) is None
    assert assembler.feed(KEY, record[3:100]) is None
    seen = assembler.feed(KEY, record[100:])

    assert seen is not None
    assert seen.kind is Opening.HELLO
    assert seen.hello is not None
    assert seen.hello.server_name == "example.org"
    assert assembler.pending == {}
    # Later bytes of the same connection are application data, not a new hello.
    assert assembler.feed(KEY, record) is None


@pytest.mark.parametrize(
    ("payload", "kind"),
    [
        (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", Opening.PLAINTEXT_HTTP),
        (b"SSH-2.0-OpenSSH_9.6\r\n", Opening.NOT_TLS),
    ],
)
def test_non_tls_openings_are_told_apart(payload: bytes, kind: Opening) -> None:
    seen = HelloAssembler().feed(KEY, payload)
    assert seen is not None
    assert seen.kind is kind
