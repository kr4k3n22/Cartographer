# ruff: noqa: E501
"""Write a small synthetic capture for tests. Standard library only, so the fixture can be
regenerated anywhere: python3 make_pcap.py synthetic.pcap

Addresses are from the documentation ranges (RFC 5737); names use .example.test. The capture
holds a DNS lookup, an HTTP exchange, a TLS ClientHello with SNI, and a TCP connection attempt
that is refused, with known byte counts so tests can check what the parser reports.
"""

import struct
import sys

T0 = 1765540800  # 2025-12-12T12:00:00Z
CLIENT_MAC = bytes.fromhex("00005e005310")
SERVER_MAC = bytes.fromhex("00005e005320")
DNS_MAC = bytes.fromhex("00005e005353")
GW_MAC = bytes.fromhex("00005e005301")
CLIENT, SERVER, DNS = "192.0.2.10", "192.0.2.20", "192.0.2.53"
MACS = {CLIENT: CLIENT_MAC, SERVER: SERVER_MAC, DNS: DNS_MAC}


def ip4(a: str) -> bytes:
    return bytes(int(x) for x in a.split("."))


def csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0,
                      ip4(src), ip4(dst))  # fmt: skip
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return hdr + payload


def l4_csum(src: str, dst: str, proto: int, seg: bytes) -> int:
    pseudo = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, len(seg))
    return csum(pseudo + seg)


def tcp(
    src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, data: bytes = b""
) -> bytes:
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + data
    c = l4_csum(src, dst, 6, seg)
    return seg[:16] + struct.pack("!H", c) + seg[18:]


def udp(src: str, dst: str, sport: int, dport: int, data: bytes) -> bytes:
    seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    c = l4_csum(src, dst, 17, seg) or 0xFFFF
    return seg[:6] + struct.pack("!H", c) + seg[8:]


def frame(src: str, dst: str, proto: int, seg: bytes, ident: int) -> bytes:
    return (
        MACS.get(dst, GW_MAC)
        + MACS.get(src, GW_MAC)
        + b"\x08\x00"
        + ipv4(src, dst, proto, seg, ident)
    )


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04


def build() -> list[tuple[float, bytes]]:
    pkts: list[tuple[float, bytes]] = []
    t = float(T0)
    ident = [1]

    def add(dt: float, src: str, dst: str, proto: int, seg: bytes) -> None:
        nonlocal t
        t += dt
        ident[0] += 1
        pkts.append((t, frame(src, dst, proto, seg, ident[0])))

    # DNS: A query for files.example.test, answer 192.0.2.20
    q = (
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + dns_name("files.example.test")
        + struct.pack("!HH", 1, 1)
    )
    add(0.0, CLIENT, DNS, 17, udp(CLIENT, DNS, 53000, 53, q))
    ans = (struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + dns_name("files.example.test")
           + struct.pack("!HH", 1, 1) + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ip4(SERVER))  # fmt: skip
    add(0.01, DNS, CLIENT, 17, udp(DNS, CLIENT, 53, 53000, ans))

    # HTTP over TCP 80: handshake, request, response, close
    req = b"GET /reports/q4.pdf HTTP/1.1\r\nHost: files.example.test\r\nUser-Agent: fixture/1.0\r\n\r\n"
    body = b"%PDF-1.4 synthetic\n"
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\nServer: fixture-httpd\r\n\r\n" + body)  # fmt: skip
    c, s = 1000, 5000
    add(0.1, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 49152, 80, c, 0, SYN))
    add(0.001, SERVER, CLIENT, 6, tcp(SERVER, CLIENT, 80, 49152, s, c + 1, SYN | ACK))
    add(0.001, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 49152, 80, c + 1, s + 1, ACK))
    add(0.001, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 49152, 80, c + 1, s + 1, PSH | ACK, req))
    add(
        0.002,
        SERVER,
        CLIENT,
        6,
        tcp(SERVER, CLIENT, 80, 49152, s + 1, c + 1 + len(req), PSH | ACK, resp),
    )
    add(
        0.001,
        CLIENT,
        SERVER,
        6,
        tcp(CLIENT, SERVER, 49152, 80, c + 1 + len(req), s + 1 + len(resp), FIN | ACK),
    )
    add(
        0.001,
        SERVER,
        CLIENT,
        6,
        tcp(SERVER, CLIENT, 80, 49152, s + 1 + len(resp), c + 2 + len(req), FIN | ACK),
    )
    add(
        0.001,
        CLIENT,
        SERVER,
        6,
        tcp(CLIENT, SERVER, 49152, 80, c + 2 + len(req), s + 2 + len(resp), ACK),
    )

    # TLS ClientHello with SNI to 443, then the client resets
    sni = b"portal.example.test"
    ext_sni = struct.pack("!HHHBH", 0, len(sni) + 5, len(sni) + 3, 0, len(sni)) + sni
    ch_body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00"
               + struct.pack("!H", len(ext_sni)) + ext_sni)  # fmt: skip
    hs = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
    rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    c, s = 2000, 7000
    add(0.2, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 49153, 443, c, 0, SYN))
    add(0.001, SERVER, CLIENT, 6, tcp(SERVER, CLIENT, 443, 49153, s, c + 1, SYN | ACK))
    add(0.001, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 49153, 443, c + 1, s + 1, ACK))
    add(0.001, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 49153, 443, c + 1, s + 1, PSH | ACK, rec))
    add(
        0.001,
        CLIENT,
        SERVER,
        6,
        tcp(CLIENT, SERVER, 49153, 443, c + 1 + len(rec), s + 1, RST | ACK),
    )

    # Refused connection to SMB 445
    add(0.3, CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 49154, 445, 3000, 0, SYN))
    add(0.001, SERVER, CLIENT, 6, tcp(SERVER, CLIENT, 445, 49154, 0, 3001, RST | ACK))
    return pkts


def main(path: str) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in build():
            sec = int(ts)
            usec = round((ts - sec) * 1_000_000)
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)


if __name__ == "__main__":
    main(sys.argv[1])
