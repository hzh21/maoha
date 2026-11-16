#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_dns.py 自测：报文解析、A 应答、非目标域名、真实 UDP 往返"""

import socket
import struct
import sys
import threading
import time

sys.path.insert(0, ".")
from probe_dns import Probe, build_a_reply, parse_name  # noqa: E402


def make_query(name: str, qtype: int = 1, qid: bytes = b"\x12\x34") -> bytes:
    header = qid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    q += struct.pack(">HH", qtype, 1)
    return header + q


def ancount(pkt: bytes) -> int:
    return struct.unpack(">H", pkt[6:8])[0]


def last_ip(pkt: bytes) -> str:
    return socket.inet_ntoa(pkt[-4:])


def test_parse():
    q = make_query("zn1.maoha.com")
    name, off = parse_name(q, 12)
    assert name == "zn1.maoha.com", name
    assert off == len(q) - 4, (off, len(q))
    print("PASS 解析 question")


def test_hit():
    p = Probe("zn1.maoha.com", "100.64.0.1", "223.5.5.5", True, "192.168.2.50")
    q = make_query("zn1.maoha.com")
    r = p.handle(q, ("192.168.2.50", 5353))
    assert ancount(r) == 1, ancount(r)
    assert last_ip(r) == "100.64.0.1", last_ip(r)
    assert r[:2] == q[:2], "事务 ID 必须原样带回"
    assert p.hits == 1
    print("PASS 命中返回 A 记录")


def test_upper_case_and_dot():
    p = Probe("zn1.maoha.com", "100.64.0.1", "", False, "")
    r = p.handle(make_query("ZN1.MaoHa.COM"), ("10.0.0.5", 1))
    assert ancount(r) == 1
    assert p.hits == 1
    print("PASS 大小写不敏感")


def test_miss_no_forward():
    p = Probe("zn1.maoha.com", "100.64.0.1", "", False, "")
    r = p.handle(make_query("www.baidu.com"), ("10.0.0.5", 1))
    assert ancount(r) == 0
    assert p.hits == 0 and p.total == 1
    print("PASS 非目标域名不劫持")


def test_aaaa_empty():
    p = Probe("zn1.maoha.com", "100.64.0.1", "", False, "")
    r = p.handle(make_query("zn1.maoha.com", qtype=28), ("10.0.0.5", 1))
    assert ancount(r) == 0, "AAAA 应给空应答，不能回 IPv4"
    assert p.hits == 1
    print("PASS AAAA 空应答")


def test_socket_roundtrip():
    """真实 UDP 往返，模拟设备查询"""
    p = Probe("zn1.maoha.com", "192.0.2.77", "", False, "127.0.0.1")
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def serve():
        for _ in range(2):
            data, addr = srv.recvfrom(4096)
            srv.sendto(p.handle(data, addr), addr)

    threading.Thread(target=serve, daemon=True).start()

    cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli.settimeout(2)
    for name in ("zn1.maoha.com", "other.example.com"):
        cli.sendto(make_query(name), ("127.0.0.1", port))
        cli.recvfrom(4096)
    time.sleep(0.1)
    assert p.hits == 1 and p.total == 2, (p.hits, p.total)
    srv.close()
    print("PASS UDP 端到端")


if __name__ == "__main__":
    test_parse()
    test_hit()
    test_upper_case_and_dot()
    test_miss_no_forward()
    test_aaaa_empty()
    test_socket_roundtrip()
    print("\n全部通过")
