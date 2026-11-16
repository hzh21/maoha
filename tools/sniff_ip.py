#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
被动嗅探某个内网 IP 的全部 IP 流量（混杂模式，不发包、不干扰网络）。
用于判断猫哈插座是否主动外连 10003 / 查询 zn1.maoha.com。

用法： sudo python3 sniff_ip.py <网卡> <秒数> <IP>
输出： 每包一行，最后给出去向统计。
"""
import socket
import struct
import sys
import time
from collections import Counter

iface = sys.argv[1] if len(sys.argv) > 1 else "eth0"
secs = float(sys.argv[2]) if len(sys.argv) > 2 else 60.0
ip = sys.argv[3] if len(sys.argv) > 3 else "192.168.3.50"

target = socket.inet_aton(ip)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
# bind 的第二个参数传 0（实测 htons(ETH_P_ALL) 反而收不到任何包）
s.bind((iface, 0))
s.settimeout(1.0)

TCP_FLAGS = {0x01: "FIN", 0x02: "SYN", 0x04: "RST", 0x08: "PSH", 0x10: "ACK"}


def flags(b):
    return ",".join(v for k, v in TCP_FLAGS.items() if b & k) or "-"


def dns_qname(payload):
    """从 DNS 报文里取第一个查询名，失败返回 '?'"""
    try:
        if len(payload) < 13:
            return "?"
        i = 12
        parts = []
        while i < len(payload) and payload[i]:
            ln = payload[i]
            parts.append(payload[i + 1:i + 1 + ln].decode("ascii", "replace"))
            i += 1 + ln
        return ".".join(parts) if parts else "?"
    except Exception:
        return "?"


def main():
    print("监听 %s %ss，过滤 %s" % (iface, secs, ip), flush=True)
    end = time.time() + secs
    n = 0
    tally = Counter()
    while time.time() < end:
        try:
            pkt, _ = s.recvfrom(65535)
        except socket.timeout:
            continue
        if len(pkt) < 14:
            continue
        off = 12
        et = struct.unpack("!H", pkt[off:off + 2])[0]
        if et == 0x8100:                       # VLAN
            off += 4
            et = struct.unpack("!H", pkt[off:off + 2])[0]
        if et != 0x0800:
            continue
        ihl = (pkt[off + 2] & 0x0F) * 4
        l4 = off + ihl
        proto = pkt[off + 9]
        src = pkt[off + 12:off + 16]
        dst = pkt[off + 16:off + 20]
        if src != target and dst != target:
            continue
        n += 1
        sport = dport = 0
        extra = ""
        if proto == 6:
            sport, dport = struct.unpack("!HH", pkt[l4:l4 + 4])
            extra = flags(pkt[l4 + 13]) + " len=%d" % (
                struct.unpack("!H", pkt[off + 2:off + 4])[0] - ihl - 20)
        elif proto == 17:
            sport, dport = struct.unpack("!HH", pkt[l4:l4 + 4])
            extra = "len=%d" % (struct.unpack("!H", pkt[off + 2:off + 4])[0] - ihl - 8)
            if dport == 53:
                extra += "  " + dns_qname(pkt[l4 + 8:])
        dirn = "->" if src == target else "<-"
        print("%7.3f %s %s:%d %s %s:%d  %s" % (
            time.time() % 10000,
            "OUT" if src == target else "IN ",
            socket.inet_ntoa(src), sport, dirn,
            socket.inet_ntoa(dst), dport, extra), flush=True)
        if src == target:
            tally["%s:%d %s %s:%d" % (socket.inet_ntoa(src), sport,
                                      "TCP" if proto == 6 else "UDP", "",
                                      dport)] += 1
    print("\n合计 %d 包" % n, flush=True)
    for k, v in tally.most_common(20):
        print("  %-40s %d" % (k, v), flush=True)


main()
