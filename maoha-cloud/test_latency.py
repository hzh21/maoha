#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
测量猫哈主机的指令往返延迟，对比「独占」与「有其他连接挂着」两种情况。

这决定了服务器脚本能否长期占着连接、同时手机上还能用 App。

用法：python3 test_latency.py [--rounds 5]
"""

import argparse
import socket
import statistics
import struct
import threading
import time

DEFAULT_HOST = "192.168.2.50"
PORT = 20140
PASSWORD = "12345678"


def pkt(cmd, data=b""):
    return struct.pack("<II", cmd, len(data)) + data


def fixed(s, n):
    return s.encode()[:n].ljust(n, b"\x00")


def open_session(host, cid):
    s = socket.create_connection((host, PORT), timeout=15)
    s.settimeout(20)
    s.sendall(pkt(0x1D, fixed(cid, 40) + fixed(PASSWORD, 16)))
    resp = b""
    while len(resp) < 9:
        chunk = s.recv(64)
        if not chunk:
            raise RuntimeError("握手期间连接被关闭")
        resp += chunk
    if resp[0] != 0x1E or resp[8] != 0:
        raise RuntimeError("认证失败: %s" % resp.hex())
    return s


def rtt(s, rounds):
    out = []
    for _ in range(rounds):
        t0 = time.time()
        s.sendall(pkt(0x09))                    # 读开关
        while True:
            hdr = b""
            while len(hdr) < 8:
                chunk = s.recv(8 - len(hdr))
                if not chunk:
                    raise RuntimeError("连接被关闭")
                hdr += chunk
            cmd, n = struct.unpack("<II", hdr)
            body = b""
            while len(body) < n:
                body += s.recv(n - len(body))
            if cmd == 0x0A:
                break
        out.append(time.time() - t0)
        time.sleep(0.3)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--rounds", type=int, default=5)
    args = ap.parse_args()

    print("=== 场景 A：独占连接 ===")
    s = open_session(args.host, "02:00:00:00:00:A1")
    a = rtt(s, args.rounds)
    print("  样本 %s 秒" % ["%.2f" % x for x in a])
    print("  中位 %.2fs  最大 %.2fs" % (statistics.median(a), max(a)))
    s.close()

    print("\n=== 场景 B：另有一个连接挂着（不同 clientId）===")
    idle = open_session(args.host, "02:00:00:00:00:B1")
    keep = threading.Event()

    def pumper():
        # 模拟另一个客户端周期性读写，占住会话
        while not keep.is_set():
            try:
                idle.sendall(pkt(0x09))
                idle.settimeout(2)
                idle.recv(64)
            except OSError:
                return
            keep.wait(1.0)

    t = threading.Thread(target=pumper, daemon=True)
    t.start()
    time.sleep(1.0)

    s2 = open_session(args.host, "02:00:00:00:00:A2")
    b = rtt(s2, args.rounds)
    keep.set()
    print("  样本 %s 秒" % ["%.2f" % x for x in b])
    print("  中位 %.2fs  最大 %.2fs" % (statistics.median(b), max(b)))
    for x in (s2, idle):
        try:
            x.close()
        except OSError:
            pass

    ratio = statistics.median(b) / max(statistics.median(a), 0.001)
    print("\n中位延迟：独占 %.2fs -> 有并发 %.2fs（%.1f 倍）" % (statistics.median(a), statistics.median(b), ratio))
    print("=> %s" % ("设备基本串行处理，多客户端会互相拖慢" if ratio > 1.5 else "并发影响不大"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
