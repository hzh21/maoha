#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
验证猫哈主机的「单客户端」行为。

实验：
  1. 连接 A 握手成功
  2. 连接 B 握手成功
  3. 观察 A 是否被设备主动断开（预期：是）

用法：python3 test_single_client.py [--host 192.168.2.50]
"""

import argparse
import socket
import struct
import time

DEFAULT_HOST = "192.168.2.50"
PORT = 20140
PASSWORD = "12345678"


def pkt(cmd, data=b""):
    return struct.pack("<II", cmd, len(data)) + data


def fixed(s, n):
    return s.encode()[:n].ljust(n, b"\x00")


def handshake(cid):
    return pkt(0x1D, fixed(cid, 40) + fixed(PASSWORD, 16))


def connect(host, cid):
    s = socket.create_connection((host, PORT), timeout=10)
    s.settimeout(5)
    s.sendall(handshake(cid))
    data = s.recv(64)
    ok = len(data) >= 9 and data[0] == 0x1E and data[8] == 0
    return s, ok, data


def alive(s, wait=3.0):
    """往连接塞一个心跳，能拿到 58 就算活着；对端关闭则False"""
    try:
        s.sendall(pkt(0x57))
    except OSError:
        return False
    end = time.time() + wait
    buf = b""
    while time.time() < end:
        try:
            s.settimeout(max(0.1, end - time.time()))
            chunk = s.recv(64)
        except socket.timeout:
            break
        except OSError:
            return False
        if not chunk:
            return False
        buf += chunk
        if b"\x58\x00\x00\x00\x00\x00\x00\x00" in buf:
            return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    args = ap.parse_args()

    print("连接 A ...")
    a, aok, adata = connect(args.host, "02:00:00:00:00:0A")
    print("  A 认证 %s  应答=%s" % ("成功" if aok else "失败", adata.hex()))
    if not aok:
        return 1
    print("  A 是否存活：%s" % ("是" if alive(a) else "否"))

    print("连接 B ...")
    b, bok, bdata = connect(args.host, "02:00:00:00:00:0B")
    print("  B 认证 %s  应答=%s" % ("成功" if bok else "失败", bdata.hex()))

    time.sleep(1.0)
    print("B 建立后，检查 A 是否还活着 ...")
    a_alive = alive(a)
    print("  A 存活：%s" % ("是（可并发）" if a_alive else "否（被踢下线，单客户端）"))
    print("  B 存活：%s" % ("是" if alive(b) else "否"))

    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass

    print()
    if not a_alive and bok:
        print("结论：设备同一时刻只服务一个控制连接，新连接登录会顶掉旧连接。")
        return 0
    print("结论：未观察到顶号行为。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
