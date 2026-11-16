#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
验证猫哈主机的连接生命周期行为（三个实验）。

  实验 1  不同 clientId 并发        -> 预期两者都存活
  实验 2  相同 clientId 再连         -> 预期旧连接被顶掉
  实验 3  握手后完全静默 N 秒        -> 看设备是否主动断开（判断要不要心跳）

用法：
    python3 test_behavior.py                    # 实验 1+2
    python3 test_behavior.py --idle 120         # 追加实验 3，静默 120 秒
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


def conn(host, cid):
    s = socket.create_connection((host, PORT), timeout=10)
    s.settimeout(6)
    s.sendall(pkt(0x1D, fixed(cid, 40) + fixed(PASSWORD, 16)))
    resp = s.recv(64)
    ok = len(resp) >= 9 and resp[0] == 0x1E and resp[8] == 0
    return s, ok, resp


def alive(s, wait=3.0):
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
        if buf[:1] == b"\x58":
            return True
    return False


def close(*socks):
    for s in socks:
        try:
            s.close()
        except OSError:
            pass


def exp_concurrent(host):
    print("\n[实验 1] 不同 clientId 并发")
    a, aok, _ = conn(host, "02:00:00:00:00:11")
    b, bok, _ = conn(host, "02:00:00:00:00:22")
    print("  A 认证 %s / B 认证 %s" % (aok, bok))
    time.sleep(1.0)
    ra, rb = alive(a), alive(b)
    print("  A 存活 %s / B 存活 %s" % (ra, rb))
    close(a, b)
    print("  => %s" % ("可并发" if ra and rb else "不可并发"))
    return ra and rb


def exp_same_id(host):
    print("\n[实验 2] 相同 clientId 再连")
    cid = "02:00:00:00:00:33"
    a, aok, _ = conn(host, cid)
    print("  A 认证 %s" % aok)
    b, bok, _ = conn(host, cid)
    print("  B（同 id）认证 %s" % bok)
    time.sleep(1.0)
    ra, rb = alive(a), alive(b)
    print("  A 存活 %s / B 存活 %s" % (ra, rb))
    close(a, b)
    print("  => %s" % ("旧连接被顶掉" if not ra and rb else "未观察到顶号"))
    return (not ra) and rb


def exp_idle(host, seconds):
    print("\n[实验 3] 握手后静默 %.0f 秒，不发任何字节" % seconds)
    s, ok, _ = conn(host, "02:00:00:00:00:44")
    print("  认证 %s，开始静默..." % ok)
    s.settimeout(1.0)
    t0 = time.time()
    dropped = None
    while time.time() - t0 < seconds:
        try:
            chunk = s.recv(64)
        except socket.timeout:
            continue
        except OSError as e:
            dropped = "%.1fs 时异常断开：%s" % (time.time() - t0, e)
            break
        if not chunk:
            dropped = "%.1fs 时被设备关闭" % (time.time() - t0)
            break
    if dropped:
        print("  %s" % dropped)
        close(s)
        return False
    still = alive(s)
    print("  静默 %.0f 秒后连接存活：%s" % (seconds, still))
    close(s)
    return still


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--idle", type=float, default=0, help="追加静默测试的秒数")
    args = ap.parse_args()

    results = {}
    results["不同 id 并发"] = exp_concurrent(args.host)
    results["同 id 顶号"] = exp_same_id(args.host)
    if args.idle > 0:
        results["静默存活"] = exp_idle(args.host, args.idle)

    print("\n" + "=" * 46)
    for k, v in results.items():
        print("  %-12s %s" % (k, "OK" if v else "NO"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
