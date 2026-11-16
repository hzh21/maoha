#!/usr/bin/env python3
"""对比「经 mihomo 代理」和「SO_MARK 直连」到中继的链路质量"""
import socket
import time

VPS = ("1.2.3.4", 10003)


def once(mark):
    s = socket.socket()
    s.settimeout(8)
    if mark:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
    t0 = time.time()
    try:
        s.connect(VPS)
        return (time.time() - t0) * 1000, None
    except Exception as e:                                  # noqa: BLE001
        return None, repr(e)
    finally:
        s.close()


for name, mark in (("direct_mark", 0x80000), ("via_proxy", 0)):
    ok, errs = 0, []
    times = []
    for _ in range(6):
        ms, err = once(mark)
        if ms is None:
            errs.append(err)
        else:
            ok += 1
            times.append(ms)
    avg = sum(times) / len(times) if times else 0
    print("%-12s 成功 %d/6  平均 %.0fms  最慢 %.0fms  %s"
          % (name, ok, avg, max(times) if times else 0, errs[:1]))
