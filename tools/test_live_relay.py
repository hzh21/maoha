#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对着**已经部署在公网**的中继做一次端到端验证（不用真设备）。

模拟一台设备登录 + 一部手机登录、查询、下发、收上行、收离线通知。
用法：
    python3 test_live_relay.py                 # 默认打 1.2.3.4:10003
    python3 test_live_relay.py --host 1.2.3.4 --port 10003
"""
import argparse
import socket
import struct
import sys
import time

DEV_ID = b"LIVETEST-RELAY-CHECK" + b"0" * 20       # 正好 40 字节
APP_ID = b"LIVETEST-APP-CHECK" + b"0" * 22
START, END = 0xBB, 0xEE


def fr(t, payload):
    return bytes([START, t]) + struct.pack("<H", len(payload)) + payload + bytes([END])


class Conn:
    def __init__(self, host, port, cid):
        self.s = socket.create_connection((host, port), timeout=6)
        self.buf = b""
        self.cid = cid
        self.s.sendall(fr(0x00, cid + b"\x00"))
        t, p = self.recv()
        assert (t, p) == (0x01, b"\x01"), "登录失败: %r %r" % (t, p)

    def recv(self, timeout=6.0):
        self.s.settimeout(timeout)
        while True:
            if len(self.buf) >= 5:
                n = self.buf[2] | (self.buf[3] << 8)
                if len(self.buf) >= 5 + n:
                    body = self.buf[4:4 + n]
                    assert self.buf[0] == START and self.buf[4 + n] == END, self.buf.hex()
                    t = self.buf[1]
                    self.buf = self.buf[5 + n:]
                    return t, body
            chunk = self.s.recv(4096)
            if not chunk:
                raise RuntimeError("连接被关闭")
            self.buf += chunk

    def send(self, t, payload):
        self.s.sendall(fr(t, payload))

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="1.2.3.4")
    ap.add_argument("--port", type=int, default=10003)
    a = ap.parse_args()

    assert len(DEV_ID) == 40 and len(APP_ID) == 40, (len(DEV_ID), len(APP_ID))
    print("目标中继 %s:%d" % (a.host, a.port))

    dev = Conn(a.host, a.port, DEV_ID)
    print("[设备] 登录成功")
    app = Conn(a.host, a.port, APP_ID)
    print("[手机] 登录成功")

    app.send(0x02, DEV_ID)
    t, p = app.recv()
    assert t == 0x03 and p[0] == 1, (t, p)
    print("[手机] 查询应答 online=%d id=%s" % (p[0], p[1:41].rstrip(b"\0").decode()))

    inner = fr(0x3A, b"\x01" * 9)
    app.send(0x05, DEV_ID + struct.pack("<H", len(inner)) + inner)
    dev.s.settimeout(6)
    got = dev.s.recv(4096)
    assert got == inner, ("下发不一致", got.hex())
    print("[设备] 收到下发 %s（%d 字节）一致" % (got[:2].hex(), len(got)))

    dev.send(0x22, b"\xac\x31\x29\x77")
    t, p = app.recv()
    cmd, dl = struct.unpack("<II", p[42:50])
    print("[手机] 收到上行 type=0x%02X cmd=0x%X len=%d data=%s"
          % (t, cmd, dl, p[50:50 + dl].hex()))
    assert t == 0x07 and cmd == 0x22

    t0 = time.time()
    dev.close()
    t, p = app.recv(10)
    print("[手机] 收到离线通知 type=0x%02X（%.2fs 后）id=%s"
          % (t, time.time() - t0, p[:40].rstrip(b"\0").decode()))
    assert t == 0x09

    app.close()
    print("\nALL OK —— 公网中继端到端可用")


if __name__ == "__main__":
    sys.exit(main())
