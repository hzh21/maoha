#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""relay.py 的本地自测：模拟设备 + 手机，验证登录/查询/下发/上行。"""
import socket
import struct
import subprocess
import sys
import time

BIND = "127.0.0.1"
PORT = 19003

DEV_ID = b"DEV" + b"0" * 37          # 40 字节
APP_ID = b"ANDROID" + b"0" * 33

START, END = 0xBB, 0xEE


def fr(t, payload):
    return bytes([START, t]) + struct.pack("<H", len(payload)) + payload + bytes([END])


def recv_frame(s, timeout=3.0):
    s.settimeout(timeout)
    buf = b""
    while True:
        buf += s.recv(4096)
        if len(buf) >= 5:
            n = buf[2] | (buf[3] << 8)
            if len(buf) >= 5 + n:
                assert buf[0] == START and buf[4 + n] == END, buf.hex()
                return buf[1], buf[4:4 + n]


def connect():
    s = socket.create_connection((BIND, PORT), timeout=3)
    s.sendall(fr(0x00, DEV_ID + b"\x00"))
    t, p = recv_frame(s)
    assert (t, p) == (0x01, b"\x01"), (t, p)
    return s


def main():
    proc = subprocess.Popen(
        [sys.executable, "relay.py", "--bind", BIND, "--port", str(PORT), "-v"],
        cwd=sys.path[0] or ".", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    time.sleep(1.2)
    try:
        dev = socket.create_connection((BIND, PORT), timeout=3)
        dev.sendall(fr(0x00, DEV_ID + b"\x00"))
        t, p = recv_frame(dev)
        print("[设备] 登录应答", hex(t), p.hex())

        app = socket.create_connection((BIND, PORT), timeout=3)
        app.sendall(fr(0x00, APP_ID + b"\x00"))
        t, p = recv_frame(app)
        print("[手机] 登录应答", hex(t), p.hex())

        app.sendall(fr(0x02, DEV_ID))
        t, p = recv_frame(app)
        print("[手机] 查询应答 type=0x%02X online=%d id=%s" % (t, p[0], p[1:41].rstrip(b"\0").decode()))

        inner = fr(0x3A, b"\x01\x02\x03")
        app.sendall(fr(0x05, DEV_ID + struct.pack("<H", len(inner)) + inner))
        dev.settimeout(3)
        got = dev.recv(4096)
        print("[设备] 收到下发", got.hex(), "一致" if got == inner else "不一致")

        dev.sendall(fr(0x58, b"\xaa\xbb\xcc"))
        t, p = recv_frame(app)
        did = p[:40]
        n = p[40] | (p[41] << 8)
        cmd, dl = struct.unpack("<II", p[42:50])
        data = p[50:50 + dl]
        print("[手机] 收到上行 type=0x%02X id=%s cmd=0x%X len=%d data=%s"
              % (t, did.rstrip(b"\0").decode(), cmd, dl, data.hex()))
        assert t == 0x07 and cmd == 0x58 and data == b"\xaa\xbb\xcc" and n == 8 + dl

        dev.close()
        time.sleep(0.3)
        t, p = recv_frame(app)
        print("[手机] 收到离线通知 type=0x%02X id=%s"
              % (t, p[:40].rstrip(b"\0").decode()))
        assert t == 0x09

        app.close()
        print("ALL OK")
    finally:
        proc.terminate()
        try:
            out, _ = proc.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            out = ""
        print("--- relay 日志 ---")
        print(out)


if __name__ == "__main__":
    main()
