#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按 APK 的真实握手流程连 20140：先登录，再读插座状态。"""

import socket
import struct
import sys
import time
import uuid

HOST, PORT = "192.168.2.50", 20140

# APK 用手机 MAC 当客户端标识（Lll.b() -> busybox ifconfig HWaddr），补到 40 字节
CLIENT_ID = ("PY-" + uuid.uuid4().hex[:12]).encode()[:40].ljust(40, b"\x00")


def login_frame(cid):
    payload = cid + b"\x00"
    return bytes([0xBB, 0x00]) + struct.pack("<H", len(payload)) + payload + b"\xEE"


def inner(cmd, data=b""):
    return struct.pack("<II", cmd, len(data)) + data


def drain(s, secs):
    """尽量把这段时间内收到的所有字节读出来"""
    out = b""
    end = time.time() + secs
    s.settimeout(0.5)
    while time.time() < end:
        try:
            c = s.recv(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        if not c:
            break
        out += c
    return out


def show(tag, buf):
    print("  %-10s %3d 字节  %s" % (tag, len(buf), buf[:40].hex()))
    # 尝试按 cmd(4)+len(4)+data 解析
    while len(buf) >= 8:
        cmd, n = struct.unpack("<II", buf[:8])
        if n > 0xC00 or len(buf) < 8 + n:
            break
        data = buf[8:8 + n]
        extra = ""
        if n == 4:
            extra = " val=%d" % struct.unpack("<I", data)[0]
        print("      内层 cmd=0x%02X len=%d%s" % (cmd, n, extra))
        buf = buf[8 + n:]


print("客户端标识: %r" % CLIENT_ID)
s = socket.create_connection((HOST, PORT), timeout=10)
print("已连接 %s" % (s.getpeername(),))

lf = login_frame(CLIENT_ID)
print("\n[1] 发登录帧 %d 字节: %s" % (len(lf), lf.hex()))
s.sendall(lf)
r = drain(s, 5)
show("登录回包", r)
if not r:
    print("  （无回包，可能登录不要求应答）")

print("\n[2] 发读状态 cmd=0x09")
s.sendall(inner(0x09))
r = drain(s, 6)
show("状态", r)

print("\n[3] 再读一次 cmd=0x09 确认稳定")
s.sendall(inner(0x09))
r = drain(s, 6)
show("状态", r)

print("\n[4] 静听 5 秒，看设备是否主动推送")
r = drain(s, 5)
show("推送", r)

s.close()
print("\n完成")
