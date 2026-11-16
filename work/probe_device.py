#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""探测 192.168.2.50：UDP 18009 发现 + TCP 20140 读插座状态（只读，不改状态）"""

import socket
import struct
import sys

HOST = "192.168.2.50"
UDP_PORT = 18009
TCP_PORT = 20140

print("=== 1) UDP %s:%d 单播 SEARCH ===" % (HOST, UDP_PORT))
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.settimeout(6)
try:
    u.sendto(b"SEARCH", (HOST, UDP_PORT))
    data, addr = u.recvfrom(2048)
    print("  回包 %s -> %d 字节 %s" % (addr, len(data), data.hex()))
    print("  可读部分: %r" % data)
except socket.timeout:
    print("  超时，无回包（子网路由不转发广播，但单播应该能到）")
finally:
    u.close()

print()
print("=== 2) TCP %s:%d 读状态 cmd=0x09 ===" % (HOST, TCP_PORT))
inner = struct.pack("<II", 0x09, 0)          # cmd + len=0
print("  发送 %d 字节: %s" % (len(inner), inner.hex()))

s = socket.create_connection((HOST, TCP_PORT), timeout=10)
print("  已连接 %s" % (s.getpeername(),))
s.sendall(inner)

s.settimeout(8)
buf = b""
try:
    while len(buf) < 8 + 0xC00:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) >= 8:
            cmd, dlen = struct.unpack("<II", buf[:8])
            if len(buf) >= 8 + dlen:
                break
except socket.timeout:
    pass

print("  收到 %d 字节: %s" % (len(buf), buf.hex()))
if len(buf) >= 8:
    cmd, dlen = struct.unpack("<II", buf[:8])
    data = buf[8:8 + dlen]
    print("  cmd=0x%02X len=%d data=%s" % (cmd, dlen, data.hex()))
    if dlen == 4:
        print("  状态值 = %d" % struct.unpack("<I", data)[0])
s.close()
