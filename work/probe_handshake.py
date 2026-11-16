#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""摸清 20140 的握手：先静听，再试几个只读命令，看哪个有回应。"""

import socket
import struct
import time

HOST, PORT = "192.168.2.50", 20140


def try_cmd(cmd, wait=6.0, listen_first=0.0):
    tag = "0x%02X" % cmd if cmd is not None else "静听"
    s = socket.create_connection((HOST, PORT), timeout=10)
    got = b""

    if listen_first:
        s.settimeout(listen_first)
        try:
            got += s.recv(4096)
        except socket.timeout:
            pass

    if cmd is not None:
        pkt = struct.pack("<II", cmd, 0)
        s.sendall(pkt)

    s.settimeout(1.0)
    end = time.time() + wait
    while time.time() < end:
        try:
            c = s.recv(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        if not c:
            break
        got += c
        if len(got) >= 8:
            break
    s.close()

    if got:
        info = ""
        if len(got) >= 8:
            c_, n_ = struct.unpack("<II", got[:8])
            info = " cmd=0x%02X len=%d" % (c_, n_)
            if n_ == 4:
                info += " val=%d" % struct.unpack("<I", got[8:12])[0]
        print("%-8s <- %3d 字节 %s%s" % (tag, len(got), got[:48].hex(), info))
    else:
        print("%-8s <- 无回应" % tag)
    return got


print("=== 连上什么都不发，静听 8 秒 ===")
try_cmd(None, wait=8)

for c in (0x28, 0x09, 0x21, 0x2A, 0x01):
    print("=== 发 cmd %s ===" % ("0x%02X" % c))
    try_cmd(c, wait=6)
    time.sleep(0.5)
