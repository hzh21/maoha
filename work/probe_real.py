#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按真实握手连 192.168.2.50:20140，只做只读查询（不改开关状态）"""

import socket
import struct
import time

HOST = "192.168.2.50"
PORT = 20140
PWD = "12345678"

HANDSHAKE = bytes.fromhex(
    "1d00000038000000"
    + "30323a30303a30303a30303a30303a3030"
    + "00" * 23                                            # 补足 40 字节客户端标识
    + "3132333435363738"
    + "00" * 8                                             # 补足 16 字节密码
)
CMD_HEARTBEAT = bytes.fromhex("5700000000000000")
QUERY_STATE = bytes.fromhex("0900000000000000")
QUERY_LIGHT = bytes.fromhex("2400000000000000")

# (签名, 最小长度, 名称, 解析函数)
def p_state(buf):
    return "开关 %s" % ("ON" if buf[8] == 1 else "OFF")


def p_power(buf):
    return "功率 %.1f W" % (struct.unpack("<H", buf[8:10])[0] / 10.0)


def p_human(buf):
    return "人体感应触发"


def p_light(buf):
    return "小夜灯 %s" % ("ON" if buf[8] == 1 else "OFF")


def p_env(buf):
    return "环境光 %d" % buf[8]


PATTERNS = [
    (bytes.fromhex("0a00000001000000"), 9, "STATE_0A", p_state),
    (bytes.fromhex("30000000"), 9, "STATE_30", p_state),
    (bytes.fromhex("2200000008"), 10, "POWER_22", p_power),
    (bytes.fromhex("21000000"), 8, "HUMAN_21", p_human),
    (bytes.fromhex("31000000"), 9, "LIGHT_31", p_light),
    (bytes.fromhex("25000000"), 9, "LIGHT_25", p_light),
    (bytes.fromhex("23000000"), 9, "ENV_23", p_env),
    (bytes.fromhex("58000000"), 8, "HEART_58", lambda b: "心跳应答"),
    (bytes.fromhex("0c000000"), 9, "ACK_0C", lambda b: "指令确认"),
    (bytes.fromhex("27000000"), 9, "ACK_27", lambda b: "小夜灯确认"),
]


def parse(buf, tag=""):
    while buf:
        best = None
        best_idx = 1 << 30
        for sig, mlen, name, fn in PATTERNS:
            idx = buf.find(sig)
            if idx != -1 and idx < best_idx:
                best_idx, best = idx, (sig, mlen, name, fn)
        if best is None:
            break
        if best_idx > 0:
            buf = buf[best_idx:]
            continue
        sig, mlen, name, fn = best
        if len(buf) < mlen:
            break
        try:
            print("    %-9s %s   (%s)" % (name, fn(buf), buf[:mlen + 2].hex()))
        except Exception as e:
            print("    %-9s 解析失败 %r" % (name, e))
        buf = buf[mlen:]
    return buf


print("握手：cmd=0x1D len=56  id=%r pwd=%r" % ("02:00:00:00:00:00", PWD))
s = socket.create_connection((HOST, PORT), timeout=10)
print("已连接 %s" % (s.getpeername(),))
s.sendall(HANDSHAKE)

s.settimeout(3)
try:
    r = s.recv(1024)
    print("握手应答 %d 字节: %s" % (len(r), r.hex()))
    parse(bytearray(r))
except socket.timeout:
    print("握手无应答（不回也正常，继续）")

for name, cmd in (("查询开关", QUERY_STATE), ("查询小夜灯", QUERY_LIGHT)):
    print("\n-> %s %s" % (name, cmd.hex()))
    s.sendall(cmd)
    time.sleep(1.5)

buf = bytearray()
s.settimeout(1.0)
t0 = time.time()
while time.time() - t0 < 12:
    if time.time() - t0 > 4 and int(time.time() - t0) % 5 == 0:
        s.sendall(CMD_HEARTBEAT)
    try:
        c = s.recv(2048)
        if not c:
            print("对端关闭")
            break
        buf.extend(c)
    except socket.timeout:
        continue

print("\n=== 解析结果 ===")
left = parse(buf)
if left:
    print("未识别残留 %d 字节: %s" % (len(left), left[:40].hex()))

s.close()
print("\n连接已关闭")
