#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""只读命令快照采集：把每条安全命令的完整应答存成 JSON，供前端解析参考。

只发「读」类命令，不碰 0x0B/0x26/0x1B/0x2E/0x38/0x3E/0x45/0x51。

用法：
    python3 snapshot.py --host 192.168.3.50 --out snapshot.json
"""

import argparse
import json
import socket
import struct
import sys
import time

HANDSHAKE = 0x1D
HANDSHAKE_ACK = 0x1E

# 命令 -> (说明, 期望应答 cmd)
READS = [
    (0x01, "设备信息"),
    (0x03, "设备信息2"),
    (0x09, "开关状态"),
    (0x0D, "设备信息3"),
    (0x0F, "配置项"),
    (0x11, "配置项2"),
    (0x19, "延时任务"),
    (0x24, "夜灯状态"),
    (0x28, "状态28"),
    (0x2B, "状态2B"),
    (0x32, "人体感应记录"),
    (0x34, "24h亮度"),
    (0x36, "联动任务"),
    (0x3C, "RF遥控码"),
    (0x40, "AP热点配置"),
    (0x49, "温湿度记录"),
    (0x4B, "电量记录"),
    (0x4D, "4D"),
    (0x53, "AP客户端列表"),
    (0x5D, "访客WiFi"),
    (0x60, "广告拦截"),
    (0x66, "功率告警"),
    (0x6A, "开机状态"),
    (0x6E, "邮件提醒"),
    (0x7E, "LED状态"),
    (0x82, "AP状态"),
]


def pkt(cmd: int, data: bytes = b"") -> bytes:
    return struct.pack("<II", cmd, len(data)) + data


def fixed(s: str, n: int) -> bytes:
    return s.encode()[:n].ljust(n, b"\x00")


class Reader:
    def __init__(self, sock):
        self.s = sock
        self.buf = bytearray()

    def pump(self, timeout: float):
        end = time.time() + timeout
        while time.time() < end:
            self.s.settimeout(max(0.1, min(1.0, end - time.time())))
            try:
                chunk = self.s.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if not chunk:
                return
            self.buf.extend(chunk)
            while len(self.buf) >= 8:
                cmd, n = struct.unpack("<II", self.buf[:8])
                if n > 0xC00:
                    del self.buf[0]
                    continue
                if len(self.buf) < 8 + n:
                    break
                data = bytes(self.buf[8:8 + n])
                del self.buf[:8 + n]
                yield cmd, data


def connect(host, port, cid, pwd, timeout):
    s = socket.create_connection((host, port), timeout=timeout)
    s.sendall(pkt(HANDSHAKE, fixed(cid, 40) + fixed(pwd, 16)))
    r = Reader(s)
    for cmd, data in r.pump(5):
        if cmd == HANDSHAKE_ACK:
            return s, r, data[:1] == b"\x00"
    return s, r, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.3.50")
    ap.add_argument("--port", type=int, default=20140)
    ap.add_argument("--client-id", default="maoha-snap-01")
    ap.add_argument("--password", default="12345678")
    ap.add_argument("--out", default="snapshot.json")
    ap.add_argument("--wait", type=float, default=2.5, help="每条命令等待时长")
    args = ap.parse_args()

    s, r, ok = connect(args.host, args.port, args.client_id, args.password, 6)
    print("握手：%s" % {True: "成功", False: "失败", None: "无应答"}[ok])
    if ok is not True:
        return 3

    out = {}
    for cmd, desc in READS:
        s.sendall(pkt(cmd))
        frames = []
        for rcmd, data in r.pump(args.wait):
            frames.append({"cmd": "0x%02X" % rcmd, "len": len(data), "hex": data.hex()})
            if rcmd == cmd + 1 or len(frames) >= 3:
                break
        out["0x%02X" % cmd] = {"desc": desc, "frames": frames}
        first = frames[0] if frames else None
        print("  0x%02X %-14s -> %s" % (cmd, desc,
              ("%s len=%d" % (first["cmd"], first["len"])) if first else "无应答"))
        time.sleep(0.15)

    s.close()
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("\n已写入 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
