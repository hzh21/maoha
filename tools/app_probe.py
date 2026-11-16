#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""以「手机 App」的身份，通过公网中继控制真插座，验证整条链路。

链路：本脚本 → 中继 1.2.3.4:10003 → 6818 上的 bridge.py → 插座 20140

用法：
    python3 app_probe.py --device-id AAAAA-BBBBB-CCCCC-DDDDD status
    python3 app_probe.py --device-id AAAAA-BBBBB-CCCCC-DDDDD on
    python3 app_probe.py --device-id AAAAA-BBBBB-CCCCC-DDDDD raw 0x0900000000000000
"""
import argparse
import socket
import struct
import sys
import time

START, END = 0xBB, 0xEE
APP_ID = b"MAOHA-APP-PROBE" + b"0" * 25


def fr(t, payload):
    return bytes([START, t]) + struct.pack("<H", len(payload)) + payload + bytes([END])


def pkt(cmd, data=b""):
    return struct.pack("<II", cmd, len(data)) + data


class App:
    def __init__(self, host, port, app_id=APP_ID):
        self.s = socket.create_connection((host, port), timeout=8)
        self.buf = b""
        self.s.sendall(fr(0x00, app_id + b"\x00"))
        t, p = self.recv()
        assert (t, p) == (0x01, b"\x01"), "中继登录失败 %r %r" % (t, p)

    def recv(self, timeout=8.0):
        self.s.settimeout(timeout)
        while True:
            if len(self.buf) >= 5:
                n = self.buf[2] | (self.buf[3] << 8)
                if len(self.buf) >= 5 + n:
                    t = self.buf[1]
                    body = self.buf[4:4 + n]
                    self.buf = self.buf[5 + n:]
                    return t, body
            chunk = self.s.recv(4096)
            if not chunk:
                raise RuntimeError("中继断开")
            self.buf += chunk

    def query(self, dev):
        self.s.sendall(fr(0x02, dev))
        t, p = self.recv()
        return t, p[0], p[1:41]

    def send_to_dev(self, dev, inner):
        self.s.sendall(fr(0x05, dev + struct.pack("<H", len(inner)) + inner))

    def wait_uplink(self, timeout=8.0):
        """等到 0x07 上行，返回 (cmd, data)"""
        end = time.time() + timeout
        while time.time() < end:
            t, p = self.recv(max(0.5, end - time.time()))
            if t != 0x07:
                continue
            n = p[40] | (p[41] << 8)
            inner = p[42:42 + n]
            cmd, dl = struct.unpack("<II", inner[:8])
            return cmd, inner[8:8 + dl]
        raise TimeoutError("没等到设备上行")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--relay", default="1.2.3.4:10003")
    ap.add_argument("--device-id", required=True)
    ap.add_argument("action", choices=["status", "on", "off", "raw"])
    ap.add_argument("hexstr", nargs="?")
    a = ap.parse_args()

    host, port = a.relay.split(":")
    dev = a.device_id.encode()
    dev = dev + b"\x00" * (40 - len(dev))

    if a.action == "status":
        plan = [("读开关", 0x09, b"", 0x0A), ("读夜灯", 0x24, b"", 0x25)]
    elif a.action == "on":
        plan = [("开插座", 0x0B, b"\x01", 0x0C)]
    elif a.action == "off":
        plan = [("关插座", 0x0B, b"\x00", 0x0C)]
    else:
        raw = bytes.fromhex(a.hexstr.replace(" ", ""))
        if len(raw) < 8:
            print("raw 需要完整的 8 字节头：cmd(4) + len(4) + data")
            return 2
        plan = [("原始", struct.unpack("<I", raw[0:4])[0], raw[8:], None)]

    app = App(host, int(port))
    t, online, did = app.query(dev)
    print("查询设备：type=0x%02X 在线=%d id=%s" % (t, online, did.rstrip(b"\0").decode()))
    if not online:
        print("设备不在线（6818 上的 bridge.py 没连上？）")
        return 2

    for name, cmd, data, want in plan:
        inner = pkt(cmd, data)
        print("\n-> %s  %s" % (name, inner.hex()))
        app.send_to_dev(dev, inner)
        try:
            rc, rd = app.wait_uplink(6)
        except TimeoutError:
            print("   <- 超时，没回包")
            return 3
        label = {0x0A: "开关状态", 0x0C: "确认", 0x25: "夜灯状态", 0x27: "夜灯确认"}
        print("   <- 0x%02X %s  %s" % (rc, label.get(rc, ""), rd.hex()))
        if want is not None and rc != want:
            print("   （期望 0x%02X）" % want)

    print("\n链路 OK：手机 → 中继 → 6818 → 插座")
    return 0


if __name__ == "__main__":
    sys.exit(main())
