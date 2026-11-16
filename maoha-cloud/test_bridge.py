#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
端到端集成测试：App(模拟) -> 中继 -> 桥接 -> 主机(模拟)

不依赖任何真机，验证 bridge.py 的字节转发与登录握手是否和中继对得上。

用法：python3 test_bridge.py
"""

import asyncio
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bridge as bridge_mod
from relay import RelayServer, frame, ID_LEN

RELAY_PORT = 10013
HUB_PORT = 20141
DEVICE_ID = "EEEEE-FFFFF-GGGGG-HHHHH"
PASSWORD = "12345678"

hub_log = []          # 主机收到的东西


def pkt(cmd, data=b""):
    return struct.pack("<II", cmd, len(data)) + data


def pad(s):
    return s.encode()[:ID_LEN].ljust(ID_LEN, b"\x00")


# ---------------- 假主机 ----------------

async def hub_handler(reader, writer):
    buf = bytearray()
    state = {"power": 0, "light": 0, "authed": False}
    try:
        while True:
            chunk = await reader.read(2048)
            if not chunk:
                break
            buf.extend(chunk)
            while len(buf) >= 8:
                cmd, n = struct.unpack("<II", buf[:8])
                if len(buf) < 8 + n:
                    break
                data = bytes(buf[8:8 + n])
                del buf[:8 + n]
                hub_log.append((cmd, data))

                if cmd == 0x1D:                                  # 认证握手
                    cid = data[:40].rstrip(b"\x00").decode("utf-8", "replace")
                    pwd = data[40:56].rstrip(b"\x00").decode("utf-8", "replace")
                    ok = (pwd == PASSWORD)
                    state["authed"] = ok
                    if ok:
                        hub_log.append(("client", cid))
                    writer.write(pkt(0x1E, b"\x00" if ok else b"\x01"))
                elif cmd == 0x09:
                    writer.write(pkt(0x0A, bytes([state["power"]])))
                elif cmd == 0x0B:
                    state["power"] = data[0] if data else 0
                    writer.write(pkt(0x0C, b"\x00"))
                    writer.write(pkt(0x30, bytes([state["power"]])))   # 顺带主动推一条
                elif cmd == 0x24:
                    writer.write(pkt(0x25, bytes([state["light"]])))
                elif cmd == 0x26:
                    state["light"] = data[0] if data else 0
                    writer.write(pkt(0x27, b"\x00"))
                elif cmd == 0x57:
                    writer.write(pkt(0x58))
                else:
                    writer.write(pkt(0x0C, b"\x00"))
                await writer.drain()
    except (ConnectionResetError, OSError):
        pass
    finally:
        writer.close()


# ---------------- 帧读取 ----------------

class FrameReader:
    def __init__(self, reader):
        self.r = reader
        self.buf = bytearray()

    async def next(self, timeout=5.0):
        end = time.time() + timeout
        while True:
            while len(self.buf) >= 5:
                if self.buf[0] != 0xBB:
                    del self.buf[0]
                    continue
                plen = self.buf[2] | (self.buf[3] << 8)
                total = 5 + plen
                if len(self.buf) < total:
                    break
                ftype = self.buf[1]
                payload = bytes(self.buf[4:4 + plen])
                del self.buf[:total]
                return ftype, payload
            remain = end - time.time()
            if remain <= 0:
                return None
            chunk = await asyncio.wait_for(self.r.read(2048), timeout=remain)
            if not chunk:
                return None
            self.buf.extend(chunk)


# ---------------- 测试 ----------------

async def main():
    print("=" * 56)
    print("端到端测试：App -> 中继 -> 桥接 -> 主机")
    print("=" * 56)

    hub_srv = await asyncio.start_server(hub_handler, "127.0.0.1", HUB_PORT)
    print("[1] 假主机已启动 127.0.0.1:%d" % HUB_PORT)

    relay = RelayServer("127.0.0.1", RELAY_PORT)
    relay_srv = await asyncio.start_server(relay.handle, "127.0.0.1", RELAY_PORT)
    print("[2] 中继已启动 127.0.0.1:%d" % RELAY_PORT)

    class Args:
        relay = ("127.0.0.1", RELAY_PORT)
        hub = ("127.0.0.1", HUB_PORT)
        device_id = DEVICE_ID
        password = PASSWORD
        client_id = "maoha-bridge-01"
        verbose = False

    b = bridge_mod.Bridge(Args)
    bridge_task = asyncio.create_task(b.session())
    await asyncio.sleep(1.2)
    print("[3] 桥接已启动")

    # ---- 模拟 App ----
    app_r, app_w = await asyncio.open_connection("127.0.0.1", RELAY_PORT)
    fr = FrameReader(app_r)
    app_w.write(frame(0x00, pad("app-test-id") + b"\x00"))
    await app_w.drain()
    t, p = await fr.next()
    print("[4] App 登录：%s %s" % ({0x01: "LOGIN_ACK"}.get(t, hex(t)), p.hex()))
    assert t == 0x01, "登录没被确认"

    app_w.write(frame(0x02, pad(DEVICE_ID)))
    await app_w.drain()
    t, p = await fr.next()
    online = p[0] if p else -1
    print("[5] 查询设备：type=0x%02X online=%d id=%s" % (t, online, p[1:41].rstrip(b"\x00").decode()))
    assert t == 0x03 and online == 1, "中继认为设备不在线"

    # 读开关
    app_w.write(frame(0x05, pad(DEVICE_ID) + struct.pack("<H", 8) + pkt(0x09)))
    await app_w.drain()
    got = []
    t, p = await fr.next(timeout=6)
    while t is not None:
        inner_cmd, inner_len = struct.unpack("<II", p[42:50])
        got.append(inner_cmd)
        if inner_cmd == 0x0A:
            break
        t, p = await fr.next(timeout=3)
    print("[6] 读开关：收到上行 cmd=%s" % [hex(x) for x in got])
    assert 0x0A in got, "没读到开关状态"

    # 开插座
    app_w.write(frame(0x05, pad(DEVICE_ID) + struct.pack("<H", 9) + pkt(0x0B, b"\x01")))
    await app_w.drain()
    got = []
    t, p = await fr.next(timeout=6)
    while t is not None:
        inner_cmd, _ = struct.unpack("<II", p[42:50])
        got.append(inner_cmd)
        if inner_cmd == 0x0C:
            break
        t, p = await fr.next(timeout=3)
    print("[7] 开插座：收到上行 cmd=%s" % [hex(x) for x in got])
    assert 0x0C in got, "没收到指令确认"

    # 关插座
    app_w.write(frame(0x05, pad(DEVICE_ID) + struct.pack("<H", 9) + pkt(0x0B, b"\x00")))
    await app_w.drain()
    got = []
    t, p = await fr.next(timeout=6)
    while t is not None:
        inner_cmd, _ = struct.unpack("<II", p[42:50])
        got.append(inner_cmd)
        if inner_cmd == 0x0C:
            break
        t, p = await fr.next(timeout=3)
    print("[8] 关插座：收到上行 cmd=%s" % [hex(x) for x in got])
    assert 0x0C in got, "没收到指令确认"

    print("\n主机侧收到的命令：%s" % [hex(c) if isinstance(c, int) else c for c, _ in hub_log])
    authed = any(c == 0x1D for c, _ in hub_log)
    print("桥接是否先做认证握手：%s" % ("是" if authed else "否"))

    bridge_task.cancel()
    app_w.close()
    relay_srv.close()
    hub_srv.close()

    print("\n" + "=" * 56)
    print("PASS  App 经中继 + 桥接成功控制主机（读、开、关全通）")
    print("=" * 56)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
