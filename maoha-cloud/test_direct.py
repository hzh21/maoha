#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线自测：起一个假设备（真实协议），验证 direct_control.py 的握手与开关指令。

不需要真硬件，也不碰局域网。
"""

import os
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
PORT = 20141

state = {"power": 0, "light": 0, "healed": False}
seen = []
ready = threading.Event()


def pkt(cmd, data=b""):
    return struct.pack("<II", cmd, len(data)) + data


def fake_device():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(5)
    srv.settimeout(0.5)
    ready.set()

    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        conn.settimeout(0.5)
        buf = bytearray()
        while time.time() < deadline:
            try:
                chunk = conn.recv(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)

            while len(buf) >= 8:
                cmd, n = struct.unpack("<II", buf[:8])
                if len(buf) < 8 + n:
                    break
                data = bytes(buf[8:8 + n])
                del buf[:8 + n]
                seen.append((cmd, data))

                if cmd == 0x1D:                  # 握手：40B id + 16B pwd
                    cid = data[:40].rstrip(b"\x00").decode("utf-8", "replace")
                    pwd = data[40:56].rstrip(b"\x00").decode("utf-8", "replace")
                    state["healed"] = (pwd == "12345678")
                    seen.append(("client", cid))
                    conn.sendall(pkt(0x1E, b"\x00" if state["healed"] else b"\x01"))
                elif cmd == 0x09:
                    conn.sendall(pkt(0x0A, bytes([state["power"]])))
                elif cmd == 0x24:
                    conn.sendall(pkt(0x25, bytes([state["light"]])))
                elif cmd == 0x0B:
                    state["power"] = data[0] if data else 0
                    conn.sendall(pkt(0x0C, b"\x00"))
                elif cmd == 0x26:
                    state["light"] = data[0] if data else 0
                    conn.sendall(pkt(0x27, b"\x00"))
                elif cmd == 0x57:
                    conn.sendall(pkt(0x58))
        conn.close()
    srv.close()


def call(*args):
    r = subprocess.run([PY, os.path.join(HERE, "direct_control.py"), *args,
                        "--host", "127.0.0.1", "--port", str(PORT)],
                       capture_output=True, text=True)
    return r.stdout + r.stderr


def main():
    t = threading.Thread(target=fake_device, daemon=True)
    t.start()
    ready.wait(5)

    out1 = call("status")
    print(out1)

    out2 = call("on")
    print(out2)

    out3 = call("off")
    print(out3)

    t.join(timeout=3)

    cmds = [c for c, _ in seen if isinstance(c, int)]
    cid = [d for c, d in seen if c == "client"]

    print("设备收到的命令序列:", " ".join("0x%02X" % c for c in cmds))
    print("客户端标识:", cid[0] if cid else None)
    print("密码校验通过:", state["healed"])

    ok = (
        state["healed"]
        and 0x1D in cmds and 0x09 in cmds and 0x24 in cmds
        and 0x0B in cmds
        and "OFF" in out1 and "认证成功" in out1
        and "指令确认" in out2
    )
    print()
    if ok:
        print("PASS  握手 + 读状态 + 开关指令全部按协议工作")
        return 0
    print("FAIL  见上面的命令序列")
    return 1


if __name__ == "__main__":
    sys.exit(main())
