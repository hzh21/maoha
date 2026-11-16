#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
猫哈插座 命令行控制（直连主机 TCP 20140）

协议逆向自 APK 1.5.4 + 真机实测，所有整数小端：

    握手   1D | len=56 | id(40B,右补0) + 密码(16B,右补0)
           应答 1E | len=1 | 00 = 认证成功
    心跳   57 | len=0                应答 58
    读开关 09 | len=0                应答 0A | len=1 | 0/1
    开插座 0B | len=1 | 01
    关插座 0B | len=1 | 00
    读夜灯 24 | len=0                应答 25 | len=1 | 0/1
    夜灯   26 | len=1 | 0/1
    功率   22 | len=8 | uint16/10 W  （设备主动推）
    人体   21 | len=0                （设备主动推）

用法：

    ./direct_control.py status                     # 读开关 + 小夜灯状态
    ./direct_control.py on                         # 开
    ./direct_control.py off                        # 关
    ./direct_control.py light-on  / light-off
    ./direct_control.py raw 5700000000000000       # 发任意原始指令
    ./direct_control.py monitor --seconds 60       # 挂连接，打印设备主动推送的所有帧
    ./direct_control.py power --seconds 300        # 采样功率，算平均功率与累计电量
    ./direct_control.py status --host 192.168.2.50 --password 12345678
    ./direct_control.py on --dry-run               # 只打印要发的字节

注意：设备同一时间只接受一个控制连接，App 或别的脚本连着时先断开。
"""

import argparse
import socket
import struct
import sys
import time

DEFAULT_HOST = "192.168.2.50"
DEFAULT_PORT = 20140
DEFAULT_PASSWORD = "12345678"
# 设备按这 40 字节区分会话：同一个值再连会顶掉旧连接，不同的值可以并存。
# 手机 App 很可能用的是 02:00:00:00:00:00（Android 6+ 读 MAC 的隐私返回值），
# 所以这里特意用一个独特的值，避免把 App 顶下线。
DEFAULT_CLIENT_ID = "maoha-ctl-01"

HANDSHAKE_CMD = 0x1D
HANDSHAKE_ACK = 0x1E
HEARTBEAT = 0x57

CMD_NAMES = {
    0x0A: "开关状态(应答)", 0x0C: "指令确认", 0x1E: "认证结果",
    0x21: "人体感应", 0x22: "功率", 0x23: "环境光",
    0x25: "夜灯状态(应答)", 0x27: "夜灯确认", 0x3B: "订阅确认",
    0x30: "开关状态(推送)", 0x31: "夜灯状态(推送)", 0x58: "心跳应答",
}


def pkt(cmd: int, data: bytes = b"") -> bytes:
    return struct.pack("<II", cmd, len(data)) + data


def fixed(s: str, n: int) -> bytes:
    return s.encode()[:n].ljust(n, b"\x00")


def handshake_bytes(client_id: str, password: str) -> bytes:
    return pkt(HANDSHAKE_CMD, fixed(client_id, 40) + fixed(password, 16))


# ---------------- 收包 ----------------

class Reader:
    def __init__(self, sock):
        self.s = sock
        self.buf = bytearray()

    def pump(self, timeout: float):
        """读一段时间，按 cmd+len 切包并 yield (cmd, data)"""
        end = time.time() + timeout
        while time.time() < end:
            self.s.settimeout(max(0.1, min(1.0, end - time.time())))
            try:
                chunk = self.s.recv(2048)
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
                    del self.buf[0]          # 失步，丢一字节重找
                    continue
                if len(self.buf) < 8 + n:
                    break
                data = bytes(self.buf[8:8 + n])
                del self.buf[:8 + n]
                yield cmd, data


def describe(cmd: int, data: bytes) -> str:
    name = CMD_NAMES.get(cmd, "0x%02X" % cmd)
    if cmd == HANDSHAKE_ACK:
        return "%s %s" % (name, "认证成功" if data[:1] == b"\x00" else "认证失败=%s" % data.hex())
    if cmd in (0x0A, 0x25, 0x30, 0x31) and data:
        what = "ON" if data[0] == 1 else "OFF"
        return "%s %s" % (name, what)
    if cmd == 0x22 and len(data) >= 2:
        return "%s %.1f W" % (name, struct.unpack("<H", data[:2])[0] / 10.0)
    if cmd == 0x23 and data:
        return "%s %d" % (name, data[0])
    if cmd == 0x21:
        return "%s 触发" % name
    return "%s len=%d %s" % (name, len(data), data.hex() or "-")


# ---------------- 电表模式 ----------------

def meter(s, r, seconds: float) -> int:
    """采样 0x22 功率帧，按时间加权算平均功率与累计电量。"""
    print("\n采样 %.0f 秒（功率帧约 19 秒一条，太短会没有样本）" % seconds)
    t0 = time.time()
    last_hb = time.time()
    samples = []                     # [(t, power)]
    try:
        while time.time() - t0 < seconds:
            if time.time() - last_hb >= 20:
                s.sendall(pkt(HEARTBEAT))
                last_hb = time.time()
            for cmd, data in r.pump(1.0):
                if cmd != 0x22 or len(data) < 4:
                    continue
                power = struct.unpack("<I", data[:4])[0] / 10.0
                t = time.time() - t0
                samples.append((t, power))
                print("[%6.1fs] %6.1f W   (原始 %s)" % (t, power, data.hex()))
    except KeyboardInterrupt:
        print("\n中断")
    except (ConnectionError, OSError) as e:
        print("\n连接断开：%s" % e)
    finally:
        try:
            s.close()
        except OSError:
            pass

    if not samples:
        print("\n没采到功率帧。可能插座是关的——设备只在 ON 时推 0x22。")
        return 1

    # 梯形积分：用相邻样本间的时间差累加能量（Wh）
    wh = 0.0
    for (t1, p1), (t2, p2) in zip(samples, samples[1:]):
        wh += (p1 + p2) / 2.0 * (t2 - t1) / 3600.0
    span = samples[-1][0] - samples[0][0]
    avg = wh / (span / 3600.0) if span > 0 else samples[0][1]

    print("\n" + "=" * 44)
    print("  样本数     %d 条，跨度 %.0f 秒" % (len(samples), span))
    print("  当前功率   %.1f W" % samples[-1][1])
    print("  最低/最高  %.1f W / %.1f W" % (min(p for _, p in samples), max(p for _, p in samples)))
    print("  时间加权平均 %.1f W" % avg)
    print("  累计电量   %.4f Wh  (%.5f kWh)" % (wh, wh / 1000.0))
    if avg > 0:
        print("  按此功率 1 度电约 %.1f 小时" % (1000.0 / avg))
    print("=" * 44)
    print("提示：设备约 19 秒才推一条，短时间采样误差较大；要准就多采几分钟。")
    return 0


# ---------------- 主流程 ----------------

def run(args) -> int:
    hs = handshake_bytes(args.client_id, args.password)
    print("握手  %d 字节  %s" % (len(hs), hs.hex()))

    plan = []
    if args.action == "status":
        plan = [("读开关", pkt(0x09), {0x0A}), ("读夜灯", pkt(0x24), {0x25})]
    elif args.action == "monitor":
        plan = []                       # 只挂连接，被动收
    elif args.action == "power":
        plan = []                       # 订阅后被动采样
    elif args.action == "on":
        plan = [("开插座", pkt(0x0B, b"\x01"), {0x0C})]
    elif args.action == "off":
        plan = [("关插座", pkt(0x0B, b"\x00"), {0x0C})]
    elif args.action == "light-on":
        plan = [("开夜灯", pkt(0x26, b"\x01"), {0x27})]
    elif args.action == "light-off":
        plan = [("关夜灯", pkt(0x26, b"\x00"), {0x27})]
    elif args.action == "raw":
        try:
            raw = bytes.fromhex(args.hexstr)
        except ValueError:
            print("不是合法 hex: %r" % args.hexstr)
            return 2
        plan = [("原始指令", raw, set())]
    else:
        print("未知动作")
        return 2

    for name, p, _ in plan:
        print("%-6s %d 字节  %s" % (name, len(p), p.hex()))

    if args.dry_run:
        print("\n--dry-run，未真正发送")
        return 0

    s = None
    r = None
    ok = None
    for attempt in range(1, args.retries + 1):
        try:
            s = socket.create_connection((args.host, args.port), timeout=args.timeout)
            print("\n已连接 %s:%d" % s.getpeername())
            s.sendall(hs)
            r = Reader(s)
            ok = None
            for cmd, data in r.pump(5):
                print("  <- %s" % describe(cmd, data))
                if cmd == HANDSHAKE_ACK:
                    ok = (data[:1] == b"\x00")
                    break
        except OSError as e:
            print("  连接失败：%s" % e)
            ok = None
            if s:
                try:
                    s.close()
                except OSError:
                    pass
            s = None

        if ok is True:
            break
        if ok is False:
            print("\n认证失败：检查 --password（默认 12345678）")
            s.close()
            return 3
        if attempt < args.retries:
            print("  没等到认证应答，%.1fs 后重试（%d/%d）" % (1.5 * attempt, attempt, args.retries))
            if s:
                try:
                    s.close()
                except OSError:
                    pass
            time.sleep(1.5 * attempt)
            s = None

    if s is None:
        print("\n连不上 %s:%d，检查 Tailscale 子网路由 / 设备是否在线" % (args.host, args.port))
        return 5
    if ok is None:
        print("  （设备未应答认证，继续尝试后续指令）")

    if args.action in ("monitor", "power") and (args.pir or args.action == "power"):
        # 0x3A = 推送订阅：9 字节，首字节=总开关，后 8 字节=子项。
        # 不订阅的话设备什么都不会主动发，包括 0x22 功率帧。
        s.sendall(pkt(0x3A, bytes([1] * 9)))
        print("\n-> 订阅推送 (0x3A + 9×01)")
        for cmd, data in r.pump(3):
            print("  <- %s" % describe(cmd, data))
            if cmd != 0x21:
                break

    if args.action == "power":
        return meter(s, r, args.seconds)

    if args.action == "monitor":
        print("\n监听 %.0f 秒，打印设备主动推送的帧（Ctrl-C 结束）" % args.seconds)
        t0 = time.time()
        last_hb = time.time()
        try:
            while time.time() - t0 < args.seconds:
                # 设备似乎不主动踢连接，但保守起见补心跳
                if time.time() - last_hb >= 20:
                    s.sendall(pkt(HEARTBEAT))
                    last_hb = time.time()
                for cmd, data in r.pump(1.0):
                    el = time.time() - t0
                    line = "[%6.1fs] <- 0x%02X %s" % (el, cmd, describe(cmd, data))
                    if args.hex and data:
                        line += "   [%s]" % data.hex()
                    print(line)
        except KeyboardInterrupt:
            print("\n中断")
        except (ConnectionError, OSError) as e:
            print("\n连接被断开（%.1fs）：%s" % (time.time() - t0, e))
            print("另一个控制端用了相同的 clientId，把你顶掉了（换 --client-id 可共存）")
            try:
                s.close()
            except OSError:
                pass
            return 4
        s.close()
        print("连接已关闭")
        return 0

    for name, p, want in plan:
        print("\n-> %s" % name)
        s.sendall(p)
        got = False
        for cmd, data in r.pump(4):
            print("  <- %s" % describe(cmd, data))
            if cmd in want:
                got = True
                break
        if not got:
            print("  （无确认，设备可能未响应）")

    s.close()
    return 0


def main():
    ap = argparse.ArgumentParser(description="猫哈插座命令行控制")
    ap.add_argument("action", choices=["status", "on", "off", "light-on", "light-off", "raw", "monitor", "power"])
    ap.add_argument("hexstr", nargs="?", help="raw 动作时的十六进制指令")
    ap.add_argument("--seconds", type=float, default=60, help="monitor 监听时长，默认 60 秒")
    ap.add_argument("--pir", action="store_true", help="monitor 时先发 0x3A 订阅人体感应推送")
    ap.add_argument("--hex", action="store_true", help="monitor 时额外打印每帧的原始字节")
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--password", default=DEFAULT_PASSWORD)
    ap.add_argument("--client-id", default=DEFAULT_CLIENT_ID, help="40 字节内的客户端标识，同值会互相顶号")
    ap.add_argument("--retries", type=int, default=3, help="握手失败重试次数，默认 3")
    ap.add_argument("--timeout", type=float, default=6.0,
                    help="连接与单次读超时（秒），走 Tailscale 中继时可调到 15")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    if args.action == "raw" and not args.hexstr:
        ap.error("raw 需要给出十六进制指令")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
