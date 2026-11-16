#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
猫哈插座 TCP 20140 命令空间扫描

目的：找出固件里未文档化的命令，重点是能"读固件 / 读版本 / 读配置"的那类。
已知命令见 direct_control.py：0x1D 握手、0x09 读开关、0x0B 开关、0x24/0x26 夜灯、
0x22 功率、0x21 人体、0x3A 订阅、0x57 心跳、0x2E 升级。

安全设计（三个硬保护）：
  1. 默认跳过所有已知写类命令：0x0B(开关) 0x26(夜灯) 0x2E(升级) 0x3A(订阅) 0x1D(握手)
  2. 每 N 条命令做一次存活检查：读 0x09，一旦发现开关状态被改动，立刻按原值写回并中止
  3. 每次连接断开都记录下来，重连后跳过该命令，不清空已有结果

用法：
    python3 scan_cmds.py --host 192.168.3.50                    # 全空间空载荷
    python3 scan_cmds.py --host 192.168.3.50 --from 0x20 --to 0x40
    python3 scan_cmds.py --host 192.168.3.50 --data-len 1       # 第二轮：带 1 字节 0x00
    python3 scan_cmds.py --host 192.168.3.50 --resume           # 接着上次的 JSON 继续
"""

import argparse
import hashlib
import json
import os
import socket
import struct
import sys
import time

HANDSHAKE_CMD = 0x1D
HANDSHAKE_ACK = 0x1E
HEARTBEAT = 0x57

# 已知命令：扫描时跳过，避免动到设备
SKIP_ALWAYS = {
    0x1D,   # 握手：会重新认证
    0x13,   # 实测会让设备断连重建（疑似重启），不做
    0x0B,   # 开关：会切换通断
    0x1B,   # 实测会直接把插座打开
    0x26,   # 夜灯：会改夜灯
    0x2E,   # 升级：危险
    0x3A,   # 订阅：会引发持续推送
    0x57,   # 心跳：无信息量
}

KNOWN = {
    0x09: "读开关", 0x0A: "开关状态(应答)", 0x0B: "写开关", 0x0C: "指令确认",
    0x1D: "握手", 0x1E: "认证结果",
    0x21: "人体感应(推送)", 0x22: "功率(推送)", 0x23: "环境光",
    0x24: "读夜灯", 0x25: "夜灯状态(应答)", 0x26: "写夜灯", 0x27: "夜灯确认",
    0x2E: "升级", 0x30: "开关推送", 0x31: "夜灯推送", 0x3A: "订阅", 0x3B: "订阅确认",
    0x57: "心跳", 0x58: "心跳应答",
}


def pkt(cmd: int, data: bytes = b"") -> bytes:
    return struct.pack("<II", cmd, len(data)) + data


def fixed(s: str, n: int) -> bytes:
    return s.encode()[:n].ljust(n, b"\x00")


class Reader:
    def __init__(self, sock):
        self.s = sock
        self.buf = bytearray()

    def collect(self, wait: float):
        """读 wait 秒，返回 (frames, closed)。frames = [(cmd, data), ...]"""
        frames = []
        closed = False
        end = time.time() + wait
        while True:
            left = end - time.time()
            if left <= 0:
                break
            self.s.settimeout(max(0.05, min(0.4, left)))
            try:
                chunk = self.s.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                closed = True
                break
            if not chunk:
                closed = True
                break
            self.buf.extend(chunk)
            while len(self.buf) >= 8:
                cmd, n = struct.unpack("<II", self.buf[:8])
                if n > 0x2000:
                    del self.buf[0]
                    continue
                if len(self.buf) < 8 + n:
                    break
                frames.append((cmd, bytes(self.buf[8:8 + n])))
                del self.buf[:8 + n]
        return frames, closed


def connect(host, port, client_id, password, timeout):
    s = socket.create_connection((host, port), timeout=timeout)
    s.sendall(pkt(HANDSHAKE_CMD, fixed(client_id, 40) + fixed(password, 16)))
    r = Reader(s)
    frames, closed = r.collect(3.0)
    ok = any(c == HANDSHAKE_ACK and d[:1] == b"\x00" for c, d in frames)
    return s, r, ok, frames


def read_switch(s, r, wait=2.0):
    s.sendall(pkt(0x09))
    frames, closed = r.collect(wait)
    for c, d in frames:
        if c == 0x0A and d:
            return d[0]
    return None


def read_config_fp(s, r, cmd=0x15, wait=2.5):
    """0x15 返回整块 1600 字节配置，拿它当指纹，能发现"偷偷改配置"的命令。"""
    s.sendall(pkt(cmd))
    frames, closed = r.collect(wait)
    for c, d in frames:
        if c == cmd + 1 and len(d) > 16:
            return len(d), hashlib.sha1(d).hexdigest()[:12]
    return None, None


def fmt(cmd, data):
    return "0x%02X len=%d %s" % (cmd, len(data), data.hex() if data else "-")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.3.50")
    ap.add_argument("--port", type=int, default=20140)
    ap.add_argument("--password", default="12345678")
    ap.add_argument("--client-id", default="maoha-scan-01")
    ap.add_argument("--from", dest="lo", type=lambda x: int(x, 0), default=0x00)
    ap.add_argument("--to", dest="hi", type=lambda x: int(x, 0), default=0xFF)
    ap.add_argument("--wait", type=float, default=1.0, help="每条命令的收集窗口（秒）")
    ap.add_argument("--data-len", type=int, default=0, help="载荷长度（全 0x00）")
    ap.add_argument("--check-every", type=int, default=16, help="每 N 条做一次存活检查")
    ap.add_argument("--no-fingerprint", action="store_true", help="关闭 0x15 配置指纹校验")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--out", default="scan_result.json")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--skip-extra", default="", help="额外跳过的命令，逗号分隔，如 0x30,0x31")
    args = ap.parse_args()

    skip = set(SKIP_ALWAYS)
    for tok in args.skip_extra.split(","):
        tok = tok.strip()
        if tok:
            skip.add(int(tok, 0))

    results = {}
    if args.resume and os.path.exists(args.out):
        with open(args.out, "r", encoding="utf-8") as f:
            results = json.load(f)

    print("扫描 %s:%d  命令 0x%02X-0x%02X  载荷 %d 字节  窗口 %.1fs" %
          (args.host, args.port, args.lo, args.hi, args.data_len, args.wait))
    print("跳过：%s" % ", ".join("0x%02X" % c for c in sorted(skip)))

    s = r = None
    base_state = None
    base_fp = None
    hits = []
    t0 = time.time()

    def ensure():
        nonlocal s, r, base_state, base_fp
        for attempt in range(3):
            try:
                s, r, ok, frames = connect(args.host, args.port, args.client_id,
                                           args.password, args.timeout)
                if not ok:
                    print("  认证未通过，应答：%s" % " | ".join(fmt(c, d) for c, d in frames))
                if base_state is None:
                    base_state = read_switch(s, r)
                    print("  初始开关状态：%s" % base_state)
                if base_fp is None and not args.no_fingerprint:
                    ln, fp = read_config_fp(s, r)
                    base_fp = (ln, fp)
                    print("  配置指纹：%s（%s 字节）" % (fp, ln))
                return True
            except OSError as e:
                print("  连接失败（%d/3）：%s" % (attempt + 1, e))
                time.sleep(1.5)
        return False

    if not ensure():
        return 5

    payload = bytes(args.data_len)
    n = 0
    try:
        for cmd in range(args.lo, args.hi + 1):
            if cmd in skip:
                continue
            if str(cmd) in results:
                continue

            try:
                s.sendall(pkt(cmd, payload))
            except OSError as e:
                print("0x%02X 发送失败：%s" % (cmd, e))
                results[str(cmd)] = {"result": "send_fail", "err": str(e)}
                if not ensure():
                    break
                continue

            frames, closed = r.collect(args.wait)
            entry = {
                "cmd": "0x%02X" % cmd,
                "name": KNOWN.get(cmd, ""),
                "frames": [{"cmd": "0x%02X" % c, "hex": d.hex(), "len": len(d)} for c, d in frames],
            }

            if frames:
                line = "  ".join(fmt(c, d) for c, d in frames)
                print("0x%02X  <- %s" % (cmd, line))
                entry["result"] = "answer"
                hits.append((cmd, frames))
            else:
                entry["result"] = "silent"

            if closed:
                entry["result"] = "disconnect"
                entry["frames"].append({"note": "连接被设备关闭"})
                print("0x%02X  !! 设备断开连接" % cmd)
                results[str(cmd)] = entry
                if not ensure():
                    print("重连失败，中止")
                    break
            else:
                results[str(cmd)] = entry

            n += 1
            if args.check_every and n % args.check_every == 0:
                st = read_switch(s, r)
                if st is None:
                    print("  存活检查：无应答，重连")
                    if not ensure():
                        break
                elif base_state is not None and st != base_state:
                    print("\n!! 0x%02X 改变了开关状态 %s -> %s，按原值回滚" % (cmd, base_state, st))
                    s.sendall(pkt(0x0B, bytes([base_state])))
                    r.collect(1.0)
                    results.setdefault("__alert__", []).append(
                        {"cmd": "0x%02X" % cmd, "changed": [base_state, st]})
                    break
                else:
                    print("  …已扫 %d 条，设备状态正常（%s）" % (n, st))
                if not args.no_fingerprint and base_fp and base_fp[1]:
                    ln, fp = read_config_fp(s, r)
                    if fp and fp != base_fp[1]:
                        print("\n!! 0x%02X 之后配置块变了（%s -> %s），中止" % (cmd, base_fp[1], fp))
                        results.setdefault("__alert__", []).append(
                            {"cmd": "0x%02X" % cmd, "config_changed": [base_fp[1], fp]})
                        break
                with open(args.out, "w", encoding="utf-8") as f:
                    json.dump(results, f, ensure_ascii=False, indent=1)
    except KeyboardInterrupt:
        print("\n中断")
    finally:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)
        try:
            if s:
                s.close()
        except OSError:
            pass

    print("\n" + "=" * 56)
    print("扫完 %d 条，用时 %.0f 秒，有应答 %d 条" % (n, time.time() - t0, len(hits)))
    if hits:
        unknown = [(c, f) for c, f in hits if c not in KNOWN]
        print("其中未知命令 %d 条：" % len(unknown))
        for c, f in unknown:
            print("  0x%02X  %s" % (c, "  ".join(fmt(a, b) for a, b in f)))
        print("\n已知命令的应答（用于对照）：")
        for c, f in hits:
            if c in KNOWN:
                print("  0x%02X %-14s %s" % (c, KNOWN[c], "  ".join(fmt(a, b) for a, b in f)))
    print("结果已写入 %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
