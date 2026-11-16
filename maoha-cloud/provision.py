#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
猫哈插座 UDP 广播配网（从 APK 逆向还原）

协议来源：ConfigSearchFragment.configLink() + getLinkIp() + Lkk.run()
  - 把 SSID / 密码的每个字符编码进一个目标 IP 地址
  - 向这些 IP 的 12000 端口发 5 字节载荷 b"maoha"
  - 这些 IP 都不存在，主机发 ARP 请求时会广播到无线侧，
    设备在混杂模式下抓 ARP 包，按 IP 还原出 SSID 与密码
  - 同时向广播地址发 b"mm1"（App 用它告诉设备自己的 IP）

IP 编码（32 位整数 V，按 big-endian 拆成四段）：
  V = 0xFF000000 | (kind << 21) | (total << 15) | (idx << 8) | h
  kind   0=SSID  1=密码
  total  该字符串长度
  idx    字符下标
  h      字符 UTF-8 字节补零到 8 字节后，按小端拼成 int 的低 32 位

用法：
  python3 provision.py --ssid MyHome-2.4G --pwd your-wifi-password
  python3 provision.py --ssid MyHome-2.4G --pwd your-wifi-password --watch
"""
import argparse
import socket
import struct
import sys
import threading
import time

CONFIG_PORT = 0x2EE0          # 12000
PAYLOAD_SSID = b"maoha"       # 配置载荷
PAYLOAD_LINK = b"mm1"         # 链路告知载荷
SEND_GAP = 0.020              # 原版 Thread.sleep(0x14) = 20ms
LINK_GAP = 0.010              # 原版 Thread.sleep(0xa)  = 10ms


def _str_hash(ch):
    """还原 Lla.a(String,8) + Lla.e([B) 的整型结果。"""
    b = ch.encode("utf-8")
    if len(b) < 8:
        b = b + b"\x00" * (8 - len(b))
    elif len(b) > 8:
        b = b[:8]
    h = 0
    for i, byte in enumerate(b):
        h = (h + (byte << ((8 * i) & 31))) & 0xFFFFFFFF
    return h


def encode_ip(kind, total, idx, ch):
    v = 0xFF000000 | (kind << 21) | (total << 15) | (idx << 8) | _str_hash(ch)
    v &= 0xFFFFFFFF
    return "%d.%d.%d.%d" % ((v >> 24) & 0xFF, (v >> 16) & 0xFF,
                            (v >> 8) & 0xFF, v & 0xFF)


def build_targets(ssid, pwd):
    out = []
    for i, ch in enumerate(ssid):
        out.append((0, i, ch, encode_ip(0, len(ssid), i, ch)))
    for i, ch in enumerate(pwd):
        out.append((1, i, ch, encode_ip(1, len(pwd), i, ch)))
    return out


def sender(ssid, pwd, rounds, stop_evt, src_ip=None):
    targets = build_targets(ssid, pwd)
    print("[*] SSID %r 共 %d 字符，密码 %d 字符，目标地址 %d 个"
          % (ssid, len(ssid), len(pwd), len(targets)), flush=True)
    for kind, idx, ch, ip in targets:
        print("    %-4s idx=%-2d %r -> %s"
              % ("SSID" if kind == 0 else "PWD", idx, ch, ip), flush=True)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    if src_ip:
        s.bind((src_ip, 0))

    broad = "255.255.255.255"
    n = 0
    try:
        while not stop_evt.is_set() and (rounds <= 0 or n < rounds):
            n += 1
            for kind, idx, ch, ip in targets:
                if stop_evt.is_set():
                    break
                try:
                    s.sendto(PAYLOAD_SSID, (ip, CONFIG_PORT))
                except OSError:
                    pass
                time.sleep(SEND_GAP)
            try:
                s.sendto(PAYLOAD_LINK, (broad, CONFIG_PORT))
            except OSError:
                pass
            time.sleep(LINK_GAP)
            if n % 5 == 0:
                print("[*] 已发送 %d 轮" % n, flush=True)
    finally:
        s.close()
    print("[*] 发送结束，共 %d 轮" % n, flush=True)


def watcher(stop_evt, timeout):
    """扫 20140，设备一上线就报出 IP。"""
    import concurrent.futures

    t0 = time.time()
    while not stop_evt.is_set() and (time.time() - t0 < timeout):
        def probe(i):
            ip = "192.168.3.%d" % i
            try:
                s = socket.create_connection((ip, 20140), timeout=0.4)
                s.close()
                return ip
            except Exception:
                return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=100) as ex:
            hits = [r for r in ex.map(probe, range(1, 255)) if r]
        if hits:
            print("\n[+] 设备已上线：%s" % hits, flush=True)
            stop_evt.set()
            return hits
        time.sleep(5)
    return []


def main():
    ap = argparse.ArgumentParser(description="猫哈插座 UDP 配网")
    ap.add_argument("--ssid", required=True)
    ap.add_argument("--pwd", default="")
    ap.add_argument("--rounds", type=int, default=0, help="发送轮数，0=直到超时")
    ap.add_argument("--timeout", type=int, default=300, help="总超时秒")
    ap.add_argument("--watch", action="store_true", help="同时扫描 20140 检测上线")
    ap.add_argument("--src", default=None, help="绑定源 IP（多网卡时指定）")
    ap.add_argument("--dry-run", action="store_true", help="只打印编码结果")
    args = ap.parse_args()

    if args.dry_run:
        for kind, idx, ch, ip in build_targets(args.ssid, args.pwd):
            print("%-4s %-2d %r -> %s" % ("SSID" if kind == 0 else "PWD", idx, ch, ip))
        return

    stop_evt = threading.Event()
    th = threading.Thread(target=sender,
                          args=(args.ssid, args.pwd, args.rounds, stop_evt, args.src),
                          daemon=True)
    th.start()

    hits = []
    if args.watch:
        hits = watcher(stop_evt, args.timeout)
        stop_evt.set()
    else:
        t0 = time.time()
        while th.is_alive() and time.time() - t0 < args.timeout:
            time.sleep(1)
        stop_evt.set()

    th.join(timeout=5)
    if hits:
        print("[+] 配网成功，设备 IP：%s" % hits, flush=True)
        return 0
    print("[-] 未检测到设备上线", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
