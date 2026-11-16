#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ARP 探针：把一台设备「以为的网关」临时指向本机，从而看清它往外发了什么。
结束后自动还原 ARP 与 iptables 规则，全程只针对单台设备。

用途：判断猫哈插座是否在主动连官方云（TCP 10003）、查的是哪个域名（UDP 53）。

用法：
  sudo python3 arp_probe.py --iface eth0 --victim 192.168.3.50 \
       --gateway 192.168.3.1 --seconds 90 --forward

注意：
  * 只对 --victim 这一台生效，其它主机不受影响；
  * 抓到的是「上行」方向，足够判断它想连谁；
  * 脚本退出（包括 Ctrl-C）都会还原，最长影响就是 --seconds 秒。
"""
import argparse
import signal
import socket
import struct
import subprocess
import sys
import time

ETH_P_ALL = 0x0003
ETH_P_ARP = 0x0806
ETH_P_IP = 0x0800


def mac2b(m):
    return bytes(int(x, 16) for x in m.split(":"))


def b2mac(b):
    return ":".join("%02x" % x for x in b)


def read_mac(iface):
    with open("/sys/class/net/%s/address" % iface) as f:
        return mac2b(f.read().strip())


def read_ip(iface):
    out = subprocess.check_output(["ip", "-4", "-o", "addr", "show", "dev", iface],
                                  text=True)
    for tok in out.split():
        if "/" in tok:
            return tok.split("/")[0]
    raise RuntimeError("拿不到 %s 的 IPv4" % iface)


def neigh_mac(ip):
    out = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True).stdout
    for tok in out.split():
        if tok.count(":") == 5:
            return mac2b(tok)
    return None


def arp_frame(dst_mac, src_mac, sender_ip, sender_mac, target_ip, target_mac):
    """构造 ARP reply（op=2）：告诉 target_ip 的拥有者「sender_ip 在 sender_mac」。"""
    return (dst_mac + src_mac + struct.pack("!H", ETH_P_ARP) +
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) +
            sender_mac + socket.inet_aton(sender_ip) +
            target_mac + socket.inet_aton(target_ip))


class Probe:
    def __init__(self, iface, victim, gateway, seconds, do_forward, quiet):
        self.iface = iface
        self.victim = victim
        self.gateway = gateway
        self.seconds = seconds
        self.do_forward = do_forward
        self.quiet = quiet
        self.my_mac = read_mac(iface)
        self.my_ip = read_ip(iface)
        self.victim_mac = None
        self.gw_mac = neigh_mac(gateway)
        self.sock = None
        self.rules = []
        self.v4 = socket.inet_aton(victim)
        self.n = 0
        self.hits = 0

    # ---------- iptables ----------
    def _ipt(self, *args):
        return subprocess.run(["iptables"] + list(args), capture_output=True, text=True)

    def forward_on(self):
        # 让这台设备被本机转发时不被 DEVCTL 链丢掉
        self._ipt("-I", "FORWARD", "1", "-s", self.victim, "-j", "ACCEPT")
        self.rules.append(("-s", self.victim))
        self._ipt("-I", "FORWARD", "2", "-d", self.victim, "-j", "ACCEPT")
        self.rules.append(("-d", self.victim))

    def forward_off(self):
        while self.rules:
            key = self.rules.pop()
            self._ipt("-D", "FORWARD", *key, "-j", "ACCEPT")

    # ---------- ARP ----------
    def poison(self, gw_mac):
        if self.victim_mac is None:
            return
        f = arp_frame(self.victim_mac, gw_mac, self.gateway, gw_mac,
                      self.victim, self.victim_mac)
        self.sock.send(f)

    def restore(self):
        if self.victim_mac and self.gw_mac:
            # 告诉设备：网关真正的 MAC 是这个
            f = arp_frame(self.victim_mac, self.gw_mac, self.gateway, self.gw_mac,
                          self.victim, self.victim_mac)
            for _ in range(3):
                self.sock.send(f)
                time.sleep(0.2)
            # 顺便告诉网关：这台设备的 MAC 还是它自己（清掉本机造成的错位）
            f2 = arp_frame(self.gw_mac, self.victim_mac, self.victim, self.victim_mac,
                           self.gateway, self.gw_mac)
            self.sock.send(f2)

    # ---------- 抓包 ----------
    def describe(self, pkt):
        off = 12
        et = struct.unpack("!H", pkt[off:off + 2])[0]
        if et == 0x8100:
            off += 4
            et = struct.unpack("!H", pkt[off:off + 2])[0]
        if et != ETH_P_IP:
            if et == ETH_P_ARP:
                return "ARP " + b2mac(pkt[22:28]) + " " + socket.inet_ntoa(pkt[28:32]) + \
                       " -> " + b2mac(pkt[32:38]) + " " + socket.inet_ntoa(pkt[38:42])
            return None
        ihl = (pkt[off + 2] & 0x0F) * 4
        proto = pkt[off + 9]
        src = pkt[off + 12:off + 16]
        dst = pkt[off + 16:off + 20]
        if src != self.v4:
            return None
        l4 = off + ihl
        sport, dport = struct.unpack("!HH", pkt[l4:l4 + 4])
        if proto == 6:
            fl = pkt[l4 + 13]
            names = [n for b, n in ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"),
                                    (0x04, "RST")) if fl & b]
            return "TCP  %s:%d -> %s:%d  %s" % (
                socket.inet_ntoa(src), sport, socket.inet_ntoa(dst), dport,
                ",".join(names) or "-")
        if proto == 17:
            return "UDP  %s:%d -> %s:%d  %d 字节" % (
                socket.inet_ntoa(src), sport, socket.inet_ntoa(dst), dport,
                struct.unpack("!H", pkt[off + 2:off + 4])[0] - ihl - 8)
        return "IP proto=%d -> %s" % (proto, socket.inet_ntoa(dst))

    def run(self):
        if not self.gw_mac:
            print("拿不到网关 %s 的 MAC，先用 ping 探一下" % self.gateway)
            subprocess.run(["ping", "-c", "1", "-W", "1", self.gateway], capture_output=True)
            self.gw_mac = neigh_mac(self.gateway)
        if not self.gw_mac:
            print("仍然拿不到网关 MAC，放弃")
            return 3

        subprocess.run(["ping", "-c", "1", "-W", "1", self.victim], capture_output=True)
        self.victim_mac = neigh_mac(self.victim) or self.victim_mac
        print("本机 %s %s" % (self.my_ip, b2mac(self.my_mac)))
        print("设备 %s %s" % (self.victim, b2mac(self.victim_mac) if self.victim_mac else "?"))
        print("网关 %s %s" % (self.gateway, b2mac(self.gw_mac)))
        print("开始伪装 %d 秒，期间这台设备的出站流量会经过本机\n" % self.seconds, flush=True)

        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self.sock.bind((self.iface, socket.htons(ETH_P_ALL)))
        self.sock.settimeout(0.5)

        if self.do_forward:
            self.forward_on()

        end = time.time() + self.seconds
        last_arp = 0.0
        while time.time() < end:
            if time.time() - last_arp > 1.0:
                self.poison(self.my_mac)
                last_arp = time.time()
            try:
                pkt, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            if addr[2] == socket.PACKET_OUTGOING:
                continue
            line = self.describe(pkt)
            if line is None:
                continue
            if pkt[6:12] == self.victim_mac and pkt[12:14] == b"\x08\x06":
                pass
            self.n += 1
            if not self.quiet:
                print("%6.1fs  %s" % (self.seconds - (end - time.time()), line), flush=True)

        self.restore()
        if self.do_forward:
            self.forward_off()
        print("\n抓到 %d 个上行包，已还原 ARP 与防火墙规则" % self.n)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="eth0")
    ap.add_argument("--victim", required=True)
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--seconds", type=float, default=90)
    ap.add_argument("--forward", action="store_true",
                    help="临时放行该设备的转发，避免测试期间它断网")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()

    p = Probe(a.iface, a.victim, a.gateway, a.seconds, a.forward, a.quiet)

    def bye(sig, frm):
        print("\n收到信号，还原中…")
        try:
            p.restore()
            if p.do_forward:
                p.forward_off()
        finally:
            sys.exit(0)

    signal.signal(signal.SIGINT, bye)
    signal.signal(signal.SIGTERM, bye)
    return p.run()


if __name__ == "__main__":
    sys.exit(main())
