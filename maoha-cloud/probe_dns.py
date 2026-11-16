#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
猫哈主机 云端行为探针（DNS 侧）

为什么需要它：
    设备固件里写死的是 zn1.maoha.com:10003。官方云停服后，只要它还在自己
    重连，就说明"让设备直连你的中继"这条路可行——能省掉家里那台 bridge.py。
    但要先确认两件事，否则改了 DNS 也是白改：
        1) 固件到底是查域名，还是硬编码 IP？
        2) 它真的会在启动/断线后重新解析吗？

做法：
    把这台机器当 DNS 服务器（或让路由器把 zn1.maoha.com 指过来），先起探针，
    再给设备上电。所有查询都会打印，命中目标域名时直接返回你的中继 IP。

用法：
    # Linux / 路由器（需要 53 权限）
    sudo python3 probe_dns.py --answer-ip 1.2.3.4 --device-hint 192.168.2.50

    # Windows（管理员 PowerShell）
    python probe_dns.py --answer-ip 1.2.3.4 --device-hint 192.168.2.50

    # 53 被占用的排查
    ss -lunp | grep ':53'                 # Linux
    netstat -ano | findstr ':53'          # Windows

判定标准：
    ✅ 命中 zn1.maoha.com  -> 固件走域名，DNS 劫持可行，设备会直连你的中继
    只有其他域名           -> 固件很可能硬编码 IP，改用 DNAT 重定向
    一条查询都没有          -> 设备的 DNS 不走这台机器，或它压根不连云

注意：TTL 故意给 30 秒，方便以后改指向时快速生效。
"""

import argparse
import socket
import struct
import sys
import time
from datetime import datetime

TARGET_DEFAULT = "zn1.maoha.com"
ANSWER_TTL = 30


def log(msg: str):
    print("[%s] %s" % (datetime.now().strftime("%H:%M:%S"), msg), flush=True)


def parse_name(data: bytes, off: int):
    """解析 DNS 报文里的域名（question 段不会有压缩指针）"""
    labels = []
    while True:
        if off >= len(data):
            raise ValueError("报文截断")
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            raise ValueError("question 段出现压缩指针，不支持")
        labels.append(data[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n
        if off > 512:
            raise ValueError("域名过长")
    return ".".join(labels).lower(), off


def build_a_reply(query: bytes, ip: str, qend: int) -> bytes:
    """原样回带 question，再附一条 A 记录"""
    qid = query[:2]
    question = query[12:qend]
    header = qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)   # QR/RD/RA + 1 问 1 答
    answer = struct.pack(">H", 0xC00C)                          # 指向 question 的名字
    answer += struct.pack(">HHIH", 1, 1, ANSWER_TTL, 4)          # type A / IN / ttl / rdlen
    answer += socket.inet_aton(ip)
    return header + question + answer


def build_empty_reply(query: bytes, qend: int, rcode: int = 0) -> bytes:
    """没有答案的应答（NXDOMAIN 或 NOERROR/空）"""
    qid = query[:2]
    question = query[12:qend]
    header = qid + struct.pack(">HHHHH", 0x8180 | rcode, 1, 0, 0, 0)
    return header + question


def forward(query: bytes, upstream: str, timeout: float = 2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(query, (upstream, 53))
        return s.recvfrom(4096)[0]
    except (socket.timeout, OSError):
        return None
    finally:
        s.close()


class Probe:
    def __init__(self, target: str, answer_ip: str, upstream: str,
                 forward_enabled: bool, device_hint: str):
        self.target = target.rstrip(".").lower()
        self.answer_ip = answer_ip
        self.upstream = upstream
        self.forward_enabled = forward_enabled
        self.device_hint = device_hint
        self.hits = 0
        self.total = 0
        self.seen = {}          # 源 IP -> 查询次数
        self.hit_ips = set()

    def handle(self, data: bytes, addr):
        src = addr[0]
        try:
            name, off = parse_name(data, 12)
            if off + 4 > len(data):
                return None
            qtype, qclass = struct.unpack(">HH", data[off:off + 4])
            qend = off + 4
        except (ValueError, IndexError):
            return None

        if qclass != 1:
            return None

        self.total += 1
        self.seen[src] = self.seen.get(src, 0) + 1
        tag = "  <-- 设备" if src == self.device_hint else ""

        if name == self.target:
            self.hits += 1
            self.hit_ips.add(src)
            qtype_name = {1: "A", 28: "AAAA", 5: "CNAME"}.get(qtype, str(qtype))
            if qtype == 1:
                log("✅ 命中 %s %s  <- %s%s  应答 %s" % (name, qtype_name, src, tag, self.answer_ip))
                return build_a_reply(data, self.answer_ip, qend)
            log("⚠️  命中 %s 但查询类型是 %s（非 A），按空应答处理  <- %s%s"
                % (name, qtype_name, src, tag))
            return build_empty_reply(data, qend)

        # AAAA 之类对 IoT 没意义，别打扰上游
        if qtype == 28:
            return build_empty_reply(data, qend)

        log("    查询 %s  <- %s%s" % (name, src, tag))
        if self.forward_enabled and self.upstream:
            reply = forward(data, self.upstream)
            if reply:
                return reply
        return build_empty_reply(data, qend)


def summary(probe: Probe):
    log("---- 汇总：共 %d 次查询，命中目标 %d 次 ----" % (probe.total, probe.hits))
    if probe.seen:
        for ip, n in sorted(probe.seen.items(), key=lambda kv: -kv[1]):
            mark = "  [目标域名]" if ip in probe.hit_ips else ""
            log("    %-16s %5d 次%s" % (ip, n, mark))
    if probe.hits:
        log("结论：固件走域名，DNS 劫持方案成立，可以撤掉 bridge.py")
    elif probe.total:
        log("结论：没有任何客户端查询 %s，可能硬编码 IP —— 改用 DNAT 重定向" % probe.target)
    else:
        log("结论：没收到任何查询，这台机器不在设备的 DNS 路径上")


def main():
    ap = argparse.ArgumentParser(description="猫哈主机云端行为探针（DNS 侧）")
    ap.add_argument("--listen", default="0.0.0.0", help="监听地址，默认 0.0.0.0")
    ap.add_argument("--dns-port", type=int, default=53, help="监听端口，默认 53")
    ap.add_argument("--target", default=TARGET_DEFAULT, help="要盯的域名")
    ap.add_argument("--answer-ip", required=True, help="命中时返回的 IP（你的中继公网地址）")
    ap.add_argument("--upstream", default="223.5.5.5", help="其他域名的上游 DNS，默认 223.5.5.5")
    ap.add_argument("--no-forward", action="store_true", help="不转发上游，其他域名一律空应答")
    ap.add_argument("--device-hint", default="", help="设备 IP，用于在日志里打标记")
    args = ap.parse_args()

    probe = Probe(args.target, args.answer_ip, args.upstream,
                  not args.no_forward, args.device_hint)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((args.listen, args.dns_port))
    except OSError as e:
        log("绑定 %s:%d 失败：%s" % (args.listen, args.dns_port, e))
        log("53 端口可能被占用；Linux 用 'ss -lunp | grep :53'，Windows 用 'netstat -ano | findstr :53'")
        sys.exit(1)

    log("探针已启动 %s:%d，盯 %s -> %s，上游 %s"
        % (args.listen, args.dns_port, probe.target, args.answer_ip,
           args.upstream if not args.no_forward else "（不转发）"))
    log("现在去给设备断电重启，等它发起查询……Ctrl+C 结束并打印汇总")

    try:
        while True:
            data, addr = sock.recvfrom(4096)
            reply = probe.handle(data, addr)
            if reply:
                sock.sendto(reply, addr)
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()
        summary(probe)


if __name__ == "__main__":
    main()
