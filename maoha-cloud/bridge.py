#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
猫哈 设备侧桥接（跑在家里有局域网权限的机器上）

作用：
    猫哈主机自己不会连我们的服务器（它的固件里写死的是已经关闭的官方域名），
    所以由这个程序冒充主机登录中继，把中继转来的字节原样送给主机的 20140 端口，
    再把主机的回包原样送回中继。这样手机 App 在外面就能通过服务器控制插座，
    既不需要虚拟局域网，也不需要家里开端口。

链路：
    App --(BB 05)--> 中继 --(内层裸帧)--> 本程序 --(TCP 20140)--> 猫哈主机

用法：
    ./bridge.py --relay 1.2.3.4:10003 --hub 192.168.2.50
    ./bridge.py --relay 1.2.3.4:10003 --hub 192.168.2.50 --device-id EEEEE-FFFFF-GGGGG-HHHHH
    ./bridge.py --relay 1.2.3.4:10003 --hub 192.168.2.50 --auto-id      # 自动从 UDP 发现取 id
    ./bridge.py --relay 1.2.3.4:10003 --hub 192.168.2.50 -v             # 打印每帧

注意：
    中继是单进程单设备号，同一个 deviceId 重复登录会顶掉上一条（这是特性，方便重启接管）。
"""

import argparse
import asyncio
import logging
import signal
import socket
import struct
import sys
import time

FRAME_START = 0xBB
FRAME_END = 0xEE
ID_LEN = 40

RELAY_LOGIN = 0x00
RELAY_LOGIN_ACK = 0x01
RELAY_QUERY = 0x02           # 问中继"这台设备在不在线"，顺带给链路做保活
RELAY_QUERY_ACK = 0x03
RELAY_TO_DEVICE = 0x05
RELAY_FROM_DEVICE = 0x07
RELAY_OFFLINE = 0x09

HUB_HANDSHAKE = 0x1D
HUB_HANDSHAKE_ACK = 0x1E
HUB_HEARTBEAT = 0x57
HUB_HEARTBEAT_ACK = 0x58

HUB_SILENT_LIMIT = 60        # 主机 60 秒无任何数据就重建连接（心跳 20 秒一次，约 3 次）

# 中继侧同样要盯：家里换 IP、光猫重播、代理链路抖动时，这条 TCP 会停在 ESTAB
# 却再也收不到东西，而且内核要两小时才肯报错。之前就是这么卡了 15 分钟——
# 中继显示在线、下发全进黑洞、桥接自己毫不知情。这里主动发查询探活。
RELAY_HEARTBEAT_INTERVAL = 10
# 家宽到境外 VPS 偶尔会有整段「黑洞」：包全丢、连接还在，但两边都收不到东西。
# 2026-10-20 实测国内目标 0% 丢包、只有到香港这段每隔 2~3 分钟黑一次，单次约 2 分钟。
# 黑洞只能靠换连接绕开（实测重连后立刻恢复），所以把检测压到 45 秒：
# 留 4 次心跳余量，正常抖动不会误杀，真黑了半分钟内就能拉回来。
RELAY_SILENT_LIMIT = 45

log = logging.getLogger("bridge")


def frame(ftype: int, payload: bytes) -> bytes:
    return bytes([FRAME_START, ftype]) + struct.pack("<H", len(payload)) + payload + bytes([FRAME_END])


def pkt(cmd: int, data: bytes = b"") -> bytes:
    return struct.pack("<II", cmd, len(data)) + data


def fixed(s: str, n: int) -> bytes:
    return s.encode()[:n].ljust(n, b"\x00")


# ---------------- 自动取 deviceId ----------------

def discover_id(host: str, port: int = 18009, timeout: float = 3.0):
    """向主机单播 SEARCH，从回包里取前 40 字节的设备标识"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(b"SEARCH", (host, port))
        data, _ = s.recvfrom(2048)
    except socket.timeout:
        return None
    finally:
        s.close()
    if len(data) < ID_LEN:
        return None
    raw = data[:ID_LEN].rstrip(b"\x00")
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


# ---------------- 桥接主体 ----------------

class Bridge:
    def __init__(self, args):
        self.relay_host, self.relay_port = args.relay
        self.hub_host, self.hub_port = args.hub
        self.device_id = args.device_id
        self.password = args.password
        self.client_id = args.client_id
        self.verbose = args.verbose
        self.retry = 3.0
        self.fwmark = getattr(args, "fwmark", 0) or 0
        self.last_hub_rx = time.monotonic()   # 主机最后一次有数据的时刻，用于掉线看门狗
        self.last_relay_rx = time.monotonic()  # 中继最后一次有数据的时刻，同上

    # -------- 中继侧 --------
    async def _open_marked(self, host, port, mark):
        """带 SO_MARK 的连接：让内核按策略路由绕开 TUN 代理，直连中继。

        家里那台机器装了 mihomo 的 TUN 模式，所有出站默认被导进 utun。代理链路
        对长连接并不友好——实测心跳会成片积压、几十秒收不到包，桥接就被迫重连。
        打上代理自己用来防环的 mark（0x80000）后走 main 表直连，219ms 稳定。
        """
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        except OSError as e:
            sock.close()
            log.warning("设置 SO_MARK 失败（%s），改走默认路径", e)
            return await asyncio.open_connection(host, port)
        sock.setblocking(False)
        try:
            await loop.sock_connect(sock, (host, port))
        except Exception:
            sock.close()
            raise
        return await asyncio.open_connection(sock=sock)

    async def open_relay(self):
        if self.fwmark:
            r, w = await self._open_marked(self.relay_host, self.relay_port, self.fwmark)
        else:
            r, w = await asyncio.open_connection(self.relay_host, self.relay_port)
        sock = w.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                # 这条连接是经代理（mihomo/Clash TUN）出去的，代理只转发应用层
                # 字节流，keepalive 探测包到不了对端，设短了会把自己判死。
                # 探活靠 relay_heartbeat 的 0x02，这里只保留很松的内核兜底。
                for name, val in (("TCP_KEEPIDLE", 300), ("TCP_KEEPINTVL", 30),
                                  ("TCP_KEEPCNT", 3), ("TCP_USER_TIMEOUT", 90000)):
                    opt = getattr(socket, name, None)
                    if opt is not None:
                        sock.setsockopt(socket.IPPROTO_TCP, opt, val)
            except OSError:
                pass
        # 和 App 完全一致的登录帧：40 字节 id + 1 字节 0
        w.write(frame(RELAY_LOGIN, fixed(self.device_id, ID_LEN) + b"\x00"))
        await w.drain()
        log.info("已连接中继 %s:%d，登录 as %s", self.relay_host, self.relay_port, self.device_id)

        # 等登录应答
        buf = bytearray()
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                chunk = await asyncio.wait_for(r.read(512), timeout=max(0.1, deadline - time.time()))
            except asyncio.TimeoutError:
                continue
            if not chunk:
                raise ConnectionError("中继在登录应答前关闭连接")
            buf += chunk
            while len(buf) >= 5:
                if buf[0] != FRAME_START:
                    del buf[0]
                    continue
                plen = buf[2] | (buf[3] << 8)
                total = 5 + plen
                if len(buf) < total:
                    break
                ftype = buf[1]
                payload = bytes(buf[4:4 + plen])
                del buf[:total]
                if ftype == RELAY_LOGIN_ACK:
                    log.info("中继登录成功")
                    # 把剩余字节塞回读取缓冲较麻烦，这里直接丢弃（登录阶段不该有别的帧）
                    return r, w
        raise ConnectionError("中继没有回应登录")

    # -------- 主机侧 --------
    async def open_hub(self):
        r, w = await asyncio.open_connection(self.hub_host, self.hub_port)
        w.write(pkt(HUB_HANDSHAKE, fixed(self.client_id, 40) + fixed(self.password, 16)))
        await w.drain()
        try:
            head = await asyncio.wait_for(r.readexactly(8), timeout=8)
        except asyncio.TimeoutError:
            raise ConnectionError("主机没有回应认证握手（密码错或设备忙）")
        cmd, n = struct.unpack("<II", head)
        body = b""
        if n:
            body = await asyncio.wait_for(r.readexactly(n), timeout=5)
        if cmd != HUB_HANDSHAKE_ACK:
            raise ConnectionError("主机握手应答异常 0x%02X" % cmd)
        if body[:1] not in (b"\x00",):
            raise ConnectionError("主机认证失败（检查 --password，默认 12345678）")
        log.info("主机 %s:%d 认证成功", self.hub_host, self.hub_port)
        return r, w

    # -------- 泵 --------
    async def pump_relay_to_hub(self, reader, writer, tag: str):
        """中继->主机。

        中继下发的通常是剥好信封的裸 cmd+len+data，直接转给主机；但它偶尔会发
        自己的控制帧（0x03 查询应答、0x09 离线通知）。这些绝不能落到主机上——
        设备协议里 0x03 是「改名」、0x09 是「读开关」，照抄进去会把设备名改坏。
        所以这里按首字节区分两种流：0xBB 开头当帧解析，其余当裸数据透传。
        """
        buf = bytearray()
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            if not chunk:
                log.info("[%s] 对端关闭", tag)
                return
            self.last_relay_rx = time.monotonic()
            buf.extend(chunk)
            out = bytearray()
            while buf:
                if buf[0] != FRAME_START:
                    out.extend(buf)
                    buf.clear()
                    break
                if len(buf) < 5:
                    break
                plen = buf[2] | (buf[3] << 8)
                if plen > 0xC00:
                    # 裸数据恰好以 0xBB 开头，不是一个帧：当普通字节放过去
                    out.append(buf[0])
                    del buf[0]
                    continue
                total = 5 + plen
                if len(buf) < total:
                    break
                ftype = buf[1]
                del buf[:total]
                if ftype == RELAY_QUERY_ACK:
                    continue                       # 自己心跳的回包
                if ftype == RELAY_OFFLINE:
                    log.warning("中继回离线通知（本连接可能已被新连接顶替）")
                    continue
                log.debug("[%s] 丢弃中继控制帧 0x%02X", tag, ftype)
            if out:
                writer.write(bytes(out))
                await writer.drain()
                if self.verbose:
                    log.info("[%s] %d 字节 %s", tag, len(out), bytes(out[:32]).hex())

    async def pump_hub_to_relay(self, reader, writer, tag: str):
        """主机->中继：主机吐的是裸 cmd+len+data，必须按 0x07 帧重新封装。

        中继对每条连接只认一种模式（首字节 0xBB 就按帧解析），登录用的是帧，
        所以后面所有上行也必须是帧，否则会逐字节失步。
        """
        buf = bytearray()
        dev = fixed(self.device_id, ID_LEN)
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            if not chunk:
                log.info("[%s] 对端关闭", tag)
                return
            self.last_hub_rx = time.monotonic()
            buf.extend(chunk)
            while len(buf) >= 8:
                cmd, n = struct.unpack("<II", buf[:8])
                if n > 0xC00 * 16:
                    log.warning("[%s] 长度异常 cmd=0x%02X len=%d，清空缓冲", tag, cmd, n)
                    buf.clear()
                    break
                if len(buf) < 8 + n:
                    break
                data = bytes(buf[8:8 + n])
                del buf[:8 + n]
                if cmd == HUB_HEARTBEAT_ACK:
                    # 这是本程序自己发的保活心跳的回包，App 没发过，别转给它
                    continue
                inner = struct.pack("<II", cmd, len(data)) + data
                writer.write(frame(0x07, dev + struct.pack("<H", len(inner)) + inner))
                await writer.drain()
                if self.verbose:
                    log.info("[%s] 上行 cmd=0x%02X len=%d", tag, cmd, len(data))

    async def heartbeat(self, hub_writer):
        """给主机发保活心跳。存活判定交给独立的 watchdog，这里只负责发。"""
        while True:
            await asyncio.sleep(20)
            try:
                hub_writer.write(pkt(HUB_HEARTBEAT))
                await asyncio.wait_for(hub_writer.drain(), timeout=10)
            except Exception:
                return

    async def relay_heartbeat(self, relay_w):
        """给中继发查询做保活，用它的 0x03 回包当脉搏（更新 last_relay_rx）。"""
        while True:
            await asyncio.sleep(RELAY_HEARTBEAT_INTERVAL)
            try:
                relay_w.write(frame(RELAY_QUERY, fixed(self.device_id, ID_LEN)))
                await asyncio.wait_for(relay_w.drain(), timeout=10)
            except Exception:
                return

    async def watchdog(self):
        """纯计时看门狗：只读时间戳，不做任何 IO。

        以前把判定写在心跳协程里，问题很大：宽带换 IP 后 socket 变僵尸，
        内核发送队列满了，`await drain()` 永久挂起——心跳协程卡死在里面，
        看门狗跟着一起停摆，于是连接挂着不动、中继侧却早已无此连接，
        表现就是"设备一直离线，进程看着还活着"。
        实测 2026-10-20 12:07 换 IP 后卡了 11 分钟没有自愈。
        """
        while True:
            await asyncio.sleep(5)
            now = time.monotonic()
            silent = now - self.last_relay_rx
            if silent > RELAY_SILENT_LIMIT:
                log.warning("中继已 %.0f 秒没有任何数据，重建连接", silent)
                raise RuntimeError("中继无响应 %.0f 秒" % silent)
            silent = now - self.last_hub_rx
            if silent > HUB_SILENT_LIMIT:
                log.warning("主机已 %.0f 秒没有任何数据，重建连接", silent)
                raise RuntimeError("主机无响应 %.0f 秒" % silent)

    async def session(self):
        relay_r, relay_w = await self.open_relay()
        hub_r, hub_w = await self.open_hub()
        tasks = [
            asyncio.create_task(self.pump_relay_to_hub(relay_r, hub_w, "app->hub")),
            asyncio.create_task(self.pump_hub_to_relay(hub_r, relay_w, "hub->app")),
            asyncio.create_task(self.heartbeat(hub_w)),
            asyncio.create_task(self.relay_heartbeat(relay_w)),
            asyncio.create_task(self.watchdog()),
        ]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            for t in done:
                if not t.cancelled() and t.exception() is not None:
                    log.info("会话结束：%s", t.exception())
            for t in pending:
                try:
                    await t
                except (asyncio.CancelledError, Exception):
                    pass
        finally:
            for w in (relay_w, hub_w):
                try:
                    w.close()
                except Exception:
                    pass

    async def run(self):
        while True:
            try:
                await self.session()
                log.info("%.1f 秒后重连", self.retry)
            except asyncio.CancelledError:
                raise
            except Exception as e:                                  # noqa: BLE001
                log.warning("会话中断：%s（%.1f 秒后重连）", e, self.retry)
            await asyncio.sleep(self.retry)


def parse_hostport(s: str, default_port: int = 0):
    if ":" in s:
        h, p = s.rsplit(":", 1)
        return h, int(p)
    return s, default_port


def main():
    ap = argparse.ArgumentParser(description="猫哈设备侧桥接（让 App 从外网经服务器控制插座）")
    ap.add_argument("--relay", required=True, help="中继地址，如 1.2.3.4:10003")
    ap.add_argument("--hub", required=True, help="猫哈主机地址，如 192.168.2.50（可带 :port）")
    ap.add_argument("--device-id", help="主机的 40 字节设备标识，配合 --auto-id 可省略")
    ap.add_argument("--auto-id", action="store_true", help="通过 UDP 18009 单播发现自动取 deviceId")
    ap.add_argument("--password", default="12345678", help="主机控制密码，默认 12345678")
    ap.add_argument("--client-id", default="maoha-bridge-01", help="连接主机时用的客户端标识")
    ap.add_argument("-v", "--verbose", action="store_true", help="打印每帧")
    ap.add_argument("--fwmark", type=lambda s: int(s, 0), default=0,
                    help="给连中继的 socket 打 fwmark，绕开 TUN 代理直连（如 0x80000）")
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )

    args.relay = parse_hostport(args.relay, 10003)
    args.hub = parse_hostport(args.hub, 20140)

    if not args.device_id:
        if not args.auto_id:
            log.error("必须给 --device-id，或者加 --auto-id 让程序自己发现")
            return 2
        log.info("正在通过 UDP 发现 %s 的设备标识 ...", args.hub[0])
        dev = discover_id(args.hub[0])
        if not dev:
            log.error("没发现设备，确认主机在线且 %s 可达", args.hub[0])
            return 3
        args.device_id = dev
        log.info("发现设备标识：%s", dev)

    bridge = Bridge(args)

    async def runner():
        task = asyncio.create_task(bridge.run())
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        done, _ = await asyncio.wait([asyncio.create_task(stop.wait()), task],
                                     return_when=asyncio.FIRST_COMPLETED)
        task.cancel()

    try:
        asyncio.run(runner())
    except KeyboardInterrupt:
        pass
    log.info("桥接已退出")
    return 0


if __name__ == "__main__":
    sys.exit(main())
