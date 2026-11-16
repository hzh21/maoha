#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
猫哈智能 自建云端中继（参考实现，单文件、无第三方依赖）

作用：
    手机 App 和设备都主动连到本服务，服务按 deviceId 把两边的数据对拷，
    从而在没有官方云、也没有虚拟局域网的情况下实现外网远程控制。

协议（逆向自 APK 1.5.4，均为小端）：
    帧   = 0xBB | type(1) | payload_len(2, LE) | payload | 0xEE
    0x00 登录        payload = id(40B)
    0x01 登录应答    payload = 0x01                  服务端 -> 客户端
    0x02 查询设备    payload = deviceId(40B)          客户端 -> 服务端
    0x03 查询应答    payload = 在线(1B) + deviceId(40B)
    0x05 下发设备    payload = deviceId(40B) + len(2,LE) + 内层帧
    0x07 设备上行    payload = deviceId(40B) + len(2,LE) + 设备数据
                    设备数据 = cmd(4,LE) + len(4,LE) + data
    0x09 设备离线    payload = deviceId(40B)          服务端 -> 客户端

设备侧连接方式未知（固件私有），因此做了自适应：
    - 首字节是 0xBB  -> 按上面的帧格式解析，再转成 cmd+len+data 给 App
    - 否则           -> 当成裸 cmd(4)+len(4)+data 解析

用法：
    python3 relay.py --bind 0.0.0.0 --port 10003 --verbose
"""

import argparse
import array
import asyncio
import fcntl
import logging
import signal
import socket
import struct
import sys
import time
from collections import defaultdict

SIOCOUTQ = 0x5411              # 内核发送队列里还没被 ACK 的字节数

FRAME_START = 0xBB
FRAME_END = 0xEE
ID_LEN = 40
MAX_PAYLOAD = 0xC00          # 客户端只接受 < 0xC00 的负载，超了会被丢掉

# 存活判定：家里那台桥接是经代理（mihomo TUN）出网的，代理只转发应用层字节，
# 不会转发 TCP keepalive 探测包——开了短周期 keepalive 反而会在 30 秒后把
# 正常空闲的连接判死。所以这里只留默认 keepalive，真正的探活交给应用层：
# 桥接每 30 秒发一次 0x02 查询，中继收到就算活；180 秒一个字节都没有才是僵死。
KEEPALIVE_IDLE = 300
KEEPALIVE_INTVL = 30
KEEPALIVE_CNT = 3
USER_TIMEOUT_MS = 90000      # 有数据 90 秒都没 ACK，才认定对端不收
IDLE_LIMIT = 180             # 已登录设备 180 秒无任何数据 = 假死
# 下行积压超过这个量还降不下来，就认为对端不收了
WRITE_BUF_LIMIT = 4096
WRITE_BUF_STRIKES = 3        # 连续几次巡检都超限才动手，避开瞬时抖动

CMD_LOGIN = 0x00
CMD_LOGIN_ACK = 0x01
CMD_QUERY = 0x02
CMD_QUERY_ACK = 0x03
CMD_TO_DEVICE = 0x05
CMD_FROM_DEVICE = 0x07
CMD_OFFLINE = 0x09

CMD_NAMES = {
    CMD_LOGIN: "LOGIN",
    CMD_LOGIN_ACK: "LOGIN_ACK",
    CMD_QUERY: "QUERY",
    CMD_QUERY_ACK: "QUERY_ACK",
    CMD_TO_DEVICE: "TO_DEVICE",
    CMD_FROM_DEVICE: "FROM_DEVICE",
    CMD_OFFLINE: "OFFLINE",
}

log = logging.getLogger("relay")


def frame(ftype: int, payload: bytes) -> bytes:
    return bytes([FRAME_START, ftype]) + struct.pack("<H", len(payload)) + payload + bytes([FRAME_END])


def pad_id(raw: bytes) -> bytes:
    """把任意长度的 id 规整成定长 40 字节（右补 0）"""
    return raw[:ID_LEN].ljust(ID_LEN, b"\x00")


def id_text(raw: bytes) -> str:
    return raw[:ID_LEN].rstrip(b"\x00").decode("utf-8", "replace")


def u32(b: bytes) -> int:
    return struct.unpack("<I", b[:4])[0]


class Session:
    """一条连接：手机(App) 或 设备"""

    def __init__(self, reader, writer, server: "RelayServer"):
        self.r = reader
        self.w = writer
        self.server = server
        self.buf = bytearray()
        self.mode = None            # 'framed' | 'bare'
        self.role = None            # 'controller' | 'device'
        self.login_id = None        # 登录时带来的 40 字节 id
        self.devid = None           # 作为设备注册时使用的 id
        self.peer = writer.get_extra_info("peername")
        self.alive = True
        self.fingerprinted = False
        self.last_rx = time.time()      # 最后一次收到对端字节
        self.joined = time.time()
        self.write_strikes = 0          # 下行积压超限的连续次数

    # ---------- 健康度 ----------
    @property
    def pending_out(self) -> int:
        """还没被对端 ACK 的字节数（内核发送队列 + asyncio 写缓冲）"""
        size = 0
        try:
            size += self.w.transport.get_write_buffer_size()
        except (AttributeError, TypeError):
            pass
        try:
            sock = self.w.get_extra_info("socket")
            if sock is not None:
                buf = array.array("i", [0])
                fcntl.ioctl(sock.fileno(), SIOCOUTQ, buf, True)
                size += max(0, buf[0])
        except (OSError, AttributeError, ValueError):
            pass
        return size

    @property
    def healthy(self) -> bool:
        """能不能往这条连接下发。

        alive 只表示「本端还没关」，对端是死是活它不知道。这里再叠一层：
        下行数据堆着发不出去，说明对端不收（掉网/断电/换 IP），不能选它。
        """
        if not self.alive or self.w.is_closing():
            return False
        return self.pending_out < WRITE_BUF_LIMIT

    # ---------- 输出 ----------
    def send(self, data: bytes):
        if not self.alive or self.w.is_closing():
            return
        try:
            self.w.write(data)
        except Exception:
            pass

    def send_frame(self, ftype: int, payload: bytes):
        self.send(frame(ftype, payload))

    def fingerprint(self, chunk: bytes):
        """第一条数据就决定了对方是谁：App / 设备自己 / TLS 加密 / HTTP 探测"""
        head = chunk[:32]
        b0 = head[0]
        if b0 == FRAME_START:
            kind = "云信封 0xBB（App，或固件原生云协议）"
        elif b0 == 0x16:
            kind = "TLS ClientHello —— 设备侧加密，裸中继用不了"
        elif b0 in (0x47, 0x50, 0x43, 0x4F):       # GET/POST/HEAD/OPTIONS
            line = head.split(b"\r\n")[0][:60].decode("latin-1", "replace")
            kind = "HTTP 请求（可能是升级/上报接口）%s" % line
        elif b0 == 0x00:
            kind = "裸 cmd+len（低字节为 0，像设备指令）"
        else:
            kind = "裸 cmd+len（非 0xBB 起始）"
        log.info("首包指纹 %s: %s | %s", self.peer, head.hex(), kind)

    # ---------- 输入 ----------
    async def run(self):
        log.info("连接建立 %s", self.peer)
        try:
            while True:
                chunk = await self.r.read(4096)
                if not chunk:
                    break
                self.last_rx = time.time()
                self.write_strikes = 0
                if not self.fingerprinted:
                    self.fingerprinted = True
                    self.fingerprint(chunk)
                self.buf += chunk
                self.pump()
        except (ConnectionResetError, asyncio.IncompleteReadError, OSError):
            pass
        except asyncio.CancelledError:
            raise
        except Exception as e:                                  # noqa: BLE001
            log.warning("连接异常 %s: %r", self.peer, e)
        finally:
            await self.close()

    def pump(self):
        while True:
            if self.mode is None:
                if not self.buf:
                    return
                self.mode = "framed" if self.buf[0] == FRAME_START else "bare"
                log.debug("%s 判定为 %s 模式", self.peer, self.mode)
            if self.mode == "framed":
                if not self._pump_framed():
                    return
            else:
                if not self._pump_bare():
                    return

    def _pump_framed(self) -> bool:
        if len(self.buf) < 5:
            return False
        if self.buf[0] != FRAME_START:
            # 失步：丢掉一个字节重新找帧头
            del self.buf[0]
            return True
        ftype = self.buf[1]
        plen = self.buf[2] | (self.buf[3] << 8)
        if plen > MAX_PAYLOAD:
            log.warning("%s 帧长度异常 %d，丢弃 1 字节重同步", self.peer, plen)
            del self.buf[0]
            return True
        total = 5 + plen
        if len(self.buf) < total:
            return False
        if self.buf[total - 1] != FRAME_END:
            log.warning("%s 帧尾错误(0x%02X)，丢弃 1 字节重同步", self.peer, self.buf[total - 1])
            del self.buf[0]
            return True
        payload = bytes(self.buf[4:4 + plen])
        del self.buf[:total]
        self.handle_frame(ftype, payload)
        return True

    def _pump_bare(self) -> bool:
        if len(self.buf) < 8:
            return False
        cmd = u32(self.buf[0:4])
        n = u32(self.buf[4:8])
        if n > MAX_PAYLOAD * 16:
            log.warning("%s 裸数据长度异常 cmd=0x%X len=%d，清空缓冲", self.peer, cmd, n)
            self.buf.clear()
            return False
        if len(self.buf) < 8 + n:
            return False
        data = bytes(self.buf[8:8 + n])
        del self.buf[:8 + n]
        log.debug("%s 裸数据 cmd=0x%X len=%d", self.peer, cmd, n)
        self.handle_bare(cmd, data)
        return True

    # ---------- 业务 ----------
    def handle_frame(self, ftype: int, payload: bytes):
        name = CMD_NAMES.get(ftype, "DEV/0x%02X" % ftype)
        log.debug("%s <- %s len=%d %s", self.peer, name, len(payload), payload[:48].hex())

        if ftype == CMD_LOGIN:
            self.login_id = payload[:ID_LEN]
            log.info("登录 %s id=%s", self.peer, id_text(self.login_id))
            self.server.by_login[self.login_id] = self
            self.send_frame(CMD_LOGIN_ACK, b"\x01")
            return

        if ftype == CMD_QUERY:
            dev_id = pad_id(payload[:ID_LEN])
            # 谁在问？登录 id 正好等于被问设备的是设备自己在探活（桥接心跳），
            # 不能当 App：否则会把设备角色改成 controller，反而查不到自己，
            # 还会被加进 watcher 列表，让它收到自己的上行数据形成回环。
            if self.login_id != dev_id:
                self.role = "controller"
                self.server.watch(dev_id, self)
            online = 1 if self.server.resolve_device(dev_id) else 0
            log.info("查询设备 %s %s -> %s", id_text(dev_id), self.peer, "在线" if online else "离线")
            self.send_frame(CMD_QUERY_ACK, bytes([online]) + dev_id)
            return

        if ftype == CMD_TO_DEVICE:
            self.role = "controller"
            if len(payload) < ID_LEN + 2:
                log.warning("%s 下发帧太短", self.peer)
                return
            dev_id = pad_id(payload[:ID_LEN])
            n = payload[ID_LEN] | (payload[ID_LEN + 1] << 8)
            inner = payload[ID_LEN + 2:ID_LEN + 2 + n]
            self.server.watch(dev_id, self)
            dev = self.server.resolve_device(dev_id)
            if dev:
                mode = self.server.downlink
                if mode == "framed":
                    # 设备自己用 0xBB 原生云协议时需要带信封；桥接则要裸帧
                    dev.send_frame(CMD_TO_DEVICE, dev_id + struct.pack("<H", len(inner)) + inner)
                elif mode == "noid":
                    # 信封里只放内层，不带 deviceId（连接本身已标识设备）
                    dev.send_frame(CMD_TO_DEVICE, inner)
                elif mode == "noidlen":
                    # 信封里放 len(2) + 内层
                    dev.send_frame(CMD_TO_DEVICE, struct.pack("<H", len(inner)) + inner)
                else:
                    dev.send(inner)
                log.debug("下发 -> 设备 %s %d 字节（%s）", id_text(dev_id), len(inner), self.server.downlink)
            else:
                log.info("下发失败：设备 %s 不在线，回离线通知", id_text(dev_id))
                self.send_frame(CMD_OFFLINE, dev_id)
            return

        if ftype == CMD_FROM_DEVICE:
            # 设备自己按 App 格式发上来的，直接转给关注方
            dev_id = pad_id(payload[:ID_LEN])
            self.server.mark_device(self, dev_id)
            self.server.broadcast(dev_id, frame(CMD_FROM_DEVICE, payload))
            return

        # 其余类型：视为设备上行帧，转成 cmd+len+data 结构再包成 0x07
        self.handle_device_data(ftype, payload, framed=True)

    def handle_bare(self, cmd: int, data: bytes):
        self.handle_device_data(cmd, data, framed=False)

    def handle_device_data(self, cmd: int, data: bytes, framed: bool):
        self.role = "device"
        dev_id = pad_id(self.login_id or b"")
        if not dev_id.strip(b"\x00"):
            log.warning("%s 未登录就发设备数据，忽略", self.peer)
            return
        self.server.mark_device(self, dev_id)
        struct_data = struct.pack("<II", cmd, len(data)) + data
        payload = dev_id + struct.pack("<H", len(struct_data)) + struct_data
        self.server.broadcast(dev_id, frame(CMD_FROM_DEVICE, payload))
        log.debug("上行 设备 %s cmd=0x%X len=%d -> %d 个客户端  %s",
                  id_text(dev_id), cmd, len(data), self.server.watcher_count(dev_id),
                  data[:24].hex())

    async def close(self):
        if not self.alive:
            return
        self.alive = False
        try:
            self.w.close()
        except Exception:
            pass
        await self.server.on_close(self)

    def abort(self):
        """硬断（发 RST）。run() 会跟着退出并走 close()，注册表照常清理。"""
        try:
            self.w.transport.abort()
        except Exception:
            pass


class RelayServer:
    def __init__(self, bind: str, port: int, assume_single: bool = False, downlink: str = "bare"):
        self.bind = bind
        self.port = port
        self.assume_single = assume_single
        self.downlink = downlink
        self.devices = {}                       # dev_id -> Session（已确认是设备）
        self.by_login = {}                      # 登录 id -> Session
        self.watchers = defaultdict(set)        # dev_id -> {Session}
        self.sessions = set()
        self._yield_logged = set()              # 避免"让位给桥接"日志刷屏
        self.started = time.time()

    # ---------- 注册表 ----------
    def watch(self, dev_id: bytes, s: Session):
        self.watchers[dev_id].add(s)

    def resolve_device(self, dev_id: bytes):
        """按 deviceId 挑一条真正能收下行的连接。

        同一台设备可能同时挂多条连接：桥接（login_id 精确等于 deviceId）和
        设备自己连云（login_id 多一个角色字节）。家宽换 IP、断电、基站切换后，
        旧连接经常停在 ESTAB 却早已不通——这时候只看 alive 会选到死连接，
        下行全进黑洞，页面表现就是「在线但没反应」。

        所以候选按「能不能发出去」排序：健康优先，其次最近有入站数据
        （刚重连的那条最新）。
        """
        cands = []
        for s in self.sessions:
            if not s.alive:
                continue
            # login_id 精确等于 deviceId 的一定是这台设备本身（桥接的角色字节在尾部），
            # 不看 role——万一 role 被别的分支标错，这里也不能漏掉它。
            if s.login_id == dev_id:
                cands.append(s)
            elif s is self.devices.get(dev_id) and s.role != "controller":
                cands.append(s)
        if cands:
            cands.sort(key=lambda s: (s.healthy, s.last_rx), reverse=True)
            best = cands[0]
            if self.devices.get(dev_id) is not best:
                old = self.devices.get(dev_id)
                if old is not None and old is not best:
                    log.info("设备 %s 换到更健康的连接 %s（原 %s 积压 %d 字节）",
                             id_text(dev_id), best.peer, old.peer, old.pending_out)
                    if old.devid == dev_id:
                        old.devid = None
                    if old.role == "device":
                        old.role = None
                self.devices[dev_id] = best
                best.devid = dev_id
                if best.role != "device":
                    best.role = "device"
                    log.info("设备上线 %s (%s)，当前在线 %d",
                             id_text(dev_id), best.peer, len(self.devices))
            return best
        if self.assume_single:
            cands = [c for c in self.sessions
                     if c.alive and c.role is None and c.login_id]
            if len(cands) == 1:
                log.warning("设备登录 id 与 deviceId 不一致，按“单设备”假设把 %s 当作 %s",
                            id_text(cands[0].login_id), id_text(dev_id))
                self.mark_device(cands[0], dev_id)
                return cands[0]
        return None

    def mark_device(self, s: Session, dev_id: bytes):
        old = self.devices.get(dev_id)
        if old is not None and old is not s:
            log.info("设备 %s 重复登录，顶掉旧连接 %s", id_text(dev_id), old.peer)
        self.devices[dev_id] = s
        s.devid = dev_id
        s.role = "device"
        if not old:
            log.info("设备上线 %s (%s)，当前在线 %d",
                     id_text(dev_id), s.peer, len(self.devices))

    def watcher_count(self, dev_id: bytes) -> int:
        return len(self.watchers.get(dev_id, ()))

    def broadcast(self, dev_id: bytes, data: bytes):
        for s in list(self.watchers.get(dev_id, ())):
            if s.alive:
                s.send(data)

    async def on_close(self, s: Session):
        self.sessions.discard(s)
        if s.login_id and self.by_login.get(s.login_id) is s:
            del self.by_login[s.login_id]
        if s.role == "device" and s.devid:
            if self.devices.get(s.devid) is s:
                del self.devices[s.devid]
                log.info("设备离线 %s，当前在线 %d", id_text(s.devid), len(self.devices))
                self.broadcast(s.devid, frame(CMD_OFFLINE, s.devid))
        for ids in list(self.watchers.values()):
            ids.discard(s)
        log.info("连接关闭 %s", s.peer)

    # ---------- 主循环 ----------
    async def handle(self, reader, writer):
        self._tune_socket(writer)
        s = Session(reader, writer, self)
        self.sessions.add(s)
        await s.run()

    def _tune_socket(self, writer):
        """让内核替我们盯着对端死活（见 KEEPALIVE_* 处的说明）"""
        sock = writer.get_extra_info("socket")
        if sock is None:
            return
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for name, val in (
                ("TCP_KEEPIDLE", KEEPALIVE_IDLE),
                ("TCP_KEEPINTVL", KEEPALIVE_INTVL),
                ("TCP_KEEPCNT", KEEPALIVE_CNT),
                ("TCP_USER_TIMEOUT", USER_TIMEOUT_MS),
            ):
                opt = getattr(socket, name, None)
                if opt is None:             # 老内核没有这一项，跳过
                    continue
                sock.setsockopt(socket.IPPROTO_TCP, opt, val)
        except OSError as e:
            log.debug("设置 TCP 存活参数失败 %s: %r", writer.get_extra_info("peername"), e)

    async def watchdog(self, interval: float = 10.0):
        """巡检：下行长期发不出去的连接直接掐掉，让它重连。

        只靠内核参数还不够——TCP_USER_TIMEOUT 要求"有数据待 ACK"才生效，
        keepalive 又要半分钟。这里再补一层业务判断：连续几轮积压不降 = 对端不收。
        """
        while True:
            await asyncio.sleep(interval)
            now = time.time()
            for s in list(self.sessions):
                if not s.alive:
                    continue
                if s.pending_out >= WRITE_BUF_LIMIT:
                    s.write_strikes += 1
                    if s.write_strikes >= WRITE_BUF_STRIKES:
                        log.warning("连接 %s 下行积压 %d 字节连续 %d 轮不降，断开重连",
                                    s.peer, s.pending_out, s.write_strikes)
                        s.abort()
                    continue
                s.write_strikes = 0
                # 设备连接一个字节都不进来（连心跳都没了）= 对端已经死了。
                # 阈值给到 180 秒，是桥接 30 秒心跳的 6 倍，留足抖动余量。
                if s.role == "device" and now - s.last_rx > IDLE_LIMIT:
                    log.warning("设备连接 %s 已 %.0f 秒无任何数据，断开等它重连",
                                s.peer, now - s.last_rx)
                    s.abort()

    async def serve(self):
        server = await asyncio.start_server(self.handle, self.bind, self.port)
        addrs = ", ".join(str(sock.getsockname()) for sock in server.sockets)
        log.info("中继已启动，监听 %s（协议 0xBB..0xEE，端口建议 10003）", addrs)
        async with server:
            await server.serve_forever()

    def status(self) -> str:
        up = int(time.time() - self.started)
        return "运行 %ds，连接 %d，设备 %d" % (up, len(self.sessions), len(self.devices))


async def status_reporter(server: RelayServer, interval: int):
    while True:
        await asyncio.sleep(interval)
        if server.sessions:
            log.info("[状态] %s", server.status())


def main():
    ap = argparse.ArgumentParser(description="猫哈智能自建云端中继")
    ap.add_argument("--bind", default="0.0.0.0", help="监听地址，默认 0.0.0.0")
    ap.add_argument("--port", type=int, default=10003, help="监听端口，默认 10003")
    ap.add_argument("-v", "--verbose", action="store_true", help="输出每帧调试日志")
    ap.add_argument("--assume-single", action="store_true",
                    help="兜底：设备登录 id 与 deviceId 不一致时，把唯一的未知连接当作设备")
    ap.add_argument("--downlink", choices=("bare", "framed", "noid", "noidlen"), default="bare",
                    help="下发设备时的封装：bare=裸 cmd+len（桥接用）；framed=0x05+deviceId+len+内层；"
                         "noid=0x05+内层；noidlen=0x05+len+内层")
    ap.add_argument("--status-interval", type=int, default=60, help="状态日志间隔（秒），0 关闭")
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )

    server = RelayServer(args.bind, args.port, args.assume_single, args.downlink)

    async def runner():
        tasks = [asyncio.create_task(server.serve()),
                 asyncio.create_task(server.watchdog())]
        if args.status_interval > 0:
            tasks.append(asyncio.create_task(status_reporter(server, args.status_interval)))
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        await stop.wait()
        for t in tasks:
            t.cancel()

    try:
        asyncio.run(runner())
    except KeyboardInterrupt:
        pass
    log.info("中继已停止")


if __name__ == "__main__":
    main()
