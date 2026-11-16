#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""猫哈 Web 网关：以 App 身份接入本机 10003 中继，把设备协议包装成同步调用。

链路：
    web/server.py -> 本模块 -> 127.0.0.1:10003 (relay.py) -> 桥接(6818) -> 插座 20140

设计要点：
    - 每个请求一条独立 TCP 连接，用完即弃。本地连接开销可忽略，
      换来的是完全无状态、无需处理并发会话与重连。
    - 不向中继发送 LOGIN：controller 身份由 0x02 / 0x05 自动确立，
      不登录就不会污染中继的 by_login 表，也不会被当成设备。
    - 中继以 --downlink bare 运行，所以 0x05 的内层帧会被原样转发给桥接。
"""

import socket
import struct
import time

ID_LEN = 40
FRAME_START = 0xBB
FRAME_END = 0xEE

RELAY_LOGIN = 0x00
RELAY_QUERY = 0x02
RELAY_QUERY_ACK = 0x03
RELAY_TO_DEVICE = 0x05
RELAY_FROM_DEVICE = 0x07

# 设备命令
CMD_INFO = 0x01          # 设备信息
CMD_SWITCH = 0x0B        # 写开关
CMD_SWITCH_READ = 0x09   # 读开关
CMD_ORDER = 0x15         # 定时/配置块
CMD_DELAY = 0x19         # 延时任务
CMD_NIGHT_READ = 0x24    # 读夜灯
CMD_NIGHT_WRITE = 0x26   # 写夜灯
CMD_POWER_PUSH = 0x22    # 功率
CMD_PIR = 0x32           # 人体感应
CMD_BRIGHT = 0x34        # 24h 亮度
CMD_SUBSCRIBE = 0x3A     # 推送订阅
CMD_AP_CFG = 0x40        # AP 热点配置
CMD_TEMP_HUM = 0x49      # 温湿度
CMD_ENERGY = 0x4B        # 电量记录
CMD_GUEST_WIFI = 0x5D    # 访客 WiFi
CMD_ADBLOCK_READ = 0x60
CMD_ADBLOCK_WRITE = 0x62
CMD_POWER_WARN_READ = 0x66
CMD_BOOT_READ = 0x6A

# 0x01 设备信息里的 SSID 字段（设备接入的 WiFi 名，不是品牌）
SSID_OFF = 161
SSID_LEN = 32
CMD_BOOT_WRITE = 0x68
CMD_LED_READ = 0x7E
CMD_AP_STATE = 0x82
CMD_REBOOT = 0x51


class DeviceOffline(Exception):
    """设备不在中继上（桥接没连、或家里断网）"""


class DeviceTimeout(Exception):
    """设备在线但没在规定时间内回应"""


def pkt(cmd: int, data: bytes = b"") -> bytes:
    return struct.pack("<II", cmd, len(data)) + data


def frame(ftype: int, payload: bytes) -> bytes:
    return bytes([FRAME_START, ftype]) + struct.pack("<H", len(payload)) + payload + bytes([FRAME_END])


def pad(s: str, n: int) -> bytes:
    return s.encode()[:n].ljust(n, b"\x00")


class Framed:
    """中继信封解析：0xBB | type | len(2) | payload | 0xEE"""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, chunk: bytes):
        self.buf.extend(chunk)

    def take(self):
        out = []
        while True:
            if len(self.buf) < 5:
                return out
            if self.buf[0] != FRAME_START:
                del self.buf[0]
                continue
            plen = self.buf[2] | (self.buf[3] << 8)
            total = 5 + plen
            if len(self.buf) < total:
                return out
            if self.buf[total - 1] != FRAME_END:
                del self.buf[0]
                continue
            ftype = self.buf[1]
            payload = bytes(self.buf[4:4 + plen])
            del self.buf[:total]
            out.append((ftype, payload))


def split_inner(inner: bytes):
    """内层：cmd(4,LE) + len(4,LE) + data"""
    if len(inner) < 8:
        return None, None
    cmd, n = struct.unpack("<II", inner[:8])
    return cmd, inner[8:8 + n]


class Gateway:
    def __init__(self, host: str = "127.0.0.1", port: int = 10003,
                 connect_timeout: float = 5.0, read_timeout: float = 5.0):
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self._info_cache = {}        # device_id -> (时间戳, 解析结果)，设备信息几乎不变

    # ---------- 底层 ----------
    def _open(self):
        return socket.create_connection((self.host, self.port), timeout=self.connect_timeout)

    def _collect(self, sock, framed: Framed, deadline: float, want=None):
        """读到 deadline；want 命中即刻返回。返回 (cmd, data) 列表"""
        got = []
        while True:
            rest = deadline - time.time()
            if rest <= 0:
                return got
            sock.settimeout(min(1.0, rest))
            try:
                chunk = sock.recv(8192)
            except socket.timeout:
                continue
            except OSError:
                return got
            if not chunk:
                return got
            framed.feed(chunk)
            for ftype, payload in framed.take():
                if ftype == RELAY_QUERY_ACK:
                    online = payload[0] if payload else 0
                    got.append(("online", online))
                    if want == "online":
                        return got
                    continue
                if ftype != RELAY_FROM_DEVICE:
                    continue
                if len(payload) < ID_LEN + 2:
                    continue
                n = payload[ID_LEN] | (payload[ID_LEN + 1] << 8)
                cmd, data = split_inner(payload[ID_LEN + 2:ID_LEN + 2 + n])
                if cmd is None:
                    continue
                got.append((cmd, data))
                if want is not None and cmd == want:
                    return got

    def online(self) -> bool:
        """中继侧的在线判断（只看桥接是否连着）"""
        sock = self._open()
        try:
            sock.sendall(frame(RELAY_QUERY, pad("", ID_LEN)))
            framed = Framed()
            for cmd, val in self._collect(sock, framed, time.time() + 4, want="online"):
                if cmd == "online":
                    return bool(val)
            return False
        finally:
            sock.close()

    def query_online(self, device_id: str) -> bool:
        sock = self._open()
        try:
            sock.sendall(frame(RELAY_QUERY, pad(device_id, ID_LEN)))
            framed = Framed()
            for cmd, val in self._collect(sock, framed, time.time() + 4, want="online"):
                if cmd == "online":
                    return bool(val)
            return False
        finally:
            sock.close()

    def call(self, device_id: str, cmd: int, data: bytes = b"",
             want=None, timeout: float = 5.0):
        """下发一条设备命令，返回 (应答cmd, 应答data)；超时抛 DeviceTimeout"""
        dev = pad(device_id, ID_LEN)
        inner = pkt(cmd, data)
        sock = self._open()
        try:
            sock.sendall(frame(RELAY_TO_DEVICE, dev + struct.pack("<H", len(inner)) + inner))
            framed = Framed()
            got = self._collect(sock, framed, time.time() + timeout,
                                want=(want if want is not None else cmd + 1))
            for rc, rd in got:
                if rc == "online":
                    if not rd:
                        raise DeviceOffline("设备离线")
                    continue
                if want is None and rc == cmd + 1:
                    return rc, rd
                if want is not None and rc == want:
                    return rc, rd
            if any(rc == "online" and not rd for rc, _ in got):
                raise DeviceOffline("设备离线")
            raise DeviceTimeout("设备未在 %.1fs 内应答 0x%02X" % (timeout, cmd))
        finally:
            sock.close()

    def series(self, device_id: str, cmds, timeout: float = 2.5):
        """一条连接上「问一条、等一条」，按顺序归集应答。

        cmds: [(key, cmd, data)] -> {key: (rc, rd)}

        必须一问一答：设备不接受连续下发——实测一次塞 6 条，应答会全部卡到
        超时才一起回来（4~5 秒）；改成逐条等待，每条稳定 0.25 秒。
        串行还有一个好处：不会因为中继把上行广播给所有 watcher 而互相串台。
        """
        dev = pad(device_id, ID_LEN)
        sock = self._open()
        try:
            framed = Framed()
            got = {}
            for key, cmd, data in cmds:
                inner = pkt(cmd, data)
                sock.sendall(frame(RELAY_TO_DEVICE, dev + struct.pack("<H", len(inner)) + inner))
                for rc, rd in self._collect(sock, framed, time.time() + timeout, want=cmd + 1):
                    if rc == "online":
                        if not rd:
                            raise DeviceOffline("设备离线")
                        continue
                    if rc == cmd + 1:
                        got[key] = (rc, rd)
                        break
            return got
        finally:
            sock.close()

    # ---------- 业务 ----------
    def info(self, device_id: str, fresh: bool = False) -> dict:
        """设备信息（名称/IP/MAC/接入的 WiFi/固件日期）。

        5 分钟内复用缓存，省一次设备往返。0x01 是非固定应答——实测同一台设备
        有时 0.02s 就回、有时要 5s、偶尔整轮无应答，所以失败重试一次；
        真读不到就退回上次的结果并标 stale，别让页面整块变空（这些字段几乎不变）。
        """
        cached = self._info_cache.get(device_id)
        if cached and not fresh and time.time() - cached[0] < 300:
            return cached[1]
        # 有旧值就只试一次、且给短超时：这些字段几乎不变，不值得为它卡住整页。
        # 没有旧值才多试一轮，尽快把首屏填满。
        timeouts = (3.0,) if cached else (4.0, 6.0)
        data = None
        for timeout in timeouts:
            try:
                _, data = self.call(device_id, CMD_INFO, timeout=timeout)
                break
            except DeviceOffline:
                raise
            except DeviceTimeout:
                continue
        if data is None:
            if cached:
                out = dict(cached[1])
                out["stale"] = True
                return out
            raise DeviceTimeout("设备未应答 0x01 设备信息")
        out = parse_info(data)
        self._info_cache[device_id] = (time.time(), out)
        return out

    def cached_info(self, device_id: str):
        """上一次读到的设备信息（不论多旧），设备暂时无应答时用来撑住页面。"""
        hit = self._info_cache.get(device_id)
        if not hit:
            return None
        out = dict(hit[1])
        out["stale"] = True
        return out

    def state(self, device_id: str) -> dict:
        """控制页需要的最少状态。

        设备处理一条命令约 0.4~0.8 秒，批量发多条并不会变快（实测 6 条约 5 秒），
        所以这里只读面板真正要用的两条，其余开关放到 settings() 里按需读。
        """
        cmds = [
            ("power_on", CMD_SWITCH_READ, b""),
            ("night_light", CMD_NIGHT_READ, b""),
        ]
        return self._fold(self.series(device_id, cmds, timeout=2.5), cmds)

    def settings(self, device_id: str) -> dict:
        """设置页的开关项，读得慢一点可以接受"""
        cmds = [
            ("boot_state", CMD_BOOT_READ, b""),
            ("adblock", CMD_ADBLOCK_READ, b""),
            ("led", CMD_LED_READ, b""),
            ("power_warn", CMD_POWER_WARN_READ, b""),
        ]
        return self._fold(self.series(device_id, cmds, timeout=2.5), cmds)

    def _fold(self, got, cmds):
        out = {}
        as_bool = {"power_on", "night_light", "boot_state", "adblock"}
        as_u32 = {"led", "power_warn"}
        for key, _cmd, _data in cmds:
            item = got.get(key)
            if item is None:
                out[key] = None
                out.setdefault("missing", []).append(key)
                continue
            _rc, rd = item
            if key in as_bool:
                out[key] = bool(rd and rd[0])
            elif key in as_u32:
                out[key] = struct.unpack("<I", rd[:4])[0] if len(rd) >= 4 else None
            else:
                out[key] = rd.hex()
        return out

    def set_switch(self, device_id: str, on: bool):
        self.call(device_id, CMD_SWITCH, b"\x01" if on else b"\x00", want=0x0C, timeout=4)
        # 0x0C 只是"收到"，再读一次真实状态
        _, data = self.call(device_id, CMD_SWITCH_READ, want=0x0A, timeout=3.5)
        return bool(data and data[0])

    def set_light(self, device_id: str, on: bool):
        self.call(device_id, CMD_NIGHT_WRITE, b"\x01" if on else b"\x00", want=0x27, timeout=4)
        _, data = self.call(device_id, CMD_NIGHT_READ, want=0x25, timeout=3.5)
        return bool(data and data[0])

    def set_int(self, device_id: str, cmd: int, value: int):
        self.call(device_id, cmd, struct.pack("<I", value), timeout=4)

    def power(self, device_id: str):
        """读功率。设备把 0x22 当推送帧，直接发空帧也能触发一次应答。"""
        _, data = self.call(device_id, CMD_POWER_PUSH, want=0x22, timeout=3.5)
        if len(data) < 4:
            return None
        return struct.unpack("<I", data[:4])[0] / 10.0

    def energy(self, device_id: str):
        _, data = self.call(device_id, CMD_ENERGY, want=0x4C, timeout=4)
        return parse_u32_blocks(data)

    def brightness(self, device_id: str):
        _, data = self.call(device_id, CMD_BRIGHT, want=0x35, timeout=4)
        return parse_brightness(data)

    def panel_data(self, device_id: str) -> dict:
        """数据页四块内容，一条连接批量读完"""
        cmds = [
            ("energy", CMD_ENERGY, b""),
            ("climate", CMD_TEMP_HUM, b""),
            ("pir", CMD_PIR, b""),
            ("brightness", CMD_BRIGHT, b""),
        ]
        got = self.series(device_id, cmds, timeout=3.5)
        out = {}
        for key, _cmd, _d in cmds:
            item = got.get(key)
            if item is None:
                out[key] = {"error": "无应答"}
                continue
            _rc, rd = item
            if key == "brightness":
                out[key] = parse_brightness(rd)
            else:
                out[key] = parse_u32_blocks(rd)
        return out

    def climate(self, device_id: str):
        _, data = self.call(device_id, CMD_TEMP_HUM, want=0x4A, timeout=4)
        return parse_u32_blocks(data)

    def pir(self, device_id: str):
        _, data = self.call(device_id, CMD_PIR, want=0x33, timeout=4)
        return parse_u32_blocks(data)

    def reboot(self, device_id: str):
        self.call(device_id, CMD_REBOOT, b"", timeout=3)


# ---------- 解析 ----------

def ts_of(v: int):
    """把 uint32 猜成时间戳（2015-2035 之间才算）"""
    if 1420070400 <= v <= 2051222400:
        return v
    return None


def parse_u32_blocks(data: bytes) -> dict:
    """未知结构的通用展示：按 uint32 切分，标出时间戳位置"""
    n = len(data) // 4
    if n == 0:
        return {"raw": data.hex(), "values": [], "timestamps": []}
    vals = list(struct.unpack("<%dI" % n, data[:n * 4]))
    stamps = {i: v for i, v in enumerate(vals) if ts_of(v)}
    return {
        "raw": data.hex(),
        "len": len(data),
        "values": vals,
        "timestamps": stamps,
    }


def parse_brightness(data: bytes) -> dict:
    """0x34：前 24 字节是 0-23 点的亮度值，尾部 8 字节是两个 uint32（时间戳 + 保留）"""
    hours = list(data[:24]) if len(data) >= 24 else []
    stamps = []
    if len(data) >= 32:
        stamps = [v for v in struct.unpack("<2I", data[24:32]) if ts_of(v)]
    return {"hours": hours, "timestamps": stamps, "raw": data.hex()}


def parse_info(data: bytes) -> dict:
    """0x01：255 字节定长设备信息。

    实测偏移（客厅猫哈，2026-10-20 抓包核对）：
      @0   deviceId(40)
      @40  0x01
      @41  设备名(64, UTF-8, NUL 结尾)
      @105 固件日期 uint32，0x0133A00C = 20160524；@109 再重复一份
      @113 AP 模式自身地址 192.168.222.1(15)
      @128 当前接入局域网的地址(16)
      @161 接入的 WiFi 名称(32, NUL 结尾) —— 设备当前连的路由器 SSID
      @224 MAC 字符串(18)
    设备不上报品牌；以前把 @161 当成品牌是错的。
    """
    out = {}
    out["raw_len"] = len(data)
    if len(data) < 41:
        return out
    out["id"] = data[:ID_LEN].rstrip(b"\x00").decode("utf-8", "replace")
    # @40 是固定 0x01，名字从 @41 开始，遇到 NUL 结束
    name_raw = data[41:41 + 64].split(b"\x00")[0]
    out["name"] = name_raw.decode("utf-8", "replace") or out["id"]
    # 从整帧里捞 IPv4 字符串
    import re
    ips = re.findall(rb"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", data)
    out["ips"] = [i.decode() for i in ips]
    # @113 是设备自己在 AP 模式下的地址，@128 才是它现在接入局域网的地址
    out["ip"] = out["ips"][-1] if out["ips"] else None
    out["ap_ip"] = out["ips"][0] if len(out["ips"]) > 1 else None
    macs = re.findall(rb"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", data)
    out["mac"] = macs[0].decode() if macs else None
    # @161 起 32 字节：设备当前接入的 WiFi 名称（SSID），不是品牌
    if len(data) >= SSID_OFF + SSID_LEN:
        raw = data[SSID_OFF:SSID_OFF + SSID_LEN].split(b"\x00")[0]
        out["ssid"] = raw.decode("utf-8", "replace") or None
    # 版本字段：@105 起连续两个 0x0133A00C（十进制 20160524）
    if len(data) >= 113:
        v1, v2 = struct.unpack("<II", data[105:113])
        if 20000000 <= v1 <= 21000000:
            out["fw_date"] = "%04d-%02d-%02d" % (v1 // 10000, (v1 // 100) % 100, v1 % 100)
    return out
