#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""猫哈 Web 控制台（纯标准库，无第三方依赖）

与 10003 中继合并部署：本服务不直接碰设备，而是以「App 身份」连本机中继，
由中继转给家里的桥接，桥接再走局域网 20140。所以家里那层不用改。

    systemctl start maoha-relay    # 10003，设备/桥接/App 协议
    systemctl start maoha-web      # 8080，HTTP + 移动端页面

用法：
    python3 server.py --port 8080 --config config.json
"""

import argparse
import json
import logging
import os
import secrets
import struct
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway import (Gateway, DeviceOffline, DeviceTimeout,          # noqa: E402
                     CMD_REBOOT, CMD_SWITCH, CMD_NIGHT_WRITE,
                     CMD_BOOT_WRITE, CMD_ADBLOCK_WRITE)

log = logging.getLogger("web")

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
VERSION = "1.0"

MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".webmanifest": "application/manifest+json",
}

DEFAULT_CONFIG = {
    "token": "",
    "relay": {"host": "127.0.0.1", "port": 10003},
    "devices": [],
}


class Ctx:
    def __init__(self, cfg):
        self.cfg = cfg
        self.token = os.environ.get("MAOHA_TOKEN") or cfg.get("token") or ""
        if not self.token:
            self.token = secrets.token_urlsafe(9)
            log.warning("配置里没有 token，临时生成：%s（重启会变，请写进 config.json）", self.token)
        relay = cfg.get("relay") or {}
        self.gw = Gateway(relay.get("host", "127.0.0.1"), int(relay.get("port", 10003)))
        self.devices = cfg.get("devices") or []
        self.locks = {d["id"]: threading.Lock() for d in self.devices}
        self._global = threading.Lock()

    def device(self, dev_id):
        if not self.devices:
            raise KeyError("尚未配置设备")
        if not dev_id:
            return self.devices[0]
        for d in self.devices:
            if d["id"] == dev_id:
                return d
        raise KeyError("未知设备 %s" % dev_id)

    def lock(self, dev):
        return self.locks.setdefault(dev["id"], threading.Lock())


def load_config(path: str) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            cfg.update(json.load(f))
    env_dev = os.environ.get("MAOHA_DEVICES")
    if env_dev and not cfg.get("devices"):
        cfg["devices"] = [{"id": env_dev, "name": "猫哈插座", "room": ""}]
    return cfg


class Handler(BaseHTTPRequestHandler):
    server_version = "MaohaWeb/" + VERSION
    protocol_version = "HTTP/1.1"

    # ---------- 基础 ----------
    def log_message(self, fmt, *args):
        log.debug("%s %s", self.address_string(), fmt % args)

    def _send(self, code, body: bytes, ctype="application/json; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode())

    def _err(self, code, msg):
        self._json({"ok": False, "error": msg}, code)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        if n > 64 * 1024:
            raise ValueError("请求体过大")
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def _authed(self):
        token = self.headers.get("X-Maoha-Token") or ""
        return bool(self.ctx.token) and secrets.compare_digest(token, self.ctx.token)

    @property
    def ctx(self) -> Ctx:
        return self.server.ctx

    # ---------- 路由 ----------
    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)

        if path == "/api/health":
            return self._json({"ok": True, "version": VERSION})
        if path.startswith("/api/"):
            if not self._authed():
                return self._err(401, "未登录或访问码错误")
            return self._api_get(path, q)
        if path in ("/", "/index.html", "/m", "/mobile"):
            return self._file("index.html")
        return self._file(path.lstrip("/"))

    def do_HEAD(self):
        return self.do_GET()

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        if path == "/api/login":
            body = self._body()
            token = str(body.get("token") or "")
            if self.ctx.token and secrets.compare_digest(token, self.ctx.token):
                return self._json({"ok": True})
            time.sleep(0.35)
            return self._err(401, "访问码不对")
        if not path.startswith("/api/"):
            return self._err(404, "not found")
        if not self._authed():
            return self._err(401, "未登录或访问码错误")
        return self._api_post(path, self._body())

    # ---------- 静态 ----------
    def _file(self, rel):
        rel = rel.split("?")[0]
        target = os.path.normpath(os.path.join(STATIC, rel))
        if not target.startswith(STATIC + os.sep) and target != STATIC:
            return self._err(403, "forbidden")
        if os.path.isdir(target):
            target = os.path.join(target, "index.html")
        if not os.path.isfile(target):
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        ext = os.path.splitext(target)[1].lower()
        with open(target, "rb") as f:
            data = f.read()
        self._send(200, data, MIME.get(ext, "application/octet-stream"))

    # ---------- API ----------
    def _api_get(self, path, q):
        dev_id = (q.get("dev") or [""])[0]
        try:
            dev = self.ctx.device(dev_id)
        except KeyError as e:
            return self._err(400, str(e))

        if path == "/api/config":
            return self._json({
                "ok": True,
                "version": VERSION,
                "devices": [{"id": d["id"], "name": d.get("name") or d["id"],
                             "room": d.get("room", ""), "note": d.get("note", "")}
                            for d in self.ctx.devices],
            })

        with self.ctx.lock(dev):
            try:
                if path == "/api/status":
                    info, st = None, {}
                    try:
                        online = self.ctx.gw.query_online(dev["id"])
                    except Exception as e:                        # noqa: BLE001
                        return self._err(503, "中继不可达：%s" % e)
                    if not online:
                        return self._json({"ok": True, "online": False, "info": None, "state": {}})
                    # 先读面板状态：它同时也是"设备到底活没活着"的探针。
                    # 中继只看到桥接的 TCP 还连着，桥接一旦半开仍会报在线。
                    try:
                        st = self.ctx.gw.state(dev["id"])
                    except (DeviceTimeout, DeviceOffline) as e:
                        st = {"error": str(e)}
                    missing = set(st.get("missing") or [])
                    if {"power_on", "night_light"} <= missing:
                        # 设备没应答，info 也一定读不到，直接返回省掉一整轮超时
                        return self._json({"ok": True, "online": True, "degraded": True,
                                           "info": self.ctx.gw.cached_info(dev["id"]),
                                           "state": st})
                    try:
                        info = self.ctx.gw.info(dev["id"])
                    except (DeviceTimeout, DeviceOffline):
                        info = self.ctx.gw.cached_info(dev["id"])
                    return self._json({"ok": True, "online": True, "degraded": False,
                                       "info": info, "state": st})

                if path == "/api/settings":
                    return self._json({"ok": True, "settings": self.ctx.gw.settings(dev["id"])})

                if path == "/api/power":
                    try:
                        w = self.ctx.gw.power(dev["id"])
                        return self._json({"ok": True, "watt": w})
                    except DeviceTimeout:
                        return self._json({"ok": True, "watt": None, "note": "设备未推送功率（插座可能关着）"})

                if path == "/api/data":
                    kind = (q.get("kind") or ["energy"])[0]
                    if kind == "all":
                        return self._json({"ok": True, "kind": "all",
                                           "data": self.ctx.gw.panel_data(dev["id"])})
                    fn = {
                        "energy": self.ctx.gw.energy,
                        "climate": self.ctx.gw.climate,
                        "pir": self.ctx.gw.pir,
                        "brightness": self.ctx.gw.brightness,
                    }.get(kind)
                    if not fn:
                        return self._err(400, "未知数据类型 %s" % kind)
                    return self._json({"ok": True, "kind": kind, "data": fn(dev["id"])})

                return self._err(404, "not found")
            except DeviceOffline as e:
                return self._err(409, "设备离线（%s）" % e)
            except DeviceTimeout as e:
                return self._err(504, "设备无应答（%s）" % e)
            except Exception as e:                                # noqa: BLE001
                log.exception("GET %s 失败", path)
                return self._err(500, str(e))

    def _api_post(self, path, body):
        dev_id = str(body.get("dev") or "")
        try:
            dev = self.ctx.device(dev_id)
        except KeyError as e:
            return self._err(400, str(e))

        with self.ctx.lock(dev):
            try:
                if path == "/api/switch":
                    on = bool(body.get("on"))
                    val = self.ctx.gw.set_switch(dev["id"], on)
                    log.info("开关 -> %s（%s）", on, dev["id"])
                    return self._json({"ok": True, "power_on": val})

                if path == "/api/light":
                    on = bool(body.get("on"))
                    val = self.ctx.gw.set_light(dev["id"], on)
                    log.info("夜灯 -> %s（%s）", on, dev["id"])
                    return self._json({"ok": True, "night_light": val})

                if path == "/api/boot":
                    on = bool(body.get("on"))
                    self.ctx.gw.set_int(dev["id"], CMD_BOOT_WRITE, 1 if on else 0)
                    return self._json({"ok": True, "boot_state": on})

                if path == "/api/adblock":
                    on = bool(body.get("on"))
                    self.ctx.gw.set_int(dev["id"], CMD_ADBLOCK_WRITE, 1 if on else 0)
                    return self._json({"ok": True, "adblock": on})

                if path == "/api/raw":
                    hexstr = str(body.get("hex") or "").replace(" ", "")
                    raw = bytes.fromhex(hexstr)
                    if len(raw) < 8:
                        return self._err(400, "需要完整的 8 字节头 + 数据")
                    cmd, n = struct.unpack("<II", raw[:8])
                    data = raw[8:8 + n]
                    rc, rd = self.ctx.gw.call(dev["id"], cmd, data, timeout=5)
                    return self._json({"ok": True, "resp_cmd": rc, "resp_hex": rd.hex()})

                if path == "/api/reboot":
                    if str(body.get("confirm") or "") != "REBOOT":
                        return self._err(400, "缺少确认")
                    self.ctx.gw.reboot(dev["id"])
                    log.warning("已发送重启命令（%s）", dev["id"])
                    return self._json({"ok": True})

                return self._err(404, "not found")
            except DeviceOffline as e:
                return self._err(409, "设备离线（%s）" % e)
            except DeviceTimeout as e:
                return self._err(504, "设备无应答（%s）" % e)
            except Exception as e:                                # noqa: BLE001
                log.exception("POST %s 失败", path)
                return self._err(500, str(e))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser(description="猫哈 Web 控制台")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--config", default=os.path.join(HERE, "config.json"))
    ap.add_argument("--tls-cert", help="TLS 证书路径（可选）")
    ap.add_argument("--tls-key", help="TLS 私钥路径（可选）")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )

    cfg = load_config(args.config)
    if not cfg.get("devices"):
        log.warning("config.json 里没有 devices，页面会提示未配置设备")

    srv = Server((args.bind, args.port), Handler)
    srv.ctx = Ctx(cfg)

    # 可选 TLS：config 里给 tls.cert / tls.key，或用命令行 --tls-cert/--tls-key。
    # 有域名时强烈建议开启——访问码在明文 HTTP 上是可被中间人读到的。
    tls = cfg.get("tls") or {}
    cert = args.tls_cert or tls.get("cert")
    key = args.tls_key or tls.get("key")
    scheme = "http"
    if cert and key:
        import ssl
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        srv.socket = context.wrap_socket(srv.socket, server_side=True)
        scheme = "https"

    log.info("猫哈 Web 控制台 %s 监听 %s:%d（%s），设备 %d 台",
             VERSION, args.bind, args.port, scheme, len(srv.ctx.devices))
    if not cfg.get("token"):
        log.warning("建议在 %s 写入 token 字段，避免每次重启都变", args.config)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
