# 猫哈智能插座 · 自建云

官方云 `zn1.maoha.com` 停服后，把这只插座（`com.maoha.controller` v1.5.4）重新接回可用的完整方案：
VPS 上的中继 + 家里常驻桥接 + 一套可手机使用的 Web 控制台。

全部是协议级复刻，不依赖官方服务器。

> **说明**：本项目是个人设备维护记录。原厂 App 与固件的版权归原权利人所有，此处不提供
> 原版安装包；`com.maoha.controller.mesh.apk` 是为「原厂云已停服、设备变砖」这一特定
> 情况做的自救改造，仅供同型号用户自行使用，不作商业分发。仓库内的 IP、设备标识、
> 口令、签名密钥均已替换为占位符。若权利人认为有不妥之处，请提 issue，我会立即移除相关内容。

## 它做了什么

- **中继**（`maoha-cloud/relay.py`）：跑在公网 VPS，代替官方云。App 和桥接都连它，按 `deviceId` 转发。
- **桥接**（`maoha-cloud/bridge.py`）：跑在家里局域网的一台小机器（本方案用的是电视盒子），把中继的下行转成设备能听懂的 TCP 20140 裸帧。
- **Web 控制台**（`maoha-cloud/web/`）：纯标准库实现的 HTTP 服务，复刻 App 的主要功能，带独立移动端页面，可直接「添加到主屏幕」。
- **逆向资料**（`maoha-cloud/命令表.md`）：从 APK 里静态提取的 59 条命令字及其载荷格式。

```
手机/浏览器 ──HTTP──> web(8080) ─┐
App(改过云地址) ────────────────> ├─> relay(10003, 公网) <──桥接── 插座(20140, 局域网)
                                 ┘
```

## 目录

| 路径 | 内容 |
| --- | --- |
| `com.maoha.controller.mesh.apk` | **改造后的 App 安装包**（v1.5.4，targetSdk 24，已签名），改造过程见 `改造说明.md` |
| `maoha-cloud/relay.py` | 公网中继 |
| `maoha-cloud/bridge.py` | 局域网桥接 |
| `maoha-cloud/web/` | Web 控制台（服务端 + 静态页） |
| `maoha-cloud/命令表.md` | 59 条命令字、应答结构、0x01 字段偏移 |
| `maoha-cloud/README.md` | 部署步骤与排错表 |
| `tools/` | 真机调试用的辅助脚本 |
| `work/` | 逆向过程脚本（`extract_cmds.py` 从 smali 提命令字、`shot.js` 截图） |

## 协议速记

- 设备端口 `TCP 20140`，帧格式 `cmd(4,LE) + len(4,LE) + data`
- 握手 `0x1D | len=56 | clientId(40) | 密码(16)`，应答 `0x1E`
- 奇数命令是请求，设备用 `cmd+1` 的偶数号应答
- 中继帧 `0xBB | ftype | len | deviceId(40) | innerlen(2) | inner | 0xEE`
- 配网：向按字符编码的 IP 的 UDP `12000` 发 `maoha`，**必须从无线空口发出**（设备靠混杂模式抓 ARP）

## 怎么用

1. VPS 部署中继：见 `maoha-cloud/README.md`
2. 家里机器部署桥接：`maoha-bridge.service` 改好 `--relay/--hub` 后装上
3. 部署 Web：`maoha-cloud/web/deploy.sh`
4. App 侧装 `com.maoha.controller.mesh.apk`，用 `maoha_cloud.txt` 把云地址指到自己的 VPS

## 已知边界

- **桥接不可省**：协议里没有任何「读固件」命令，最大读只有 1600 B 配置块，也没法让设备直接暴露下行接口。
- **`0x51`（重启）会让设备丢掉 WiFi 配置**，需要重新配网。界面里做了二次确认。
- 访问码在 HTTP 上明文传输，家用可以，公共 WiFi 下别登录；有域名后按 README 的 HTTPS 一节开 TLS。
- 设备对连续下发不友好，必须「问一条等一条」，否则应答会全部卡到超时。
