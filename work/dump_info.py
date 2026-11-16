"""把 0x01 设备信息原始字节按 16 字节一行打出来，用于核对字段偏移。"""
import sys
sys.path.insert(0, "/root/maoha-web")
from gateway import Gateway, CMD_INFO

DEV = "AAAAA-BBBBB-CCCCC-DDDDD"

gw = Gateway()
_, data = gw.call(DEV, CMD_INFO, timeout=12)
print("len =", len(data))
for off in range(0, len(data), 16):
    chunk = data[off:off + 16]
    hx = " ".join("%02x" % b for b in chunk)
    txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    print("%3d  %-47s  %s" % (off, hx, txt))
