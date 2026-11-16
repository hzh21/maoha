import socket
import sys

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 18009))
s.settimeout(20)

print("listening on udp/18009 ...", flush=True)
got = 0
try:
    while got < 5:
        data, addr = s.recvfrom(2048)
        got += 1
        print("RECV from %s:%d  %d bytes  %r" % (addr[0], addr[1], len(data), data[:80]), flush=True)
except socket.timeout:
    print("timeout, received %d packet(s)" % got, flush=True)
