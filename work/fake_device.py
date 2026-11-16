import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 18009))
s.settimeout(20)

print("fake device on udp/18009", flush=True)
n = 0
try:
    while n < 3:
        data, addr = s.recvfrom(2048)
        print("SEARCH from %s:%d %r" % (addr[0], addr[1], data), flush=True)
        s.sendto(b"\xbb\x03\x00\x00\xee", addr)
        print("reply sent", flush=True)
        n += 1
except socket.timeout:
    print("timeout after %d" % n, flush=True)
