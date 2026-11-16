import socket, struct, time
s = socket.create_connection(("192.168.2.50", 20140), timeout=10)
s.settimeout(60)
print("connected, listening 60s with login frame sent...", flush=True)
cid = b"PY-LONGLISTEN" + b"\x00" * 27
s.sendall(bytes([0xBB,0x00]) + struct.pack("<H", 41) + cid + b"\x00" + b"\xEE")
t0 = time.time()
try:
    while time.time() - t0 < 60:
        d = s.recv(4096)
        if not d:
            print("closed by peer at %.1fs" % (time.time()-t0), flush=True); break
        print("[%.1fs] %d bytes %s" % (time.time()-t0, len(d), d.hex()), flush=True)
except socket.timeout:
    print("60s timeout, nothing received", flush=True)
s.close()
