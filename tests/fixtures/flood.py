#!/usr/bin/env python3
"""Fill one fq flow over and over: flood.py DST SECONDS
A socket paced at 100 kB/s that sends 400 datagrams at once keeps them in its
own fq flow, so the kernel drops what is over flow_limit (flows_plimit rises).
A second socket gives the packet rate that the flow_limit is computed from."""
import socket
import sys
import time

SO_MAX_PACING_RATE = 47
SO_SNDBUFFORCE = 32
dst, secs = sys.argv[1], float(sys.argv[2])
fast = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
fast.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
end = time.time() + secs
while time.time() < end:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, SO_SNDBUFFORCE, 8 << 20)
    s.setsockopt(socket.SOL_SOCKET, SO_MAX_PACING_RATE, 100000)
    for _ in range(400):
        try:
            s.sendto(b"x" * 100, (dst, 9))
        except OSError:
            pass
    for _ in range(50):
        for _ in range(60):
            try:
                fast.sendto(b"y" * 100, (dst, 9))
            except OSError:
                pass
        time.sleep(0.01)
    s.close()
