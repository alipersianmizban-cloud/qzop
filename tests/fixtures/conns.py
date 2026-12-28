#!/usr/bin/env python3
# Test double for tests/test_systemd.sh (shield): many connections.
#   conns.py listen [ADDRESS:]PORT...    accepts, holds until the other end closes
#   conns.py open SRC DST PORT N RATE WAIT HOLD
#       opens N connections from SRC (RATE per second, 0 = at once), prints
#       how many were there after WAIT seconds, holds them HOLD seconds
import resource
import selectors
import socket
import subprocess
import sys
import time

lim = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (lim, lim))
sel = selectors.DefaultSelector()


def listen(ports):
    for a in ports:
        host, _, p = a.rpartition(":")
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # a CI runner may still have something there for a moment: say what
        for left in range(20, -1, -1):
            try:
                s.bind((host or "0.0.0.0", int(p)))
                break
            except OSError as e:
                if not left:
                    subprocess.run(["ss", "-Hatnp", "sport = :" + p], stdout=sys.stderr, check=False)
                    sys.exit("conns.py: port %s: %s" % (a, e))
                time.sleep(0.5)
        s.listen(4096)
        s.setblocking(False)
        sel.register(s, 1, "listen")
    while True:
        for k, _ in sel.select():
            if k.data == "listen":
                try:
                    while True:
                        c, _ = k.fileobj.accept()
                        c.setblocking(False)
                        sel.register(c, 1, "conn")
                except BlockingIOError:
                    pass
                continue
            try:
                data = k.fileobj.recv(4096)
            except OSError:
                data = b""
            if not data:
                sel.unregister(k.fileobj)
                k.fileobj.close()


def dial(src, dst, port, n, rate, wait, hold):
    n, rate, wait, keep = int(n), float(rate), float(wait), []
    done = started = 0
    t0 = time.time()
    while time.time() - t0 < wait and done < n:
        want = n if not rate else min(n, int((time.time() - t0) * rate) + 1)
        while started < want:
            c = socket.socket()
            c.setblocking(False)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            c.bind((src, 0))
            c.connect_ex((dst, int(port)))
            sel.register(c, 2)
            keep.append(c)
            started += 1
        for k, _ in sel.select(0.02):
            sel.unregister(k.fileobj)
            done += k.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
    print(done, flush=True)
    time.sleep(float(hold))


if sys.argv[1] == "listen":
    listen(sys.argv[2:])
else:
    dial(*sys.argv[2:9])
