"""Holds N established TCP connection ends on loopback until it is killed.

  bash -c 'exec -a xray python3 -I tests/fixtures/hold_sockets.py 8000' &

Prints "ready N" once they are open. Several listeners on 127.0.0.x, so that
the local port range is no limit.
"""
import resource
import socket
import sys
import time

n = int(sys.argv[1])
resource.setrlimit(resource.RLIMIT_NOFILE, (n + 200, max(n + 200, resource.getrlimit(resource.RLIMIT_NOFILE)[1])))
listeners = []
for i in range(4):
    s = socket.socket()
    s.bind(("127.0.0.%d" % (i + 2), 0))
    s.listen(128)
    listeners.append(s)
held = []
for i in range(n // 2):
    c = socket.create_connection(listeners[i % 4].getsockname())
    a, _ = listeners[i % 4].accept()
    a.send(b"x")
    held += [c, a]
print("ready", len(held), flush=True)
while True:
    time.sleep(60)
