#!/usr/bin/env python3
# Test double for a Backhaul_Premium TUN tunnel (tests/smoke.sh only).
#
#   backhaul_premium -c CONFIG.toml
#
# Reads [server]/[client] (and [tun], which wins: name, local_addr, mtu as in the
# production spoof layout) keys tun_name, mtu, tun_local ("10.77.0.1/30") and
# burn ("true": spin the CPU while carrying nothing = IDLE-BURNING). Creates
# the TUN like the real binary (interface MTU = config mtu), and answers ICMP
# echo for the far end of tun_local, so the interface's RX/TX counters move
# exactly like a live tunnel's. The TUN disappears when the process exits.
# fail_mtu = N in [tun]: exits with an error when started with mtu N (a tunnel
# that does not survive the new mtu).
# auto_tuning = true (any section) behaves like Backhaul_Premium's BALANCED
# profile: at every start it writes its own kernel sysctls over the host's.
#   late = N        writes them a second time N seconds after the start
#   strict = true   exits when the kernel refuses such a write
# SIGUSR1: deletes its TUN and creates it again, and keeps running (what a real one
#          does when it loses its peer: a new interface, the same PID).
# SIGUSR2: exits with code 3, like a tunnel that gives up.
# rename = true: the TUN is created as qzren%d and then renamed (udev "move").
import fcntl
import os
import re
import select
import signal
import struct
import subprocess
import sys
import threading

TUNSETIFF = 0x400454CA
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000


def load(path):
    sec, conf, tun = None, {}, {}
    for raw in open(path):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^\[(\w+)\]$", line)
        if m:
            sec = m.group(1)
            continue
        m = re.match(r'^(\w+)\s*=\s*"?([^"]*)"?$', line)
        if m and sec in ("server", "client"):
            conf.setdefault(m.group(1), m.group(2).strip())
        elif m and sec == "tun":
            # production spoof layout: [tun] name / local_addr
            key = {"name": "tun_name", "local_addr": "tun_local"}.get(m.group(1), m.group(1))
            tun.setdefault(key, m.group(2).strip())
        elif m and sec in ("ipx", "transport") and m.group(1) == "burn":
            conf.setdefault("burn", m.group(2).strip())
        if m and m.group(1) == "auto_tuning":
            conf["auto_tuning"] = m.group(2).strip()
    # Backhaul_Premium spoof configs size the device in [tun]
    conf.update(tun)
    return conf


PROFILE = (("net/core/rmem_max", "268435456"), ("net/core/wmem_max", "268435456"),
           ("net/ipv4/tcp_congestion_control", "reno"))


def auto_tune(strict):
    for key, val in PROFILE:
        try:
            with open("/proc/sys/" + key, "w") as f:
                f.write(val)
        except OSError as e:
            print("auto_tuning: %s: %s" % (key, e), flush=True)
            if strict:
                sys.exit("fatal: cannot apply the kernel profile")


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def make_tun(cfg, name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    first = "qzren%d" % os.getpid() if cfg.get("rename") == "true" else name
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", first.encode(), IFF_TUN | IFF_NO_PI))
    if first != name:
        subprocess.run(["ip", "link", "set", "dev", first, "name", name], check=True)
    subprocess.run(["ip", "link", "set", "dev", name, "mtu", cfg.get("mtu", "1500"), "up"], check=True)
    subprocess.run(["ip", "addr", "add", cfg.get("tun_local", "10.77.0.1/30"), "dev", name], check=True)
    return fd


def main():
    args = sys.argv[1:]
    cfg = load(args[args.index("-c") + 1])
    name = cfg.get("tun_name", "qzbh0")
    burn = cfg.get("burn", "false") == "true"
    if cfg.get("auto_tuning", "false") == "true":
        print("Applying kernel tuning profile: BALANCED", flush=True)
        auto_tune(cfg.get("strict") == "true")
        if cfg.get("late"):
            threading.Timer(float(cfg["late"]), auto_tune, (False,)).start()
    if cfg.get("fail_mtu") and cfg.get("fail_mtu") == cfg.get("mtu"):
        sys.exit("fatal: tunnel handshake failed (mtu %s)" % cfg["mtu"])
    fd = make_tun(cfg, name)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    signal.signal(signal.SIGUSR2, lambda *_: os._exit(3))
    again = []
    signal.signal(signal.SIGUSR1, lambda *_: again.append(1))
    while True:
        if again:
            again.clear()
            os.close(fd)  # the interface goes with its last file descriptor
            fd = make_tun(cfg, name)
        ready, _, _ = select.select([fd], [], [], 0 if burn else 1.0)
        if burn:
            sum(range(5000))  # busy, but no traffic
        if fd not in ready:
            continue
        pkt = bytearray(os.read(fd, 65535))
        if len(pkt) < 28 or pkt[0] >> 4 != 4 or pkt[9] != 1:
            continue
        ihl = (pkt[0] & 15) * 4
        if pkt[ihl] != 8:  # ICMP echo request only
            continue
        pkt[12:16], pkt[16:20] = pkt[16:20], pkt[12:16]  # header sum unchanged
        pkt[ihl] = 0
        pkt[ihl + 2:ihl + 4] = b"\0\0"
        pkt[ihl + 2:ihl + 4] = struct.pack("!H", csum(bytes(pkt[ihl:])))
        os.write(fd, bytes(pkt))


if __name__ == "__main__":
    main()
