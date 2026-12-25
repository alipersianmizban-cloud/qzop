#!/usr/bin/env python3
# Test double for tc (tests/unit_net.sh only): keeps the qdiscs of each
# interface in $FAKE_TC_DIR/IFACE.json and follows the kernel's rules that
# matter to qzop (net/sched/sch_api.c):
#   * a qdisc the kernel attached itself has handle 0: and cannot be changed,
#     only replaced; "replace" with the same kind on any other one changes it
#     in place and keeps every parameter that is not named
#   * the children of an mq root with handle 0: cannot be addressed
# Every write is logged to $FAKE_TC_DIR/log: "change|graft|root IFACE ..."
import json
import os
import sys

DIR = os.environ["FAKE_TC_DIR"]
FQ = {"limit": 10000, "flow_limit": 100, "buckets": 1024, "orphan_mask": 1023, "quantum": 3028, "initial_quantum": 15140}


def path(dev):
    return os.path.join(DIR, dev + ".json")


def load(dev):
    try:
        return json.load(open(path(dev)))
    except OSError:
        print("Cannot find device \"%s\"" % dev, file=sys.stderr)
        sys.exit(1)


def save(dev, st, *what):
    json.dump(st, open(path(dev), "w"))
    with open(os.path.join(DIR, "log"), "a") as f:
        f.write(" ".join((what[0], dev) + what[1:]) + "\n")


def node(kind, handle, **kw):
    n = {"kind": kind, "handle": handle, "plimit": 0}
    if kind == "fq":
        n.update(FQ)
    n.update(kw)
    return n


def show(dev, stats):
    st = load(dev)
    mq = st["root"] == "mq"
    if mq:
        print("qdisc mq %s root " % st["handle"])
    for q in sorted(st["q"], key=lambda x: int(x, 16) if x != "root" else 0):
        n = st["q"][q]
        where = "root" if q == "root" else "parent %s:%s" % ("" if st["handle"] == "0:" else st["handle"].rstrip(":"), q)
        extra = " refcnt 2" if q == "root" else ""
        line = "qdisc %s %s %s%s" % (n["kind"], n["handle"], where, extra)
        if n["kind"] == "fq":
            line += " limit %(limit)dp flow_limit %(flow_limit)dp buckets %(buckets)d orphan_mask %(orphan_mask)d quantum %(quantum)db initial_quantum %(initial_quantum)db low_rate_threshold 550Kbit refill_delay 40ms timer_slack 10us horizon 10s horizon_drop" % n
        print(line + " ")
        if stats:
            print(" Sent 1 bytes 1 pkt (dropped %d, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0" % n["plimit"])
            if n["kind"] == "fq":
                print("  flows 5 (inactive 3 throttled 0)\n  gc 0 highprio 0 throttled 9 latency 10us" + (" flows_plimit %d" % n["plimit"] if n["plimit"] else ""))


a = [x for x in sys.argv[1:] if x != "-s"]
if a[:2] == ["qdisc", "show"]:
    show(a[3], "-s" in sys.argv)
    sys.exit(0)
if os.path.exists(os.path.join(DIR, "refuse")):
    print("RTNETLINK answers: Operation not permitted", file=sys.stderr)
    sys.exit(2)
assert a[0] == "qdisc" and a[2] == "dev", a
cmd, dev, a = a[1], a[3], a[4:]
st = load(dev)
default = open(os.path.join(DIR, "default")).read().strip()
if cmd == "del":
    st["q"] = {k: node(default, "0:") for k in st["q"]}
    st["handle"] = "0:"
    save(dev, st, "del")
    sys.exit(0)
assert cmd == "replace", cmd
where, handle = "root", None
if a[0] == "parent":
    where, a = a[1], a[2:]
else:
    a = a[1:]
if a[0] == "handle":
    handle, a = a[1], a[2:]
kind, args = a[0], dict(zip(a[1::2], a[2::2]))
if kind == "mq":
    if st["root"] != "mq":
        sys.exit("RTNETLINK answers: Operation not supported")
    st["handle"] = handle
    st["q"] = {k: node(default, "0:") for k in st["q"]}
    save(dev, st, "root", "mq")
    sys.exit(0)
if where == "root":
    if st["root"] == "mq":
        sys.exit("qzop must not replace an mq root by a single queue")
    q = "root"
else:
    major, q = where.split(":")
    if major == "" or st["handle"] == "0:" or major != st["handle"].rstrip(":"):
        print("Error: Failed to find specified qdisc.", file=sys.stderr)
        sys.exit(2)
if q not in st["q"]:
    print("Error: Specified class not found.", file=sys.stderr)
    sys.exit(2)
cur = st["q"][q]
if cur["handle"] == "0:" or cur["kind"] != kind:
    cur, how = node(kind, "80%s:" % (q if q != "root" else "01")), "graft"
else:
    how = "change"
for k, v in args.items():
    cur[k] = int(v)
st["q"][q] = cur
save(dev, st, how, q, " ".join("%s=%s" % kv for kv in args.items()))
