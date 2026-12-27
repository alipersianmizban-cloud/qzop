#!/usr/bin/env python3
# What the fleet's monitoring (qzmonitor 6) needs from /run/qzop/status.json. It
# reads that file and nothing else, so a field that is missing here or has
# another type breaks it on every server at once. Prints "ok" or what is wrong.
#
#   monitor_contract.py FILE
import json, os, re, sys
p = sys.argv[1]
raw = open(p, "rb").read()
d = json.loads(raw)
bad = []
def need(what, ok):
    if not ok: bad.append(what)
need("1.x", re.fullmatch(r"1\.\d+", d["schema_version"]))
need("size", len(raw) < 65536)
need("mode", os.stat(p).st_mode & 0o7777 == 0o640)
need("time", isinstance(d["generated_at_unix"], int) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", d["generated_at"]))
need("identity", isinstance(d["host"]["boot_id"], str) and isinstance(d["qzop_version"], str) and "qzop_commit" in d)
need("complete", isinstance(d["complete"], bool) and isinstance(d["errors"], list))
need("score", isinstance(d["health"]["score"], (int, float)))
need("tunnels", isinstance(d["tunnels"], list) and isinstance(d["state"]["dns"], dict))
up = [i for i in d["interfaces"] if i["role"] == "uplink"]
need("uplink", len(up) == 1 and isinstance(up[0]["live_delta"]["rx_packets"], int) and {"rx_ring", "rx_ring_max"} <= set(up[0]["config"]))
need("window", 0.5 < d["live_delta"]["window_s"] < 30 and d["window_s"] == d["live_delta"]["window_s"])
need("queries", "queries_total" in d["state"]["dns"])
need("softirq", isinstance(d["live_delta"]["cpu"]["softirq_pct"], (int, float)) and isinstance(d["live_delta"]["cpu"]["busiest_softirq_pct"], (int, float)))
need("host", d["host"]["role_class"] in ("relay", "foreign", "mixed", "unknown", None) and isinstance(d["host"]["vcpus"], int))
need("hash", re.fullmatch(r"[0-9a-f]{16}", d["config_hash"] or ""))
need("tick", isinstance(d["state"]["guardian"]["last_tick_duration_ms"], int) and "next_tick_unix" in d["state"]["guardian"])
need("findings", all(f["id"].split(":")[0] == f["code"] and isinstance(f["since_unix"], int) and f["severity"] in ("CRIT", "WARN", "INFO") and f["title"] for f in d["findings"]))
print(bad or "ok")
