#!/usr/bin/env bash
# shellcheck shell=bash
# shellcheck disable=SC2034  # QZ_MOD_XUI_WRITTEN is read by lib/modules.sh
#
# qzop :: modules/30-dns.sh  -  PHASE 3: smart local DNS cache + 3x-ui sync
# ---------------------------------------------------------------------------
# Evidence -> decision:
#   live benchmark of public + current resolvers (N queries each: median,
#   avg, jitter, timeouts, SERVFAIL/REFUSED) + a poisoning probe (Iran's
#   10.10.34.x filter answers, other bogons) + UDP/53 reachability
#       -> top 2-3 zero-error upstreams; on an Iran network never a blocked
#          or poisoned public resolver (healthy datacenter resolvers instead,
#          or no change at all)
#   RAM                    -> cache-size 10000 (<=2 GiB) / 25000
#   port 53 owners, resolv.conf type (file / resolved / resolvconf / NM link,
#   bind mount), dhclient, NetworkManager
#                          -> how resolv.conf is switched without a DNS gap
#   x-ui.db xrayTemplateConfig, IPv6 egress, role
#                          -> dns block + freedom domainStrategy, x-ui
#                             restarted only when the template changed
#
# Safety: dnsmasq binds 127.0.0.1 only (bind-interfaces, never 0.0.0.0:53).
# resolv.conf is switched only after 127.0.0.1 answers; if the system path
# fails afterwards the original resolv.conf is put back at once, then the
# runner rolls back everything (x-ui.db included).
#
# Files written (all qzop-named, removed by rollback):
#   /etc/dnsmasq.d/99-qzop-dns.conf
#   /etc/systemd/resolved.conf.d/99-qzop-dns.conf          (resolved active)
#   /etc/systemd/system/dnsmasq.service.d/99-qzop.conf      (systemd)
#   /etc/NetworkManager/conf.d/99-qzop-dns.conf             (NM active)
#   /etc/dhcp/dhclient-enter-hooks.d/99-qzop-dns            (dhclient runs)
# Edited (snapshotted, restored by rollback): /etc/resolv.conf,
#   /etc/dnsmasq.conf (conflicting lines commented out), /etc/x-ui/x-ui.db
# ---------------------------------------------------------------------------
qz_module_register dns 3 --tune-dns ready "Smart local DNS cache (dnsmasq) + transactional 3x-ui DNS sync"

# Test hook: a fake root for file paths (unit tests).
: "${QZOP_DZ_ROOT:=}"
# Overrides for tests / special networks (space-separated).
: "${QZOP_DNS_CANDIDATES:=1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 94.140.14.14}"
: "${QZOP_DNS_BENCH_DOMAINS:=google.com cloudflare.com microsoft.com wikipedia.org github.com amazon.com}"
: "${QZOP_DNS_POISON_DOMAINS:=twitter.com youtube.com facebook.com}"
# Resolvers that filter (malware/ads/family lists: NXDOMAIN for domains VPN
# users ask for). Kharej exits use them only when no unfiltered resolver is
# healthy. Quad9 9.9.9.10 / AdGuard 94.140.14.140 are their unfiltered twins.
: "${QZOP_DNS_FILTERING:=9.9.9.9 149.112.112.112 9.9.9.11 149.112.112.11 94.140.14.14 94.140.15.15 94.140.14.15 94.140.15.16 1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 208.67.222.123 208.67.220.123 185.228.168.9 185.228.169.9 185.228.168.168 76.76.2.1 76.76.2.2}"
# Anycast resolvers of the public DNS services, whoever configured them: what
# answers falsely for one of these is the network, not a datacenter's resolver.
: "${QZOP_DNS_PUBLIC:=1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.10 149.112.112.10 94.140.14.140 94.140.14.141 208.67.222.222 208.67.220.220 4.2.2.1 4.2.2.2 4.2.2.3 4.2.2.4 64.6.64.6 64.6.65.6 77.88.8.8 77.88.8.1 76.76.2.0 76.76.10.0 185.222.222.222 45.11.45.11 2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 2001:4860:4860::8844}"
# An address no server can have (RFC 5737). When a DNS query to it is answered,
# something on the way answers in place of the servers. Such filters are often
# selective: seen live, www.google.com (sent to SafeSearch) and api.telegram.org
# (10.10.34.35) were answered, example.com was not. So names that get filtered.
: "${QZOP_DNS_PROBE_ADDR:=192.0.2.1}"
: "${QZOP_DNS_PROBE_DOMAINS:=www.google.com api.telegram.org www.youtube.com twitter.com}"
: "${QZOP_DNS_PROBE_FILE:=/run/qzop/dns-intercept}" # the last result: "EPOCH 0 -" or "EPOCH 1 NAME ADDRESS"
QZ_DNS_PROBE_AGE=2100 # s a tick uses it; the full verify measures it every 30 min

DZ_F_CONF=/etc/dnsmasq.d/99-qzop-dns.conf
DZ_F_RESOLVED=/etc/systemd/resolved.conf.d/99-qzop-dns.conf
DZ_F_UNIT=/etc/systemd/system/dnsmasq.service.d/99-qzop.conf
DZ_F_NM=/etc/NetworkManager/conf.d/99-qzop-dns.conf
DZ_F_DHCLIENT=/etc/dhcp/dhclient-enter-hooks.d/99-qzop-dns
DZ_F_LOG=/var/log/dnsmasq.qzop.log
DZ_BOOT_UNIT=qzop-dnsmasq-boot.service
DZ_F_BOOT=/etc/systemd/system/$DZ_BOOT_UNIT
DZ_F_HOSTS=/etc/hosts
DZ_RESOLV=/etc/resolv.conf
DZ_MAIN=/etc/dnsmasq.conf
DZ_DIR=/etc/dnsmasq.d
DZ_DISABLED_MARK="# qzop-disabled (now in 99-qzop-dns.conf): "
DZ_INCLUDE_LINE="conf-dir=/etc/dnsmasq.d/,*.conf"
DZ_INCLUDE_MARK="# qzop: load /etc/dnsmasq.d (this dnsmasq.conf did not)"
# keys whose second definition would silently override ours
DZ_OVERRIDE_KEYS="cache-size min-cache-ttl neg-ttl no-negcache dns-forward-max resolv-file no-resolv strict-order all-servers use-stale-cache"

dz_path() { printf '%s%s\n' "$QZOP_DZ_ROOT" "$1"; }

# ===========================================================================
# Embedded Python (stdlib only): resolver benchmark / single query, and the
# transactional x-ui.db patch. Kept here so the installer ships one file.
# ===========================================================================
_dz_py_dns() {
	cat <<'PY'
# what only one mode needs is imported there: a tick of the guardian starts
# this several times, and loading modules was a third of it
import socket, struct, sys, time
from os import urandom

def build(name, qtype=1, qclass=1):
    tid = struct.unpack(">H", urandom(2))[0]
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"
    return tid, struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", qtype, qclass)

def skip_name(buf, off):
    while True:
        n = buf[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n

def parse(buf, tid):
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", buf[:12])
    if rid != tid:
        raise ValueError("id mismatch")
    off = 12
    for _ in range(qd):
        off = skip_name(buf, off) + 4
    ips = []
    for _ in range(an):
        off = skip_name(buf, off)
        t, _c, _ttl, rdl = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        if t == 1 and rdl == 4:
            ips.append(socket.inet_ntoa(buf[off:off + 4]))
        off += rdl
    return flags & 0xF, ips

def recv_exact(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise OSError("closed")
        b += c
    return b

def split_spec(spec):
    if spec.startswith("["):
        h, _, p = spec[1:].partition("]")
        return h, int(p.lstrip(":") or 53)
    if spec.count(":") == 1:
        h, p = spec.split(":")
        return h, int(p)
    return spec, 53

def query(spec, name, timeout, tcp=False):
    host, port = split_spec(spec)
    tid, pkt = build(name)
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    t0 = time.monotonic()
    s = socket.socket(fam, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        if tcp:
            s.connect((host, port))
            s.sendall(struct.pack(">H", len(pkt)) + pkt)
            data = recv_exact(s, struct.unpack(">H", recv_exact(s, 2))[0])
        else:
            s.sendto(pkt, (host, port))
            while True:  # first answer with our id wins (as in a real stub)
                data, _ = s.recvfrom(4096)
                if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == tid:
                    break
    finally:
        s.close()
    rcode, ips = parse(data, tid)
    return (time.monotonic() - t0) * 1000.0, rcode, ips

def ask(spec, pkt, tid, timeout):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, split_spec(spec))
        while True:
            data, _ = s.recvfrom(4096)
            if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == tid:
                return data
    finally:
        s.close()

# dnsmasq answers "<counter>.bind" (class CHAOS, type TXT) from its own
# memory: no upstream, no journal, no signal. Raises when it does not (other
# server, --no-ident), returns the TXT strings otherwise.
def chaos(spec, name, timeout):
    tid, pkt = build(name + ".bind", 16, 3)
    buf = ask(spec, pkt, tid, timeout)
    an, off, out = struct.unpack(">H", buf[6:8])[0], skip_name(buf, 12) + 4, []
    for _ in range(an):
        off = skip_name(buf, off)
        t, _c, _ttl, rdl = struct.unpack(">HHIH", buf[off:off + 10])
        off, end = off + 10, off + 10 + rdl
        while t == 16 and off < end:
            out.append(buf[off + 1:off + 1 + buf[off]].decode("ascii", "replace"))
            off += 1 + buf[off]
        off = end
    if not out:
        raise ValueError("no answer")
    return out

# prints dz_parse_stats' key=value lines; raises before the first one
def stats(spec, tmo):
    v = [chaos(spec, n, tmo) for n in ("cachesize", "insertions", "evictions", "servers", "misses", "hits")]
    out = ["source=chaos", "self=%d" % len(v)]
    out += ["%s=%d" % (k, int(v[i][0])) for k, i in (
        ("cache_size", 0), ("insertions", 1), ("reused", 2), ("forwarded", 4), ("local", 5))]
    for line in v[3]:
        w = line.split()
        if len(w) == 3:
            out.append("server=%s sent=%d retried=0 failed=%d" % (w[0], int(w[1]), int(w[2])))
    print("\n".join(out), flush=True)

def answer(spec, name, tmo):  # -> "RCODE MS" | "timeout"
    try:
        ms, rc, _ips = query(spec, name, tmo)
        return "%d %.1f" % (rc, ms)
    except Exception:
        return "timeout"

def classify(ip):
    import ipaddress
    a = ipaddress.ip_address(ip)
    if a in ipaddress.ip_network("10.10.34.0/24"):
        return "iran-filter"
    if not a.is_global:
        return "bogon"
    return ""

def bench(spec, kind, n, domains, poison, timeout, out):
    import statistics
    times, to, sf, rf, other = [], 0, 0, 0, 0
    for i in range(n):
        try:
            ms, rc, ips = query(spec, domains[i % len(domains)], timeout)
            if rc == 0 and ips:
                times.append(ms)
            elif rc == 2:
                sf += 1
            elif rc == 5:
                rf += 1
            else:
                other += 1
        except (socket.timeout, OSError):
            to += 1
            if i == 1 and not times:  # two dead probes: do not burn n x timeout
                to += n - 2
                break
        except Exception:
            other += 1
        time.sleep(0.03)
    pz, pip = "-", "-"
    if times or sf or rf or other:
        for d in poison:
            try:
                _ms, _rc, ips = query(spec, d, timeout)
            except Exception:
                continue
            bad = [ip for ip in ips if classify(ip)]
            if bad:
                pz, pip = classify(bad[0]), bad[0]
                break
    tcp = "-"
    if not times and to >= n:
        try:
            query(spec, domains[0], timeout, tcp=True)
            tcp = "ok"
        except Exception:
            tcp = "fail"
    med = statistics.median(times) if times else -1
    avg = statistics.mean(times) if times else -1
    jit = statistics.pstdev(times) if len(times) > 1 else 0
    out.append("%s\t%s\t%d\t%d\t%d\t%d\t%d\t%d\t%.1f\t%.1f\t%.1f\t%s\t%s\t%s" % (
        spec, kind, n, len(times), to, sf, rf, other, med, avg, jit, pz, pip, tcp))

def main():
    mode = sys.argv[1]
    if mode == "q":  # q SERVER NAME TIMEOUT -> "rcode ms ip,ip" | "timeout"
        try:
            ms, rc, ips = query(sys.argv[2], sys.argv[3], float(sys.argv[4]))
            print("%d %.1f %s" % (rc, ms, ",".join(ips) or "-"))
        except Exception:
            print("timeout")
        return
    if mode == "nowhere":  # nowhere SERVER TIMEOUT NAME... -> "NAME ADDRESS" | "timeout"
        # one packet per name, all at once, one deadline for all of them: the
        # first answer to any of them ends it. Nothing printed = nothing sent.
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sent = {}
        for name in sys.argv[4:]:
            tid, pkt = build(name)
            while tid in sent:
                tid, pkt = build(name)
            try:
                s.sendto(pkt, split_spec(sys.argv[2]))
                sent[tid] = name
            except OSError:
                pass
        end = time.monotonic() + float(sys.argv[3])
        while sent:
            left = end - time.monotonic()
            if left <= 0:
                print("timeout")
                return
            s.settimeout(left)
            try:
                data, _ = s.recvfrom(4096)
            except OSError:
                continue
            tid = struct.unpack(">H", data[:2])[0] if len(data) >= 12 else -1
            if tid in sent:
                try:
                    ips = parse(data, tid)[1]
                except Exception:
                    ips = []
                print(sent[tid], ips[0] if ips else "-")
                return
        return
    if mode == "alive":  # alive SERVER NAME TIMEOUT -> any reply at all counts
        for name, qt, qc in (("version.bind", 16, 3), (sys.argv[3], 1, 1)):
            tid, pkt = build(name, qt, qc)
            try:
                ask(sys.argv[2], pkt, tid, float(sys.argv[4]))
                print("alive")
                return
            except Exception:
                pass
        print("silent")
        return
    if mode == "stats":  # stats SERVER TIMEOUT -> dz_parse_stats' key=value lines
        try:
            stats(sys.argv[2], float(sys.argv[3]))
        except Exception:
            sys.exit(1)
        return
    if mode == "look":  # look CACHE NAME UPSTREAM|- -> the lines of "stats", then
        # "cache=RCODE MS|timeout" and "upstream=...": all a status document
        # says about DNS, from one process. The upstream may take its 2 s
        # beside the rest; asked twice, the cache answers from its memory.
        spec, name, up, got, th = sys.argv[2], sys.argv[3], sys.argv[4], [], None
        if up != "-":
            import threading
            th = threading.Thread(target=lambda: got.append(answer(up, name, 2)), daemon=True)
            th.start()
        tmo = 2
        try:
            stats(spec, 1)
        except socket.timeout:
            tmo = 1  # silent: the caller allows 3 s for everything
        except Exception:
            pass
        a = answer(spec, name, tmo)
        if a.startswith("0 "):
            a = answer(spec, name, tmo)
        print("cache=" + a, flush=True)
        if th:
            th.join(2)
            print("upstream=" + (got[0] if got else "timeout"))
        return
    if mode == "hit":  # hit SERVER NAME TIMEOUT REPEATS
        # -> "rc1 ms1 rc2 ms2 l1 l2 f0 f1 f2": a miss, then REPEATS repeats
        # (ms2 = the fastest: one scheduling hiccup is not a slow cache), with
        # the counters around them ("-" = not available). l2 is corrected for
        # our own two counter queries, which dnsmasq counts as local answers.
        spec, name, tmo, n = sys.argv[2], sys.argv[3], float(sys.argv[4]), int(sys.argv[5])
        def counters():
            try:
                f = int(chaos(spec, "misses", 1)[0])
                return f, int(chaos(spec, "hits", 1)[0])
            except Exception:
                return None
        def one():
            try:
                ms, rc, _ips = query(spec, name, tmo)
                return str(rc), ms
            except Exception:
                return "timeout", -1
        c0 = counters()
        rc1, ms1 = one()
        c1 = counters()
        rc2, ms2 = "timeout", -1
        if rc1 != "timeout":
            got = [one() for _ in range(n)]
            good = [ms for rc, ms in got if rc == rc1]
            rc2, ms2 = (rc1, min(good)) if good else got[0]
        c2 = counters()
        if c0 and c1 and c2:
            cnt = "%d %d %d %d %d" % (c1[1], c2[1] - 2, c0[0], c1[0], c2[0])
        else:
            cnt = "- - - - -"
        print("%s %.1f %s %.1f %s" % (rc1, ms1, rc2, ms2, cnt))
        return
    # bench N TIMEOUT "domains" "poison" kind=spec ...
    n, timeout = int(sys.argv[2]), float(sys.argv[3])
    domains, poison = sys.argv[4].split(), sys.argv[5].split()
    import threading
    out, th = [], []
    for item in sys.argv[6:]:
        kind, spec = item.split("=", 1)
        t = threading.Thread(target=bench, args=(spec, kind, n, domains, poison, timeout, out))
        t.start()
        th.append(t)
    for t in th:
        t.join()
    for line in sorted(out):
        print(line)

main()
PY
}

_dz_py_xui() {
	cat <<'PY'
# x-ui.db: patch the "dns" block and freedom outbounds of xrayTemplateConfig.
# argv: DB MODE(check|apply) STRATEGY CONFIG_JSON [FALLBACKS] [FREEDOM] [ORIG]
#   FALLBACKS: comma list of measured clean upstreams ("" = none). The one
#   already in the template is kept while it is still in the list (no x-ui
#   restart just because the benchmark order moved), else the first is used.
#   FREEDOM: what freedom outbounds should use. "AsIs" (IPv6 egress works):
#   leave them alone - with resolv.conf on 127.0.0.1, xray's dial goes
#   through the OS resolver to dnsmasq anyway, and UseIP would make xray's
#   own DNS client fetch A+AAAA first (twice the load, stalled handshakes).
#   "UseIPv4" (no IPv6 egress): AsIs -> UseIPv4, no AAAA to unreachable v6.
#   An explicit admin value is never changed, except a UseIP qzop v1.0.1
#   wrote over an AsIs: ORIG = the strategy recorded before qzop ("AsIs").
# stdout: key=value lines. exit 0 ok, 2 unusable template, 3 db error.
import copy, json, sqlite3, sys

db, mode, strategy, cfgjson = sys.argv[1:5]
allowed = [x for x in (sys.argv[5] if len(sys.argv) > 5 else "").split(",") if x]
freedom = sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] else "AsIs"
orig = sys.argv[7] if len(sys.argv) > 7 else ""
LOCAL = {"address": "127.0.0.1", "port": 53}

def current_fallback(tpl):
    d = tpl.get("dns") if isinstance(tpl.get("dns"), dict) else {}
    srv = d.get("servers") or []
    if len(srv) > 1 and is_local(srv[0]) and isinstance(srv[1], str) and srv[1] in allowed:
        return srv[1]
    return allowed[0] if allowed else ""

def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"))

def is_local(s):
    return isinstance(s, dict) and s.get("address") == "127.0.0.1" and int(s.get("port", 53)) == 53 \
        and not s.get("domains") and not s.get("expectIPs") and not s.get("expectedIPs")

def patch(tpl, fallback):
    new = copy.deepcopy(tpl)
    dns = new.get("dns")
    if not isinstance(dns, dict):
        dns = {}
    old = dns.get("servers") or []
    keep = []
    for s in old:
        # split-DNS rules and FakeDNS are user policy: kept after the cache
        if isinstance(s, dict) and (s.get("domains") or s.get("expectIPs") or s.get("expectedIPs")):
            if not is_local(s):
                keep.append(s)
        elif s == "fakedns" or (isinstance(s, dict) and s.get("address") == "fakedns"):
            keep.append(s)
    # the cache first; a plain measured upstream second, so xray still
    # resolves while dnsmasq restarts (xray tries servers in order)
    dns["servers"] = [dict(LOCAL)] + ([fallback] if fallback else []) + keep
    dns["queryStrategy"] = strategy
    dns["disableCache"] = False
    new["dns"] = dns  # hosts, clientIp, tag ... are left untouched
    for ob in new.get("outbounds") or []:
        if not isinstance(ob, dict):
            continue
        if ob.get("tag") == "direct" or ob.get("protocol") == "freedom":
            st = ob.get("settings")
            if not isinstance(st, dict):
                st = {}
                ob["settings"] = st
            cur = st.get("domainStrategy") or "AsIs"
            origs = set(orig.split(",")) if orig else set()
            if cur in ("UseIP", "UseIPv4") and "AsIs" in origs and cur not in origs:
                cur = "AsIs"  # undo qzop v1.0.1/v1.0.2's freedom rewrite
            if cur == "AsIs" and freedom == "UseIPv4":
                cur = "UseIPv4"
            if cur != (st.get("domainStrategy") or "AsIs"):
                st["domainStrategy"] = cur
    return new

def summary(c):
    d = c.get("dns") if isinstance(c.get("dns"), dict) else {}
    srv = []
    for s in d.get("servers") or []:
        srv.append(s.get("address", "?") if isinstance(s, dict) else str(s))
    fr = sorted({(ob.get("settings") or {}).get("domainStrategy") or "AsIs"
                 for ob in c.get("outbounds") or []
                 if isinstance(ob, dict) and (ob.get("tag") == "direct" or ob.get("protocol") == "freedom")})
    return ",".join(srv) or "none", d.get("queryStrategy") or "-", ",".join(fr) or "-"

def domain_rules(c):
    rules = ((c.get("routing") or {}).get("rules")) or []
    return sum(1 for r in rules if isinstance(r, dict) and (r.get("domain") or r.get("domains")))

try:
    con = sqlite3.connect(db, timeout=15)
    con.execute("PRAGMA busy_timeout = 15000")
    rows = con.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchall()
except sqlite3.Error as e:
    print("error=db: %s" % e)
    sys.exit(3)

source = "db"
if rows and (rows[0][0] or "").strip():
    try:
        tpl = json.loads(rows[0][0])
    except ValueError as e:
        print("error=template is not valid JSON (%s)" % e)
        sys.exit(2)
else:
    # No stored template: x-ui uses its built-in default. Rebuild it from the
    # live config.json minus the inbounds x-ui adds from its inbounds table.
    try:
        cols = [r[1] for r in con.execute("PRAGMA table_info(inbounds)")]
        if "tag" not in cols:
            print("error=no stored template and the inbounds table has no tag column")
            sys.exit(2)
        tags = {r[0] for r in con.execute("SELECT tag FROM inbounds")}
        tpl = json.load(open(cfgjson))
    except (OSError, ValueError, sqlite3.Error) as e:
        print("error=no stored template and config.json unusable (%s)" % e)
        sys.exit(2)
    tpl["inbounds"] = [ib for ib in tpl.get("inbounds") or [] if ib.get("tag") not in tags]
    source = "rebuilt-from-config.json"

if not isinstance(tpl, dict) or not isinstance(tpl.get("outbounds", []), list):
    print("error=template has an unexpected shape")
    sys.exit(2)

fallback = current_fallback(tpl)
new = patch(tpl, fallback)
changed = source != "db" or canon(new) != canon(tpl)
b = summary(tpl)
a = summary(new)
print("source=%s" % source)
print("rows=%d" % len(rows))
print("domain_rules=%d" % domain_rules(tpl))
print("hosts=%d" % len(((tpl.get("dns") or {}).get("hosts")) or {}) if isinstance(tpl.get("dns"), dict) else "hosts=0")
print("before=%s %s freedom:%s" % b)
print("after=%s %s freedom:%s" % a)
print("fallback=%s" % (fallback or "-"))
print("changed=%d" % (1 if changed else 0))
if mode != "apply" or not changed:
    sys.exit(0)

text = json.dumps(new, indent=2, ensure_ascii=False)
try:
    con.isolation_level = None
    con.execute("BEGIN IMMEDIATE")
    if rows:
        con.execute("UPDATE settings SET value = ? WHERE key = 'xrayTemplateConfig'", (text,))
    else:
        con.execute("INSERT INTO settings (key, value) VALUES ('xrayTemplateConfig', ?)", (text,))
    con.execute("COMMIT")
    print("committed=1")
    back = con.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchall()
    if not back or any(canon(json.loads(v[0])) != canon(new) for v in back):
        print("error=read-back mismatch")
        sys.exit(3)
except sqlite3.Error as e:
    try:
        con.execute("ROLLBACK")
    except sqlite3.Error:
        pass
    print("error=db write: %s" % e)
    sys.exit(3)
print("written=1")
PY
}

_dz_py_xui_release() {
	cat <<'PY'
# x-ui.db: take back what qzop v1.0.1/v1.0.2 wrote into xrayTemplateConfig.
# A "dns" block (or freedom UseIP/UseIPv4) makes xray resolve with its own
# app/dns client instead of the OS resolver; on busy exits that produced
# "failed to resolve ip > features/dns: empty response" / rcode 3 and broke
# client "Real Delay" probes, while dnsmasq answers xray just as well
# through /etc/resolv.conf with no dns block at all.
# argv: DB MODE(check|apply) PRE_SERVERS PRE_STRATEGY PRE_FREEDOM
#   PRE_*: the template as recorded before qzop first touched it (the conf's
#   "# qzop-before: ... xui=SERVERS_STRATEGY_freedom:X"); "?" = unknown.
# Only qzop's own marker is removed: the dns block is released while its
# first server is still qzop's {"address":"127.0.0.1","port":53}; if the
# admin removed or rewrote it, the block is left exactly as it is.
# stdout: key=value lines. exit 0 ok, 2 unusable template, 3 db error.
import ipaddress, json, sqlite3, sys

db, mode, pre_srv, pre_strat, pre_fr = sys.argv[1:6]
unknown = ("?", "")
pre_servers = [] if pre_srv in unknown + ("none", "-") else pre_srv.split(",")
pre_strategy = None if pre_strat in unknown + ("-",) else pre_strat
pre_freedom = None if pre_fr in unknown + ("-",) else set(pre_fr.split(","))

def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"))

def is_local(s):
    return isinstance(s, dict) and s.get("address") == "127.0.0.1" and int(s.get("port", 53)) == 53 \
        and not s.get("domains") and not s.get("expectIPs") and not s.get("expectedIPs")

def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False

def addr(s):
    return s.get("address", "?") if isinstance(s, dict) else str(s)

def is_freedom(ob):
    return isinstance(ob, dict) and (ob.get("tag") == "direct" or ob.get("protocol") == "freedom")

def summary(c):
    d = c.get("dns") if isinstance(c.get("dns"), dict) else {}
    srv = [addr(s) for s in d.get("servers") or []]
    fr = sorted({(ob.get("settings") or {}).get("domainStrategy") or "AsIs"
                 for ob in c.get("outbounds") or [] if is_freedom(ob)})
    return ",".join(srv) or "none", d.get("queryStrategy") or "-", ",".join(fr) or "-"

def release(tpl):
    new = json.loads(json.dumps(tpl))
    notes = []
    d = new.get("dns")
    srv = (d.get("servers") or []) if isinstance(d, dict) else []
    if srv and is_local(srv[0]) and "127.0.0.1" not in pre_servers:
        rest = srv[1:]
        # qzop's plain fallback right behind the cache (not the admin's)
        if rest and isinstance(rest[0], str) and is_ip(rest[0]) and rest[0] not in pre_servers:
            rest = rest[1:]
        # plain servers the template had before qzop replaced them
        present = {addr(s) for s in rest}
        rest = [x for x in pre_servers if x not in present] + rest
        if rest:
            d["servers"] = rest
        else:
            d.pop("servers", None)
        if pre_strategy:
            d["queryStrategy"] = pre_strategy
        else:
            d.pop("queryStrategy", None)
        if d.get("disableCache") is False:
            d.pop("disableCache")  # qzop wrote it; false is xray's default
        if not d:
            new.pop("dns")
        notes.append("dns")
    elif srv and is_local(srv[0]):
        notes.append("dns-was-admins")
    # freedom: undo UseIP/UseIPv4 that replaced a recorded AsIs
    if pre_freedom and "AsIs" in pre_freedom:
        for ob in new.get("outbounds") or []:
            if not is_freedom(ob) or not isinstance(ob.get("settings"), dict):
                continue
            cur = ob["settings"].get("domainStrategy") or "AsIs"
            if cur in ("UseIP", "UseIPv4") and cur not in pre_freedom:
                ob["settings"]["domainStrategy"] = "AsIs"
                if "freedom" not in notes:
                    notes.append("freedom")
    return new, notes

try:
    con = sqlite3.connect(db, timeout=15)
    con.execute("PRAGMA busy_timeout = 15000")
    rows = con.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchall()
except sqlite3.Error as e:
    print("error=db: %s" % e)
    sys.exit(3)
if not rows or not (rows[0][0] or "").strip():
    print("source=none\nchanged=0")
    sys.exit(0)
try:
    tpl = json.loads(rows[0][0])
except ValueError as e:
    print("error=template is not valid JSON (%s)" % e)
    sys.exit(2)
if not isinstance(tpl, dict):
    print("error=template has an unexpected shape")
    sys.exit(2)
if mode == "summary":  # read-only: what the qzop-before line records
    print("source=db")
    print("before=%s %s freedom:%s" % summary(tpl))
    sys.exit(0)
new, notes = release(tpl)
changed = canon(new) != canon(tpl)
print("source=db")
print("before=%s %s freedom:%s" % summary(tpl))
print("after=%s %s freedom:%s" % summary(new))
print("released=%s" % (",".join(notes) or "-"))
print("changed=%d" % (1 if changed else 0))
if mode != "apply" or not changed:
    sys.exit(0)
text = json.dumps(new, indent=2, ensure_ascii=False)
try:
    con.isolation_level = None
    con.execute("BEGIN IMMEDIATE")
    con.execute("UPDATE settings SET value = ? WHERE key = 'xrayTemplateConfig'", (text,))
    con.execute("COMMIT")
    print("committed=1")
    back = con.execute("SELECT value FROM settings WHERE key = 'xrayTemplateConfig'").fetchall()
    if not back or any(canon(json.loads(v[0])) != canon(new) for v in back):
        print("error=read-back mismatch")
        sys.exit(3)
except sqlite3.Error as e:
    try:
        con.execute("ROLLBACK")
    except sqlite3.Error:
        pass
    print("error=db write: %s" % e)
    sys.exit(3)
print("written=1")
PY
}

_dz_py_cfgcheck() {
	cat <<'PY'
# config.json (generated by x-ui) -> "servers strategy freedom-strategies"
import json, sys
try:
    c = json.load(open(sys.argv[1]))
except Exception:
    print("unreadable - -")
    sys.exit(0)
d = c.get("dns") if isinstance(c.get("dns"), dict) else {}
srv = [s.get("address", "?") if isinstance(s, dict) else str(s) for s in d.get("servers") or []]
fr = sorted({(ob.get("settings") or {}).get("domainStrategy") or "AsIs" for ob in c.get("outbounds") or []
             if isinstance(ob, dict) and (ob.get("tag") == "direct" or ob.get("protocol") == "freedom")})
print("%s %s %s" % (",".join(srv) or "none", d.get("queryStrategy") or "-", ",".join(fr) or "-"))
PY
}

# dz_query SERVER NAME [TIMEOUT] -> "rcode ms ips" | "timeout"
dz_query() {
	run_to 10 python3 -I -S -c "$(_dz_py_dns)" q "$1" "$2" "${3:-2}" 2>/dev/null || echo timeout
}

# dz_look NAME UPSTREAM|- -> dnsmasq's counters, "cache=..." and "upstream=..."
# (see the script)
dz_look() {
	run_to 10 python3 -I -S -c "$(_dz_py_dns)" look 127.0.0.1 "$1" "$2" 2>/dev/null || true
}

# dz_alive [SERVER] -> rc 0 when a DNS server process replies there, whatever
# it says: dnsmasq answers this one from memory, so a dead upstream (or a dead
# uplink) is not mistaken for a dead cache.
dz_alive() {
	[[ "$(run_to 10 python3 -I -S -c "$(_dz_py_dns)" alive "${1:-127.0.0.1}" "$QZOP_DNS_TEST_DOMAIN" 1.5 2>/dev/null || true)" == alive ]]
}

# dz_hit_probe SERVER NAME -> "rc1 ms1 rc2 ms2 l1 l2 f0 f1 f2" (see the script)
dz_hit_probe() {
	run_to 30 python3 -I -S -c "$(_dz_py_dns)" hit "$1" "$2" 3 5 2>/dev/null || echo "timeout -1 timeout -1 - - - - -"
}

# dz_chaos_stats -> the lines of dz_parse_stats, read from dnsmasq's
# own counters; rc 1 when it does not offer them (--no-ident)
dz_chaos_stats() { run_to 10 python3 -I -S -c "$(_dz_py_dns)" stats 127.0.0.1 1 2>/dev/null; }

# dz_bench N "kind=spec ..." -> benchmark TSV (see dz_select)
dz_bench() {
	local n=$1
	shift
	run_to 120 python3 -I -S -c "$(_dz_py_dns)" bench "$n" 2 "$QZOP_DNS_BENCH_DOMAINS" "$QZOP_DNS_POISON_DOMAINS" "$@" 2>/dev/null || true
}

# ===========================================================================
# Pure decision functions (unit-tested)
# ===========================================================================
# dz_cache_size MEM_KB DNSMASQ_VERSION -> cache-size
dz_cache_size() {
	local kb=$1 ver=${2:-} size=25000
	is_uint "$kb" && ((kb <= 2097152)) && size=10000
	# dnsmasq before 2.80 clamped cache-size to 10000
	if [[ "$ver" =~ ^([0-9]+)\.([0-9]+) ]]; then
		local ma=${BASH_REMATCH[1]} mi=${BASH_REMATCH[2]}
		if ((ma < 2 || (ma == 2 && mi < 80))); then size=10000; fi
	fi
	echo "$size"
}

# dz_cache_grow SIZE SAVED EVICTED INSERTED AVAIL_KB IRAN VERSION -> cache-size
# The RAM tier's size is where a small host starts. dnsmasq says itself when
# that is too small: it throws out entries that had not expired yet. An Iran
# relay that does (1% of the insertions or more) and has 100 MiB available
# gets 25000 (the 15000 more entries cost about 3 MiB). What an earlier run
# saved is kept: with the larger cache the evictions are gone.
dz_cache_grow() {
	local size=$1 saved=${2:-0} ev=${3:-0} ins=${4:-0} avail=${5:-0} iran=${6:-0}
	is_uint "$saved" && ((saved > size && saved <= 25000)) && size=$saved
	if ((size < 25000 && iran)) && is_uint "$ev" && is_uint "$ins" && is_uint "$avail" &&
		((ev >= 100 && ev * 100 >= ins && avail >= 102400)); then
		size=25000
	fi
	# dnsmasq before 2.80 clamped it
	[[ "$(dz_cache_size 8000000 "${7:-}")" == 10000 ]] && size=10000
	echo "$size"
}

# dz_ver_ge VERSION MAJOR MINOR
dz_ver_ge() {
	[[ "${1:-}" =~ ^([0-9]+)\.([0-9]+) ]] || return 1
	((BASH_REMATCH[1] > $2 || (BASH_REMATCH[1] == $2 && BASH_REMATCH[2] >= $3)))
}

# dz_nowait LOCAL FORWARDED [STALE] -> "ANSWERED% CACHED% STALE%": the share of
# queries that did not wait for an upstream. A stale answer is sent at once and
# refreshed behind the client's back, so dnsmasq counts it as "forwarded" (and
# apart, in the SIGUSR1 dump only): local/(local+forwarded) alone would call it
# a miss. rc 1 = nothing counted yet
dz_nowait() {
	local l=$1 f=$2 s=${3:-0}
	is_uint "$l" && is_uint "$f" || return 1
	is_uint "$s" || s=0
	((l + f > 0)) || return 1
	awk -v l="$l" -v f="$f" -v s="$s" 'BEGIN { if (s > f) s = f; t = l + f
		printf "%.1f %.1f %.1f\n", (l + s) * 100 / t, l * 100 / t, s * 100 / t }'
}

# dz_select IRAN "EXISTING..." [FILTERING...] < bench TSV
# On a kharej exit (IRAN=0) a FILTERING resolver (QZOP_DNS_FILTERING) is a
# last resort: used only when no unfiltered resolver is healthy, and the
# current upstreams are not kept while one of them filters and an
# unfiltered one is healthy.
# "public" is decided by the address: qzop's own upstreams and resolv.conf's
# servers arrive as "current", and 8.8.8.8 stays a public resolver there. On an
# Iran network a poisoned one is no candidate. Where nothing clean answers at
# all, upstreams in use that do answer are kept as they are: the other servers
# give the same answers, a change would only flush the cache.
# TSV: spec kind sent ok timeout servfail refused other median avg jitter poison poison_ip tcp
# Output lines:
#   verdict <spec> <healthy|poisoned|blocked|errors|slow> <detail>
#   pick <spec>                  (in order; 0-3 lines)
#   mode <public|existing|keep|none>
#   why <text>
dz_select() {
	local iran=$1 existing=${2:-} filtering=${3-$QZOP_DNS_FILTERING}
	awk -F'\t' -v iran="$iran" -v existing="$existing" -v filtering="$filtering" \
		-v public="$QZOP_DNS_CANDIDATES $QZOP_DNS_PUBLIC $QZOP_DNS_FILTERING" '
	BEGIN { k = split(public, w, " "); while (k > 0) ispub[w[k--]] = 1 }
	function healthy(i) { return ok[i] == sent[i] && sent[i] > 0 }
	function answers(i) { return sent[i] > 0 && ok[i] >= sent[i] - 1 && sf[i] == 0 && rf[i] == 0 }
	# for KEEPING current upstreams: one lost UDP packet is not a reason to
	# rewrite the config and restart the cache (idempotent re-runs)
	function nearly(i) { return answers(i) && (pz[i] == "-" || (iran == 1 && kind[i] == "current")) }
	{
		n++; spec[n] = $1; kind[n] = $2; sent[n] = $3 + 0; ok[n] = $4 + 0; to[n] = $5 + 0
		sf[n] = $6 + 0; rf[n] = $7 + 0; oth[n] = $8 + 0; med[n] = $9 + 0; jit[n] = $11 + 0
		pz[n] = $12; pip[n] = $13; tcp[n] = $14; idx[$1] = n
		if ($1 in ispub) kind[n] = "public"
	}
	END {
		nf = split(filtering, fl, " ")
		for (k = 1; k <= nf; k++) isfilt[fl[k]] = 1
		for (i = 1; i <= n; i++) filt[i] = (iran != 1 && (spec[i] in isfilt))
		# classify
		for (i = 1; i <= n; i++) {
			v = "healthy"; d = sprintf("%d/%d ok, median %.1f ms, jitter %.1f ms", ok[i], sent[i], med[i], jit[i])
			if (to[i] >= sent[i] && sent[i] > 0) {
				v = "blocked"; d = "no answer over UDP/53" (tcp[i] == "ok" ? " (TCP/53 works)" : "")
			} else if (!healthy(i)) {
				v = "errors"; d = sprintf("%d timeout, %d SERVFAIL, %d REFUSED, %d other of %d", to[i], sf[i], rf[i], oth[i], sent[i])
			} else if (pz[i] != "-") {
				v = "poisoned"; d = sprintf("%s answer %s for a blocked domain", pz[i], pip[i])
			}
			verdict[i] = v
			if (filt[i]) d = d ", filtering resolver: last resort"
			printf "verdict\t%s\t%s\t%s\n", spec[i], v, d
		}
		# candidates: healthy and clean; on an Iran network the existing
		# (datacenter) resolvers may be poisoned - the relay itself does not
		# need uncensored answers, but a poisoned PUBLIC resolver is never used.
		c = 0; cp = 0; unf = 0
		for (i = 1; i <= n; i++) if (verdict[i] == "healthy" && !filt[i]) unf++
		for (i = 1; i <= n; i++) if (verdict[i] == "healthy" && !(unf > 0 && filt[i])) { cand[++c] = i; clean[i] = 1 }
		for (i = 1; i <= n; i++) if (clean[i]) cp++
		if (iran == 1 && cp < 2)
			for (i = 1; i <= n; i++)
				if (verdict[i] == "poisoned" && kind[i] == "current") cand[++c] = i
		ne = split(existing, ex, " ")
		if (iran == 1 && cp == 0) {
			fp = 0 # poisoned public ones among those in use, all of which answer
			for (k = 1; k <= ne; k++) {
				i = idx[ex[k]]
				if (!i || !answers(i)) { fp = 0; break }
				if (pz[i] != "-" && kind[i] == "public") fp++
			}
			if (fp) {
				for (k = 1; k <= ne; k++) printf "pick\t%s\n", ex[k]
				print "mode\tkeep"
				print "why\tNOT healthy: no resolver gives unfalsified answers here, not even the public ones (DNS filtered or intercepted on the way). The current upstreams answer and are kept: another server would not help"
				exit
			}
		}
		if (c == 0) {
			print "mode\tnone"
			if (iran == 1)
				print "why\tno resolver answers reliably from this Iran network (public ones blocked/poisoned, datacenter ones failing): DNS left as is"
			else
				print "why\tno healthy, unpoisoned resolver: DNS left as is"
			exit
		}
		# sort candidates: clean first, then median, then jitter
		for (a = 1; a <= c; a++) for (b = a + 1; b <= c; b++) {
			x = cand[a]; y = cand[b]
			if ((clean[y] && !clean[x]) || (clean[y] == clean[x] && (med[y] < med[x] || (med[y] == med[x] && jit[y] < jit[x])))) {
				cand[a] = y; cand[b] = x
			}
		}
		best = med[cand[1]]
		# the slowest server that is chosen as a reserve
		lim = best * 3; if (lim < best + 50) lim = best + 50
		# hysteresis: keep the current qzop upstreams while they stay healthy and
		# are not clearly slower than what would be chosen now (idempotent
		# re-runs). dnsmasq uses the server that answers first: only that one has
		# to be about as fast as the best candidate. The others are the reserve,
		# and are kept up to a limit that must be wider than the one they were
		# chosen by, not equal: a 3-query median jitters by 10-30 ms (noise), and
		# a server chosen at the edge has to survive the next run.
		noise = 30
		keep = (ne > 0)
		first = -1; worst = 0; fp = 0
		for (k = 1; k <= ne; k++) {
			i = idx[ex[k]]
			if (!i || !nearly(i) || (filt[i] && unf > 0)) { keep = 0; break }
			if (first < 0 || med[i] < first) first = med[i]
			if (med[i] > worst) worst = med[i]
			if (pz[i] != "-") fp++
		}
		if (keep && (first <= best * 2 || first <= best + noise) && worst <= lim + noise) {
			for (k = 1; k <= ne; k++) printf "pick\t%s\n", ex[k]
			print "mode\tkeep"
			printf "why\tcurrent upstreams still %s (median %.1f to %.1f ms, best server %.1f ms)\n", \
				(fp ? "answer, " fp " of " ne " with falsified answers for blocked names" : "healthy"), first, worst, best
			exit
		}
		np = 0; pub = 0
		for (a = 1; a <= c && np < 3; a++) {
			i = cand[a]
			if (np > 0 && med[i] > lim) continue
			printf "pick\t%s\n", spec[i]; np++
			if (kind[i] == "public") pub++
		}
		print "mode\t" (pub ? "public" : "existing")
		if (cp == 0)
			print "why\tpublic resolvers are blocked or poisoned here: caching the healthy datacenter resolvers only"
		else if (unf == 0 && iran != 1 && nf > 0)
			printf "why\tno unfiltered resolver is healthy: filtering resolvers as a last resort (best median %.1f ms)\n", best
		else
			printf "why\tfastest zero-error %sresolvers (best median %.1f ms)\n", (iran != 1 && nf > 0 ? "unfiltered " : ""), best
	}'
}

# dz_parse_stats < dnsmasq SIGUSR1 dump -> key=value lines (last dump wins)
#   cache_size= insertions= reused= forwarded= local=
#   server=<addr#port> sent=N retried=N failed=N
dz_parse_stats() {
	sed 's/^.*dnsmasq\[[0-9]*\]: //' | tr -d ',' | awk '
	$1 == "cache" && $2 == "size" {
		ns = 0; cs = $3
		split($4, r, "/"); reused = r[1]; ins = r[2]
		have = 1
	}
	$1 == "queries" && $2 == "forwarded" { fwd = $3; loc = $7; stale = "" }
	$1 == "queries" && $2 == "answered" && $4 == "stale" { stale = $NF }
	$1 == "server" && $3 == "queries" && $4 == "sent" {
		ns++; sv[ns] = $2; sub(/:$/, "", sv[ns]); sent[ns] = $5; rt[ns] = 0; fl[ns] = 0
		for (i = 6; i <= NF; i++) {
			if ($i == "retried" && $(i + 1) == "or") { rt[ns] = $(i + 3); fl[ns] = $(i + 3) }
			else if ($i == "retried") rt[ns] = $(i + 1)
			else if ($i == "failed") fl[ns] = $(i + 1)
		}
	}
	END {
		if (!have) exit 1
		printf "cache_size=%s\ninsertions=%s\nreused=%s\nforwarded=%s\nlocal=%s\n", cs, ins, reused, fwd + 0, loc + 0
		if (stale ~ /^[0-9]+$/) printf "stale=%s\n", stale
		for (i = 1; i <= ns; i++) printf "server=%s sent=%s retried=%s failed=%s\n", sv[i], sent[i], rt[i], fl[i]
	}'
}

# The last SIGUSR1 dump stamped "time T" with T >= SINCE (stdin: log lines);
# prints nothing when no such dump has been logged yet.
dz_stats_since() {
	awk -v since="$1" '{ l = $0; sub(/^.*dnsmasq\[[0-9]*\]: /, "", l) }
	l ~ /^time [0-9]+$/ { split(l, t, " "); if (t[2] + 0 >= since + 0) { buf = ""; on = 1 } else on = 0 }
	on { buf = buf $0 "\n" }
	END { printf "%s", buf }'
}

# True when the dump text carries dnsmasq's "time <epoch>" stamp at all
dz_stats_stamped() { awk '{ sub(/^.*dnsmasq\[[0-9]*\]: /, "") } /^time [0-9]+$/ { f = 1 } END { exit !f }'; }

# True when the dump (stdin) is there to the end: dnsmasq logs the cache lines
# first and one line per upstream last, so a dump read while it is still being
# written has the counters but no "server ..." line.
dz_stats_complete() { grep -Eq 'server [^ ]+: queries sent'; }

# Value of KEY from dz_parse_stats output
dz_stat() { awk -F= -v k="$1" '$1 == k { print $2; exit }' <<<"$2"; }

# An Iran network: what the audit made of this server, else what an earlier run
# recorded in the config
_dz_iran_here() {
	if [[ "$(m_get role/confidence)" != low ]]; then
		case "$(m_get role/detected)" in
		iran-relay) return 0 ;;
		kharej-exit) return 1 ;;
		esac
	fi
	grep -q '^# Evidence: .*Iran network rules' "$(dz_path "$DZ_F_CONF")" 2>/dev/null
}

# dz_nowhere -> "NAME ADDRESS" of the first answer from a server that does not
# exist, "timeout" when none came within 1 s, nothing when it could not ask
dz_nowhere() {
	local -a names
	read -r -a names <<<"$QZOP_DNS_PROBE_DOMAINS"
	run_to 5 python3 -I -S -c "$(_dz_py_dns)" nowhere "$QZOP_DNS_PROBE_ADDR" 1 "${names[@]}" 2>/dev/null || true
}

# dz_intercepted MAX_AGE [save] -> "1 NAME ADDRESS" = a server that does not
# exist answered for this name, "0 -" = for none of QZOP_DNS_PROBE_DOMAINS (one
# packet each, 1 s for all). Nothing = not asked: only an Iran network has a
# reason to. A result younger than MAX_AGE s is used again; with "save" a new
# one is kept for the next caller.
dz_intercepted() {
	local at="" was="" what="" r now=$EPOCHSECONDS
	have python3 && _dz_iran_here || return 0
	{ read -r at was what <"$QZOP_DNS_PROBE_FILE"; } 2>/dev/null || true
	# no third field: an older qzop asked for a name that is not filtered
	[[ "$was" == [01] && -n "$what" ]] && is_uint "$at" || at=0 was=""
	if [[ -n "$was" ]] && ((now >= at && now - at < $1)); then
		echo "$was $what"
		return 0
	fi
	r=$(dz_nowhere)
	# lost packets do not end a known interception: asked once more
	[[ "$r" != timeout || "$was" != 1 ]] || r=$(dz_nowhere)
	case "$r" in
	"") return 0 ;;
	timeout) was=0 what=- ;;
	*) was=1 what=$r ;;
	esac
	if [[ "${2:-}" == save ]] && mkdir -p -- "${QZOP_DNS_PROBE_FILE%/*}" 2>/dev/null; then
		echo "$now $was $what" | qz_write_file "$QZOP_DNS_PROBE_FILE" 0644 2>/dev/null || true
	fi
	echo "$was $what"
}

# dz_hit_judge RC1 RC2 MS1 MS2 L1 L2 F1 F2 -> "STATE<TAB>detail"
# Was the repeat of a never-asked name answered from the cache? Counters are
# taken around the repeats (L = answered locally, F = forwarded; MS2 = the
# fastest repeat). F unmoved proves the cache answered, however slow the vCPU
# was (steal, softirq bursts: 3-9 ms seen live). On a busy exit xray's own
# lookups move F inside the same window (200+/s): there latency decides, and a
# repeat of up to 20 ms while L rose is a warning, not a drift. The first query
# is no yardstick: where the network answers in place of the upstream, a miss
# takes 1-8 ms, too.
dz_hit_judge() {
	local rc1=$1 rc2=$2 ms1=$3 ms2=$4 l1=$5 l2=$6 f1=$7 f2=$8
	if [[ "$rc2" != "$rc1" ]] || ! is_num "$ms2"; then
		printf 'FAIL\tthe repeat got "%s %s", the first query "%s %s"\n' "$rc2" "$ms2" "$rc1" "$ms1"
		return 0
	fi
	local took="first query ${ms1:-?} ms, repeat $ms2 ms"
	if is_uint "$l1" && is_uint "$l2" && is_uint "$f1" && is_uint "$f2"; then
		if ((l2 <= l1)); then
			printf 'FAIL\tthe repeat was not answered from the cache (answered locally +0; %s)\n' "$took"
		elif ((f2 == f1)); then
			printf 'OK\tanswered locally +%d, forwarded +0; %s%s\n' "$((l2 - l1))" "$took" "$(fcmp "$ms2" ">" 3 && echo " (slow answer: CPU busy/steal)")"
		elif fcmp "$ms2" ">" 3; then
			if fcmp "$ms2" "<=" 20; then
				printf 'WARN\tbusy: %s: slow for a cache answer, but answered locally +%d (forwarded +%d by live traffic): CPU busy/steal\n' "$took" "$((l2 - l1))" "$((f2 - f1))"
			else
				printf 'FAIL\tforwarded, not from the cache (%s)\n' "$took"
			fi
		else
			printf 'OK\tbusy: answered locally +%d, forwarded +%d by live traffic in the window; %s\n' \
				"$((l2 - l1))" "$((f2 - f1))" "$took"
		fi
	elif fcmp "$ms2" "<=" 2; then
		printf 'OK\tno stats available: judged by latency (%s)\n' "$took"
	else
		printf 'FAIL\tthe repeat was not answered from the cache (no stats available; %s)\n' "$took"
	fi
	return 0
}

# dz_live_judge L_BEFORE F_BEFORE L_AFTER F_AFTER [S_BEFORE S_AFTER]
#   -> "STATE<TAB>value<TAB>detail" (S = answered from the stale cache)
dz_live_judge() {
	local lb=$1 fb=$2 la=$3 fa=$4 sb=${5:-} sa=${6:-} dl df ds q
	if ! is_uint "$lb" || ! is_uint "$fb" || ! is_uint "$la" || ! is_uint "$fa"; then
		printf 'WARN\tno statistics\tSIGUSR1 dump unreadable\n'
		return 0
	fi
	dl=$((la - lb)) df=$((fa - fb))
	if ((dl < 0 || df < 0)); then # dnsmasq restarted in between: counted from 0
		dl=$la df=$fa
	fi
	q=$((dl + df))
	if ((q == 0)); then
		printf "WARN\tno new queries / 5 s\tanswers still in xray's own cache\n"
		return 0
	fi
	if is_uint "$sb" && is_uint "$sa"; then
		ds=$((sa >= sb ? sa - sb : sa))
		((ds > df)) && ds=$df
		printf 'OK\t+%d q / 5 s, %d%% without waiting\tcached +%d, stale +%d, waited for an upstream +%d\n' \
			"$q" "$(((dl + ds) * 100 / q))" "$dl" "$ds" "$((df - ds))"
		return 0
	fi
	printf 'OK\t+%d q / 5 s, %d%% cached\tlocal +%d, forwarded +%d; since start %s%% cached\n' \
		"$q" "$((dl * 100 / q))" "$dl" "$df" "$(((la + fa) > 0 ? la * 100 / (la + fa) : 0))"
	return 0
}

# Active lines of a dnsmasq config file: "lineno<TAB>key<TAB>value"
_dz_active() {
	awk '{ l = $0; sub(/#.*/, "", l); gsub(/^[ \t]+|[ \t]+$/, "", l); if (l == "") next
		k = l; v = ""; p = index(l, "=")
		if (p) { k = substr(l, 1, p - 1); v = substr(l, p + 1) }
		gsub(/[ \t]/, "", k); printf "%d\t%s\t%s\n", NR, k, v }' "$1" 2>/dev/null || true
}

# Files dnsmasq reads besides ours: the main file + other dnsmasq.d/*.conf
_dz_other_confs() {
	local f
	[[ -f "$(dz_path "$DZ_MAIN")" ]] && dz_path "$DZ_MAIN"
	for f in "$(dz_path "$DZ_DIR")"/*; do
		[[ -f "$f" && "${f##*/}" != *qzop* && "$f" != *.dpkg-* && "$f" != *~ && "$f" != *.rpm* && "$f" != */README ]] || continue
		printf '%s\n' "$f"
	done
	return 0
}

# dz_admin_managed -> reasons (one per line) this dnsmasq serves other
# purposes (LAN DNS/DHCP, other ports/interfaces); empty = plain cache
dz_admin_managed() {
	local f no k v
	while IFS= read -r f; do
		while IFS=$'\t' read -r no k v; do
			case "$k" in
			interface) [[ "$v" == lo ]] || printf '%s:%s %s=%s\n' "${f#"$QZOP_DZ_ROOT"}" "$no" "$k" "$v" ;;
			listen-address) [[ "$v" == 127.0.0.1 ]] || printf '%s:%s %s=%s\n' "${f#"$QZOP_DZ_ROOT"}" "$no" "$k" "$v" ;;
			port) [[ "$v" == 53 ]] || printf '%s:%s %s=%s\n' "${f#"$QZOP_DZ_ROOT"}" "$no" "$k" "$v" ;;
			dhcp-range | bind-dynamic) printf '%s:%s %s\n' "${f#"$QZOP_DZ_ROOT"}" "$no" "$k" ;;
			esac
		done < <(_dz_active "$f")
	done < <(_dz_other_confs)
	return 0
}

# dz_conflicts -> "file<TAB>lineno<TAB>key" for lines that would override
# our cache/upstream settings. Only /etc/dnsmasq.conf is edited; conflicts
# in other packages' dnsmasq.d files are reported (and caught by verify).
dz_conflicts() {
	local f no k v
	while IFS= read -r f; do
		while IFS=$'\t' read -r no k v; do
			if [[ " $DZ_OVERRIDE_KEYS " == *" $k "* ]] || { [[ "$k" == server ]] && [[ "$v" != /* ]]; }; then
				printf '%s\t%s\t%s\n' "${f#"$QZOP_DZ_ROOT"}" "$no" "$k"
			fi
		done < <(_dz_active "$f")
	done < <(_dz_other_confs)
	return 0
}

# dz_confdir_loaded -> 0 if dnsmasq reads /etc/dnsmasq.d/*.conf already
#   1. an active conf-dir= line in /etc/dnsmasq.conf
#   2. Debian/Ubuntu: the init script / systemd helper passes
#      "-7 $CONFIG_DIR"; the last CONFIG_DIR= in /etc/default/dnsmasq wins,
#      else the helper's own default
dz_confdir_loaded() {
	local no k v f h uses=0 dflt=0 def
	while IFS=$'\t' read -r no k v; do
		[[ "$k" == conf-dir ]] || continue
		v=${v%%,*}
		[[ "${v%/}" == "$DZ_DIR" ]] && return 0
	done < <(_dz_active "$(dz_path "$DZ_MAIN")")
	for h in /etc/init.d/dnsmasq /usr/share/dnsmasq/init-system-common /usr/share/dnsmasq/systemd-helper \
		/usr/libexec/dnsmasq/systemd-helper; do
		f=$(dz_path "$h")
		[[ -f "$f" ]] || continue
		grep -q 'CONFIG_DIR' "$f" 2>/dev/null && uses=1
		grep -q 'CONFIG_DIR=/etc/dnsmasq\.d' "$f" 2>/dev/null && dflt=1
	done
	((uses)) || return 1
	def=$(awk -F= '/^[[:space:]]*CONFIG_DIR[[:space:]]*=/ { v = $2; f = 1 } END { if (f) print "set:" v }' \
		"$(dz_path /etc/default/dnsmasq)" 2>/dev/null || true)
	if [[ -n "$def" ]]; then
		def=${def#set:}
		def=${def//[\"\']/}
		[[ "${def%%,*}" == "$DZ_DIR" || "${def%%,*}" == "$DZ_DIR/" ]]
		return
	fi
	((dflt))
}

# dz_render_resolv FALLBACK < current resolv.conf -> new resolv.conf
# Keeps search/domain/options (minus "rotate", which would bypass the cache).
dz_render_resolv() {
	local fb=$1 line opts="" o
	local -a keep=()
	while IFS= read -r line || [[ -n "$line" ]]; do
		case "$line" in
		search* | domain*) keep+=("$line") ;;
		options*)
			local -a ow=()
			read -r -a ow <<<"${line#options}"
			for o in "${ow[@]}"; do
				[[ "$o" == rotate ]] || opts+=" $o"
			done
			;;
		esac
	done
	printf '# Generated by qzop %s (Phase 3): local dnsmasq cache first, the fastest\n' "$QZOP_VERSION"
	printf '# measured upstream as fallback. Undo: "qzop --rollback <snapshot>".\n'
	printf 'nameserver 127.0.0.1\n'
	[[ -n "$fb" ]] && printf 'nameserver %s\n' "$fb"
	((${#keep[@]})) && printf '%s\n' "${keep[@]}"
	[[ -n "$opts" ]] || opts=" timeout:2 attempts:2"
	printf 'options%s\n' "$opts"
}

# First nameserver of a resolv.conf-format file
dz_first_ns() {
	local k v
	while read -r k v _ || [[ -n "$k" ]]; do
		[[ "$k" != nameserver ]] || { printf '%s\n' "$v" && break; }
	done 2>/dev/null <"$1" || true
}

# Non-comment, non-blank lines (what dnsmasq / glibc actually read)
_dz_sig() { grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' || true; }
_dz_meta() { grep -E '^[^#]|^# qzop-(upstreams|cache|xui):' | grep -v '^[[:space:]]*$' || true; }

# ===========================================================================
# Live evidence helpers
# ===========================================================================
_dz_unloop() { [[ "$1" =~ ^127\. || "$1" == ::1 || "$1" == 0.0.0.0 ]]; }

# Our currently configured upstreams (previous qzop run), in order
_dz_our_upstreams() {
	awk -F= '$1 == "server" { print $2 }' "$(dz_path "$DZ_F_CONF")" 2>/dev/null | tr '\n' ' ' | sed 's/ $//' || true
}

# Resolvers the system uses now (behind a local stub, if any), deduplicated
_dz_current_ns() {
	local -A seen=()
	local s
	local -a out=() ns=() more=()
	mapfile -t ns < <(awk '$1 == "nameserver" { print $2 }' "$(dz_path "$DZ_RESOLV")" 2>/dev/null)
	for s in "${ns[@]}"; do
		more=()
		if [[ "$s" == 127.0.0.53 ]]; then
			# systemd-resolved stub: its real upstreams
			mapfile -t more < <(awk '$1 == "nameserver" { print $2 }' "$(dz_path /run/systemd/resolve/resolv.conf)" 2>/dev/null)
		elif [[ "$s" == 127.0.0.1 ]]; then
			read -r -a more <<<"$(_dz_our_upstreams)"
		else
			more=("$s")
		fi
		out+=("${more[@]}")
	done
	for s in "${out[@]}"; do
		_dz_unloop "$s" && continue
		[[ -n "${seen[$s]:-}" ]] && continue
		seen[$s]=1
		printf '%s\n' "$s"
	done
	return 0
}

# "addr<TAB>process<TAB>pid" for every :53 listener (TCP+UDP); "?" when ss
# cannot see the owner (containers without CAP_SYS_PTRACE)
_dz_port53() {
	have ss || return 0
	run_to 10 ss -H -lntup 'sport = :53' 2>/dev/null | awk '{
		a = $5; sub(/:53$/, "", a); sub(/%.*/, "", a); gsub(/[][]/, "", a)
		p = "?"; if (match($0, /users:\(\("[^"]+"/)) { p = substr($0, RSTART + 9, RLENGTH - 10) }
		id = "?"; if (match($0, /pid=[0-9]+/)) { id = substr($0, RSTART + 4, RLENGTH - 4) }
		print a "\t" p "\t" id }' | sort -u || true
}

# _dz_p53_owner PID -> the process name behind a :53 socket whose owner ss
# could not show (containers/LXC without ptrace rights print no users:):
# /proc/PID/comm when the pid is known, else "dnsmasq" when a live dnsmasq
# runs (its pid file, or any non-zombie dnsmasq: with bind-interfaces it
# holds 127.0.0.1:53 itself), else "?"
_dz_p53_owner() {
	local pid=${1:-} c p st
	if is_uint "$pid" && c=$(read_first_line "/proc/$pid/comm" 2>/dev/null) && [[ -n "$c" ]]; then
		printf '%s\n' "$c"
		return 0
	fi
	for p in $(read_first_line /run/dnsmasq/dnsmasq.pid 2>/dev/null || true) $(pgrep -x dnsmasq 2>/dev/null || true); do
		is_uint "$p" || continue
		st=$(sed 's/^.*) //' "/proc/$p/stat" 2>/dev/null | cut -d' ' -f1) || st=""
		[[ -n "$st" && "$st" != [ZX] ]] || continue
		[[ "$(read_first_line "/proc/$p/comm" 2>/dev/null || true)" == dnsmasq ]] || continue
		echo dnsmasq
		return 0
	done
	echo "?"
}

_dz_dnsmasq_version() {
	have dnsmasq || return 0
	dnsmasq --version 2>/dev/null | awk 'NR == 1 { for (i = 1; i <= NF; i++) if ($i == "version") { print $(i + 1); exit } }' || true
}

# The dnsmasq SERVICE, not only the binary: NetworkManager/libvirt hosts
# ship dnsmasq-base (the binary) without the service package.
_dz_have_service() {
	have dnsmasq || return 1
	if has_systemd; then
		run_to 10 systemctl cat dnsmasq.service >/dev/null 2>&1
	else
		[[ -x /etc/init.d/dnsmasq ]]
	fi
}

_dz_pkg_mgr() {
	local m
	for m in apt-get dnf yum apk zypper; do
		have "$m" && {
			echo "$m"
			return 0
		}
	done
	echo none
}

_dz_ipv6_egress() {
	have ip || return 1
	[[ -n "$(ip -6 route show default 2>/dev/null)" ]] &&
		[[ -n "$(ip -6 addr show scope global 2>/dev/null | grep -v 'deprecated\|tentative' || true)" ]]
}

_dz_resolv_kind() { # -> file | symlink:<target> | missing
	local p
	p=$(dz_path "$DZ_RESOLV")
	if [[ -L "$p" ]]; then
		echo "symlink:$(readlink "$p")"
	elif [[ -f "$p" ]]; then
		echo file
	else
		echo missing
	fi
}

_dz_resolv_mounted() { [[ -z "$QZOP_DZ_ROOT" ]] && qz_is_mountpoint "$DZ_RESOLV"; }

_dz_resolved_active() { has_systemd && qz_svc_active systemd-resolved; }

_dz_nm_active() { has_systemd && qz_svc_active NetworkManager; }

_dz_dhclient_running() { have pgrep && pgrep -x 'dhclient' >/dev/null 2>&1; }

# ===========================================================================
# Plan
# ===========================================================================
declare -gA DZ_FILE=() DZ_VERDICT=() DZ_VDETAIL=()
declare -ga DZ_FILE_ORDER=() DZ_PICKS=() DZ_CONFLICTS=() DZ_FOREIGN=() DZ_ADMIN=() DZ_NOTES=() DZ_ACTIONS_L=() DZ_BENCH_ORDER=()
DZ_QUERIES=5 DZ_FORCE_XUI=0 DZ_NO_XUI=0 DZ_STRATEGY_OPT="" DZ_TAKEOVER=0 DZ_NO_XFB=0 DZ_XUI_FB="" DZ_UP_CHANGED=0 DZ_KEEP_UP=0
DZ_PLANNED=0 DZ_MODE="" DZ_WHY="" DZ_IRAN=0 DZ_ROLE="" DZ_CACHE=10000 DZ_STALE=0 DZ_CACHE_WHY="" DZ_VER="" DZ_INSTALL=0 DZ_PKG=""
DZ_FAST="" DZ_BOOT="" DZ_HOSTS="" DZ_HOSTS_NOTE=""
DZ_FWD_MAX=4096 # concurrent forwarded queries (dnsmasq default 150)
DZ_MIN_TTL=60
: "${QZOP_DNS_STALE:=3600}" # seconds past its TTL a name may be served on an Iran relay (0 = off)
DZ_NEG_TTL=30
DZ_INCLUDE=0 DZ_RESOLVED=0 DZ_NM=0 DZ_STRATEGY="UseIPv4" DZ_STRATEGY_WHY="" DZ_FREEDOM="AsIs" DZ_FREEDOM_ORIG=""
DZ_XUI_META="" DZ_XUI="absent" DZ_XUI_WHY="" DZ_XUI_BEFORE="-" DZ_XUI_AFTER="-" DZ_XUI_SOURCE="" DZ_SKIP_ALL="" DZ_BEFORE_LINE=""
DZ_SYS_MED="-" DZ_FALLBACK="" DZ_RESOLV_ORIG="" DZ_RESOLV_ORIG_KIND="" DZ_RESOLV_SWITCHED=0 DZ_BENCH=""

dns_usage() {
	cat <<EOF
qzop --tune-dns [--dry-run | --verify] [--yes] [options]

  --dry-run             benchmark + plan; change nothing
  --verify              closed loop: dnsmasq cache MISS/HIT, its own counters
                        (cache size, upstream errors), resolv.conf, x-ui
                        config.json; prints a Before/After table
  --yes                 do not ask for confirmation
  --queries N           queries per resolver in the benchmark (3..20, default $DZ_QUERIES)
  --force-xui-dns       also write a "dns" block (127.0.0.1 first) into
                        x-ui.db's xrayTemplateConfig. Off by default: with it,
                        xray resolves through its own DNS client (live: "empty
                        response"/rcode 3, client Real Delay failures); without
                        it xray dials through /etc/resolv.conf -> dnsmasq
                        anyway. Sticky: re-runs and the guardian keep it.
  --query-strategy S    with --force-xui-dns: dns.queryStrategy UseIP | UseIPv4 |
                        UseIPv6 (default UseIP with IPv6 egress, else UseIPv4)
  --no-xui              never touch x-ui.db (also ends a sticky --force-xui-dns,
                        and skips releasing an older qzop's x-ui.db changes)
  --no-xui-fallback     with --force-xui-dns: only 127.0.0.1 in dns.servers
  --fast-boot           opt-in canary (Ubuntu 26.04): start dnsmasq at boot without
                        waiting for network-online.target, which can take 120 s
                        (a small unit of qzop's own; dnsmasq's unit is not
                        changed). Sticky: re-runs and the guardian keep it
  --no-fast-boot        remove it again
  --takeover            manage a dnsmasq that also serves LAN/DHCP/other ports
  --keep-upstreams      repair only: keep qzop's current upstreams while every
                        one of them still benchmarks healthy (qzop-guardian
                        heals drift with this; upstream switches go through
                        its 2-of-3 re-benchmark instead)

Iran relays also get use-stale-cache: a name that has expired is answered at
once and refreshed in the background (QZOP_DNS_STALE=seconds in qzop.conf,
default 3600, 0 = off), and 25000 instead of 10000 cache entries when dnsmasq
had to evict valid ones and the RAM allows it.

Apply = lock -> benchmark -> plan -> confirm -> snapshot (x-ui.db included)
-> dnsmasq -> resolv.conf -> x-ui -> verify, with automatic rollback
(x-ui.db included) when anything fails.
EOF
}

_dz_args() {
	while (($#)); do
		case "$1" in
		--queries)
			shift
			{ is_uint "${1:-}" && (($1 >= 3 && $1 <= 20)); } || die "--queries needs 3..20"
			DZ_QUERIES=$1
			;;
		--query-strategy)
			shift
			[[ "${1:-}" =~ ^(UseIP|UseIPv4|UseIPv6)$ ]] || die "--query-strategy needs UseIP, UseIPv4 or UseIPv6"
			DZ_STRATEGY_OPT=$1
			;;
		--force-xui-dns) DZ_FORCE_XUI=1 ;;
		--no-xui) DZ_NO_XUI=1 ;;
		--no-xui-fallback) DZ_NO_XFB=1 ;;
		--takeover) DZ_TAKEOVER=1 ;;
		--fast-boot) DZ_FAST=1 ;;
		--no-fast-boot) DZ_FAST=0 ;;
		--keep-upstreams) DZ_KEEP_UP=1 ;;
		-h | --help)
			dns_usage
			exit 0
			;;
		*) die "--tune-dns: unknown option $1 (see qzop --tune-dns --help)" 2 ;;
		esac
		shift
	done
	return 0
}

_dz_reset() {
	DZ_FILE=() DZ_FILE_ORDER=() DZ_PICKS=() DZ_CONFLICTS=() DZ_FOREIGN=() DZ_ADMIN=() DZ_NOTES=() DZ_ACTIONS_L=()
	DZ_VERDICT=() DZ_VDETAIL=() DZ_BENCH_ORDER=()
	DZ_MODE="" DZ_WHY="" DZ_IRAN=0 DZ_INSTALL=0 DZ_INCLUDE=0 DZ_RESOLVED=0 DZ_NM=0
	DZ_XUI_META=""
	DZ_XUI="absent" DZ_XUI_WHY="" DZ_XUI_BEFORE="-" DZ_XUI_AFTER="-" DZ_XUI_SOURCE="" DZ_SKIP_ALL="" DZ_SYS_MED="-" DZ_FALLBACK=""
	DZ_XUI_FB="" DZ_UP_CHANGED=0 DZ_BOOT="" DZ_HOSTS="" DZ_HOSTS_NOTE=""
	return 0
}

_dz_note() { DZ_NOTES+=("$*"); }
_dz_action() { DZ_ACTIONS_L+=("$*"); }

_dz_set_file() {
	[[ -n "${DZ_FILE[$1]+x}" ]] || DZ_FILE_ORDER+=("$1")
	DZ_FILE[$1]=$2
}

_dz_file_differs() { # PATH CONTENT [sig|meta]
	local f
	f=$(dz_path "$1")
	[[ -f "$f" && ! -L "$f" ]] || return 0
	if [[ "${3:-meta}" == sig ]]; then
		[[ "$(_dz_sig <"$f")" != "$(_dz_sig <<<"$2")" ]]
	else
		[[ "$(_dz_meta <"$f")" != "$(_dz_meta <<<"$2")" ]]
	fi
}

_dz_benchmark() {
	local s
	local -a specs=() cur=()
	local -A seen=()
	# current resolvers + qzop's own upstreams (hysteresis needs their numbers)
	mapfile -t cur < <({
		_dz_current_ns
		for s in $(_dz_our_upstreams); do printf '%s\n' "$s"; done
	})
	for s in "${cur[@]}"; do
		[[ -n "${seen[$s]:-}" ]] && continue
		seen[$s]=1
		specs+=("current=$s")
	done
	for s in $QZOP_DNS_CANDIDATES; do
		[[ -n "${seen[$s]:-}" ]] && continue
		seen[$s]=1
		specs+=("public=$s")
	done
	log_info "benchmarking ${#specs[@]} resolvers ($DZ_QUERIES queries each + poisoning probe) ..."
	DZ_BENCH=$(dz_bench "$DZ_QUERIES" "${specs[@]}")
	local spec kind med pz
	local -a f=()
	while IFS=$'\t' read -r -a f; do
		((${#f[@]} >= 14)) || continue
		spec=${f[0]} kind=${f[1]} med=${f[8]} pz=${f[11]}
		DZ_BENCH_ORDER+=("$spec")
		[[ "$kind" == current ]] && [[ "$DZ_SYS_MED" == - ]] && [[ "$med" != -1.0 ]] && DZ_SYS_MED=$med
		[[ "$pz" == iran-filter ]] && DZ_IRAN=1
	done <<<"$DZ_BENCH"
	return 0
}

# rc 0 = the role says Iran. A "low" guess does not count: a new Kharej server
# with nothing but ip_forward=1 scores that too, before its tunnels exist. A
# bare server that really is in Iran shows in the poisoning probe.
_dz_role_iran() { [[ "$DZ_ROLE" == iran-relay && "$(m_get role/confidence)" != low ]]; }

# Converge mode: the upstreams an earlier run measured and saved stay, without
# asking anybody. rc 1 = there are none, or one of them filters (v1.0.2 chose
# 94.140.14.14 / 9.9.9.9) on a host outside Iran: measure.
_dz_keep_saved() {
	local u f
	local -a cur=()
	f=$(dz_path "$DZ_F_CONF")
	[[ -r "$f" ]] || return 1
	DZ_ROLE=$(m_get role/detected)
	# what was found out about the network then (a relay with its tunnels down
	# is still in Iran)
	if _dz_role_iran; then
		DZ_IRAN=1
	elif grep -qE '^# Evidence: .*Iran network rules|^use-stale-cache=[1-9]' "$f"; then
		# ... unless it has turned out to be an exit since: measure again
		[[ "$DZ_ROLE" != kharej-exit || "$(m_get role/confidence)" == low ]] || return 1
		DZ_IRAN=1
	fi
	read -r -a cur <<<"$(_dz_our_upstreams)"
	((${#cur[@]})) || return 1
	if ((!DZ_IRAN)); then
		for u in "${cur[@]}"; do
			[[ " $QZOP_DNS_FILTERING " != *" $u "* ]] || return 1
		done
	fi
	DZ_PICKS=("${cur[@]}")
	DZ_MODE=keep DZ_WHY="current upstreams kept (converge; qzop --tune-dns measures again)"
	DZ_FALLBACK=${DZ_PICKS[0]}
	return 0
}

_dz_plan_upstreams() {
	local tag a b c
	DZ_ROLE=$(m_get role/detected)
	if _dz_role_iran; then DZ_IRAN=1; fi
	while IFS=$'\t' read -r tag a b c; do
		case "$tag" in
		verdict)
			DZ_VERDICT[$a]=$b
			DZ_VDETAIL[$a]=$c
			;;
		pick) DZ_PICKS+=("$a") ;;
		mode) DZ_MODE=$a ;;
		why) DZ_WHY=$a ;;
		esac
	done < <(dz_select "$DZ_IRAN" "$(_dz_our_upstreams)" <<<"$DZ_BENCH")
	if ((DZ_KEEP_UP)); then
		# repair mode: the current set stays unless one of them is broken now
		local u ok=1
		local -a cur=()
		read -r -a cur <<<"$(_dz_our_upstreams)"
		local unf=0 s
		if ((!DZ_IRAN)); then
			for s in "${!DZ_VERDICT[@]}"; do
				[[ "${DZ_VERDICT[$s]}" == healthy && " $QZOP_DNS_FILTERING " != *" $s "* ]] && unf=1
			done
		fi
		for u in "${cur[@]}"; do
			[[ "${DZ_VERDICT[$u]:-}" == healthy ]] || ok=0
			# a filtering upstream while an unfiltered one is healthy (v1.0.2
			# picked 94.140.14.14 / 9.9.9.9): re-select
			((unf)) && [[ " $QZOP_DNS_FILTERING " == *" $u "* ]] && ok=0
		done
		if ((${#cur[@]} && ok)); then
			DZ_PICKS=("${cur[@]}")
			DZ_MODE=keep
			DZ_WHY="current upstreams kept (--keep-upstreams; all still healthy)"
		elif ((${#cur[@]})) && [[ "$DZ_MODE" != keep ]]; then
			_dz_note "--keep-upstreams: a current upstream is not healthy now (or filters while an unfiltered one is healthy), normal selection used"
		fi
	fi
	if [[ "$DZ_MODE" == none ]]; then
		DZ_SKIP_ALL=$DZ_WHY
		return 0
	fi
	DZ_FALLBACK=${DZ_PICKS[0]}
	return 0
}

# Cache size and stale cache from the RAM, the version, the role and what the
# running dnsmasq counted
_dz_plan_cache() { # MEM_KB
	local st="" ev=0 ins=0 saved avail base
	base=$(dz_cache_size "$1" "$DZ_VER")
	saved=$(sed -n 's/^# qzop-cache: *//p' "$(dz_path "$DZ_F_CONF")" 2>/dev/null | head -n1)
	if qz_svc_active dnsmasq; then
		st=$(_dz_stats 2>/dev/null || true)
		ev=$(dz_stat reused "$st")
		ins=$(dz_stat insertions "$st")
	fi
	avail=$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo)
	DZ_CACHE=$(dz_cache_grow "$base" "${saved:-0}" "${ev:-0}" "${ins:-0}" "${avail:-0}" "$DZ_IRAN" "$DZ_VER")
	DZ_CACHE_WHY="RAM tier"
	if ((QZ_CONVERGE)) && is_uint "$saved"; then
		DZ_CACHE=$base
		if ((saved > base)); then DZ_CACHE=$saved; fi
	fi
	if ((DZ_CACHE > base)); then
		if [[ "$saved" == "$DZ_CACHE" ]]; then
			DZ_CACHE_WHY="kept from an earlier run; ${ev:-0} unexpired entries evicted of ${ins:-0} since its start"
		else
			DZ_CACHE_WHY="$ev of $ins insertions threw out an entry that was still valid; $((avail / 1024)) MiB available"
		fi
	elif is_uint "$ev" && ((ev > 0)); then
		DZ_CACHE_WHY="RAM tier; $ev unexpired entries evicted of ${ins:-?} since its start"
	fi
	# A relay behind a long, lossy path to its resolvers answers an expired name
	# at once and refreshes it in the background. 2.90 fixed the first versions.
	DZ_STALE=0
	if ((DZ_IRAN)) && is_uint "$QZOP_DNS_STALE" && ((QZOP_DNS_STALE > 0)) && dz_ver_ge "$DZ_VER" 2 90; then
		DZ_STALE=$QZOP_DNS_STALE
	fi
	return 0
}

_dz_plan_dnsmasq() {
	DZ_VER=$(_dz_dnsmasq_version)
	DZ_PKG=$(_dz_pkg_mgr)
	if ! _dz_have_service; then
		if [[ "$DZ_PKG" == none ]]; then
			DZ_SKIP_ALL="the dnsmasq service is not installed and no supported package manager was found"
			return 0
		fi
		DZ_INSTALL=1
		_dz_action "install the dnsmasq service package ($DZ_PKG; its own auto-start is suppressed)$(have dnsmasq && echo ", only dnsmasq-base is present")"
	fi
	local mem
	mem=$(m_get mem/total_kb)
	is_uint "$mem" || mem=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)
	_dz_plan_cache "$mem"

	# Who owns port 53 now? Only loopback-specific owners are compatible.
	local addr proc _pid
	while IFS=$'\t' read -r addr proc _pid; do
		[[ -n "$addr" ]] || continue
		[[ "$proc" == "?" ]] && proc=$(_dz_p53_owner "$_pid")
		case "$proc" in
		# other dnsmasq instances (libvirt/LXD bridges) bind their own
		# addresses; the service's config is checked by dz_admin_managed
		dnsmasq) : ;;
		systemd-resolve*) : ;; # 127.0.0.53/54 stub: different address, handled below
		*)
			if [[ "$addr" == 127.0.0.1 || "$addr" == 0.0.0.0 || "$addr" == "*" || "$addr" == "::" ]]; then
				DZ_SKIP_ALL="port 53 on $addr is owned by '$proc' (another local resolver): qzop will not fight it"
				return 0
			fi
			;;
		esac
	done < <(_dz_port53)

	local r
	while IFS= read -r r; do [[ -n "$r" ]] && DZ_ADMIN+=("$r"); done < <(dz_admin_managed)
	if ((${#DZ_ADMIN[@]})) && ((!DZ_TAKEOVER)); then
		DZ_SKIP_ALL="this dnsmasq also serves other purposes (${DZ_ADMIN[0]}${DZ_ADMIN[1]:+, ...}); re-run with --takeover to manage it anyway"
		return 0
	fi

	local f no k
	while IFS=$'\t' read -r f no k; do
		[[ -n "$f" ]] || continue
		if [[ "$f" == "$DZ_MAIN" ]]; then
			DZ_CONFLICTS+=("$f"$'\t'"$no"$'\t'"$k")
		else
			DZ_FOREIGN+=("$f:$no $k")
		fi
	done < <(dz_conflicts)
	((${#DZ_CONFLICTS[@]})) && _dz_action "comment out ${#DZ_CONFLICTS[@]} overriding line(s) in $DZ_MAIN (${DZ_CONFLICTS[*]//$'\t'/:})"
	((${#DZ_FOREIGN[@]})) && _dz_note "other dnsmasq.d files set overriding keys (${DZ_FOREIGN[*]}): left alone, verify checks the effective cache"
	if ((!DZ_INSTALL)) && ! dz_confdir_loaded; then
		DZ_INCLUDE=1
		_dz_action "add '$DZ_INCLUDE_LINE' to $DZ_MAIN (it does not load $DZ_DIR)"
	fi
	return 0
}

# x-ui state as recorded for verify: "managed <strategy>" or why not
# Fallback candidates for xray: the measured picks (never a poisoned one on
# Iran: dz_select only adds those when nothing clean exists, then: none).
_dz_xfb_list() {
	((DZ_NO_XFB)) && return 0
	local s lst=""
	for s in "${DZ_PICKS[@]}"; do
		[[ "${DZ_VERDICT[$s]:-healthy}" == healthy ]] || continue
		lst+="${lst:+,}$s"
	done
	printf '%s' "$lst"
}

_dz_xui_meta() {
	if [[ -n "$DZ_XUI_META" ]]; then
		echo "$DZ_XUI_META"
		return 0
	fi
	case "$DZ_XUI" in
	# forced QUERY_STRATEGY FALLBACK|- FREEDOM ORIG|- (--force-xui-dns).
	# v1.0.1/v1.0.2 wrote "managed ..." by default: released on the next run.
	patch | ok) echo "forced $DZ_STRATEGY ${DZ_XUI_FB:--} $DZ_FREEDOM ${DZ_FREEDOM_ORIG:--}" ;;
	release | released) echo released ;;
	*) echo "$DZ_XUI" ;;
	esac
}

# The freedom domainStrategy recorded before qzop first touched x-ui.db (the
# conf's "# qzop-before: ... xui=SERVERS_STRATEGY_freedom:X" survives
# re-runs). "AsIs" lets a re-run undo the UseIP qzop v1.0.1 wrote there.
_dz_freedom_orig() {
	local f before fr
	f=$(dz_path "$DZ_F_CONF")
	[[ -f "$f" ]] || return 0
	before=$(grep -m1 '^# qzop-before:' "$f" 2>/dev/null || true)
	[[ "$before" == *" xui="*"freedom:"* ]] || return 0
	fr=${before##*freedom:}
	fr=${fr%% *}
	[[ "$fr" =~ ^[A-Za-z0-9,]+$ ]] && printf '%s' "$fr"
	return 0
}

_dz_render_conf() {
	local s before
	before=$(grep -m1 '^# qzop-before:' "$(dz_path "$DZ_F_CONF")" 2>/dev/null || true)
	[[ -n "$before" ]] || before=$DZ_BEFORE_LINE
	printf '# Generated by qzop %s (Phase 3: local DNS cache). Do not edit:\n' "$QZOP_VERSION"
	printf '# re-run "qzop --tune-dns" instead. Undo: "qzop --rollback <snapshot>".\n'
	printf '# Evidence: %s; cache-size %s (%s); %s\n' "$DZ_WHY" "$DZ_CACHE" "$DZ_CACHE_WHY" "$([[ $DZ_IRAN == 1 ]] && echo "Iran network rules applied" || echo "role ${DZ_ROLE:-?}")"
	for s in "${DZ_PICKS[@]}"; do
		printf '#   %-16s %s\n' "$s" "${DZ_VDETAIL[$s]:-kept}"
	done
	printf '%s\n' "$before"
	printf '# qzop-upstreams: %s\n' "${DZ_PICKS[*]}"
	printf '# qzop-cache: %s\n' "$DZ_CACHE"
	printf '# qzop-xui: %s\n' "$(_dz_xui_meta)"
	printf '\n# loopback only: never an open resolver\n'
	printf 'listen-address=127.0.0.1\nbind-interfaces\nport=53\n'
	printf '\n# measured upstreams only (no /etc/resolv.conf feedback loop)\nno-resolv\n'
	for s in "${DZ_PICKS[@]}"; do printf 'server=%s\n' "$s"; done
	# busy exits send 200+ uncached lookups/s through here: past
	# dns-forward-max concurrent forwards dnsmasq DROPS queries (client
	# URL-tests time out). min-cache-ttl smooths 0-30 s CDN TTLs; a short
	# neg-ttl keeps NXDOMAIN/NODATA answers from sticking.
	printf '\ncache-size=%s\nmin-cache-ttl=%s\nneg-ttl=%s\ndns-forward-max=%s\n' "$DZ_CACHE" "$DZ_MIN_TTL" "$DZ_NEG_TTL" "$DZ_FWD_MAX"
	if ((DZ_STALE)); then
		printf '\n# Iran relay: a name that expired less than %ss ago is answered from the\n' "$DZ_STALE"
		printf '# cache at once and refreshed in the background (off: QZOP_DNS_STALE=0)\n'
		printf 'use-stale-cache=%s\n' "$DZ_STALE"
	fi
	printf 'domain-needed\nbogus-priv\n'
	# SIGUSR1 statistics: the journal under systemd, otherwise a small file
	has_systemd || printf 'log-facility=%s\n' "$DZ_F_LOG"
}

_dz_plan_files() {
	_dz_set_file "$DZ_F_CONF" "$(_dz_render_conf)"
	if _dz_file_differs "$DZ_F_CONF" "${DZ_FILE[$DZ_F_CONF]}"; then
		_dz_action "write $DZ_F_CONF (cache-size $DZ_CACHE,$( ((DZ_STALE)) && echo " use-stale-cache=$DZ_STALE,") upstreams ${DZ_PICKS[*]})"
	fi
	# Answers cached from resolvers we no longer trust must not be served
	# for another TTL: a changed upstream set means a cache flush (restart).
	local old_up
	old_up=$(sed -n 's/^# qzop-upstreams: //p' "$(dz_path "$DZ_F_CONF")" 2>/dev/null | head -n1)
	if [[ -n "$old_up" && "$old_up" != "${DZ_PICKS[*]}" ]] && qz_svc_active dnsmasq; then
		DZ_UP_CHANGED=1
		_dz_action "upstreams changed ($old_up -> ${DZ_PICKS[*]}): restart dnsmasq to flush answers cached from the old ones"
	fi
	if has_systemd; then
		_dz_set_file "$DZ_F_UNIT" "# Generated by qzop (Phase 3): a crashed cache must come back on its own.
[Service]
Restart=on-failure
RestartSec=2"
		_dz_file_differs "$DZ_F_UNIT" "${DZ_FILE[$DZ_F_UNIT]}" sig && _dz_action "write $DZ_F_UNIT (Restart=on-failure)"
	fi
	if _dz_resolved_active; then
		DZ_RESOLVED=1
		_dz_set_file "$DZ_F_RESOLVED" "# Generated by qzop (Phase 3): dnsmasq owns local DNS on 127.0.0.1;
# the resolved stub (127.0.0.53) is off and NSS lookups use the cache too.
[Resolve]
DNSStubListener=no
DNS=127.0.0.1"
		_dz_file_differs "$DZ_F_RESOLVED" "${DZ_FILE[$DZ_F_RESOLVED]}" sig &&
			_dz_action "systemd-resolved: DNSStubListener=no + DNS=127.0.0.1 ($DZ_F_RESOLVED), after resolv.conf points at the cache"
	fi
	if _dz_nm_active; then
		DZ_NM=1
		_dz_set_file "$DZ_F_NM" "# Generated by qzop (Phase 3): keep NetworkManager from rewriting /etc/resolv.conf
[main]
rc-manager=unmanaged"
		_dz_file_differs "$DZ_F_NM" "${DZ_FILE[$DZ_F_NM]}" sig && _dz_action "NetworkManager: rc-manager=unmanaged ($DZ_F_NM)"
	fi
	if _dz_dhclient_running && [[ -d "$(dz_path "${DZ_F_DHCLIENT%/*}")" ]]; then
		_dz_set_file "$DZ_F_DHCLIENT" "# Generated by qzop (Phase 3): dhclient must not overwrite /etc/resolv.conf
make_resolv_conf() { :; }"
		_dz_file_differs "$DZ_F_DHCLIENT" "${DZ_FILE[$DZ_F_DHCLIENT]}" sig && _dz_action "dhclient: keep resolv.conf ($DZ_F_DHCLIENT)"
	fi

	# resolv.conf
	local cur new kind
	kind=$(_dz_resolv_kind)
	cur=$(cat "$(dz_path "$DZ_RESOLV")" 2>/dev/null || true)
	new=$(dz_render_resolv "$DZ_FALLBACK" <<<"$cur")
	_dz_set_file "$DZ_RESOLV" "$new"
	if [[ "$kind" != file ]] || [[ "$(_dz_sig <<<"$cur")" != "$(_dz_sig <<<"$new")" ]]; then
		_dz_action "resolv.conf ($kind): nameserver 127.0.0.1 + $DZ_FALLBACK fallback, only after 127.0.0.1 answers"
	fi
	return 0
}

# The x-ui meta of the conf already on disk ("" when none)
_dz_conf_xui_meta() {
	local f
	f=$(dz_path "$DZ_F_CONF")
	[[ -f "$f" ]] || return 0
	sed -n 's/^# qzop-xui: //p' "$f" 2>/dev/null | head -n1
}

# The conf's pre-qzop x-ui summary: "SERVERS STRATEGY FREEDOM" ("? ? ?")
_dz_conf_xui_before() {
	local f before x srv strat fr
	f=$(dz_path "$DZ_F_CONF")
	before=$(grep -m1 '^# qzop-before:' "$f" 2>/dev/null || true)
	x=$(sed -n 's/.* xui=\([^ ]*\).*/\1/p' <<<"$before")
	if [[ "$x" != *_freedom:* ]]; then
		echo "? ? ?"
		return 0
	fi
	fr=${x##*_freedom:}
	x=${x%_freedom:*}
	strat=${x##*_}
	srv=${x%_*}
	echo "${srv:-?} ${strat:-?} ${fr:-?}"
}

# x-ui.db is left alone by default: xray's freedom "AsIs" dials through the
# OS resolver, i.e. /etc/resolv.conf -> 127.0.0.1 -> dnsmasq (live: 98.6% of
# xray's lookups answered by the cache with no dns block at all). A "dns"
# block or freedom UseIP/UseIPv4 switches xray to its own DNS client, which
# failed live ("features/dns: empty response", rcode 3) and broke client
# Real Delay probes. --force-xui-dns opts in (and stays on); an x-ui.db that
# qzop v1.0.1/v1.0.2 patched by default is released once.
_dz_plan_xui() {
	local db=${XUI_DB:-/etc/x-ui/x-ui.db} cmeta
	local v6=0
	cmeta=$(_dz_conf_xui_meta)
	if ((QZ_CONVERGE)) && [[ -n "$cmeta" ]]; then
		# x-ui.db and what is on record about it are not converge's business
		DZ_XUI=untouched DZ_XUI_META=$cmeta DZ_XUI_WHY="x-ui.db left as it is"
		return 0
	fi
	# --force-xui-dns sticks: re-runs and the guardian keep the opt-in
	[[ "$cmeta" == forced* ]] && ((!DZ_NO_XUI)) && DZ_FORCE_XUI=1
	if [[ ! -f "$db" ]]; then
		DZ_XUI=absent DZ_XUI_WHY="x-ui not installed"
		return 0
	fi
	if ((DZ_NO_XUI)); then
		DZ_XUI=skipped DZ_XUI_WHY="--no-xui"
		return 0
	fi
	if ((!DZ_FORCE_XUI)); then
		_dz_plan_xui_release "$db" "$cmeta"
		return 0
	fi
	_dz_ipv6_egress && v6=1
	DZ_STRATEGY=$DZ_STRATEGY_OPT
	if [[ -z "$DZ_STRATEGY" ]]; then
		if ((v6)); then
			DZ_STRATEGY=UseIP DZ_STRATEGY_WHY="global IPv6 route present"
		else
			DZ_STRATEGY=UseIPv4 DZ_STRATEGY_WHY="no IPv6 egress: no AAAA lookups for targets it cannot reach"
		fi
	else
		DZ_STRATEGY_WHY="from --query-strategy"
	fi
	# freedom outbounds are never rewritten (AsIs = the OS resolver); only a
	# UseIP/UseIPv4 qzop itself wrote over a recorded AsIs is put back
	DZ_FREEDOM=AsIs
	DZ_FREEDOM_ORIG=$(_dz_freedom_orig)
	local out rc=0
	out=$(run_to 30 python3 -I -c "$(_dz_py_xui)" "$db" check "$DZ_STRATEGY" "${XRAY_CONFIG:-$XUI_HOME/bin/config.json}" "$(_dz_xfb_list)" "$DZ_FREEDOM" "$DZ_FREEDOM_ORIG" 2>&1) || rc=$?
	DZ_XUI_FB=$(awk -F= '$1 == "fallback" { print $2 }' <<<"$out")
	[[ "$DZ_XUI_FB" == - ]] && DZ_XUI_FB=""
	DZ_XUI_BEFORE=$(awk -F= '$1 == "before" { print $2 }' <<<"$out")
	DZ_XUI_AFTER=$(awk -F= '$1 == "after" { print $2 }' <<<"$out")
	DZ_XUI_SOURCE=$(awk -F= '$1 == "source" { print $2 }' <<<"$out")
	# First run (no conf yet): the original is the template as it is now,
	# exactly what the qzop-before line will record, so the meta written now
	# and the one a re-run derives from the conf are the same (idempotent).
	# The patch does not depend on it here: ORIG == current never reverts.
	if [[ -z "$DZ_FREEDOM_ORIG" && "$DZ_XUI_BEFORE" == *" freedom:"* ]]; then
		DZ_FREEDOM_ORIG=${DZ_XUI_BEFORE##* freedom:}
		[[ "$DZ_FREEDOM_ORIG" =~ ^[A-Za-z0-9,]+$ ]] || DZ_FREEDOM_ORIG=""
	fi
	if ((rc != 0)); then
		DZ_XUI=skipped DZ_XUI_WHY="x-ui.db unusable: $(awk -F= '$1 == "error" { print $2 }' <<<"$out")"
		return 0
	fi
	if [[ "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" == 1 ]]; then
		DZ_XUI="patch"
		DZ_XUI_WHY="--force-xui-dns: dns -> 127.0.0.1:53${DZ_XUI_FB:+ then $DZ_XUI_FB}, $DZ_STRATEGY ($DZ_STRATEGY_WHY); xray then resolves with its own DNS client"
		[[ "$DZ_XUI_SOURCE" != db ]] && DZ_XUI_WHY+="; no stored template: rebuilt from config.json"
		_dz_action "x-ui.db xrayTemplateConfig: $DZ_XUI_BEFORE -> $DZ_XUI_AFTER (--force-xui-dns; transactional; x-ui restarted only if running)"
	else
		DZ_XUI=ok DZ_XUI_WHY="--force-xui-dns: already 127.0.0.1${DZ_XUI_FB:+ + $DZ_XUI_FB} + $DZ_STRATEGY"
	fi
	return 0
}

# Default mode. A conf whose meta says "managed" was written by qzop
# v1.0.1/v1.0.2, which patched x-ui.db by default: take that back once
# (only what qzop wrote; an admin's own edits stay). Every later run leaves
# x-ui.db alone, so an admin who adds a dns block keeps it.
_dz_plan_xui_release() {
	local db=$1 cmeta=$2 pre out rc=0 srv strat fr rel
	DZ_XUI=untouched
	DZ_XUI_WHY="x-ui.db left alone: xray (freedom AsIs) resolves through /etc/resolv.conf -> 127.0.0.1 -> dnsmasq (--force-xui-dns writes a dns block instead)"
	# the template as it is now, for the qzop-before line (read-only)
	out=$(run_to 30 python3 -I -c "$(_dz_py_xui_release)" "$db" summary "?" "?" "?" 2>/dev/null || true)
	DZ_XUI_BEFORE=$(awk -F= '$1 == "before" { print $2 }' <<<"$out")
	[[ -n "$DZ_XUI_BEFORE" ]] || DZ_XUI_BEFORE="-"
	case "$cmeta" in
	released) DZ_XUI=released DZ_XUI_WHY="released earlier; x-ui.db left alone" ;;
	managed*) ;;
	*) return 0 ;;
	esac
	[[ "$cmeta" == released ]] && return 0
	pre=$(_dz_conf_xui_before)
	read -r srv strat fr <<<"$pre"
	out=$(run_to 30 python3 -I -c "$(_dz_py_xui_release)" "$db" check "$srv" "$strat" "$fr" 2>&1) || rc=$?
	if ((rc != 0)); then
		DZ_XUI=skipped DZ_XUI_WHY="x-ui.db unusable, an older qzop's dns block not released: $(awk -F= '$1 == "error" { print $2 }' <<<"$out")"
		return 0
	fi
	DZ_XUI_BEFORE=$(awk -F= '$1 == "before" { print $2 }' <<<"$out")
	DZ_XUI_AFTER=$(awk -F= '$1 == "after" { print $2 }' <<<"$out")
	rel=$(awk -F= '$1 == "released" { print $2 }' <<<"$out")
	if [[ "$(awk -F= '$1 == "changed" { print $2 }' <<<"$out")" == 1 ]]; then
		DZ_XUI=release
		DZ_XUI_WHY="qzop v1.0.1/v1.0.2 wrote ${rel//,/ + } into x-ui.db: back to the pre-qzop template ($srv, $strat, freedom $fr); xray resolves through the OS resolver = dnsmasq"
		_dz_action "x-ui.db xrayTemplateConfig: release qzop's ${rel//,/ + }: $DZ_XUI_BEFORE -> $DZ_XUI_AFTER (transactional; x-ui restarted only if running)"
	else
		DZ_XUI=released
		DZ_XUI_WHY="nothing of qzop's left in x-ui.db (the admin already removed it): left alone"
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Opt-in: --fast-boot. Ubuntu 26.04's dnsmasq.service has
# Requires=+After=network-online.target (a drop-in cannot take that back), so
# at boot the cache waits for systemd-networkd-wait-online, up to 120 s when a
# NIC never comes "online" - and until then resolv.conf points at nothing.
# dnsmasq listens on 127.0.0.1 only and needs no network to start. A tiny unit
# of qzop's own starts it with --job-mode=ignore-dependencies; the job queued
# by the boot then finds it running (same process, one start).
# ---------------------------------------------------------------------------
_dz_boot_text() {
	cat <<EOF
# Generated by qzop (opt-in: qzop --tune-dns --fast-boot). Undo: --no-fast-boot
[Unit]
Description=qzop: start the local DNS cache without waiting for network-online.target
ConditionPathExists=$DZ_F_CONF
After=network.target

[Service]
Type=oneshot
# dnsmasq disabled by an admin stays off
ExecCondition=/usr/bin/systemctl is-enabled --quiet dnsmasq.service
# "-": if this start fails, the normal one is still queued
ExecStart=-/usr/bin/systemctl start --job-mode=ignore-dependencies dnsmasq.service
TimeoutStartSec=30

[Install]
WantedBy=multi-user.target
EOF
}
_dz_waits_online() { [[ " $(run_to 10 systemctl show dnsmasq.service -p After --value 2>/dev/null || true) " == *" network-online.target "* ]]; }

_dz_plan_boot() {
	local f
	f=$(dz_path "$DZ_F_BOOT")
	has_systemd || {
		[[ "$DZ_FAST" == 1 ]] && _dz_note "--fast-boot needs systemd: skipped"
		return 0
	}
	if [[ "$DZ_FAST" == 0 ]]; then
		if [[ -f "$f" ]]; then
			DZ_BOOT=remove
			_dz_action "remove $DZ_BOOT_UNIT: dnsmasq starts after network-online.target again (dnsmasq keeps running)"
		fi
		return 0
	fi
	[[ "$DZ_FAST" == 1 || -f "$f" ]] || return 0 # opt-in only, then sticky
	if [[ ! -f "$f" ]] && ((!DZ_INSTALL)) && ! _dz_waits_online; then
		_dz_note "--fast-boot: not needed, dnsmasq.service does not wait for network-online.target here"
		return 0
	fi
	if [[ ! -f "$f" || "$(_dz_sig <"$f")" != "$(_dz_boot_text | _dz_sig)" ]] || ! qz_svc_enabled "$DZ_BOOT_UNIT"; then
		DZ_BOOT="write"
		_dz_action "write + enable $DZ_BOOT_UNIT: at boot dnsmasq starts without waiting for network-online.target (no restart now)"
	fi
	return 0
}

_dz_apply_boot() {
	local f
	f=$(dz_path "$DZ_F_BOOT")
	case "$DZ_BOOT" in
	remove)
		run_to 60 systemctl disable --quiet "$DZ_BOOT_UNIT" 2>/dev/null || true
		rm -f -- "$f"
		run_to 60 systemctl daemon-reload || true
		log_ok "$DZ_BOOT_UNIT removed"
		;;
	write)
		# a first install only knows now what the package's unit depends on
		if [[ ! -f "$f" ]] && ! _dz_waits_online; then
			log_info "--fast-boot: not needed, dnsmasq.service does not wait for network-online.target here"
			return 0
		fi
		_dz_boot_text | qz_write_file "$f" 0644 || return 1
		run_to 60 systemctl daemon-reload || true
		qz_svc enable "$DZ_BOOT_UNIT" || {
			log_error "could not enable $DZ_BOOT_UNIT"
			return 1
		}
		log_ok "$DZ_BOOT_UNIT enabled (from the next boot on)"
		;;
	esac
	return 0
}

# ---------------------------------------------------------------------------
# /etc/hosts: a hostname that resolves nowhere makes sudo, sshd and every
# getfqdn() wait for DNS. One line is appended, only when the lookup fails;
# nothing that is there is changed. cloud-init rewrites the file from its
# template at every boot when manage_etc_hosts is on: reported, not edited.
# ---------------------------------------------------------------------------
_dz_hostname() { uname -n; }
_dz_host_resolves() { run_to 5 getent ahosts "$1" >/dev/null 2>&1; }

# The file that makes cloud-init own /etc/hosts, or rc 1
_dz_hosts_cloud() {
	local d f
	d=$(dz_path /etc/cloud)
	[[ -d "$d" && ! -e "$d/cloud-init.disabled" ]] || return 1
	# the last file that sets it wins; user-data is merged on top
	f=$(grep -lE '^[[:space:]]*manage_etc_hosts[[:space:]]*:' "$d/cloud.cfg" "$d"/cloud.cfg.d/*.cfg \
		"$(dz_path /var/lib/cloud/instance/cloud-config.txt)" 2>/dev/null | tail -n1 || true)
	if [[ -n "$f" ]]; then
		sed -n "s/^[[:space:]]*manage_etc_hosts[[:space:]]*:[[:space:]]*//p" "$f" | tail -n1 | tr -d "\"'" | grep -qiE '^(true|template|localhost)' || return 1
		printf '%s\n' "${f#"$QZOP_DZ_ROOT"}"
	elif grep -qiE "manage_etc_hosts'? as (true|template)" "$(dz_path "$DZ_F_HOSTS")" 2>/dev/null; then
		printf '%s\n' "$DZ_F_HOSTS header"
	else
		return 1
	fi
}

_dz_plan_hosts() {
	local hn f by
	hn=$(_dz_hostname 2>/dev/null || true)
	[[ "$hn" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ && "$hn" != localhost ]] || return 0
	_dz_host_resolves "$hn" && return 0
	f=$(dz_path "$DZ_F_HOSTS")
	if by=$(_dz_hosts_cloud); then
		DZ_HOSTS_NOTE="hostname $hn does not resolve, and cloud-init manages $DZ_F_HOSTS ($by): not edited, it would be overwritten at the next boot. Add '127.0.1.1 $hn' to /etc/cloud/templates/hosts.debian.tmpl, or set manage_etc_hosts: false and re-run qzop --tune-dns"
	elif [[ -L "$f" || ! -f "$f" ]]; then
		DZ_HOSTS_NOTE="hostname $hn does not resolve and $DZ_F_HOSTS is not a regular file: not edited"
	elif [[ -n "$DZ_SKIP_ALL" ]]; then
		DZ_HOSTS_NOTE="hostname $hn does not resolve: add '127.0.1.1 $hn' to $DZ_F_HOSTS"
	else
		DZ_HOSTS=$hn
		_dz_action "append '127.0.1.1 $(_dz_hosts_names "$hn")' to $DZ_F_HOSTS (the hostname resolves nowhere: sudo and sshd wait for DNS)"
	fi
	[[ -z "$DZ_HOSTS_NOTE" ]] || _dz_note "$DZ_HOSTS_NOTE"
	return 0
}
# "vps1.example.com" -> "vps1.example.com vps1"
_dz_hosts_names() { if [[ "$1" == *.* ]]; then echo "$1 ${1%%.*}"; else echo "$1"; fi; }

_dz_apply_hosts() {
	[[ -n "$DZ_HOSTS" ]] || return 0
	local f tmp old
	f=$(dz_path "$DZ_F_HOSTS")
	tmp=$(mktemp)
	old=$(mktemp)
	cat -- "$f" >"$old"
	{
		cat -- "$f"
		if [[ -s "$f" && -n "$(tail -c1 -- "$f")" ]]; then echo; fi
		printf '127.0.1.1 %s %s\n' "$(_dz_hosts_names "$DZ_HOSTS")" "$QZ_HOSTS_MARK"
	} >"$tmp"
	if ! qz_replace_content "$f" "$tmp"; then
		log_warn "$DZ_F_HOSTS could not be written: left as it was"
	elif _dz_host_resolves "$DZ_HOSTS"; then
		log_ok "$DZ_F_HOSTS: 127.0.1.1 $DZ_HOSTS appended, the hostname resolves"
	else
		qz_replace_content "$f" "$old" || true
		log_warn "$DZ_F_HOSTS: the hostname still does not resolve (nsswitch.conf without 'files'?): line taken back"
	fi
	rm -f -- "$tmp" "$old"
	return 0
}

dns_backup_roots() {
	printf 'auto\t%s\t-\n' "$DZ_RESOLV" "$DZ_MAIN" /etc/default/dnsmasq \
		/etc/systemd/resolved.conf.d "${DZ_F_UNIT%/*}" "$DZ_F_NM" "$DZ_F_DHCLIENT"
	printf 'auto\t%s\tdnsmasq.service\n' "$DZ_DIR"
	printf 'auto\t%s\t-\n' "$DZ_F_BOOT"
	[[ -n "$DZ_HOSTS" ]] && printf 'auto\t%s\t-\n' "$DZ_F_HOSTS"
	printf 'unit\t%s\t-\n' dnsmasq.service "$DZ_BOOT_UNIT"
	# x-ui.db is always captured (SQLite backup API); the automatic rollback
	# restores it only when this run wrote it (QZ_MOD_XUI_WRITTEN)
	printf 'sqlite\t%s\tx-ui.service\n' "${XUI_DB:-/etc/x-ui/x-ui.db}"
}

dns_plan() {
	_dz_args "$@"
	if ! have python3; then
		log_error "--tune-dns needs python3 (benchmark + x-ui.db patch): apt-get install python3"
		return 2
	fi
	audit_collect 1
	_dz_reset
	DZ_BEFORE_LINE="# qzop-before: dns_ms=? cache=none upstreams=$(_dz_current_ns | tr '\n' ',' | sed 's/,$//') xui=?"
	if ((!QZ_CONVERGE)) || ! _dz_keep_saved; then
		_dz_benchmark
		_dz_plan_upstreams
	fi
	if [[ -z "$DZ_SKIP_ALL" ]]; then _dz_plan_dnsmasq; fi
	if [[ -z "$DZ_SKIP_ALL" ]] && have dnsmasq && [[ -f "$(dz_path "$DZ_MAIN")" ]]; then
		if ! _dz_conf_test foreign; then
			log_error "dnsmasq would not survive a restart with the file above: fix it first (nothing was changed)"
			return 1
		fi
	fi
	if [[ -z "$DZ_SKIP_ALL" ]]; then
		_dz_plan_xui
		local dcache
		dcache=$( [[ -f "$(dz_path "$DZ_F_CONF")" ]] && sed -n 's/^cache-size=//p' "$(dz_path "$DZ_F_CONF")" | head -n1)
		DZ_BEFORE_LINE="# qzop-before: dns_ms=$DZ_SYS_MED cache=$(qz_svc_active dnsmasq && echo "${dcache:-150}" || echo none) upstreams=$(_dz_current_ns | tr '\n' ',' | sed 's/,$//') xui=${DZ_XUI_BEFORE// /_}"
		_dz_plan_files
		_dz_plan_boot
		if _dz_have_service || ((DZ_INSTALL)); then
			if ! qz_svc_active dnsmasq; then
				_dz_action "start + enable dnsmasq on 127.0.0.1:53"
			fi
		fi
	fi
	((QZ_CONVERGE)) || _dz_plan_hosts # there it is a step of its own
	DZ_PLANNED=1
	_dz_print_plan
	[[ -z "$DZ_SKIP_ALL" ]] && ((${#DZ_ACTIONS_L[@]})) && return 0
	return 10
}

_dz_print_plan() {
	local s v c
	printf '\n%s%s qzop %s - Phase 3 DNS plan (%s)%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$QZ_MOD_MODE" "$C_RESET"
	local p53
	p53=$(_dz_port53 | awk -F'\t' '!s[$1 FS $2]++ { printf "%s%s(%s)", (n++ ? ", " : ""), $1, $2 }' || true)
	printf '  %sEvidence%s role %s%s, resolv.conf %s, port 53: %s\n' "$C_BOLD" "$C_RESET" "${DZ_ROLE:-?}" \
		"$( ((DZ_IRAN)) && echo " ${C_YELLOW}(Iran network rules)${C_RESET}")" "$(_dz_resolv_kind)" "${p53:-free}"
	printf '           dnsmasq %s, cache-size target %s (%s), stale cache %s, IPv6 egress %s\n' "${DZ_VER:-not installed}" "$DZ_CACHE" "$DZ_CACHE_WHY" \
		"$(if ((DZ_STALE)); then echo "$DZ_STALE s"; elif ((DZ_INSTALL && DZ_IRAN && QZOP_DNS_STALE)); then echo "$QZOP_DNS_STALE s if the packaged dnsmasq is 2.90 or newer"; else echo off; fi)" \
		"$(_dz_ipv6_egress && echo yes || echo no)"
	printf '\n  %sUpstream benchmark%s (%s queries each + poisoning probe on %s)\n' "$C_BOLD" "$C_RESET" "$DZ_QUERIES" "${QZOP_DNS_POISON_DOMAINS// /, }"
	for s in "${DZ_BENCH_ORDER[@]}"; do
		v=${DZ_VERDICT[$s]:-?}
		case "$v" in healthy) c=$C_GREEN ;; poisoned | blocked) c=$C_RED ;; *) c=$C_YELLOW ;; esac
		local mark=" "
		[[ " ${DZ_PICKS[*]} " == *" $s "* ]] && mark="*"
		printf '  %s %-16s %s%-9s%s %s\n' "$mark" "$s" "$c" "$v" "$C_RESET" "${DZ_VDETAIL[$s]:-}"
	done
	printf '  %s-> %s: %s%s\n' "$C_DIM" "${DZ_MODE:-none}" "$DZ_WHY" "$C_RESET"
	if [[ -n "$DZ_SKIP_ALL" ]]; then
		printf '\n  %sNo change:%s %s\n' "$C_YELLOW" "$C_RESET" "$DZ_SKIP_ALL"
		[[ -z "$DZ_HOSTS_NOTE" ]] || printf '  %s! %s%s\n' "$C_DIM" "$DZ_HOSTS_NOTE" "$C_RESET"
		return 0
	fi
	printf '\n  %s3x-ui%s %s: %s\n' "$C_BOLD" "$C_RESET" "$DZ_XUI" "$DZ_XUI_WHY"
	printf '\n  %sActions%s\n' "$C_BOLD" "$C_RESET"
	if ((${#DZ_ACTIONS_L[@]})); then
		for s in "${DZ_ACTIONS_L[@]}"; do printf '  %s~%s %s\n' "$C_YELLOW" "$C_RESET" "$s"; done
	else
		printf '  %s= nothing: cache, upstreams, resolv.conf and x-ui already match%s\n' "$C_DIM" "$C_RESET"
	fi
	for s in "${DZ_NOTES[@]}"; do printf '  %s! %s%s\n' "$C_DIM" "$s" "$C_RESET"; done
	return 0
}

# ===========================================================================
# Apply
# ===========================================================================
_dz_write() { # PATH [MODE]
	local p
	p=$(dz_path "$1")
	printf '%s\n' "${DZ_FILE[$1]}" | qz_write_file "$p" "${2:-0644}"
}

DZ_POLICY_RC=${QZOP_DZ_POLICY_RC:-/usr/sbin/policy-rc.d}
DZ_POLICY_MARK="# temporary, qzop --tune-dns"
# Remove qzop's own temporary policy-rc.d (never an admin's): also the one a
# killed run (kill -9, power loss) left behind.
dz_policy_guard_cleanup() {
	if [[ -f "$DZ_POLICY_RC" ]] && grep -qxF "$DZ_POLICY_MARK" "$DZ_POLICY_RC" 2>/dev/null; then
		rm -f -- "$DZ_POLICY_RC"
	fi
	return 0
}

_dz_install() {
	log_info "installing dnsmasq with $DZ_PKG ..."
	local rc=0 guard=""
	case "$DZ_PKG" in
	apt-get)
		# keep the package from starting dnsmasq on its defaults (0.0.0.0:53);
		# removed by an exit hook too: a guard left behind would block every
		# package's service start on this host
		dz_policy_guard_cleanup
		if [[ ! -e "$DZ_POLICY_RC" ]]; then
			guard=$DZ_POLICY_RC
			printf '#!/bin/sh\n%s\nexit 101\n' "$DZ_POLICY_MARK" >"$guard"
			chmod 0755 "$guard"
			qz_on_exit dz_policy_guard_cleanup
		fi
		qz_apt_install dnsmasq || rc=$?
		[[ -n "$guard" ]] && dz_policy_guard_cleanup
		;;
	dnf | yum) run_to 300 "$DZ_PKG" -y -q install dnsmasq >/dev/null 2>&1 || rc=$? ;;
	apk) run_to 300 apk add -q dnsmasq >/dev/null 2>&1 || rc=$? ;;
	zypper) run_to 300 zypper -q -n install dnsmasq >/dev/null 2>&1 || rc=$? ;;
	*) rc=1 ;;
	esac
	if ((rc != 0)) || ! _dz_have_service; then
		log_error "dnsmasq installation failed ($DZ_PKG rc=$rc): nothing else was changed"
		return 1
	fi
	DZ_VER=$(_dz_dnsmasq_version)
	log_ok "dnsmasq $DZ_VER installed"
	# a package that started anyway must not keep a wildcard :53 socket
	qz_svc stop dnsmasq >/dev/null 2>&1 || true
	# re-evaluate what the freshly installed package ships
	_dz_plan_cache "$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo)"
	DZ_CONFLICTS=()
	local f no k
	while IFS=$'\t' read -r f no k; do
		[[ "$f" == "$DZ_MAIN" ]] && DZ_CONFLICTS+=("$f"$'\t'"$no"$'\t'"$k")
	done < <(dz_conflicts)
	if dz_confdir_loaded; then DZ_INCLUDE=0; else DZ_INCLUDE=1; fi
	_dz_set_file "$DZ_F_CONF" "$(_dz_render_conf)"
	return 0
}

# Comment out overriding lines in /etc/dnsmasq.conf, add the conf-dir include
_dz_fix_main() {
	local p lines="" c
	p=$(dz_path "$DZ_MAIN")
	[[ -f "$p" ]] || return 0
	for c in "${DZ_CONFLICTS[@]}"; do
		lines+=" $(cut -f2 <<<"$c")"
	done
	if [[ -n "$lines" ]] || ((DZ_INCLUDE)); then
		[[ -n "$lines" ]] && log_info "$DZ_MAIN: commenting out overriding line(s)$lines"
		((DZ_INCLUDE)) && log_info "$DZ_MAIN: adding $DZ_INCLUDE_LINE"
		awk -v lines="$lines" -v mark="$DZ_DISABLED_MARK" -v inc="$DZ_INCLUDE" -v incl="$DZ_INCLUDE_LINE" -v im="$DZ_INCLUDE_MARK" '
			BEGIN { n = split(lines, a, " "); for (i = 1; i <= n; i++) hit[a[i]] = 1 }
			{ if (NR in hit) print mark $0; else print }
			END { if (inc == 1) { print im; print incl } }' "$p" | qz_write_file "$p" "$(stat -c '%a' "$p")"
	fi
	return 0
}

_dz_wait_local() { # -> 0 once 127.0.0.1 answers the test domain
	local i r
	for i in 1 2 3 4 5 6 7 8; do
		r=$(dz_query 127.0.0.1 "$QZOP_DNS_TEST_DOMAIN" 2)
		[[ "$r" == "0 "* ]] && return 0
		sleep 0.5
		: "$i"
	done
	return 1
}

_dz_emergency_resolv() {
	((DZ_RESOLV_SWITCHED)) || return 0
	local p
	p=$(dz_path "$DZ_RESOLV")
	log_warn "fail-safe: restoring the original /etc/resolv.conf now"
	if [[ "$DZ_RESOLV_ORIG_KIND" == symlink:* ]]; then
		ln -sfn -- "${DZ_RESOLV_ORIG_KIND#symlink:}" "$p.qzop-tmp" && mv -fT -- "$p.qzop-tmp" "$p"
	elif _dz_resolv_mounted; then
		printf '%s\n' "$DZ_RESOLV_ORIG" >"$p"
	else
		printf '%s\n' "$DZ_RESOLV_ORIG" | qz_write_file "$p" 0644
	fi
	DZ_RESOLV_SWITCHED=0
	return 0
}

_dz_switch_resolv() {
	local p new
	p=$(dz_path "$DZ_RESOLV")
	new=${DZ_FILE[$DZ_RESOLV]}
	DZ_RESOLV_ORIG_KIND=$(_dz_resolv_kind)
	DZ_RESOLV_ORIG=$(cat "$p" 2>/dev/null || true)
	if [[ "$DZ_RESOLV_ORIG_KIND" == file && "$(_dz_sig <<<"$DZ_RESOLV_ORIG")" == "$(_dz_sig <<<"$new")" ]]; then
		return 0
	fi
	DZ_RESOLV_SWITCHED=1
	if _dz_resolv_mounted; then
		# bind-mounted by the container runtime: rename(2) would fail
		printf '%s\n' "$new" >"$p"
	else
		# rename(2) replaces a symlink itself, atomically: no window without a file
		printf '%s\n' "$new" | qz_write_file "$p" 0644
	fi
	log_ok "resolv.conf: nameserver 127.0.0.1 (fallback $DZ_FALLBACK)$([[ $DZ_RESOLV_ORIG_KIND == symlink:* ]] && echo ", was ${DZ_RESOLV_ORIG_KIND}")"
	# the system path must work right now, or the old file goes back
	local r
	r=$(dz_query "$(dz_first_ns "$p")" "$QZOP_DNS_TEST_DOMAIN" 3)
	if [[ "$r" != "0 "* ]] || ! run_to 10 getent ahostsv4 "$QZOP_DNS_TEST_DOMAIN" >/dev/null 2>&1; then
		log_error "system resolution failed after the switch (query: $r)"
		_dz_emergency_resolv
		return 1
	fi
	return 0
}

_dz_apply_xui() {
	[[ "$DZ_XUI" == patch || "$DZ_XUI" == release ]] || return 0
	local db=${XUI_DB:-/etc/x-ui/x-ui.db} out rc=0 cfg=${XRAY_CONFIG:-$XUI_HOME/bin/config.json} srv strat fr
	# killed half-way (timeout) counts as written until the script says otherwise
	QZ_MOD_XUI_WRITTEN=1
	if [[ "$DZ_XUI" == release ]]; then
		read -r srv strat fr <<<"$(_dz_conf_xui_before)"
		out=$(run_to 60 python3 -I -c "$(_dz_py_xui_release)" "$db" apply "$srv" "$strat" "$fr" 2>&1) || rc=$?
		if ((rc != 0)) || [[ "$out" != *written=1* ]]; then
			[[ "$out" == *error=* && "$out" != *committed=1* ]] && QZ_MOD_XUI_WRITTEN=0
			log_error "x-ui.db release failed: $(awk -F= '$1 == "error" { print $2 }' <<<"$out")"
			return 1
		fi
		log_ok "x-ui.db: qzop's dns block / freedom rewrite released ($(awk -F= '$1 == "after" { print $2 }' <<<"$out")); xray resolves through the OS resolver"
	else
		out=$(run_to 60 python3 -I -c "$(_dz_py_xui)" "$db" apply "$DZ_STRATEGY" "$cfg" "$(_dz_xfb_list)" "$DZ_FREEDOM" "$DZ_FREEDOM_ORIG" 2>&1) || rc=$?
		if ((rc != 0)) || [[ "$out" != *written=1* ]]; then
			[[ "$out" == *error=* && "$out" != *committed=1* ]] && QZ_MOD_XUI_WRITTEN=0
			log_error "x-ui.db patch failed: $(awk -F= '$1 == "error" { print $2 }' <<<"$out")"
			return 1
		fi
		log_ok "x-ui.db: xrayTemplateConfig dns -> 127.0.0.1:53${DZ_XUI_FB:+ (fallback $DZ_XUI_FB)} + $DZ_STRATEGY (--force-xui-dns, one transaction)"
	fi
	if ! qz_svc_active x-ui; then
		log_info "x-ui is not running: config.json is regenerated at its next start"
		return 0
	fi
	local t0 i now
	t0=$(stat -c %Y "$cfg" 2>/dev/null || echo 0)
	log_info "restarting x-ui so xray regenerates config.json ..."
	qz_svc restart x-ui || {
		log_error "x-ui restart failed"
		return 1
	}
	for i in $(seq 1 30); do
		now=$(stat -c %Y "$cfg" 2>/dev/null || echo 0)
		if ((now > t0)); then
			break
		fi
		sleep 1
		: "$i"
	done
	return 0
}

_dz_cfg_state() { run_to 10 python3 -I -c "$(_dz_py_cfgcheck)" "$1" 2>/dev/null || echo "unreadable - -"; }

# Why dnsmasq would not start: the last journal lines, the port-53 owners
_dz_start_diag() {
	local l
	if has_systemd; then
		while IFS= read -r l; do
			[[ -n "$l" ]] && log_error "  dnsmasq: $l"
		done < <(run_to 10 journalctl -u dnsmasq -n 6 -o cat --no-pager 2>/dev/null || true)
	elif [[ -f "$DZ_F_LOG" ]]; then
		while IFS= read -r l; do log_error "  $l"; done < <(tail -n 4 "$DZ_F_LOG")
	fi
	log_error "  port 53 now: $(_dz_port53 | cut -f1,2 | sort -u | tr '\t\n' ': ' || true)"
	return 0
}

# The -7 value the service passes ("" = none): the last CONFIG_DIR= of
# /etc/default/dnsmasq, else the packaged helper's own default.
_dz_service_confdir() {
	local h f v=""
	v=$(sed -n 's/^[[:space:]]*CONFIG_DIR=//p' "$(dz_path /etc/default/dnsmasq)" 2>/dev/null | tail -n1 || true)
	if [[ -z "$v" ]] && ! grep -q '^[[:space:]]*CONFIG_DIR=' "$(dz_path /etc/default/dnsmasq)" 2>/dev/null; then
		for h in /usr/share/dnsmasq/init-system-common /usr/share/dnsmasq/systemd-helper /etc/init.d/dnsmasq; do
			f=$(dz_path "$h")
			v=$(sed -n 's/^[[:space:]]*CONFIG_DIR=\(\/[^[:space:]]*\).*/\1/p' "$f" 2>/dev/null | tail -n1 || true)
			[[ -n "$v" ]] && break
		done
	fi
	printf '%s\n' "${v//[\"\']/}"
}

# Syntax check of what will really run. Plain `dnsmasq --test` reads only
# /etc/dnsmasq.conf: on Ubuntu the conf-dir comes from the command line, so it
# said "OK" without ever opening qzop's drop-in. First our own file, then the
# complete set exactly as the unit loads it. With "foreign": everything but
# our file, asked while planning. A file of the admin's that dnsmasq rejects
# would keep it down after ANY restart, the one of a rollback included.
_dz_conf_test() { # [foreign]
	local out dir
	local -a args=(--test "--conf-file=$(dz_path "$DZ_F_CONF")")
	if [[ "${1:-}" != foreign ]] && ! out=$(run_to 20 dnsmasq "${args[@]}" 2>&1); then
		log_error "dnsmasq --test rejects $DZ_F_CONF: $(grep -m1 . <<<"$out" || true)"
		return 1
	fi
	args=(--test "--conf-file=$(dz_path "$DZ_MAIN")")
	dir=$(_dz_service_confdir)
	# an extra ",SUFFIX" makes dnsmasq skip the files that end in it (and are
	# longer: hence without the first character)
	[[ -n "$dir" && "${1:-}" == foreign ]] && dir+=",${DZ_F_CONF##*/9}"
	[[ -n "$dir" ]] && args+=("--conf-dir=$QZOP_DZ_ROOT$dir")
	if ! out=$(run_to 20 dnsmasq "${args[@]}" 2>&1); then
		log_error "dnsmasq --test rejects the complete configuration ($DZ_MAIN${dir:+ + ${dir%%,*}}): $(grep -m1 . <<<"$out" || true)"
		return 1
	fi
	return 0
}

# _dz_start start|restart: wait for systemd's job (see qz_svc). On failure the
# unit is stopped and its queued job cancelled, so nothing can start dnsmasq
# behind the rollback's back on the package's defaults (0.0.0.0:53).
_dz_start() {
	if has_systemd && ! qz_svc_active network-online.target && _dz_waits_online; then
		log_info "network-online.target is still being reached: dnsmasq starts after it (waiting up to ${QZOP_SVC_WAIT}s; Ubuntu's wait-online can take 120 s)"
	fi
	qz_svc "$1" dnsmasq && return 0
	log_error "dnsmasq failed to $1 within ${QZOP_SVC_WAIT}s (resolv.conf untouched)"
	_dz_start_diag
	qz_svc_halt dnsmasq || log_error "dnsmasq could not be stopped / its start job is still queued"
	return 1
}

dns_apply() {
	((DZ_PLANNED)) || dns_plan "$@" || true
	[[ -z "$DZ_SKIP_ALL" ]] || return 0
	if ((DZ_INSTALL)); then
		_dz_install || return 1
	fi
	_dz_fix_main
	local conf_changed=0
	if _dz_file_differs "$DZ_F_CONF" "${DZ_FILE[$DZ_F_CONF]}" sig; then conf_changed=1; fi
	_dz_write "$DZ_F_CONF"
	if [[ -n "${DZ_FILE[$DZ_F_UNIT]+x}" ]] && _dz_file_differs "$DZ_F_UNIT" "${DZ_FILE[$DZ_F_UNIT]}" sig; then
		_dz_write "$DZ_F_UNIT"
		run_to 60 systemctl daemon-reload || true
	fi
	_dz_conf_test || return 1

	# 1) the cache, while the system still resolves through the old path
	if ! qz_svc_active dnsmasq; then
		_dz_start start || return 1
		log_ok "dnsmasq started"
	elif ((conf_changed || DZ_UP_CHANGED)) || ((${#DZ_CONFLICTS[@]})) || ((DZ_INCLUDE)); then
		# a restart (not SIGHUP) also empties the cache: nothing cached from
		# a replaced upstream survives
		_dz_start restart || return 1
		log_ok "dnsmasq restarted with the new configuration$( ((DZ_UP_CHANGED)) && echo " (cache flushed: upstreams changed)")"
	fi
	qz_svc enable dnsmasq || true
	if ! _dz_wait_local; then
		log_error "dnsmasq does not answer on 127.0.0.1:53 (resolv.conf untouched)"
		return 1
	fi
	log_ok "127.0.0.1:53 answers $QZOP_DNS_TEST_DOMAIN"

	# 2) resolv.conf, then the stub / managers that would undo it
	_dz_switch_resolv || return 1
	local f
	for f in "$DZ_F_NM" "$DZ_F_DHCLIENT"; do
		[[ -n "${DZ_FILE[$f]+x}" ]] || continue
		if _dz_file_differs "$f" "${DZ_FILE[$f]}" sig; then
			_dz_write "$f"
			log_ok "wrote $f"
		fi
	done
	((DZ_NM)) && { run_to 30 systemctl reload NetworkManager >/dev/null 2>&1 || true; }
	if ((DZ_RESOLVED)) && _dz_file_differs "$DZ_F_RESOLVED" "${DZ_FILE[$DZ_F_RESOLVED]}" sig; then
		_dz_write "$DZ_F_RESOLVED"
		if ! qz_svc restart systemd-resolved; then
			log_error "systemd-resolved restart failed"
			_dz_emergency_resolv
			return 1
		fi
		log_ok "systemd-resolved: stub listener off, forwards to 127.0.0.1"
		if ! run_to 10 getent ahostsv4 "$QZOP_DNS_TEST_DOMAIN" >/dev/null 2>&1; then
			log_error "NSS resolution failed after the resolved change"
			_dz_emergency_resolv
			return 1
		fi
	fi

	_dz_apply_hosts
	_dz_apply_boot || return 1

	# 3) x-ui (transactional; the runner's rollback restores x-ui.db on failure)
	_dz_apply_xui || return 1
	return 0
}

# ===========================================================================
# Verify (closed loop) + Before/After table
# ===========================================================================
_DZ_FAIL=0 _DZ_WARN=0
_dz_vrow() { # CHECK BEFORE AFTER STATUS [detail]
	local c=$C_GREEN
	case "$4" in
	FAIL)
		c=$C_RED
		_DZ_FAIL=$((_DZ_FAIL + 1))
		;;
	WARN)
		c=$C_YELLOW
		_DZ_WARN=$((_DZ_WARN + 1))
		;;
	SKIP | INFO) c=$C_DIM ;;
	esac
	printf '  %-24s %-26s %-30s %s%-4s%s %s\n' "$1" "${2:0:26}" "${3:0:30}" "$c" "$4" "$C_RESET" "${5:-}"
}

_dz_dnsmasq_pid() {
	local p
	r_line /run/dnsmasq/dnsmasq.pid
	[[ -n "$REPLY" ]] || r_line /var/run/dnsmasq.pid
	p=$REPLY
	if [[ -z "$p" ]] && has_systemd; then
		p=$(run_to 5 systemctl show -p MainPID --value dnsmasq 2>/dev/null || true)
	fi
	if ! is_uint "$p" || ((p == 0)) || [[ ! -d /proc/$p ]]; then
		p=$(pgrep -o -x dnsmasq 2>/dev/null || true)
	fi
	echo "${p:-}"
}

# How often the running dnsmasq hit dns-forward-max in the last 10 min
# (this process only: the instance before a restart had the old limit).
# Empty = unknown (no journal).
_dz_saturation() {
	local pid
	has_systemd || return 0
	pid=$(_dz_dnsmasq_pid)
	[[ -n "$pid" ]] || return 0
	run_to 10 journalctl -q -o cat "_PID=$pid" --since "-10min" --no-pager 2>/dev/null |
		grep -c 'Maximum number of concurrent DNS queries reached' || true
}

# _dz_conf_val KEY FILE -> the last active value of KEY in a dnsmasq file
_dz_conf_val() { _dz_active "$2" | awk -F'\t' -v k="$1" '$2 == k { v = $3 } END { print v }'; }

# Statistics as key=value lines: dnsmasq's own counters over DNS, or (with
# --no-ident) a SIGUSR1 dump from the journal / log file.
_dz_stats() {
	dz_chaos_stats || _dz_stats_signal
}

# With a stale cache only the SIGUSR1 dump tells the stale answers apart
_dz_stats_full() {
	if [[ -n "$(_dz_conf_val use-stale-cache "$(dz_path "$DZ_F_CONF")" 2>/dev/null)" ]]; then
		_dz_stats_signal || dz_chaos_stats
	else
		_dz_stats
	fi
}

_dz_stats_signal() {
	local pid since off=0 raw
	pid=$(_dz_dnsmasq_pid)
	[[ -n "$pid" ]] || return 1
	since=$(date +%s)
	[[ -f "$DZ_F_LOG" ]] && off=$(stat -c %s "$DZ_F_LOG" 2>/dev/null || echo 0)
	kill -USR1 "$pid" 2>/dev/null || return 1
	# journald can lag behind the signal on a busy host, and the read window
	# overlaps the previous dump: reading too early would return the OLD
	# counters. dnsmasq >= 2.86 stamps each dump with "time <epoch>", so wait
	# (up to ~5 s) for a dump stamped at or after the signal and parse only it.
	# Older builds print no stamp: they keep the plain 1 s wait.
	local i ours
	for ((i = 1; i <= 10; i++)); do
		sleep 0.5
		raw=""
		if has_systemd; then
			raw=$(run_to 10 journalctl -q -u dnsmasq --since "@$((since - 1))" -o cat 2>/dev/null || true)
		fi
		if [[ -z "$raw" && -f "$DZ_F_LOG" ]]; then
			raw=$(tail -c "+$((off + 1))" "$DZ_F_LOG" 2>/dev/null || true)
		fi
		ours=$(dz_stats_since "$since" <<<"$raw")
		if [[ -n "$ours" ]]; then
			raw=$ours
			# the upstream lines come last: without them it was cut off
			dz_stats_complete <<<"$raw" && break
			continue
		fi
		# no stamp at all after 1 s: a pre-2.86 dnsmasq, take what is there
		((i >= 2)) && ! dz_stats_stamped <<<"$raw" && break
	done
	dz_parse_stats <<<"${raw:-}"
}

dns_verify() {
	_dz_args "$@"
	_DZ_FAIL=0 _DZ_WARN=0
	local conf
	conf=$(dz_path "$DZ_F_CONF")
	printf '\n%s%s qzop %s - Phase 3 DNS verify (closed loop)%s\n' "$C_BOLD" "$QZ_HR" "$QZOP_VERSION" "$C_RESET"
	if [[ ! -f "$conf" ]]; then
		log_info "qzop has not configured a DNS cache here (no $DZ_F_CONF)"
		return 0
	fi
	have python3 || die "--tune-dns --verify needs python3" 2
	local before ups cache xui b_ms b_cache b_ups b_xui
	before=$(sed -n 's/^# qzop-before: //p' "$conf" | head -n1)
	ups=$(sed -n 's/^# qzop-upstreams: //p' "$conf" | head -n1)
	cache=$(sed -n 's/^# qzop-cache: //p' "$conf" | head -n1)
	xui=$(sed -n 's/^# qzop-xui: //p' "$conf" | head -n1)
	b_ms=$(sed -n 's/.*dns_ms=\([^ ]*\).*/\1/p' <<<"$before")
	b_cache=$(sed -n 's/.*cache=\([^ ]*\).*/\1/p' <<<"$before")
	b_ups=$(sed -n 's/.*upstreams=\([^ ]*\).*/\1/p' <<<"$before")
	b_xui=$(sed -n 's/.*xui=\([^ ]*\).*/\1/p' <<<"$before")
	printf '  %-24s %-26s %-30s %s\n' "Check" "Before (qzop-before)" "After (live)" "State"

	# service + listeners
	if qz_svc_active dnsmasq; then
		_dz_vrow "dnsmasq service" "-" "running (pid $(_dz_dnsmasq_pid))" OK
	else
		_dz_vrow "dnsmasq service" "-" "not running" FAIL
	fi
	# ss names the owner only with CAP_SYS_PTRACE in containers; unnamed
	# listeners are judged by address (any non-loopback one could be ours)
	local addr proc lpid mine lst="" open="" anon="" anon_open=""
	mine=$(_dz_dnsmasq_pid)
	while IFS=$'\t' read -r addr proc lpid; do
		# other dnsmasq instances (libvirt/LXD/NetworkManager) are not ours
		[[ "$proc" == dnsmasq && -n "$mine" && "$lpid" != "$mine" ]] && continue
		case "$proc" in
		dnsmasq)
			lst+="$addr "
			[[ "$addr" == 127.0.0.1 ]] || open+="$addr "
			;;
		"?")
			anon+="$addr "
			[[ "$addr" =~ ^127\. ]] || anon_open+="$addr "
			;;
		esac
	done < <(_dz_port53)
	if [[ -n "$open" ]]; then
		_dz_vrow "dnsmasq listens" "-" "$lst" FAIL "not loopback-only: $open"
	elif [[ -n "$lst" ]]; then
		_dz_vrow "dnsmasq listens" "-" "127.0.0.1:53 only" OK
	elif [[ -n "$anon_open" ]]; then
		_dz_vrow "dnsmasq listens" "-" "$anon" FAIL "unattributed :53 listener on $anon_open (open resolver?)"
	elif [[ " $anon " == *" 127.0.0.1 "* ]]; then
		_dz_vrow "dnsmasq listens" "-" "127.0.0.1:53 only" OK "owner hidden from ss here; no other :53 address"
	else
		_dz_vrow "dnsmasq listens" "-" "not on :53" FAIL
	fi

	# A real answer for the test domain, then MISS -> HIT on a name nobody
	# asked before (a nonce under the test domain: NOERROR or NXDOMAIN both
	# prove the forward path, and the repeat must come from the cache).
	local s2 r0 ms0 ms1 ms2 rc1 rc2 f0 f1 f2 l1 l2 nonce try
	r0=$(dz_query 127.0.0.1 "$QZOP_DNS_TEST_DOMAIN" 3)
	read -r _ ms0 _ <<<"$r0"
	if [[ "$r0" == "0 "* && "$r0" != *" -" ]]; then
		_dz_vrow "resolve $QZOP_DNS_TEST_DOMAIN" "${b_ms:-?} ms (system ns)" "${ms0} ms via 127.0.0.1" OK
	else
		_dz_vrow "resolve $QZOP_DNS_TEST_DOMAIN" "${b_ms:-?} ms (system ns)" "$r0" FAIL "127.0.0.1 gives no A record"
	fi
	# One lost UDP packet upstream must not fail (and roll back) a working
	# cache: a timed-out MISS is retried once with a fresh name.
	for try in 1 2; do
		nonce="qzop-$(date +%s)-$RANDOM.$QZOP_DNS_TEST_DOMAIN"
		read -r rc1 ms1 rc2 ms2 l1 l2 f0 f1 f2 <<<"$(dz_hit_probe 127.0.0.1 "$nonce")"
		[[ "$rc1" == 0 || "$rc1" == 3 ]] && break
		((try == 1)) && log_info "cache-miss probe got '$rc1': retrying once with a fresh name"
	done
	if [[ "$rc1" == 0 || "$rc1" == 3 ]]; then
		_dz_vrow "1st query (cache miss)" "-" "${ms1} ms, forwarded" OK "$( is_uint "$f0" && is_uint "$f1" && echo "forwarded +$((f1 - f0))")"
	else
		_dz_vrow "1st query (cache miss)" "-" "$rc1" FAIL "upstream path broken (timeout/SERVFAIL)"
	fi
	s2=$(_dz_stats_full || true)
	local hv hstate hdet
	hv=$(dz_hit_judge "$rc1" "$rc2" "$ms1" "$ms2" "$l1" "$l2" "$f1" "$f2")
	IFS=$'\t' read -r hstate hdet <<<"$hv"
	_dz_vrow "2nd query (cache hit)" "-" "${ms2} ms$([[ "$hstate" != FAIL ]] && echo ", from cache")" "$hstate" "$hdet"

	# effective cache size and upstream health, from dnsmasq's counters.
	# Unreadable statistics are no evidence of a drift: a warning only.
	local cs
	cs=$(dz_stat cache_size "$s2")
	if [[ -z "$s2" ]]; then
		_dz_vrow "cache size" "${b_cache:-?}" "unknown" WARN "no statistics (no *.bind answers, log/journal unreadable)"
	elif [[ "$cs" == "$cache" ]]; then
		_dz_vrow "cache size" "${b_cache:-?}" "$cs" OK
	else
		_dz_vrow "cache size" "${b_cache:-?}" "$cs (want $cache)" FAIL "another config overrides cache-size or $DZ_DIR is not loaded"
	fi
	# what the clients feel: answered without waiting for an upstream
	local nw
	if nw=$(dz_nowait "$(dz_stat local "$s2")" "$(dz_stat forwarded "$s2")" "$(dz_stat stale "$s2")"); then
		read -r -a nw <<<"$nw"
		_dz_vrow "answered without waiting" "-" "${nw[0]}%" OK "cached ${nw[1]}%, stale ${nw[2]}%, since dnsmasq started (goal on a busy relay: >= 90%)"
	fi
	local stale
	stale=$(_dz_conf_val use-stale-cache "$conf")
	[[ -z "$stale" ]] || _dz_vrow "stale cache" "-" "$stale s" OK "$(dz_stat stale "$s2" | grep . || echo 0) answered from it since the start"
	local line srv sent fl live_ups="" bad=0 extra="" tot_sent=0 tot_fail=0
	while IFS= read -r line; do
		[[ "$line" == server=* ]] || continue
		local -a w=()
		read -r -a w <<<"$line"
		srv=${w[0]#server=} sent=${w[1]#sent=} fl=${w[3]#failed=}
		is_uint "$sent" || sent=0
		is_uint "$fl" || fl=0
		live_ups+="${srv%#53},"
		[[ " $ups " == *" ${srv%#53} "* ]] || extra+=" ${srv%#53}"
		tot_sent=$((tot_sent + sent))
		tot_fail=$((tot_fail + fl))
		# a single lost packet right after a restart is not a dead upstream
		if ((sent >= 5 && fl >= sent)); then bad=$((bad + 1)); fi
	done <<<"$s2"
	if [[ -z "$live_ups" && "$s2" == *source=chaos* ]]; then
		_dz_vrow "active upstreams" "${b_ups:-?}" "none" FAIL "the running dnsmasq has no upstream"
	elif [[ -z "$live_ups" ]]; then
		_dz_vrow "active upstreams" "${b_ups:-?}" "unknown" WARN "statistics incomplete (dump cut off?)"
	elif ((bad > 0)); then
		_dz_vrow "active upstreams" "${b_ups:-?}" "${live_ups%,}" FAIL "$bad upstream(s) failing every query"
	elif [[ -n "$extra" ]]; then
		_dz_vrow "active upstreams" "${b_ups:-?}" "${live_ups%,}" WARN "not chosen by qzop:$extra"
	elif ((tot_sent > 20 && tot_fail * 20 > tot_sent)); then
		_dz_vrow "active upstreams" "${b_ups:-?}" "${live_ups%,}" WARN "$tot_fail of $tot_sent forwarded queries retried/failed"
	else
		_dz_vrow "active upstreams" "${b_ups:-?}" "${live_ups%,}" OK "$tot_fail/$tot_sent retried/failed"
	fi
	# no FAIL: nothing on this server can change it
	local icp iname iaddr
	read -r icp iname iaddr <<<"$(dz_intercepted 60 save)"
	case "$icp" in
	1) _dz_vrow "DNS on the way out" "-" "intercepted" WARN "$QZOP_DNS_PROBE_ADDR, a server that does not exist, answers for $iname (${iaddr:--}): the network answers in place of the resolvers, at least for filtered names, and another upstream would not help. This relay gets falsified answers for them; its clients are resolved at the exit" ;;
	0) _dz_vrow "DNS on the way out" "-" "not intercepted" OK "$QZOP_DNS_PROBE_ADDR, a server that does not exist, answers for none of: $QZOP_DNS_PROBE_DOMAINS" ;;
	esac

	# the system path
	local first
	first=$(dz_first_ns "$(dz_path "$DZ_RESOLV")")
	if [[ "$first" == 127.0.0.1 ]]; then
		_dz_vrow "resolv.conf" "-" "127.0.0.1 first ($(_dz_resolv_kind))" OK
	else
		_dz_vrow "resolv.conf" "-" "first ns ${first:-none}" FAIL "drifted (rewritten by DHCP/NM/cloud-init?): re-run qzop --tune-dns"
	fi
	if run_to 10 getent ahostsv4 "$QZOP_DNS_TEST_DOMAIN" >/dev/null 2>&1; then
		_dz_vrow "system resolver (NSS)" "-" "resolves" OK
	else
		_dz_vrow "system resolver (NSS)" "-" "fails" FAIL
	fi
	if [[ -f "$(dz_path "$DZ_F_RESOLVED")" ]]; then
		if _dz_port53 | grep -q '^127\.0\.0\.53'; then
			_dz_vrow "resolved stub" "127.0.0.53" "still listening" WARN "restart systemd-resolved"
		else
			_dz_vrow "resolved stub" "127.0.0.53" "off" OK
		fi
	fi

	local hn hnwhy
	hn=$(_dz_hostname 2>/dev/null || true)
	if [[ -n "$hn" ]] && ! _dz_host_resolves "$hn"; then
		hnwhy="qzop --tune-dns adds it to $DZ_F_HOSTS"
		if _dz_hosts_cloud >/dev/null; then hnwhy="cloud-init manages $DZ_F_HOSTS: add it to its template"; fi
		_dz_vrow "own hostname" "-" "$hn: unresolved" WARN "$hnwhy"
	elif grep -qsF -- "$QZ_HOSTS_MARK" "$(dz_path "$DZ_F_HOSTS")"; then
		_dz_vrow "own hostname" "-" "$hn resolves" OK "$DZ_F_HOSTS line added by qzop"
	fi
	if [[ -f "$(dz_path "$DZ_F_BOOT")" ]]; then
		if qz_svc_enabled "$DZ_BOOT_UNIT"; then
			_dz_vrow "fast boot (opt-in)" "-" "enabled" OK "dnsmasq does not wait for network-online.target"
		else
			_dz_vrow "fast boot (opt-in)" "-" "not enabled" WARN "systemctl enable $DZ_BOOT_UNIT"
		fi
	fi

	# 3x-ui: how xray resolves (default: untouched, OS resolver = the cache)
	local db=${XUI_DB:-/etc/x-ui/x-ui.db} cfg=${XRAY_CONFIG:-${XUI_HOME:-/usr/local/x-ui}/bin/config.json} st strat xfb mkind fr fro xsev=FAIL
	((QZ_CONVERGE)) && xsev=WARN # it does not write x-ui.db: not its failure
	read -r mkind strat xfb fr fro <<<"$xui"
	[[ "$xfb" == - ]] && xfb=""
	[[ "$fro" == - ]] && fro=""
	case "$mkind" in
	forced)
		local out
		out=$(run_to 30 python3 -I -c "$(_dz_py_xui)" "$db" check "$strat" "$cfg" "${xfb:-}" "${fr:-AsIs}" "${fro:-}" 2>/dev/null || true)
		if [[ "$out" != *changed=0* ]]; then
			_dz_vrow "x-ui.db template" "${b_xui//_/ }" "$(awk -F= '$1 == "before" { print $2 }' <<<"$out")" "$xsev" "template drifted from 127.0.0.1${xfb:+ + $xfb}, $strat (--force-xui-dns)"
		else
			_dz_vrow "x-ui.db template" "${b_xui//_/ }" "127.0.0.1${xfb:+,$xfb} $strat" OK "--force-xui-dns"
		fi
		st=$(_dz_cfg_state "$cfg")
		if ! qz_svc_active x-ui; then
			_dz_vrow "xray config.json" "-" "$st" WARN "x-ui not running: applied at its next start"
		elif [[ "$st" == "127.0.0.1${xfb:+,$xfb}"*" $strat "* ]]; then
			_dz_vrow "xray config.json" "-" "$st" OK "x-ui active, regenerated"
		else
			_dz_vrow "xray config.json" "-" "$st" "$xsev" "x-ui did not regenerate config.json with 127.0.0.1${xfb:+,$xfb} + $strat"
		fi
		;;
	managed)
		# written by qzop v1.0.1/v1.0.2, which patched x-ui.db by default:
		# a FAIL here makes the guardian run --tune-dns, which releases it
		local out psrv pst pfr
		read -r psrv pst pfr <<<"$(_dz_conf_xui_before)"
		out=$(run_to 30 python3 -I -c "$(_dz_py_xui_release)" "$db" check "$psrv" "$pst" "$pfr" 2>/dev/null || true)
		if [[ "$out" == *changed=1* ]]; then
			_dz_vrow "x-ui.db template" "${b_xui//_/ }" "$(awk -F= '$1 == "before" { print $2 }' <<<"$out")" "$xsev" "an older qzop's $(awk -F= '$1 == "released" { print $2 }' <<<"$out") still in x-ui.db: --tune-dns releases it"
		else
			_dz_vrow "x-ui.db template" "${b_xui//_/ }" "nothing of qzop's" OK "re-run --tune-dns to record it"
		fi
		;;
	untouched | released)
		local cs cfr cin=0 jj js jd
		read -r cs _ cfr <<<"$(_dz_cfg_state "$cfg")"
		if [[ "$cs" == unreadable ]]; then
			_dz_vrow "3x-ui DNS" "${b_xui//_/ }" "config.json unreadable" SKIP
		else
			[[ "$first" == 127.0.0.1 ]] && qz_svc_active dnsmasq && cin=1
			jj=$(qz_xray_dns_judge "$cs" "$cfr" "$cin")
			IFS=$'\t' read -r js jd <<<"$jj"
			_dz_vrow "xray resolver" "${b_xui//_/ }" "dns ${cs}, freedom ${cfr}" "$js" "$jd"
		fi
		;;
	*) _dz_vrow "3x-ui DNS" "${b_xui//_/ }" "${xui:-?}" SKIP ;;
	esac

	# live traffic must move the counters (xray keeps its own cache: WARN
	# only): the SIGUSR1 deltas prove xray's lookups reach 127.0.0.1 and how
	# many of them the cache answers
	local xe=0
	if have ss; then
		xe=$(run_to 10 ss -H -tnp state established 2>/dev/null | grep -c '"xray' || true)
	fi
	if is_uint "$xe" && ((xe > 0)) && [[ -n "$s2" ]]; then
		local s3 lv
		sleep 4
		s3=$(_dz_stats_full || true)
		# our own counter queries are local answers too
		local la self
		la=$(dz_stat local "$s3") self=$(dz_stat self "$s3")
		if is_uint "$la" && is_uint "$self" && ((la >= self)); then la=$((la - self)); fi
		lv=$(dz_live_judge "$(dz_stat local "$s2")" "$(dz_stat forwarded "$s2")" "$la" "$(dz_stat forwarded "$s3")" "$(dz_stat stale "$s2")" "$(dz_stat stale "$s3")")
		IFS=$'\t' read -r hstate hv hdet <<<"$lv"
		_dz_vrow "live DNS traffic" "-" "$hv" "$hstate" "$xe xray connections${hdet:+, $hdet}"
	fi
	# past dns-forward-max concurrent forwards dnsmasq drops queries: the
	# clients' "Real Delay" probes are the first to time out
	local sat
	sat=$(_dz_saturation)
	if is_uint "$sat" && ((sat > 0)); then
		_dz_vrow "forward saturation" "-" "$sat x in 10 min" WARN "\"Maximum number of concurrent DNS queries reached\": upstreams too slow for dns-forward-max=$DZ_FWD_MAX"
	elif is_uint "$sat"; then
		_dz_vrow "forward saturation" "-" "none in 10 min" OK "dns-forward-max=$(_dz_conf_val dns-forward-max "$conf")"
	fi

	printf '\n'
	if ((_DZ_FAIL)); then
		log_error "DNS verify: $_DZ_FAIL check(s) failed"
		return 1
	fi
	log_ok "DNS verify: cache, upstreams, resolv.conf and x-ui in effect ($_DZ_WARN warning(s))"
	return 0
}
