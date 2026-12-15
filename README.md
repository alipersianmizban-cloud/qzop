# qzop

**Evidence-first audit & tuning toolkit for Linux VPN / tunnel edge servers.**
Built for Iran relay nodes and Kharej exit nodes running **3x-ui / xray** and
**Backhaul / Backhaul_Premium**.

qzop never applies static templates. Every finding and (from Phase 2 on) every
change is derived from live measurements taken on the server itself. Every
state-changing action is snapshotted first and can be rolled back.

> **Status: Phase 4.** Phase 1 delivered the deep read-only profiler, live
> status, atomic snapshots and rollback. Phase 2 added the adaptive kernel /
> socket / conntrack / limits / NIC+TUN tuner (`--tune-kernel`) and an atomic
> self-updater (`--update`). Phase 3 added a measured local DNS cache with a
> transactional 3x-ui sync (`--tune-dns`). Phase 4 adds the Backhaul tunnel
> optimizer (`--tune-tunnels`: measured PMTU → `mtu`, health-gated one-at-a-time
> restarts) and the disk guardian (`--tune-disk`: journald cap, logrotate, apt
> cache, swapfile on small VMs). Phase 5 (`qzop-guardian`, `--audit --compare`,
> status dashboard) is next.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/alipersianmizban-cloud/qzop/main/install.sh | sudo bash
```

Options go after `bash -s --`, for example to install a specific branch or tag:

```bash
curl -fsSL https://raw.githubusercontent.com/alipersianmizban-cloud/qzop/main/install.sh | sudo bash -s -- --ref v0.1.0
```

The installer puts qzop in `/opt/qzop`, links `/usr/local/bin/qzop`, installs
only missing lightweight diagnostic packages (`iproute2`, `dnsutils`, `jq`,
`iputils-ping`, `ethtool`; skip with `--no-deps`), checks every file with
`bash -n`, swaps the install directory with renames, and verifies the result.
Uninstall with `sudo bash /opt/qzop/install.sh --uninstall` (snapshots are kept).

### Updating

```bash
sudo qzop --update                 # same ref as installed (or QZOP_UPDATE_REF), atomic swap
sudo qzop --update --check         # is there a newer commit? (rc 10 = yes)
sudo qzop --update --ref v0.2.0    # a specific branch / tag / commit
sudo qzop --update --from qzop.tar.gz   # offline / air-gapped servers
sudo qzop --update --revert        # swap back to the previous install
```

The update is staged next to `/opt/qzop` and checked before anything is
replaced: `gzip -t` catches truncated downloads, archive member names are
checked (no absolute or `..` paths), the commit is read from the git-archive
header, `bash -n` runs on every script, and the staged `qzop --version` must
work. The new tree is then renamed into place (one `renameat2` exchange when
coreutils supports `mv --exchange`). The old tree stays at `/opt/qzop.prev`.
`/var/backups/qzop`, `/etc/qzop` and `/opt/qzop/local/` are never touched.
A failed download or a bad archive leaves the installed version byte-for-byte intact.

### Configuration (optional)

`/etc/qzop/qzop.conf` takes `KEY=value` lines. It is never sourced: only these
keys are accepted, with safe characters only, and environment variables win:
`QZOP_ROLE` (`iran`|`kharej`), `QZOP_BACKUP_KEEP`, `QZOP_DNS_TEST_DOMAIN`,
`QZOP_LIVE_BPS`, `QZOP_IDLE_BURN_CPU`, `QZOP_REPO`, `QZOP_UPDATE_REF`, `QZOP_TXQUEUELEN`.

## Usage

| Command | What it does |
|---|---|
| `sudo qzop` | Interactive menu |
| `sudo qzop --audit` | Deep **read-only** audit + 0–100 health score |
| `sudo qzop --audit --json` | Same as JSON on stdout (evidence for tickets / later phases) |
| `sudo qzop --audit --quick` | No DNS/PMTU probes: zero network traffic |
| `sudo qzop --status` | Live view, refreshed every 2 s (`--once` for a single frame) |
| `sudo qzop --backup` | Atomic snapshot to `/var/backups/qzop/<timestamp>/` |
| `sudo qzop --list-backups` | List snapshots |
| `sudo qzop --rollback --dry-run --diff` | Show exactly what a rollback would change |
| `sudo qzop --rollback [latest\|undo\|ID]` | Restore a snapshot (a safety snapshot is taken first) |
| `sudo qzop --tune-kernel --dry-run` | Phase 2: live evidence + the exact plan; changes nothing |
| `sudo qzop --tune-kernel` | Plan → confirm → snapshot → apply → closed-loop verify (auto-rollback on failure) |
| `sudo qzop --tune-kernel --verify` | Re-check that every persisted qzop setting is live and survives boot (rc 1 = drift) |
| `sudo qzop --tune-dns --dry-run` | Phase 3: resolver benchmark + poisoning probe + the exact plan; changes nothing |
| `sudo qzop --tune-dns` | dnsmasq cache + resolv.conf + x-ui.db, closed-loop verify, auto-rollback (x-ui.db included) |
| `sudo qzop --tune-dns --verify` | Cache MISS→HIT, SIGUSR1 stats, resolv.conf, x-ui `config.json`; Before/After table (rc 1 = drift) |
| `sudo qzop --tune-tunnels --dry-run` | Phase 4: DF-ping PMTU per tunnel peer, mtu plan, IDLE-BURNING check; changes nothing |
| `sudo qzop --tune-tunnels` | mtu + LimitNOFILE drop-ins, one-at-a-time health-gated restarts, verify, auto-rollback |
| `sudo qzop --tune-tunnels --clean-idle-tunnels` | Also `disable --now` tunnels confirmed IDLE-BURNING (never without this flag or a per-tunnel "y") |
| `sudo qzop --tune-disk --dry-run` / `--tune-disk` / `--verify` | Phase 4: journald cap, `/etc/logrotate.d/qzop`, apt cache, swapfile on small VMs |
| `sudo qzop --update` | Atomic self-update (see above) |
| `sudo qzop --doctor` | Dependency / environment check |
| `--role iran\|kharej` | Global: override the role heuristic (e.g. x-ui on an Iran relay) |

## What `--audit` measures

All rates and percentages come from a single **2-second measurement window**
(`/proc/stat`, `/proc/net/dev`, `/proc/<pid>/{stat,io}`, `/proc/net/snmp`,
`/proc/softirqs` sampled at the same instants), so they describe *now*, not the
average since boot.

1. **Hardware & virtualization**: distro, kernel, `systemd-detect-virt`, vCPU and
   cgroup CPU quota, load-per-core, CPU `us/sy/wa/si/st`, ksoftirqd saturation,
   NET_RX softirq imbalance across cores, RAM/swap, OOM kills, disk, inodes,
   journald size, `/var/log` top consumers.
2. **Role heuristic**: Iran relay vs Kharej exit, from backhaul server/client
   mode, xray inbound/outbound shape, DNAT rules, relay tools, timezone — with
   every signal and its weight shown, plus a confidence level.
3. **Kernel & sockets**: congestion control (and whether BBR is available),
   qdisc, slow-start-after-idle, tw_reuse, fin_timeout, MTU probing, buffers,
   **socket RTT p50/p90 and the BDP they imply**, conntrack usage and drops,
   `ss -s`, TIME_WAIT/orphan limits, TCP memory pressure, accept-queue
   overflows and retransmission rate in the window, per-process FD usage vs limit.
4. **NIC & interfaces**: default NIC + every TUN/GRE/IPIP/backhaul interface:
   MTU, txqueuelen, qdisc, live RX/TX rates, drops/errors in the window,
   encapsulation-vs-underlay MTU check, driver, queues, RPS, ring buffers,
   offloads, and **DF-ping path-MTU discovery** to each backhaul peer.
5. **DNS**: resolv.conf, port-53 listener, systemd-resolved/dnsmasq state,
   median/min latency of the system resolver vs 1.1.1.1, 1.0.0.1, 8.8.8.8, 9.9.9.9.
6. **3x-ui & Backhaul deep scan**: x-ui service, `x-ui.db` (opened read-only),
   xray CPU/RSS/I/O/ESTAB, xray `dns` block and `freedom` `domainStrategy`;
   every `backhaul*` unit (and any unit whose `ExecStart` runs backhaul) and
   every running backhaul process, merged into one entry per tunnel, with the
   resolved config (`WorkingDirectory` + `-c`), mode, transport, mtu, dst_ip,
   and a verdict: `LIVE`, `IDLE`, `IDLE-BURNING` (no traffic but CPU busy),
   `STALLED` (kernel queued packets the process never read), `CRASH-LOOP`,
   `FAILED`, `STOPPED`. TUN interfaces are mapped to their process exactly via
   `/proc/<pid>/fdinfo`. Tokens and secrets are never printed.
7. **Health score**: five capped categories — CPU/RAM 30, Kernel/TCP 20,
   DNS 15, Tunnels/NIC 20, Disk/Logs 15. Every deduction is listed with its
   points, a recommendation, and the phase that will address it.

The audit writes nothing: no temp files, no log file, no lock. Its only
side effects are a few DNS queries and DF pings (disable with `--quick`).

## Phase 2: adaptive kernel tuner (`--tune-kernel`)

Each run first measures the host with the same code as `--audit` (silently,
3 s window), then derives every value from that evidence:

| Evidence | Decision |
|---|---|
| RAM tier (≤1 / 1–2 / 2–4 / >4 GiB) | per-socket buffer cap 8/16/32/64 MiB, `tcp_mem` 8/10/12/15 % of RAM, backlog floors, conntrack budget |
| RTT p90 of live sockets (user side) and of the backhaul tunnel sockets (tunnel peer, measured separately; 5 pings to `remote_addr` when no TCP tunnel socket is up) × link rate | `rmem_max`/`wmem_max`/`tcp_rmem`/`tcp_wmem` = 2×BDP over the larger measured RTT, rounded to a power of two, ≥4 MiB, ≤ tier cap (100 ms, labelled "assumed", only when nothing could be measured) |
| BBR target or live | `tcp_notsent_lowat=131072` (only replaces the kernel's "unlimited" default) |
| kharej-exit role with ≥ 1000 established + TIME_WAIT sockets (`--port-range` / `--no-port-range`) | `ip_local_port_range` widened to `10240 65535` (never narrowed); every listening port and xray inbound port in the new range goes into `ip_local_reserved_ports` first (existing reservations kept) |
| `tcp_available_congestion_control`, module tree | `bbr` + `fq`; `modprobe tcp_bbr` and `/etc/modules-load.d/99-qzop-bbr.conf` when BBR is a module; current algorithm kept when the kernel has no BBR |
| softnet drops / `time_squeeze` in the window | `netdev_max_backlog` (doubled when dropping), `netdev_budget`/`_usecs` only when squeezed |
| conntrack fill and drops | `nf_conntrack_max` ≈ 5 % of RAM (≥ 2× live count), buckets = max/4 (also as a module option), `tcp_timeout_established` 7200 only when ≥ 50 % full or dropping |
| NET_RX softirq share, ksoftirqd CPU, RX queues | RPS/RFS only with ≥ 2 vCPU, fewer RX queues than CPUs and a measured single-core hotspot (`--no-rps`/`--force-rps`) |
| TX drops per interface, tunnel verdict | `txqueuelen` 2000 (4000 when dropping) on the default NIC and active `backhaul*`/`tun*`/`gre*` interfaces; never on a STALLED tunnel; persisted with udev for re-created TUNs |
| `/proc/sys` writability, capabilities | host-locked keys (LXC/OpenVZ/Docker) are skipped and not persisted, so boot-time `sysctl --system` stays clean |

Also: `tcp_slow_start_after_idle=0`, `tcp_mtu_probing=1`, `tcp_fastopen|=3`,
`tcp_tw_reuse=1`, `tcp_fin_timeout=15`, `somaxconn=65535`. Open files: the
global soft limit stays low (`1024:1048576` in PAM limits and systemd
`DefaultLimitNOFILE`, an admin's higher soft value is kept) so `select()`-based
tools are safe; `x-ui` and every `backhaul*` unit get `LimitNOFILE=1048576` in
their own drop-in.

Safety properties:

- **Never lowers** an existing larger value, except values above the RAM-tier safety caps
  (for example a blind 128 MiB buffer template on a 1 GiB server).
- **No restarts.** Running x-ui/xray/backhaul get their fd limit raised live
  with `prlimit` (when `CAP_SYS_RESOURCE` is available). `systemctl daemon-reload`
  loads the drop-ins, and `udevadm control --reload` loads the rules without re-triggering devices.
  qdiscs are replaced only when they are kernel defaults. An admin's `htb`/`tbf`/`cake` is left alone.
- **Boot-order aware.** Every `sysctl.d` directory is simulated in boot order, plus
  `/etc/sysctl.conf`, which `procps` applies last. A line that would undo the
  tuning at the next boot is commented out (`# qzop-disabled …`) when it is in
  an admin file under `/etc`; rollback restores it. Conflicts in package files are reported.
- **Closed-loop verify** reads the kernel back (`/proc/sys`, `tc qdisc show`,
  `tx_queue_len`, `rps_cpus`, `systemctl show`, `/proc/<pid>/limits`) and prints
  a Before / Live / Boot table. A failure triggers an automatic rollback.
- **Idempotent.** A re-run with nothing to change exits with "nothing to change"
  and takes no snapshot. Changes in evidence comments alone do not rewrite files.

Files it may create (all contain `qzop`, so rollback removes exactly these):
`/etc/sysctl.d/99-qzop-net.conf`, `/etc/modules-load.d/99-qzop-bbr.conf`,
`/etc/modprobe.d/99-qzop-conntrack.conf`, `/etc/udev/rules.d/99-qzop-{txq,rps,conntrack}.rules`,
`/etc/security/limits.d/99-qzop-nofile.conf`, `/etc/systemd/system.conf.d/99-qzop-nofile.conf`,
`/etc/systemd/system/<unit>.service.d/99-qzop.conf`.

## Phase 3: local DNS cache + 3x-ui sync (`--tune-dns`)

| Evidence | Decision |
|---|---|
| 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 94.140.14.14 and the current resolvers (behind a resolved stub too), N queries each (`--queries`, default 5): median, avg, jitter, timeouts, SERVFAIL, REFUSED | the 2–3 fastest **zero-error** upstreams; later runs keep the current set while it stays healthy and close to the best (no churn, no needless restart) |
| poisoning probe (twitter/youtube/facebook answered with `10.10.34.x` or another bogon), UDP/53 timeouts (+ a TCP/53 probe) | a poisoned or blocked resolver is never used. On an Iran network (`--role iran`, detected relay, or `10.10.34.x` seen) only healthy datacenter resolvers are cached, or DNS is left alone with the reason. 1.1.1.1 is never forced |
| RAM, dnsmasq version | `cache-size` 10000 (≤ 2 GiB or dnsmasq < 2.80) / 25000, `min-cache-ttl=60`, `neg-ttl=60`, `dns-forward-max=1024`, `no-resolv` |
| port 53 owners, dnsmasq configs | binds `127.0.0.1` only (`bind-interfaces`; never an open resolver). Another resolver on 127.0.0.1/0.0.0.0:53, or a dnsmasq that also serves LAN/DHCP, means no change (`--takeover` overrides the latter). Overriding `cache-size`/`server=` lines in `/etc/dnsmasq.conf` are commented out, and `conf-dir` is added only when the distro does not already load `/etc/dnsmasq.d` |
| resolv.conf type (file, resolved/resolvconf/NM symlink, container bind mount), systemd-resolved, NetworkManager, dhclient | `nameserver 127.0.0.1` + the fastest upstream as fallback (search/options kept, `rotate` dropped). The resolved stub is turned off (`DNSStubListener=no`, `DNS=127.0.0.1`), NM gets `rc-manager=unmanaged`, dhclient a no-op `make_resolv_conf` |
| x-ui.db `xrayTemplateConfig`, IPv6 egress, role, domain-based routing rules | `dns.servers` = `127.0.0.1:53` first, then the fastest **clean** measured upstream as a plain fallback so xray still resolves while dnsmasq restarts (kept while it stays picked: no x-ui restart when the benchmark order moves; `--no-xui-fallback` disables it). Split-DNS rules with `domains`/`expectIPs` and FakeDNS kept after it; `hosts` and every other key untouched), `queryStrategy`, `disableCache:false`; `direct`/freedom outbounds get the same `domainStrategy` when unset or `AsIs`. The strategy is `UseIP` with working IPv6 egress, else `UseIPv4` (`--query-strategy` overrides). An Iran relay's x-ui.db is not touched unless it routes by domain or `--force-xui-dns` is given |

When the selected upstream set changes, dnsmasq is **restarted** (not reloaded):
the cache is flushed, so no answer from a resolver qzop stopped trusting is
served for the rest of its TTL.

Order of operations (no DNS gap): dnsmasq is installed (the package's own
auto-start is suppressed), configured, `dnsmasq --test`ed and started, and must
answer on 127.0.0.1 **before** resolv.conf changes. resolv.conf is replaced with
one `rename(2)` (written in place when bind-mounted); if the system path fails
right after, the original goes back immediately. Only then is the resolved stub
turned off. The x-ui.db change is one SQLite transaction with a read-back check;
x-ui is restarted only if it runs and the template really changed, and
`config.json` must be regenerated with `127.0.0.1` + the strategy.

Verify (`--tune-dns --verify`, also the last apply step): the dnsmasq service, loopback-only
listeners, a real answer through 127.0.0.1, a never-asked nonce name that must be
**forwarded** once and then **answered from the cache** (proven with dnsmasq's
own counters, not only latency), the effective `cache size` and per-upstream
errors from a `SIGUSR1` dump (journal, or `/var/log/dnsmasq.qzop.log` without
systemd), resolv.conf drift, NSS resolution, the resolved stub, the x-ui.db
template and the generated `config.json`, and whether live xray traffic moves
the counters. It prints a Before/After table; any FAIL triggers the automatic
rollback (x-ui.db included). Rollback also returns dnsmasq to its snapshot
state (stopped and disabled when qzop started it); the package stays installed.

Files it may create: `/etc/dnsmasq.d/99-qzop-dns.conf`,
`/etc/systemd/resolved.conf.d/99-qzop-dns.conf`,
`/etc/systemd/system/dnsmasq.service.d/99-qzop.conf` (`Restart=on-failure`),
`/etc/NetworkManager/conf.d/99-qzop-dns.conf`,
`/etc/dhcp/dhclient-enter-hooks.d/99-qzop-dns`. Edited (snapshotted):
`/etc/resolv.conf`, `/etc/dnsmasq.conf`, `/etc/x-ui/x-ui.db`.

## Phase 4a: Backhaul tunnel optimizer (`--tune-tunnels`)

| Evidence | Decision |
|---|---|
| transport of every backhaul / backhaul_premium unit (TOML parsed with comments stripped: `#spoof_dst_ip` etc. are ignored) | only raw-packet transports get an `mtu` (`ipx` 40 B, `gre` 24 B, `ip` 20 B overhead). `tcp/ws/wss/*mux` ride TCP (no fragmentation of tunnel packets); `udp/kcp/quic` size their own datagrams: left alone, with the reason |
| DF-ping path MTU to `dst_ip` / `remote_addr` (2 probes per size, binary search, then confirmed: N fits and N+1 does not) | `mtu = PMTU − overhead` (`--mtu-margin` subtracts more). **Lowered** when `mtu + overhead > PMTU` (silent fragmentation/drops); **raised** only for a gain of at least 20 B. ICMP filtered → `PMTU = blocked`, **no change**; an unreproducible measurement → no change; below 1280 → no change, path anomaly reported |
| config `mtu` vs the live TUN/GRE MTU | an edit is made only if this build demonstrably maps `mtu` to the interface (equal before), the tunnel runs under systemd, its config is not shared, and the peer is not routed through the tunnel itself |
| unit `LimitNOFILE`, process limits | `99-qzop.conf` drop-in `LimitNOFILE=1048576` on every `backhaul*` unit (same content as Phase 2, never a restart: `daemon-reload` + live `prlimit`) |
| 2 s audit verdict + a 5 s confirmation sample (no traffic, CPU ≥ `QZOP_IDLE_BURN_CPU` % or RSS ≥ 200 MiB) | **IDLE-BURNING**: listed; disabled (`disable --now`) only with `--clean-idle-tunnels` or a per-tunnel "y" on a terminal. `--yes` never implies it |
| PMTU < 1500 on a packet tunnel, `iptables-save`/`nft` | a `TCPMSS --clamp-mss-to-pmtu` rule is **suggested** when none exists; qzop never edits firewall rules |

The TOML edit changes exactly one line (checked before the atomic same-directory
rename); comments, tokens, spacing, CRLF and a missing final newline are kept.
Tunnels are restarted **one at a time**, idle ones first and the busiest LIVE
tunnel last. Each restart is gated: unit active with a new PID, interface UP
with the new MTU (its previous `txqueuelen` restored), and for a LIVE tunnel RX
**and** TX counters moving again within 20 s. A failed gate restores that TOML
from the snapshot and restarts the unit immediately; then the runner's full
rollback runs. `--verify` checks units, interfaces (UP, MTU, txqueuelen),
the mtu qzop set (drift = FAIL), traffic, `LimitNOFILE` (loaded and live) and
units qzop disabled; state lives in `/etc/qzop/99-qzop-tunnels.tsv`.

## Phase 4b: disk guardian (`--tune-disk`)

| Evidence | Decision |
|---|---|
| root filesystem size, admin's `SystemMaxUse`, journal storage | `/etc/systemd/journald.conf.d/99-qzop-journal.conf`: `SystemMaxUse` 50M (≤ 12 GiB) or 100M, `MaxRetentionSec=7day` (`RuntimeMaxUse` too when the journal is volatile). A smaller admin cap is kept. journald restarted, journal rotated and vacuumed to the cap |
| xray `log.access`/`log.error` from the live `config.json`, `dnsmasq.qzop.log`, `/var/log/qzop`, every other logrotate file, log directory permissions | `/etc/logrotate.d/qzop`: `copytruncate` (xray keeps its open fd), `compress`, `maxsize` (20M ×2 on small disks, 50M ×3), `missingok`; paths another file already rotates are skipped (no duplicate-entry errors); `su` where the directory is group/world-writable. Checked with `logrotate -d`; logs already over `maxsize` are rotated once |
| `/var/cache/apt` | `apt-get clean` from 20 MiB (lock held → skipped, not an error). Nothing under user, panel or x-ui data is touched |
| virtualization, RAM, swap, free space, root filesystem | `/swapfile.qzop` (1 GiB, `0600`, written with `dd`, `mkswap`, `swapon`) + one `/etc/fstab` line tagged `# qzop-managed` + `vm.swappiness = 10` (`/etc/sysctl.d/99-qzop-disk.conf`) only on a VM/bare metal with ≤ 2 GiB RAM, no swap and ≥ 4 GiB free on ext4/xfs. Never in LXC/Docker/OpenVZ; btrfs/zfs/overlay skipped |

`--verify` prints a Before/After table: free space, journald's own reported
`max` and the journal usage, `logrotate -d` of qzop's file and of the whole
configuration (duplicates), the logrotate schedule, log sizes vs `maxsize`,
the apt cache, swap active + fstab line + live `swappiness`. Rollback swaps the
file off before deleting it and restores `fstab` byte for byte; the swapfile
itself is recorded by existence only (never copied into a snapshot).
Rotated/vacuumed logs and the apt cache cannot be restored, by design.

## Snapshots and rollback

```
/var/backups/qzop/20261214-204551/      (mode 0700: contains x-ui.db and tokens)
├── meta.env          COMPLETE=1 is written last
├── manifest.tsv      kind, path, stored copy, sha256, mode, owner, size, service
├── manifest.json     the same, as JSON
├── roots.tsv         what was captured (replayed for the pre-rollback snapshot)
├── SHA256SUMS        integrity of every stored file
├── files/<abs path>  copies (owner, mode, mtime, symlinks preserved)
├── sysctl/runtime.conf
├── state/netdev.tsv  txqueuelen, root qdisc (mq children too), RPS masks per interface
├── state/services.txt active/enabled state of related units (dnsmasq is returned to it)
└── state/units.txt   units a module may stop/disable (e.g. an IDLE-BURNING tunnel)
```

Captured: `/etc/sysctl.conf` + `sysctl.d`, live sysctl values (net, vm, fs),
`resolv.conf` (symlink-aware), resolved/dnsmasq/journald configs, limits,
`system.conf`, `modules-load.d`, `logrotate.d`, `fstab`, `x-ui.db` (via the
SQLite online-backup API, integrity-checked), xray `config.json`, and every
backhaul unit file, drop-in directory and config file.

- Snapshots are built in a hidden staging directory and published with one `rename(2)`.
- Rollback verifies `SHA256SUMS` first and refuses a corrupted snapshot.
- It shows a plan (`--dry-run --diff`), asks for confirmation (`--yes` to skip),
  then takes a **pre-rollback safety snapshot**, so `qzop --rollback undo` reverts the rollback.
- Files are restored next to the target and renamed into place (atomic per file).
- Only runtime sysctl keys that differ are written back; txqueuelen, qdisc and RPS
  masks are restored for interfaces that still exist, and udev rules are reloaded.
- `x-ui.db` is **not** restored unless you pass `--include-db`: 3x-ui updates
  traffic counters in it continuously, so restoring it means restarting x-ui
  (users reconnect) and losing the traffic stats recorded since the snapshot.
  With `--include-db`, x-ui is stopped around the restore and stale WAL files
  are removed. Modules that fail verification roll back with `--include-db`.
- Other affected units get `try-restart`, which only restarts running ones.
  Unit drop-ins (e.g. `LimitNOFILE`) only trigger a `daemon-reload`: no restart.
- A file created after the snapshot is removed only if its name contains `qzop`.
  Files added by packages or admins are listed and kept.
- sshd, firewall rules, interfaces and packages are never touched.

## Module contract (Phases 2–5)

Modules live in `modules/NN-<id>.sh` and register with
`qz_module_register <id> <phase> <flag> <status> "<title>"`. They implement
`<id>_plan` (read-only, from fresh audit evidence), `<id>_apply`,
`<id>_verify` and `<id>_backup_roots`. The runner in `lib/modules.sh` enforces
root → lock → plan → confirm → snapshot → apply → verify, and rolls back
automatically (including `x-ui.db`) when apply or verification fails. Every
module gets `--dry-run` (plan only) and `--verify` (read-only closed-loop
check). New files a module creates must contain `qzop` in their name.

## Development

```bash
shellcheck -x -s bash qzop install.sh lib/*.sh modules/*.sh tests/*.sh
sudo tests/unit_kernel.sh  # pure calculations, boot-order simulation, mocked /proc/sys, udev text
tests/unit_dns.sh          # fake resolvers (Iran poisoning, SERVFAIL, dead), selection, dnsmasq stats, mocked x-ui.db
tests/unit_tunnels.sh      # PMTU search vs a scripted ping, mtu math, TOML patching, planning gates, IDLE-BURNING
tests/unit_disk.sh         # journald cap, swap decision table, logrotate coverage, rendered stanzas (logrotate -d)
sudo tests/test_update.sh  # updater: staging, corrupt/truncated archives, revert (QZOP_TEST_NETWORK=1 for GitHub)
sudo tests/smoke.sh        # test VM / CI only: really applies and rolls back Phases 2-4
                           # (fake TUN tunnels + a veth peer in a netns for --tune-tunnels)
```

Requires bash ≥ 4.3 and Ubuntu 18.04+ or Debian 10+ (`--tune-dns` also needs
`python3`). Without systemd (containers, chroots), qzop reads unit files
directly and drives services through their init scripts.
