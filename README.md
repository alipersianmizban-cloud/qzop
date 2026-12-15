# qzop

**Evidence-first audit & tuning toolkit for Linux VPN / tunnel edge servers.**
Built for Iran relay nodes and Kharej exit nodes running **3x-ui / xray** and
**Backhaul / Backhaul_Premium**.

qzop never applies static templates. Every finding and (from Phase 2 on) every
change is derived from live measurements taken on the server itself. Every
state-changing action is snapshotted first and can be rolled back.

> **Status: Phase 2.** Phase 1 delivered the deep read-only profiler, live
> status, atomic snapshots and rollback. Phase 2 adds the adaptive kernel /
> socket / conntrack / limits / NIC+TUN tuner (`--tune-kernel`) and an atomic
> self-updater (`--update`). Phases 3–5 are registered as hooks but are not
> active yet.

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
| RTT p90 of live sockets × link rate | `rmem_max`/`wmem_max`/`tcp_rmem`/`tcp_wmem` = 2×BDP rounded to a power of two, ≥4 MiB, ≤ tier cap (RTT assumed 100 ms and labelled "assumed" when fewer than 20 sockets are open) |
| `tcp_available_congestion_control`, module tree | `bbr` + `fq`; `modprobe tcp_bbr` and `/etc/modules-load.d/99-qzop-bbr.conf` when BBR is a module; current algorithm kept when the kernel has no BBR |
| softnet drops / `time_squeeze` in the window | `netdev_max_backlog` (doubled when dropping), `netdev_budget`/`_usecs` only when squeezed |
| conntrack fill and drops | `nf_conntrack_max` ≈ 5 % of RAM (≥ 2× live count), buckets = max/4 (also as a module option), `tcp_timeout_established` 7200 only when ≥ 50 % full or dropping |
| NET_RX softirq share, ksoftirqd CPU, RX queues | RPS/RFS only with ≥ 2 vCPU, fewer RX queues than CPUs and a measured single-core hotspot (`--no-rps`/`--force-rps`) |
| TX drops per interface, tunnel verdict | `txqueuelen` 2000 (4000 when dropping) on the default NIC and active `backhaul*`/`tun*`/`gre*` interfaces; never on a STALLED tunnel; persisted with udev for re-created TUNs |
| `/proc/sys` writability, capabilities | host-locked keys (LXC/OpenVZ/Docker) are skipped and not persisted, so boot-time `sysctl --system` stays clean |

Also: `tcp_slow_start_after_idle=0`, `tcp_mtu_probing=1`, `tcp_fastopen|=3`,
`tcp_tw_reuse=1`, `tcp_fin_timeout=15`, `somaxconn=65535`, open files
1048576 (PAM limits, systemd `DefaultLimitNOFILE`, and a `LimitNOFILE` drop-in
for `x-ui` and every `backhaul*` unit).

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
└── state/services.txt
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
sudo tests/test_update.sh  # updater: staging, corrupt/truncated archives, revert (QZOP_TEST_NETWORK=1 for GitHub)
sudo tests/smoke.sh        # test VM / CI only: really applies and rolls back Phase 2
```

Requires bash ≥ 4.3 and Ubuntu 18.04+ or Debian 10+. Without systemd
(containers, chroots), qzop reads unit files directly and skips service actions.
