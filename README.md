# qzop

**Evidence-first audit & tuning toolkit for Linux VPN / tunnel edge servers.**
Built for Iran relay nodes and Kharej exit nodes running **3x-ui / xray** and
**Backhaul / Backhaul_Premium**.

qzop never applies static templates. Every finding and (from Phase 2 on) every
change is derived from live measurements taken on the server itself. Every
state-changing action is snapshotted first and can be rolled back.

> **Status: Phase 1** — deep read-only profiler, live status, atomic snapshots
> and rollback. Tuning modules (Phases 2–5) are wired in as hooks but are
> not active yet.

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
| `sudo qzop --doctor` | Dependency / environment check |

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
- Only runtime sysctl keys that differ are written back.
- `x-ui.db` is **not** restored unless you pass `--include-db`: 3x-ui updates
  traffic counters in it continuously, so restoring it means restarting x-ui
  (users reconnect) and losing the traffic stats recorded since the snapshot.
  With `--include-db`, x-ui is stopped around the restore and stale WAL files
  are removed. Modules that fail verification roll back with `--include-db`.
- Other affected units get `try-restart`, which only restarts running ones.
- A file created after the snapshot is removed only if its name contains `qzop`.
  Files added by packages or admins are listed and kept.
- sshd, firewall rules, interfaces and packages are never touched.

## Module contract (Phases 2–5)

Modules live in `modules/NN-<id>.sh` and register with
`qz_module_register <id> <phase> <flag> <status> "<title>"`. They implement
`<id>_plan` (read-only, from fresh audit evidence), `<id>_apply`,
`<id>_verify` and `<id>_backup_roots`. The runner in `lib/modules.sh` enforces
root → lock → plan → confirm → snapshot → apply → verify, and rolls back
automatically when verification fails. New files a module creates must contain
`qzop` in their name.

## Development

```bash
shellcheck -x -s bash qzop install.sh lib/*.sh modules/*.sh tests/*.sh
sudo tests/smoke.sh        # test VM / CI only
```

Requires bash ≥ 4.3 and Ubuntu 18.04+ or Debian 10+. Without systemd
(containers, chroots), qzop reads unit files directly and skips service actions.
