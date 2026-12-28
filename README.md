# qzop

**Evidence-first audit & tuning toolkit for Linux VPN / tunnel edge servers.**
Built for Iran relay nodes and Kharej exit nodes running **3x-ui / xray** and
**Backhaul / Backhaul_Premium**.

qzop never applies static templates. Every finding and (from Phase 2 on) every
change is derived from live measurements taken on the server itself. Every
state-changing action is snapshotted first and can be rolled back.

> **Status: v2.4.3 (`--tune-dns`, `--apply` and the guardian keep the DNS servers they chose, unless one is really slower or fails).** Deep read-only profiler with a
> health score; snapshots and rollback; an adaptive kernel / socket / conntrack /
> NIC+TUN tuner (`--tune-kernel`); a measured local DNS cache that xray uses
> through the OS resolver (`--tune-dns`); a Backhaul tunnel optimizer
> (`--tune-tunnels`: measured PMTU → `mtu`, health-gated restarts, automatic MSS
> clamp on forwarding hosts); a disk guardian (`--tune-disk`); and **qzop-guardian**, a closed-loop
> self-healing timer that detects drift, snapshots, fixes, verifies the fix live
> and rolls back what does not hold. `--apply` runs the whole pipeline,
> `--status` is a one-screen dashboard and `--audit --compare` proves the result.

**Quick start**

```bash
curl -fsSL https://raw.githubusercontent.com/alipersianmizban-cloud/qzop/main/install.sh | sudo bash
sudo qzop --audit                 # read-only: evidence + health score
sudo qzop --converge --dry-run    # what this version would still set up here (after an install: nothing)
sudo qzop --tune-tunnels --dry-run   # tunnel MTUs against the measured path; by hand, it restarts tunnels
sudo qzop --status                # one-screen dashboard, printed once (--watch to refresh)
sudo qzop --audit --compare <baseline-id>   # IMPROVED / UNCHANGED / REGRESSED
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/alipersianmizban-cloud/qzop/main/install.sh | sudo bash
```

Options go after `bash -s --`, for example to install a specific branch or tag:

```bash
curl -fsSL https://raw.githubusercontent.com/alipersianmizban-cloud/qzop/main/install.sh | sudo bash -s -- --ref v2.4.3
```

That one command also **sets the server up**: after the files are in place it runs
`qzop --converge --yes` (below). `--code-only` (or `--no-converge`) installs just
the command. On anything but Ubuntu 24.04 / 26.04 only the command is installed.

The installer puts qzop in `/opt/qzop`, links `/usr/local/bin/qzop`, installs
only missing lightweight packages (`iproute2`, `dnsutils`, `jq`, `iputils-ping`,
`ethtool`, `python3`, `nftables`, `logrotate`; skip with `--no-deps`), checks every file with
`bash -n`, swaps the install directory with renames, and verifies the result.
Uninstall with `sudo bash /opt/qzop/install.sh --uninstall`: the command, `/opt/qzop`
the qzop-guardian/qzop-logrotate timers, the tunnel start hook and the opt-in
units go (also the limits of `--anti-flood`), without restarting a tunnel (a running guardian tick is waited for,
never killed half way); snapshots and logs are kept, and tuning
stays in effect. `--uninstall --purge` first runs `qzop --rollback baseline --yes`
(every qzop change undone, resolv.conf back to what it was), then removes qzop.
Either way it warns if `/etc/resolv.conf` would point at a silent `127.0.0.1`.

Each release (`vX.Y.Z` tag) also publishes `qzop-vX.Y.Z.tar.gz`, `install.sh` and
`SHA256SUMS` on the GitHub release page, for offline installs:

```bash
sha256sum -c SHA256SUMS && sudo qzop --update --from qzop-v2.4.3.tar.gz
```

### Converge: the same setup everywhere

`install.sh`, `qzop --update` and an admin run the same function, so a server
updated for a year ends up like a new one.

```bash
sudo qzop --converge --dry-run     # what is missing here, and why; changes nothing
sudo qzop --converge               # do it (--yes: do not ask)
```

| Step | What it brings |
|---|---|
| `kernel` | sysctl, conntrack, `fq`, `txqueuelen`, open-file limits (`--tune-kernel`) |
| `dns` | the dnsmasq cache; `use-stale-cache` on Iran relays only (`--tune-dns`) |
| `hosts` | one `127.0.1.1 <hostname>` line, only if the name does not resolve once the cache is in place |
| `tunnels` | start hook, open-file limit and MSS clamp of each `backhaul*` unit |
| `disk` | journald cap, log rotation, log size caps, a 1 GiB swapfile if RAM ≤ 2 GiB, there is no swap and ≥ 4 GiB are free |
| `guardian` | the qzop-guardian and hourly logrotate timers |

- **Only what is missing or was written by an older qzop changes.** Values that
  an earlier run measured and saved stay, whatever this moment's load looks
  like; `--tune-kernel` / `--tune-dns` measure again. A new key is added when
  live evidence calls for it (e.g. `fq` drops at the per-flow limit), then stays.
- **A host that has it all is not touched**: no snapshot, no write, no reload, no
  nft or qdisc change.
- **One snapshot, then step by step**: apply, live verify, check that sshd still
  listens where it did. A step that fails is undone alone and the others go on:
  exit code **4**. `qzop --rollback <id>` undoes the whole run. On a new host this
  first snapshot is the baseline that `--uninstall --purge` goes back to.
- **Never**: a tunnel or rtun restart, an MTU, `x-ui.db`, sshd, or an opt-in
  (`--fast-boot`, `--lock-sysctl`, `--udp-rcvbuf`, `--rps-tun`, `--max-orphans`,
  `--nic-ring`, `--anti-flood`, `--force-xui-dns`). Opt-ins somebody enabled stay as they are.
- **Leave steps out on one host**: `QZOP_CONVERGE_SKIP=dns,disk` in
  `/etc/qzop/qzop.conf` (e.g. `guardian` where you removed it), or once with `--skip`.

The table at the end has one line per item: `ok`, `converged`, `skipped` (with
the reason) or `failed` (with the reason).

One line for a fleet check:

```bash
qzop --version    # qzop 2.4.3 (commit <40 hex digits>, ref main)
```

### Updating

```bash
sudo qzop --update                 # same ref as installed (or QZOP_UPDATE_REF), atomic swap, then --converge
sudo qzop --update --dry-run       # download and check it, show what it would change here; installs nothing
sudo qzop --update --code-only     # only qzop itself (also --no-converge)
sudo qzop --update --check         # is there a newer commit? (rc 10 = yes)
sudo qzop --update --ref v2.4.3    # a specific branch / tag / commit
sudo qzop --update --from qzop.tar.gz   # offline / air-gapped servers
sudo qzop --update --revert        # swap back to the previous install (code only)
```

The settings are converged by the **new** version, also when the code was current
already. Exit code 4: updated, but a step failed and was undone. An update *from*
2.0 or older is still done by the old updater, which knows no `--converge`: run
`sudo qzop --converge` once afterwards. A host installed with `--ref <commit>` is
pinned: `--update` says so and stays there until you give it another `--ref`.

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
`QZOP_LIVE_BPS`, `QZOP_IDLE_BURN_CPU`, `QZOP_REPO`, `QZOP_UPDATE_REF`, `QZOP_TXQUEUELEN`,
`QZOP_BASELINE_KEEP`, `QZOP_GUARD_KEEP`, `QZOP_REASSERT_HOOK` (`0` = no start hook),
`QZOP_REASSERT_SECS` (30), `QZOP_LOCK_WAIT`, `QZOP_DNS_STALE` (3600, `0` = off),
`QZOP_CONVERGE_SKIP` (steps `--converge` leaves out), `QZOP_SYSLOG_CAP` (`0` = off), `QZOP_FQ_NICS` (a further NIC to watch), `QZOP_FLOOD_ALLOW` (addresses that may hold any number of connections), and the guardian's `QZOP_GUARD_*` keys (see
below). Numeric keys accept whole numbers only; anything else is reported and
ignored.

### SSH drops during a run

A state-changing run (`--apply`, a `--tune-*` module, `--rollback`) that loses
its terminal (SIGHUP) does **not** stop half way: it moves its output to
`/var/log/qzop/qzop.log`, answers any remaining question with "no", and
finishes each transaction with its verify or its automatic rollback. Package
installs (dnsmasq) run in their own session with `needrestart` suspended (no
x-ui/backhaul restarts), finish an interrupted `dpkg` first, and never leave
qzop's temporary `policy-rc.d` behind. `sudo qzop --apply --detach` runs the
whole pipeline as a transient systemd unit, fully independent of the SSH
session (`journalctl -fu qzop-apply-<time>` to re-attach).

## Usage

| Command | What it does |
|---|---|
| `sudo qzop` | Interactive menu |
| `sudo qzop --audit` | Deep **read-only** audit + 0–100 health score |
| `sudo qzop --audit --json` | Everything of `--status --json` plus findings, score per category, sysctls, probes ([schema](docs/schema/qzop-audit-1.json)) |
| `sudo qzop --audit --quick` | No DNS/PMTU probes: zero network traffic |
| `sudo qzop --audit --baseline` | Snapshot whose purpose is its live metrics (compare against it later) |
| `sudo qzop --audit --compare ID` | Measure now, diff against a snapshot's metrics: IMPROVED / UNCHANGED / REGRESSED (`--json` too) |
| `sudo qzop --apply [--yes]` | Whole pipeline: baseline snapshot → kernel → dns → backhaul → disk → guardian, each verified with its own auto-rollback |
| `sudo qzop --apply --dry-run` | Every module's plan; nothing written |
| `sudo qzop --status` | One-screen dashboard, printed once (exit 0: safe after `&&` and in scripts) |
| `sudo qzop --status --json` | One JSON document in under 5 s for a fleet monitor ([schema](docs/schema/qzop-status-1.json), [below](#json-for-a-fleet-monitor-v20)) |
| `sudo qzop --status --watch` | The same, refreshed every 10 s until Ctrl-C (`-w`, `--interval N`) |
| `sudo qzop --status --live [--watch]` | Per-interface / per-process rates over a 2 s sample |
| `sudo qzop --guardian` / `--verify` / `--remove` | Install / check / remove the qzop-guardian + hourly qzop-logrotate timers |
| `sudo qzop --guardian-tick [--dry-run] [--only kernel,dns,tunnels,disk]` | One closed-loop pass by hand (what the timer runs) |
| `sudo qzop --guardian-unfreeze KEY\|all` | Close a circuit breaker / lift the SSH dead-man freeze |
| `sudo qzop --backup` | Atomic snapshot to `/var/backups/qzop/<timestamp>/` |
| `sudo qzop --list-backups` | List snapshots |
| `sudo qzop --rollback --dry-run --diff` | Show exactly what a rollback would change |
| `sudo qzop --rollback [latest\|undo\|baseline\|ID]` | Restore a snapshot (a safety snapshot is taken first); `baseline` = the oldest `--apply` baseline, i.e. undo everything |
| `sudo qzop --tune-kernel --dry-run` | Phase 2: live evidence + the exact plan; changes nothing |
| `sudo qzop --tune-kernel` | Plan → confirm → snapshot → apply → closed-loop verify (auto-rollback on failure) |
| `sudo qzop --tune-kernel --verify` | Re-check that every persisted qzop setting is live and survives boot (rc 1 = drift) |
| `sudo qzop --tune-kernel --no-fq-limit` | fq `flow_limit` back to the kernel's 100 |
| `sudo qzop --tune-kernel --udp-rcvbuf` / `--rps-tun UNIT` / `--max-orphans` | Opt-ins, each refused without its evidence, sticky, ended by the `--no-` form (see "Packet path") |
| `sudo qzop --nic-ring [--dry-run] [--yes] [--rx N] [--tx] [--two-step]` | Opt-in, Iran relays only: a larger vmxnet3 RX ring. `--yes` changes it, checks everything for up to two minutes and keeps it, or undoes it at once; `--two-step` leaves that to `--nic-ring --confirm`. `--verify` compares the loss, `--revert` undoes a kept one. Also `--tune-kernel --nic-ring` / `--no-nic-ring` |
| `sudo qzop --tune-dns --dry-run` | Phase 3: resolver benchmark + poisoning probe + the exact plan; changes nothing |
| `sudo qzop --tune-dns` | dnsmasq cache + resolv.conf (+ the resolved stub), closed-loop verify, auto-rollback. x-ui.db is left alone (xray's `AsIs` freedom resolves through the OS, i.e. the cache); a dns block / `UseIP` that qzop v1.0.1/v1.0.2 wrote is released once |
| `sudo qzop --tune-dns --force-xui-dns` | Opt-in, sticky: also write `127.0.0.1:53` into x-ui.db `xrayTemplateConfig.dns` (`--no-xui` ends it) |
| `sudo qzop --tune-dns --verify` | Cache MISS→HIT, SIGUSR1 stats, resolv.conf, x-ui `config.json`; Before/After table (rc 1 = drift) |
| `sudo qzop --tune-tunnels --dry-run` | Phase 4: DF-ping PMTU per tunnel peer, mtu plan, IDLE-BURNING check; changes nothing |
| `sudo qzop --tune-tunnels` | mtu + LimitNOFILE drop-ins, one-at-a-time health-gated restarts, verify, auto-rollback |
| `sudo qzop --tune-tunnels --no-mss-clamp` | Opt out of the automatic TCP MSS clamp (by default every tunnel interface with mtu < 1500 is clamped to mtu − 40 (IPv4) / mtu − 60 (IPv6) when the host forwards traffic; own nftables table `inet qzop_mss`). `--mss-clamp` still works and clamps even without forwarding evidence |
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
| kharej-exit role with ≥ 1000 established + TIME_WAIT sockets (`--port-range` / `--no-port-range`) | `ip_local_port_range` widened to `10240 65535` (never narrowed); the **static** service ports in the new range go into `ip_local_reserved_ports` first: TCP listeners, UDP sockets bound outside the current ephemeral range, inbound ports from xray `config.json` / `x-ui.db`, backhaul `bind_addr`, WireGuard. The thousands of unconnected UDP sockets xray holds for outbound traffic are never reserved (that would starve the pool being widened). Existing reservations are kept and recorded (`# qzop-reserved-before:`); the list is written in the kernel's compacted `a-b` form and compared as a port set, so compaction or ports reserved later by others never fail verify. A list over 3800 bytes (one procfs page) leaves the range alone |
| `tcp_available_congestion_control`, module tree | `bbr` + `fq`; `modprobe tcp_bbr` and `/etc/modules-load.d/99-qzop-bbr.conf` when BBR is a module; current algorithm kept when the kernel has no BBR |
| softnet drops / `time_squeeze` in the window | `netdev_max_backlog` (doubled when dropping); `netdev_budget`/`_usecs` when squeezes are frequent in the window, between two guardian ticks or on average since boot, **and** the CPU has headroom (not with idle < 10 %, steal ≥ 15 %, load per CPU ≥ 2 or tasks waiting for a CPU ≥ 50 % of the last 5 min), or when packets were really dropped; the plan says why they stay. Once saved, a quiet re-run keeps them |
| conntrack fill and drops | `nf_conntrack_max` ≈ 5 % of RAM (≥ 2× live count), buckets = max/4 rounded up to the kernel's hash step (PAGE_SIZE/8 = 512 buckets on 4 KiB pages, so the value written is the value read back; a kernel-rounded live value up to max(4096, one step) above the target is accepted by verify, the guardian and the post-restart re-assert, never a false drift or rollback) (also as a module option), `tcp_timeout_established` 7200 only when ≥ 50 % full or dropping (once saved, a quiet re-run keeps it) |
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
  `/etc/sysctl.conf` where a `sysctl.d` entry links to it (Ubuntu 24.04's
  `99-sysctl.conf`; there it wins). A line that would undo the
  tuning at the next boot is commented out (`# qzop-disabled …`) when it is in
  an admin file under `/etc`; rollback restores it. Conflicts in package files are reported.
  Ubuntu 26.04 has no such link and never reads `/etc/sysctl.conf` at boot: qzop leaves
  the file alone and a WARN names the settings that are only there and so do not
  survive a reboot (for example `net.ipv4.ip_forward`). Put those into `/etc/sysctl.d/60-admin.conf`.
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

### Packet path (v1.2.0)

| Evidence | Decision |
|---|---|
| `flows_plimit` of a NIC's `fq` queues rising (one flow, for example a raw tunnel socket, was full while the queue had room) | **default:** `flow_limit` = 100 ms of the measured peak packet rate, 256 at least, at most 512 (≤ 1 GiB RAM) / 1024 (1–2 GiB) / 2048 (> 2 GiB). `limit 10000p` and all other parameters stay. Never on a TUN |
| `Udp RcvbufErrors` rising | reported with the sockets concerned. **Opt-in** `--udp-rcvbuf`: `rmem_default` 2 MiB (2–4 GiB RAM) or 4 MiB (> 4 GiB); refused at ≤ 2 GiB. A running xray keeps its old buffers until it opens new sockets |
| one CPU saturated with network softirq, others idle, low steal | **opt-in** `--rps-tun UNIT`: RPS on that unit's own TUN only, set again by that unit's start hook |
| `TCPAbortOnMemory`, told apart in the kernel log: `too many orphaned sockets` or `out of memory -- consider tuning tcp_mem` | report only, with `tcp_max_orphans` and `tcp_mem`. **Opt-in** `--max-orphans`: 32768 (2–4 GiB) or 65536 (> 4 GiB), only when orphans are the cause |
| vmxnet3 `pkts rx OOB` rising, on an Iran relay | per RX queue in `--audit`, with its cause; **opt-in** `--nic-ring` (below) |
| one outside address with 250 connections or more | finding `conn_flood`; **opt-in** `--anti-flood` (below) |

Queues the kernel made itself (`mq 0:`) cannot be changed in place: the plan says
so before the one rebuild per queue they need, in which packets waiting at that
moment are lost. Later changes lose nothing. The start hook and the guardian's
fast path know the saved `flow_limit` and put it back; snapshots store the `fq`
parameters of every queue, RPS flow counts and ring sizes. Samples from every
guardian pass (`/var/lib/qzop/qzop-net.tsv`) cover the hours between two runs.

### `--nic-ring`: vmxnet3 relays that lose packets in bursts

One flow (all outer packets of one tunnel) always lands on one RX queue, so one
queue can lose packets while the others are idle. `--audit` shows every queue:
packets, loss, loss per million, and the CPU of its interrupt. What helps
depends on that CPU:

| The CPU of the losing queue | Cause | What helps |
|---|---|---|
| has idle time | bursts: the ring is full before the next poll | a larger ring |
| is full (softirq ≥ 80%, or idle < 10%) | steady overload | RPS or RFS, not a ring; `--nic-ring` refuses |
| waits for the hypervisor (steal ≥ 20%) | not scheduled in time | the provider; a larger ring hides part of it |

RPS cannot split one flow either: it moves the work to another CPU, after the
packet has left the ring. qzop reports that case and does not set it for a NIC.

**When it does nothing.** Any NIC but vmxnet3; any server but an Iran relay
(`--role iran` if the detection is wrong); no loss in the last 10 hours (the
total since boot is history, not evidence); a `--two-step` change nobody confirmed yet; not
enough RAM (it takes at most 10% of what is available and leaves 256 MiB) or not
enough unbroken memory (`/proc/buddyinfo`). The RX ring doubles. With 2 GiB of
RAM or less it stops at 2048 by itself; `--rx 4096` then needs a full day at a confirmed 2048 that
still loses packets. The TX ring changes only with `--tx` and rising `ring full`.
`--converge`, `--update`, `install.sh`, `--apply` and the guardian never run it.

| RX ring | 4 queues | 6 queues | 8 queues |
|---|---|---|---|
| 1024 (default) | 10 MiB | 15 MiB | 20 MiB |
| 2048 | 20 MiB | 30 MiB | 40 MiB |
| 4096 | 40 MiB | 60 MiB | 80 MiB |

**The change.** The driver resets the NIC for a second or two, so every tunnel on
the server feels it: choose a quiet hour. No service is restarted.

```bash
sudo qzop --nic-ring --dry-run   # evidence and decision, changes nothing
sudo qzop --nic-ring --yes       # changes it, checks, keeps it or undoes it
sudo qzop --nic-ring --verify    # a day later: the loss before and after
sudo qzop --nic-ring --revert    # the old rings, any time
```

1. A systemd timer that restores everything starts before the change. It needs
   neither the SSH session nor qzop.
2. `ethtool -G` reports success even when the driver fell back to its default
   sizes, gave up some RX queues, or gave up its data rings for want of memory. So qzop checks the
   link, the rings, the number of queues, the driver's kernel messages,
   addresses, routes in all tables, `ip rule`, the gateway and sshd's ports. Lost
   addresses and routes are put back; anything else restores the old rings at once.
3. Then it decides by itself. It keeps the change only if all of this holds
   within two minutes:
   - every tunnel that worked before, by its exact unit and TUN, passes packets again
   - no RX queue is deaf (receives nothing while the NIC counts lost packets) or
     without memory, and at least a quarter of the packets of before come in
   - sshd greets a new connection on every port where it did before
   - somebody **outside** gets through the NIC: the SSH connection you run it from
     acknowledges what was sent after the reset, and other machines open new
     connections, if they did in the seconds before the change
   - at the end link, rings, queues, driver log, addresses, routes and sshd's ports
     are still right

   Only then is the timer stopped. Anything else restores the old rings at once,
   also a lost SSH session, Ctrl-C or `kill`. If qzop hangs or is killed with
   `kill -9`, the timer does it after 300 s (`--revert-after`).
4. A kept size is set by udev before the NIC comes up
   (`/etc/udev/rules.d/99-qzop-nicring.rules`). `qzop-nicring-boot.service` then
   watches the NIC: if it is not up after a minute, the old size returns and the rule is
   switched off.
5. If the driver closed the NIC because there is no memory even for the old rings,
   the way back frees and compacts memory and, after three attempts, asks for
   smaller rings (down to 128) until the link is up: a small ring loses packets, no
   link loses the server. qzop says so; the old size returns with a reboot.

**What `--yes` cannot prove.** Its checks run on the server. They show that packets
go out and come in over the new rings, for you and for others, but not that a
**brand-new login from where you are** gets through at that moment. A ring size
changes no firewall rule, address, key or sshd setting, so what is left is a
coincidence: something else on the way or in sshd breaks in the same two minutes.
So open a second session before you close the one you used; if it does not get in,
run `--revert` in the first. Somebody who wants the login itself as the condition uses
two steps:

```bash
sudo qzop --nic-ring --yes --two-step
sudo qzop --nic-ring --confirm   # from a NEW SSH session, within 5 minutes
```

`--confirm` accepts only an SSH connection made after the change (not a shared one,
not tmux) and working tunnels. Without it the timer restores the old rings.

`--verify` shows every queue that lost packets before or since, the one that
loses most now first, and compares the worst queue before with the worst one now:
a tunnel that connects again can land on another queue. "Before" is the same
hours of the previous day. If they were not sampled, or an attempt that was undone
has reset the NIC's counters shortly before, it is everything the old ring size lost
since the counters began. The guardian takes a sample every half hour and keeps
five days: run it one to four days after the change.

`--nic-ring --revert`, `--rollback` and `--uninstall --purge` restore the old
rings, with the same script and another NIC reset. A plain `--uninstall` removes
the rule only. RX queues the driver gave up come back with a reboot, nothing else
brings them back; the check for unbroken memory is there to avoid that.

### `--anti-flood`: one address with thousands of connections

An attacker, or a broken client that reconnects in a loop, can hold thousands of
connections and send thousands of SYNs from one address. Every audit, `--status`
and guardian tick looks for that (nothing to switch on): the finding **`conn_flood`**
names each outside address with 250 connections or more to ports of this server,
or 100 half-open ones. Tunnels, their ports and their other ends, SSH, private
networks, and connections this server opened itself do not count.

The limits themselves are **opt-in**. Nothing sets them by itself: not `--converge`,
not `install.sh`, `--apply` or the guardian.

```bash
sudo qzop --anti-flood --dry-run
```

Shows who is over the limit now, and every port, network and address that is exempt.

```bash
sudo qzop --anti-flood --observe --yes
```

The same rules, but they only count and **drop nothing**. After some hours, with the
busiest time of the day in them, `--verify` shows whom they would have limited:

```bash
sudo qzop --anti-flood --verify
```

```bash
sudo qzop --anti-flood --yes --cap 203.0.113.9
```

From here on they limit. `--cap` names an address that is over the limit already and
is meant to be limited; without it (or `--allow`, for a customer or a CDN) qzop refuses
to guess what it is.

```bash
sudo qzop --anti-flood --revert
```

| Limit, per outside address | Default | Option |
|---|---|---|
| connections at the same time | 300 | `--max-conn N` (100 or more) |
| new connections | 40 per second, after 100 at once | `--rate N`, `--burst N` |
| penalty: no new connection for S seconds after going over a limit | off | `--penalty S` (10–600) |

What is over a limit is dropped, and the address gets in again as soon as it is
under it. Nobody is banned. Options that are not given stay as they were set before.

**Never limited**

- anything that comes in over another interface than the uplink: `tun*`, `backhaul*`, `wg*`, ...
- every packet of a connection that exists, UDP, GRE and IPIP, and what this server opens
  itself. A tunnel that connects from here (`client`) is therefore never touched
- 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
  `::1`, `fc00::/7`, `fe80::/10`
- the ports of sshd (whatever they are), of a Backhaul server (`bind_addr`) and every port of
  `rtun*` processes, for everybody
- the public addresses of the tunnels' other ends: from the configs of Backhaul and
  rtun, and whoever is connected to a tunnel port when the limits are set
- `--allow`, and `QZOP_FLOOD_ALLOW=` in `/etc/qzop/qzop.conf` (addresses or networks,
  comma separated; those are no `conn_flood` either)

**How it works.** One nftables table of its own, `inet qzop_shield`, in prerouting after
connection tracking and before DNAT, so forwarded ports count too. nftables and not
iptables: Ubuntu 24.04 and 26.04 both ship it, a rule set is loaded in one transaction,
and one rule per address family counts all addresses for all ports. The table decides
for itself only: rules of rtun, ufw, fail2ban, Docker or an admin are not read or
written, and still apply to everything that passes here.

**How it is set.** Like a ring change: a systemd timer that undoes it is armed first
(300 s). Then qzop loads the rules and watches: sshd takes connections and yours
answers, the tunnels carry packets, traffic and new connections come in as before, and
no more than two addresses nobody expected are over a limit (more only if they are at
most 2 % of all). If all of it holds, the rules stay, also after a reboot
(`qzop-shield.service`). Anything else, a lost session or `kill` undoes them at once.
Rules that are in place already are not loaded again; a change is made inside one
transaction and keeps the counts, except for another `--max-conn`.

If something flushes nftables later (`nft flush ruleset`, a restart of
`nftables.service`), the guardian reports `anti_flood_missing`, and `anti_flood_ports`
if a tunnel or sshd listens on a port that was not there before. It repairs neither:
run `--anti-flood --yes` again.

**What was open before the rules were loaded stays open**, and does not count towards
the limit. (`--observe` counts from its first moment, and going from there to `--yes`
keeps the counts: after some hours of it nearly everything is counted.) This closes
all connections of one address at once, without a restart of xray (also printed by
`--dry-run` and `--verify`); the second line is for clients of a dual-stack socket:

```bash
sudo ss -K dst 203.0.113.9
```

```bash
sudo ss -K dst '[::ffff:203.0.113.9]'
```

**Many customers behind one address (CGNAT).** Mobile networks in Iran put hundreds of
people behind one IPv4 address, and the limits cannot tell them apart:

- the default of 300 is about three times the busiest ordinary address seen on
  the relays it was made for (77 to 122). `--dry-run` warns when the busiest one holds
  more than half of the limit. Look at `--observe` over a whole evening first
- while an attacker holds the 300 of an address, others behind the same address get no
  *new* connection. `--penalty` makes that worse, which is why it is off
- after a short outage everybody comes back at once: 97 connections of one address get in
  immediately, 150 within about 2 s, 300 within about 5 s (clients repeat a lost SYN)
- a CDN or a reverse proxy in front of the server is a few addresses with very many
  connections: `--allow` its networks
- IPv6 counts per /64, which is one customer

**Not covered**: a flood from many addresses with few connections each, forged
source addresses (SYN cookies, on by default in Ubuntu, are for those), UDP, and a
link that is full. `conn_flood` sees connections that end on this server; ports that
are only forwarded (DNAT) have no socket here, but the limits apply to them.

## Phase 3: local DNS cache + 3x-ui sync (`--tune-dns`)

| Evidence | Decision |
|---|---|
| 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 94.140.14.14 and the current resolvers (behind a resolved stub too), N queries each (`--queries`, default 5): median, avg, jitter, timeouts, SERVFAIL, REFUSED | the 2–3 fastest **zero-error** upstreams; later runs keep the current set while it stays healthy, its fastest server is about as fast as the best one (dnsmasq uses the one that answers first), and none is much slower than what would be chosen now: a reserve is chosen up to 50 ms (or 3 times) behind the best and kept up to 30 ms more, so that the noise of a short benchmark changes nothing (no churn, no needless restart). The guardian measures again every 6 h (`QZOP_GUARD_DNS_BENCH`) by the same rule, and switches when 2 of 3 benchmarks name the same new set. On a Kharej exit, **filtering** resolvers (Quad9 `9.9.9.9`/`149.112.112.112`, AdGuard `94.140.14.14`/`94.140.15.15`, Cloudflare for Families `1.1.1.2`/`1.1.1.3`, OpenDNS FamilyShield, CleanBrowsing, Control D; list in `QZOP_DNS_FILTERING`) are used only as a **last resort**, when no unfiltered resolver (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, healthy datacenter resolvers) is healthy: they answer NXDOMAIN for ad/tracker/"malicious" names that the exit's users expect to resolve. A filtering upstream a v1.0.2 run picked is replaced on the next `--tune-dns` / guardian heal |
| poisoning probe (twitter/youtube/facebook answered with `10.10.34.x` or another bogon), UDP/53 timeouts (+ a TCP/53 probe) | a poisoned or blocked resolver is not chosen while a clean one answers. On an Iran network (`--role iran`, detected relay, or `10.10.34.x` seen) only healthy datacenter resolvers are cached, or DNS is left alone with the reason. 1.1.1.1 is never forced. "Public" is decided by the address (`QZOP_DNS_PUBLIC`), also when 8.8.8.8 is what `resolv.conf` or qzop uses now. If **every** resolver, the public ones included, gives falsified answers, upstreams that qzop already uses and that do answer stay unchanged (reported as NOT healthy): another server gives the same answers |
| Iran network: DNS queries to `192.0.2.1`, an address no server has, for a few names that are often filtered (`QZOP_DNS_PROBE_DOMAINS`: Google, Telegram, YouTube, Twitter; one packet each, sent together, 1 s for all) | an answer means that DNS is **intercepted** on the way, whatever resolver is set. Filters are often selective and let other names (`example.com`) pass. `--verify` shows a WARN with the name and the falsified address, and `state.dns.intercepted` is `true`; nothing is repaired or restarted for it. Asked at most once per guardian tick, normally every 30 min |
| RAM, dnsmasq version | `cache-size` 10000 (≤ 2 GiB or dnsmasq < 2.80) / 25000, `min-cache-ttl=60`, `neg-ttl=30`, `dns-forward-max=4096` (a busy exit sends 200+ uncached lookups/s; past the limit dnsmasq drops queries, so the verify warns on "Maximum number of concurrent DNS queries reached"), `no-resolv` |
| port 53 owners, dnsmasq configs | binds `127.0.0.1` only (`bind-interfaces`; never an open resolver). Another resolver on 127.0.0.1/0.0.0.0:53, or a dnsmasq that also serves LAN/DHCP, means no change (`--takeover` overrides the latter). Overriding `cache-size`/`server=` lines in `/etc/dnsmasq.conf` are commented out, and `conf-dir` is added only when the distro does not already load `/etc/dnsmasq.d` |
| resolv.conf type (file, resolved/resolvconf/NM symlink, container bind mount), systemd-resolved, NetworkManager, dhclient | `nameserver 127.0.0.1` + the fastest upstream as fallback (search/options kept, `rotate` dropped). The resolved stub is turned off (`DNSStubListener=no`, `DNS=127.0.0.1`), NM gets `rc-manager=unmanaged`, dhclient a no-op `make_resolv_conf` |
| x-ui.db `xrayTemplateConfig` (default) | **untouched.** With no `dns` block and an `AsIs` freedom outbound, xray dials through the OS resolver, i.e. `/etc/resolv.conf` → dnsmasq on 127.0.0.1 (live: 98.6 % of xray's lookups served by the cache). A `dns` block or a freedom `UseIP`/`UseIPv4` makes xray use its own `app/dns` client instead (`features/dns: empty response`, rcode 3, broken V2Box "Real Delay"). `--status` / `--audit` / `--verify` report **OK "using OS dnsmasq cache (AsIs)"** for that layout, and WARN when the template has a dns block without 127.0.0.1 or a freedom `UseIP`/`UseIPv4` while the cache is in the path |
| x-ui.db written by qzop v1.0.1/v1.0.2 (migration) | released **once**, transactionally: qzop's `127.0.0.1:53` entry and its fallback IP are removed, the pre-qzop servers / `queryStrategy` are put back, `disableCache:false` is dropped, an empty `dns` block is removed and a freedom `UseIP`/`UseIPv4` that qzop wrote over `AsIs` goes back to `AsIs`; x-ui is restarted only if the template changed. A block the admin already removed or wrote themselves is never re-added or reverted. The verify reports an un-released block as FAIL, so the guardian releases it on its own; afterwards x-ui.db is never touched again |
| x-ui.db with `--force-xui-dns` (opt-in, sticky; `--no-xui` ends it), IPv6 egress, domain-based routing rules | `dns.servers` = `127.0.0.1:53` first, then the fastest **clean** measured upstream as a plain fallback so xray still resolves while dnsmasq restarts (kept while it stays picked: no x-ui restart when the benchmark order moves; `--no-xui-fallback` disables it). Split-DNS rules with `domains`/`expectIPs` and FakeDNS kept after it; `hosts` and every other key untouched), `queryStrategy`, `disableCache:false`. `queryStrategy` is `UseIP` with working IPv6 egress, else `UseIPv4` (`--query-strategy` overrides). `direct`/freedom outbounds are **never** forced to `UseIP`/`UseIPv4`: an `AsIs` stays `AsIs`, an explicit admin value is kept, and a `UseIP`/`UseIPv4` that an older qzop wrote over an `AsIs` is reverted |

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
own counters, not only latency: "forwarded" unmoved proves the cache however slow
the vCPU was; on a busy exit, where xray's own lookups move that counter inside the
same window, the fastest of five repeats must come back in ≤ 3 ms, and one far below
the miss is a warning, not a drift), the effective `cache size` and per-upstream
errors from dnsmasq's own `*.bind` counters (a `SIGUSR1` dump when they are disabled;
unreadable or cut-off statistics are a warning, never a drift), resolv.conf drift, NSS resolution, the resolved stub, the x-ui.db
template and the generated `config.json`, whether live xray traffic moves
the counters (with the share answered from the cache in those 5 s and since
dnsmasq started), and `dns-forward-max` saturation in the last 10 minutes. It prints a Before/After table; any FAIL triggers the automatic
rollback (x-ui.db only if this run wrote it). Rollback also returns dnsmasq to its snapshot
state (stopped and disabled when qzop started it); the package stays installed.

Files it may create: `/etc/dnsmasq.d/99-qzop-dns.conf`,
`/etc/systemd/resolved.conf.d/99-qzop-dns.conf`,
`/etc/systemd/system/dnsmasq.service.d/99-qzop.conf` (`Restart=on-failure`),
`/etc/NetworkManager/conf.d/99-qzop-dns.conf`,
`/etc/dhcp/dhclient-enter-hooks.d/99-qzop-dns`. Edited (snapshotted):
`/etc/resolv.conf`, `/etc/dnsmasq.conf`, `/etc/x-ui/x-ui.db`.

**`/etc/hosts`**: when the server's own hostname resolves nowhere (sudo and sshd
then wait for DNS), one line `127.0.1.1 <hostname> # added by qzop` is appended;
nothing else in the file changes. If cloud-init manages the file
(`manage_etc_hosts`), it is only reported: an edit would be gone at the next boot.

**Iran relays** (v1.2.0, dnsmasq ≥ 2.90) also get `use-stale-cache=3600`: a name
that expired less than an hour ago is answered at once and refreshed in the
background, which may hand out an address the CDN has just retired.
`QZOP_DNS_STALE=0` turns it off. The cache grows from 10000 to 25000 entries when
dnsmasq evicted valid entries (≥ 1 % of insertions) and 100 MiB are available.
`--verify`, `--status` and `--audit --compare` show **answered without waiting**
(cached + stale); a stale answer also counts as "forwarded", so the plain hit
ratio would understate it.

**Opt-in `--fast-boot`** (Ubuntu 26.04, canary): its `dnsmasq.service` waits for
`network-online.target`, up to 120 s without DNS at boot. `sudo qzop --tune-dns
--fast-boot` adds `qzop-dnsmasq-boot.service`, which starts dnsmasq without that
wait; dnsmasq's own unit is unchanged and nothing restarts now. `--no-fast-boot`
removes it.

## Phase 4a: Backhaul tunnel optimizer (`--tune-tunnels`)

| Evidence | Decision |
|---|---|
| transport of every backhaul / backhaul_premium unit (TOML parsed with comments stripped: `#spoof_dst_ip` etc. are ignored). Both layouts: Backhaul v0.7.x `[server]`/`[client]` (`transport`, `remote_addr`, `tun_name`), and Backhaul_Premium `[transport] type = "tun"` + `[tun] encapsulation/name/mtu` + `[ipx] mode/profile/dst_ip/interface` | only raw-packet transports get an `mtu` (`ipx` 40 B for `profile = tcp`, 28 B for `icmp`/`udp`/`gre`; `gre` 24 B, `ip` 20 B overhead). `tcp/ws/wss/*mux` ride TCP (no fragmentation of tunnel packets); `udp/kcp/quic` size their own datagrams: left alone, with the reason |
| DF-ping path MTU to `dst_ip` / `remote_addr` (2 probes per size, binary search, then confirmed: N fits and N+1 does not) | `mtu = PMTU − overhead − margin`; the margin defaults to **40 B** (`--mtu-margin 40`: a 1500 PMTU on `ipx` gives 1420, headroom for PPPoE/VLAN/provider encapsulation further along the path; `--mtu-margin 0` sizes exactly). **Lowered** when `mtu + overhead > PMTU` (silent fragmentation/drops); **raised** only for a gain of at least 20 B. ICMP filtered → `PMTU = blocked`, **no change**; an unreproducible measurement → no change; below 1280 → no change, path anomaly reported |
| config `mtu` vs the live TUN/GRE MTU | an edit is made only if this build demonstrably maps `mtu` to the interface (equal before), the tunnel runs under systemd, its config is not shared, and the peer is not routed through the tunnel itself |
| unit `LimitNOFILE`, process limits | `99-qzop.conf` drop-in `LimitNOFILE=1048576` on every `backhaul*` unit (same content as Phase 2, never a restart: `daemon-reload` + live `prlimit`) |
| 2 s audit verdict + a 5 s confirmation sample (no traffic, CPU ≥ `QZOP_IDLE_BURN_CPU` % or RSS ≥ 200 MiB) | **IDLE-BURNING**: listed; disabled (`disable --now`) only with `--clean-idle-tunnels` or a per-tunnel "y" on a terminal. `--yes` never implies it |
| tunnel ↔ interface ↔ peer mapping | each unit's own TUN: the interface its PID holds open, else its config's `[tun] name` (`backhaulye`, `backhauldah`, …), else the unit name only when no other config claims that interface. The PMTU peer is `[ipx] dst_ip` (the outer path), never the inner `[tun] remote_addr`; `[ipx] interface` (e.g. `ens161`) is the underlay and is never treated as the tunnel. Several tunnels on one host never share a verdict, a restart or an MTU edit |
| `mtu` location in the TOML | `Backhaul_Premium` spoof configs keep it under `[tun]`, older ones under `[client]`/`[server]`: the section whose value matches the live interface MTU is edited (`[tun]` first), and only that line |
| TUN interface mtu < 1500, or PMTU < 1500 on a packet tunnel; forwarding evidence: `net.ipv4.ip_forward=1` (or IPv6 forwarding), iptables `DNAT`/`SNAT`/`MASQUERADE` or `FORWARD` rules, nft `dnat`/`snat`/`masquerade` | **automatic** (v1.0.3, during `--tune-tunnels` and `--apply`; `--no-mss-clamp` opts out, `--mss-clamp` skips the forwarding check): qzop loads its **own** nftables table `inet qzop_mss` (forward hook, SYN only, both directions, lower-only): a TUN device with mtu N gets `maxseg size set N-40` (IPv4) / `N-60` (IPv6) even when the underlay PMTU is 1500 (an Iran relay DNATs client ports into a 1420 `backhaulye` behind a 1500 NIC: without it, full-size client segments do not fit the tunnel); a packet tunnel whose PMTU < 1500 but whose mtu is still 1500 gets `maxseg size set rt mtu`. Loaded from `/etc/qzop/qzop-mss.nft` via `qzop-mss.service` (survives reboots). Other tables (rtun, x-ui, the admin's) are never touched; `--rollback` deletes the table, unit and file. A host that forwards nothing only gets a note (the forward hook would never see the traffic); with `--no-mss-clamp`, or without nft/systemd, a `TCPMSS --clamp-mss-to-pmtu` rule is **suggested** instead |

**High `Tcp:InErrs` is normal here.** Raw Backhaul tunnels (`ipx`) send their packets
with the TCP checksum `0x0000`. Backhaul reads them itself; the kernel's TCP sees the same
packets, finds the checksum wrong and counts each one in `Tcp:InErrs` and `Tcp:InCsumErrors`
(`nstat -az TcpInErrs TcpInCsumErrors`). The two rise together with the tunnel's traffic and
are no loss. Look for a cause only when `InErrs` rises faster than `InCsumErrors`.

The TOML edit changes exactly one line (checked before the atomic same-directory
rename); comments, tokens, spacing, CRLF and a missing final newline are kept.
Tunnels are restarted **one at a time**, idle ones first and the busiest LIVE
tunnel last. Each restart is gated: unit active with a new PID, interface UP
with the new MTU (its previous `txqueuelen` restored), the same PID still running
after a settle period, and **zero fatal lines** in its journal since the restart
(panic, bind errors, invalid config, fd exhaustion, ...). For a LIVE tunnel qzop
also waits up to 20 s for RX and TX to move again; a tunnel that simply gets no
user traffic in that quiet window is accepted (logged as a warning), never rolled
back for silence alone. A failed gate restores that TOML
from the snapshot and restarts the unit immediately; then the runner's full
rollback runs.

Backhaul_Premium with `auto_tuning = true` applies its own kernel profile at
every start ("Applying kernel tuning profile: BALANCED": `rmem_max`/`wmem_max`
256 MiB, `cubic`) over the measured values of `--tune-kernel`. Whenever qzop
starts or restarts a Backhaul unit (this module, its revert, a rollback, the
guardian's tunnel heal) and `/etc/sysctl.d/99-qzop-net.conf` exists, it runs
`sysctl -p` on that file as soon as the unit is up and again after the settle
window, and logs which keys the tunnel had overwritten. A restart outside qzop
(systemd `Restart=`, `systemctl restart`, a crash loop) is covered by the
**start hook** below, and by the guardian's fast path on its next tick.

### Zero drift: the start hook (`qzop-reassert@<unit>.service`)

`--tune-kernel`, `--tune-tunnels` and `--apply` write one more line into each
tunnel's `99-qzop.conf` drop-in, and one template unit per host. Rolling it out
needs a `daemon-reload` only: no tunnel is restarted, and it works from the
tunnel's next start on.

```ini
ExecStartPost=-+/usr/bin/systemctl --no-block restart qzop-reassert@%N.service
```

For ~30 s after every start the hook compares the saved sysctls with the live
ones (4×/s for the first 10 s, then 1×/s), writes back **only what drifted**, and
sets `txqueuelen` / the qdisc of the device that unit's own processes hold open.
Each repair is a line in `guardian.jsonl`.

- The tunnel is active at once (`--no-block`); a missing, failing or killed hook
  never fails it (`-`), and the hook's unit is bound to nothing.
- Isolation: a hook never looks up another unit's process, interface, queue or
  MSS rule. The sysctls are host-wide, with one saved value for all tunnels.
- `--tune-kernel` and a rollback hold a short lock while they change the saved
  file and the live values together, so a hook never writes an old value back.
- Off: `QZOP_REASSERT_HOOK=0` in `/etc/qzop/qzop.conf`, then `qzop --tune-kernel`.

### Opt-in: `--lock-sysctl` (canary, one tunnel at a time)

`sudo qzop --tune-tunnels --only UNIT --lock-sysctl` stops the overwrite at its
source: `ReadOnlyPaths=` in that unit's own `99-qzop-lock.conf` makes
`tcp_congestion_control`, `rmem_max` and `wmem_max` read-only for that unit's
processes. It costs **one restart of that tunnel**. If the tunnel does not pass
its health gate (a binary may treat the refused write as fatal), the lock is
removed and the tunnel restarted without it. `--unlock-sysctl` removes it
without a restart (the process drops it at its next one). The documented
alternative stays `auto_tuning = false` in the tunnel's config.

`--verify` checks units, interfaces (UP, MTU, txqueuelen),
the mtu qzop set (drift = FAIL), traffic, `LimitNOFILE` (loaded and live) and
units qzop disabled; state lives in `/etc/qzop/99-qzop-tunnels.tsv`.

## Phase 4b: disk guardian (`--tune-disk`)

| Evidence | Decision |
|---|---|
| root filesystem size, admin's `SystemMaxUse`, journal storage | `/etc/systemd/journald.conf.d/99-qzop-journal.conf`: `SystemMaxUse` 50M (≤ 12 GiB) or 100M, `MaxRetentionSec=7day` (`RuntimeMaxUse` too when the journal is volatile). A smaller admin cap is kept. journald restarted, journal rotated and vacuumed to the cap |
| xray `log.access`/`log.error` from the live `config.json`, `dnsmasq.qzop.log`, `/var/log/qzop`, every other logrotate file, log directory permissions | `/etc/logrotate.d/qzop`: `copytruncate` (xray keeps its open fd), `compress`, `maxsize` (20M ×2 on small disks, 50M ×3), `missingok`; paths another file already rotates are skipped (no duplicate-entry errors); `su` where the directory is group/world-writable. Checked with `logrotate -d`; logs already over `maxsize` are rotated once |
| `btmp`, `syslog`, `kern.log` (the distribution rotates them weekly or monthly, whatever their size) | `/etc/qzop/99-qzop-syslog.logrotate`, run every hour by `qzop-logrotate.timer`: `btmp` at 10M/20M, the others at 20M/50M (≤ / > 12 GiB disk), otherwise the distribution's own options. The files in `/etc/logrotate.d` stay as they are; a log that already has a size limit there is left to it. The plan names the addresses and users that fill `btmp`; sshd is never touched. `QZOP_SYSLOG_CAP=0` turns it off |
| `/var/cache/apt` | `apt-get clean` from 20 MiB (lock held → skipped, not an error). Nothing under user, panel or x-ui data is touched |
| virtualization, RAM, swap, free space, root filesystem | `/swapfile.qzop` (1 GiB, `0600`, written with `dd`, `mkswap`, `swapon`) + one `/etc/fstab` line tagged `# qzop-managed` + `vm.swappiness = 10` (`/etc/sysctl.d/99-qzop-disk.conf`) only on a VM/bare metal with ≤ 2 GiB RAM, no swap and ≥ 4 GiB free on ext4/xfs. Never in LXC/Docker/OpenVZ; btrfs/zfs/overlay skipped |

`--verify` prints a Before/After table: free space, journald's own reported
`max` and the journal usage, `logrotate -d` of qzop's file and of the whole
configuration (duplicates), the logrotate schedule, log sizes vs `maxsize`,
the apt cache, swap active + fstab line + live `swappiness`. Rollback swaps the
file off before deleting it and restores `fstab` byte for byte; the swapfile
itself is recorded by existence only (never copied into a snapshot).
Rotated/vacuumed logs and the apt cache cannot be restored, by design.

## Phase 5: qzop-guardian (closed-loop self-healing)

`sudo qzop --guardian` (or `--apply`) installs `qzop-guardian.timer`: every
`QZOP_GUARD_INTERVAL` minutes (default 3) one pass runs under the same
`/run/qzop.lock` as every other qzop command (it skips a tick, never waits, when
an admin run holds the lock; a manual `--apply`/`--rollback` that finds a tick
running waits up to `QZOP_LOCK_WAIT`=120 s for it, so the two never deadlock and
never interleave; a crashed holder never blocks: the kernel drops its flock).
A healthy tick writes nothing to the journal: only state changes and problems
are logged there (details in `--status`, `last.tsv` and `guardian.jsonl`). It acts only on what qzop manages, and every
pass is **Detect → Snapshot → Act → Verify live → Confirm or Roll back**:

| Check | Detects | Acts (each through the module runner: snapshot, verify, auto-rollback) |
|---|---|---|
| kernel, fast path | first thing in every tick, before the audit: saved sysctls, txqueuelen and qdisc that something overwrote | writes them back and reads them back in milliseconds, **no snapshot** (the saved file is the reference and does not change). `QZOP_GUARD_OVERWRITE` (3) repairs within an hour are reported as `REPEATED OVERWRITE`, with the tunnels that have `auto_tuning = true`. Off: `QZOP_GUARD_FAST=0` |
| kernel | what is left: `--tune-kernel --verify` drift: BBR, fq, `tcp_slow_start_after_idle=0`, buffers, conntrack, txqueuelen | re-applies the kernel module (no tunnel restart) |
| dns | dnsmasq down or `127.0.0.1` silent, resolv.conf not on 127.0.0.1 (every tick, journal-silent); full closed-loop verify (x-ui.db / xray `config.json` drift, cache MISS→HIT, counters) every `QZOP_GUARD_DNS_VERIFY`=30 min or at once when the light check fails | restarts dnsmasq (not running: at once; running but silent: after a confirming tick; start job still queued at boot: left to systemd). Liveness is asked from dnsmasq's own memory, so dead upstreams never cause a restart. Heals drift seen on 2 consecutive ticks with `--tune-dns --keep-upstreams`; every 6 h re-benchmarks upstreams and switches only when **2 of the last 3** benchmarks agree (cache flushed) |
| dns emergency | dnsmasq cannot come back | **fail-safe**: resolv.conf → the fastest healthy upstream immediately (snapshotted, `getent` checked, else rolled back); back to the cache once dnsmasq answers |
| tunnels | unit failed, auto-restart loop, NRestarts jump between ticks (≥ 3), STALLED for 2 consecutive ticks | `reset-failed` + restart, proven by a stable PID and a draining queue; units the admin disabled are never touched, nor a failed leftover unit whose interface or config a running tunnel uses (reported once) |
| pmtu | every 30 min a dry PMTU plan per packet tunnel | the TOML `mtu` changes only when the same target came out of **2 of 3** probes (`--tune-tunnels --only <unit>`) |
| disk | root ≥ 85 % (clears below 80 %: hysteresis); journald/logrotate drift | journald vacuum to its cap + `logrotate -f` of `/etc/logrotate.d/qzop` only (copytruncate); re-applies `--tune-disk` |

Guards against flapping and runaway automation:

- **Hysteresis**: stalls must persist, disk pressure has a 5-point band, DNS/PMTU switches need 2 of 3.
- **Rate limit**: at most `QZOP_GUARD_RATE` (3) remediations per resource per hour.
- **Exponential backoff** after a failed fix: 2, 4, 8 … min, capped at 1 h.
- **Circuit breaker**: after `QZOP_GUARD_BREAKER` (3) failures a resource is frozen
  for 6 h with the reason recorded, then gets one half-open trial (a failure
  re-freezes at once). A drift for which the module finds nothing to change is
  not a failure: the next look is put off (2 min … 1 h), the breaker stays
  closed. A rollback that did not complete freezes at once. A half-open DNS
  breaker is tested on the next tick, not at the next scheduled full verify. A healthy full
  verify resets the counters. `qzop --guardian-unfreeze KEY|all` resets it.
- **SSH dead-man switch**: the SSH ports listening before the tick (sshd,
  dropbear, socket-activated `ssh.socket`) must still listen after every
  remediation. Ports come from the live listeners plus `sshd -T` (or
  `sshd_config` + `sshd_config.d/*.conf`, `Port` and `ListenAddress host:port`):
  a custom `Port 2005` with `ssh.service` and a masked `ssh.socket` is watched
  as 2005, never assumed to be 22. If not, the change is rolled back, an enabled but stopped SSH
  unit is *started* (never restarted), and **every** guardian action is frozen
  until `qzop --guardian-unfreeze all`.
- **Audit trail**: one JSON line per detection, action, verification, rollback
  and freeze in `/var/log/qzop/guardian.jsonl` (rotated by `/etc/logrotate.d/qzop`,
  which `qzop-logrotate.timer` runs hourly with its own state file).
  Human-readable module output goes to `/var/log/qzop/guardian.log`, with one line
  per tick that says where its time went: `sudo grep 'tick timing'
  /var/log/qzop/guardian.log | tail`. `measure` is 2 s by design. A total far above
  the CPU time means that the host kept qzop waiting (Nice 10, a busy vCPU, a slow
  disk), not that it worked.

State (`/var/lib/qzop/guardian/state.tsv`) is deliberately not part of
snapshots: a rollback must not reset a circuit breaker. Tunables
(`/etc/qzop/qzop.conf` or the environment): `QZOP_GUARD_INTERVAL`, `_RATE`,
`_BREAKER`, `_BACKOFF`, `_BACKOFF_MAX`, `_FREEZE`, `_DISK_PCT`, `_DISK_CLEAR`,
`_DNS_BENCH`, `_DNS_VERIFY`, `_PMTU`, `_CONFIRM`, `_CHECKS`, and `QZOP_LOCK_WAIT`.

## Phase 5: `--apply`, `--status`, `--audit --compare`

`qzop --apply` records a **baseline snapshot** (live metrics plus every
module's files), then runs kernel → dns → backhaul → disk → guardian. Each
module shows its plan (or runs unattended with `--yes`), snapshots, applies,
verifies and rolls itself back on failure; one failing module does not stop the
next. The summary prints the three commands that matter next:

```
qzop --status                      # dashboard
qzop --audit --compare <baseline>  # did it help?
qzop --rollback <baseline>         # undo the whole pipeline
```

`qzop --status` shows on one screen: role, virtualization, vCPU, load per core,
steal, health score; kernel (cc, qdisc, slow start, conntrack fill); DNS
(dnsmasq, 127.0.0.1 latency, cache hit %, upstreams, resolv.conf drift); 3x-ui
(xray DNS servers and freedom strategy); every Backhaul tunnel with its
verdict, interface, MTU and live RX/TX; disk and swap; the guardian (timer,
next run, last tick, the last result of each check), frozen or backing-off
resources, the latest guardian actions and the latest snapshots. It runs no
module verify itself: the `[guardian: ...]` column is what the last tick proved.

`qzop --audit --compare <id>` measures again and diffs against the snapshot's
`state/metrics.tsv` (health score, steal, load, softirq, RAM/swap, TCP RTT
p50/p90, retransmits, listen overflows, softnet and NIC/TUN drops/s, conntrack
fill, DNS latency and cache hit %, disk use, journald size, tunnel verdicts and
MTUs, cc/qdisc). Each metric has a direction and a noise tolerance
(max(absolute, relative × baseline)): **IMPROVED**, **UNCHANGED**, **REGRESSED**,
or **CHANGED** for settings with no better/worse. Window metrics follow the
traffic of the moment: compare at a similar hour. Baselines are pruned
separately from regular snapshots (`QZOP_BASELINE_KEEP`, default 3).

## JSON for a fleet monitor (v2.0)

Two ways to the same document:

- **`/run/qzop/status.json`**: the guardian writes it at every tick (3 minutes)
  from what it measured anyway. Read it for polling: no wait, no load. It is
  replaced by a rename once it is complete and on disk (fsync), so a reader never
  sees half a file. Mode 0640 `root:adm`, like the system logs: a collector needs
  root or group `adm`.
- **`qzop --status --json`** measures now: about 3 s, never more than 5 s.

`qzop --audit --json` is the same document with advice per finding and full detail.

The fields, their types and limits are published in
[`docs/schema`](docs/schema) (JSON Schema). `schema_version` 1.x only ever
adds fields; a changed or removed one makes it 2.0. The shape never depends on
the server: an unknown value is `null`, an empty list `[]`. Units are part of
the names (`_bytes`, `_ms`, `_pct`, `_per_s`, `_unix`).

| Group | What it is | Use it for |
|---|---|---|
| `config` | settings (sysctls, upstreams, mtu, caps) | drift between servers |
| `state` | how things are at this moment | gauges, alerts |
| `live_delta` | what happened in the measurement window (`live_delta.window_s`, about 2 s) | a look at one server |
| `boot_cumulative` | counters | rates between two polls |

The entries of `cpus[]`, `interfaces[]` (with `queues[]`) and `tunnels[]` carry
the same groups. `tunnels[]` has one entry per Backhaul unit, by its exact
systemd name.

**Rates**: (new − old) / (difference of `generated_at_unix`) of a
`boot_cumulative` counter, when all of these are the same in both documents,
otherwise the counter has begun again and that interval is skipped:

- `host.boot_id`, for every counter;
- `state.ifindex` of the interface; `handle` of a queue (and, where the kernel
  shows `0:`, also skip when a counter went down);
- `state.active_since_unix` of the tunnel for its own interface's counters;
- `boot_cumulative.dns.service_start_unix` for the DNS counters.

**Health of the data**: the age is now − `generated_at_unix`; alert when it
exceeds three times `refresh_interval_s`. `complete: false` (exit code 3) means
a part is missing: `errors[]` names the section and why (`deadline`, `failed`,
`not_root`), everything else in the document is good. A single command that hangs (`ss`,
`systemctl`, `nft`, ...) is stopped after 3 s and costs its own section only. The exit code never says
anything about the server's health; that is `health` and `findings`. The
document stays under 64 KiB; a list that had to be cut is named in `truncated`.

`queues[].queue` is the number of the TX queue, and `null` for the root qdisc. A
NIC with one queue has only that one entry (`null`, `fq`), which is complete;
with several queues the root (`mq`) comes first and each `fq` below it has its number.

Since schema 1.1, `qzop_commit` and `qzop_ref` say exactly what is installed, and
`converge` what its last run ended with: `result` (`ok`, `failed`, `never`),
`failed_steps`, `skipped_steps`, the `snapshot` to undo it, and `current`: `true`
only if the installed commit itself ran it and nothing failed.

Since schema 1.2, a vmxnet3 uplink has `rx_queues[]`: per RX queue its packets,
the loss for want of a receive buffer (`no_descriptor`: in the window, in the last
hours under `recent`, and in total) and how busy the CPU of its interrupt is.
`state.rx_loss_cause` says what the loss of the worst queue means (`none`, `ring`,
`rps`, `steal`, `memory`, `unknown`).

Since schema 1.3, `state.dns.intercepted` says whether the network answers DNS in
place of the resolvers, at least for names that are often filtered (Iran networks; `null` elsewhere).

Also since schema 1.3, `findings[]` is in the status document, too (`code`,
`severity`, `category`, `points`, `title`; the advice only in the audit), so
`health.critical: 1` always has a name. Match on `code`: it stays the same, titles
carry numbers and may be reworded.

Since schema 1.4, for monitoring that reads the file every few minutes:

- **Tunnels**: `state.last_restart_unix`, and in `state.last_exit` when and why the
  run before that ended (`reason`, exit `code`, `signal`). systemd forgets this
  when it starts the unit again, so qzop asks the journal: once per start, not on
  every tick. Packets next to the bytes, in total and per second.
- **Findings**: `id` names one finding (`backhaul_stalled:tunnel-7.service`; the
  `code` alone where there can be only one), `since_unix` is when the guardian first
  saw it. A finding that comes back within 15 minutes keeps its time; one that stays
  away longer is a new one. A reboot does not reset it.
- **The guardian itself**: `state.guardian.next_tick_unix` (the timer adds up to
  35 s) and `last_tick_duration_ms`.
- **The server**: `host.role_class` is `relay` for the role `iran-relay` and `foreign`
  for `kharej-exit`. `config_hash` is the same as long as the settings are: sysctls,
  resolvers and upstreams, opt-ins, guardian, log caps, every tunnel's config, MTU
  and queue length of the uplink. Compare it with the server's own last value; a
  new qzop version may change it, and `null` means that a part could not be read.
- **Shares with their base**: `state.dns.queries_total` for the DNS percentages;
  `interfaces[].live_delta.rx_packets` and `rx_no_descriptor` (vmxnet3: lost for want
  of a receive buffer) next to `config.rx_ring` and `rx_ring_max`;
  `live_delta.cpu.busiest_softirq_pct` for the one CPU that serves a busy queue.
- **`live_delta.window_s`** is measured, not assumed. Two seconds of every three
  minutes are a small sample, though: for a rate per hour use the difference of
  `boot_cumulative` between two polls (see **Rates**).

Since schema 1.5, connection floods: the finding `conn_flood` (one, whoever it is
about: the `id` has no address in it) and `state.flood`, with `sources[]` (`address`,
`connections`, `syn_recv`, `port`) for the addresses over a threshold and only for them,
the `busiest_connections` of any address, and how many `addresses` are connected. An
ordinary client's address is never in the document. `config.anti_flood` and
`state.anti_flood` say what `--anti-flood` is set to (`off`, `observe`, `enforce`),
whether it is `in_kernel`, and what it has let through and dropped. A flooder that is held at
the limit is an `INFO` without points: nobody has to do anything.

Since schema 1.6, tunnels that rebuild themselves: a Backhaul process that loses its
peer can delete its TUN and create it again without ending. Its users stall for seconds
each time, while its PID, `active_state` and `restarts` do not change. The guardian
compares the interface index of every tunnel with the last tick:
`tunnels[].state.interface_recreated` has `last_hour`, `last_24h` and `last_unix`, and the
finding `backhaul_interface_recreated:UNIT` is an `INFO` (1 point), a `WARN` from 3 times
an hour (4 points) and a `CRIT` from 6 (6 points). The numbers are lower bounds: two
between two ticks look like one. A restart of the service is not counted and starts them
again at 0; `null` means that the unit does not run or that no tick has seen it before.
Each tunnel is compared with itself only. The usual reason is packet loss between the two
servers: compare the tunnel's packets at both ends, and `ping` the peer.

Some numbers need care: `live_delta.cpu` leaves out what qzop itself used while it
measured: `idle_pct` counts it as idle and `qzop_self_pct` says how much it is.
`cpus[].live_delta.idle_pct` and `rx_queues[].live_delta.cpu_idle_pct` come straight from
the kernel, where qzop's use is not idle; their average + `qzop_self_pct` = `idle_pct`
(to within the milliseconds between the two readings). `boot_cumulative.udp.top_sockets` counts since each
socket was opened; the `log_*` counts of aborted TCP connections are lower
bounds (the kernel limits its own messages); `dns.stale_answers` is read at most every 30
minutes, because dnsmasq gives it only by writing to the journal.

A DNS server that does not answer shows as `state.dns.cache_answers` (dnsmasq)
or `upstream_answers`: `false`, with the latency `null`.

Not in any document: tunnel tokens, and the user names of failed logins (people
type passwords there). `--audit --compare --json` has a format of its own and is
not part of this schema.

## A recording at peak hour (`tools/qzop-capture.sh`)

One file, needs nothing of qzop, changes nothing on the server. It records for
a while and packs `header.json` (the server at the start and at the end),
`samples.jsonl` (one line per interval, real differences of counters) and
`summary.md` (percentiles, and what stands out) into one
`qzop-capture-<host>-<UTC>.tar.gz`.

```bash
sudo bash tools/qzop-capture.sh --duration 15m --background
```

Samples are taken at whole multiples of the interval, so captures of a relay
and of its exit that run at the same time fit together line by line.

| Option | |
|---|---|
| `--duration 15m` | 90s, 15m, 1h; at most 24h |
| `--interval 10` | seconds, 5 to 300 |
| `--out /tmp` | where the bundle goes |
| `--background` | detached; prints the PID, the log and how to stop it |
| `--include-top-ips` | names addresses with 250 connections or 100 half-open ones; the busiest others get a label (`src1`). Without it only numbers are written |

Ctrl-C, `kill -TERM`, 50 MiB of raw samples or less than 50 MiB of free disk end
it early, with a complete bundle.

- **Read-only.** No setting, rule, service, queue or ring is touched, and no
  process gets a signal. It writes to a directory of its own under `--out` and
  to `/run/qzop-capture`, both gone at the end. `tests/test_capture.sh` checks
  this under strace.
- **Private.** It never opens x-ui.db, configurations of xray, Backhaul and
  rtun, SSH keys, command lines or environments. Addresses of clients are
  counted in memory. A last gate replaces whatever looks like a public address,
  a link, a UUID or an e-mail address.
- **Cheap.** One awk per sample reads /proc; next to it run one `ethtool`, `tc`,
  `stat`, `ss` (and `nft` with `--anti-flood`), at nice 10 and idle I/O. What it
  used is in the summary.
- A counter that went back (restart, new interface) gives `null` and its name in
  `resets`.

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
├── state/metrics.tsv live metrics at snapshot time (for --audit --compare)
└── state/units.txt   units a module may stop/disable (e.g. an IDLE-BURNING tunnel)
```

Captured: `/etc/sysctl.conf` + `sysctl.d`, live sysctl values (net, vm, fs),
`resolv.conf` (symlink-aware), resolved/dnsmasq/journald configs, limits,
`system.conf`, `modules-load.d`, `logrotate.d`, `fstab`, `x-ui.db` (via the
SQLite online-backup API, integrity-checked), and every
backhaul unit file, drop-in directory and config file. (Not xray's
`config.json`: x-ui regenerates it from `x-ui.db` at every start.)

- Three pools, pruned separately, so automatic snapshots never evict yours:
  your own runs (`QZOP_BACKUP_KEEP`, 15), baselines (`QZOP_BASELINE_KEEP`, 3), and
  automatic ones, marked `[auto]` in `--list-backups` (guardian, DNS emergency,
  pre-rollback; `QZOP_GUARD_KEEP`, 10). `--rollback` / `latest` picks your newest
  own snapshot, never a guardian's; `undo` picks the newest pre-rollback one.
- Snapshots are built in a hidden staging directory and published with one `rename(2)`.
- Rollback verifies `SHA256SUMS` first and refuses a corrupted snapshot.
- It shows a plan (`--dry-run --diff`), asks for confirmation (`--yes` to skip),
  then takes a **pre-rollback safety snapshot**, so `qzop --rollback undo` reverts the rollback.
- A module's snapshot (`--tune-*`, `--apply`, the guardian) records that module's
  **scope** (`scope.tsv`: its files, sysctl keys, NIC settings, units). Rolling
  back to it, automatically or by hand, undoes only that: a failed disk run never
  touches x-ui, DNS or a tunnel. `--full` restores everything the snapshot holds;
  `--backup` and `--apply` baselines have no scope and are always full.
- A sysctl that `99-qzop-*.conf` in the snapshot sets goes back to that value,
  not to a drifted runtime value captured by chance (Backhaul_Premium's
  `auto_tuning` writing `cubic` / 268 MiB buffers a moment earlier).
- A rollback that did not complete is reported as such (`rollback-failed`,
  rc 1) and stops `--apply`; it is never shown as rolled back.
- Files are restored next to the target and renamed into place (atomic per file).
- Only runtime sysctl keys that differ are written back; txqueuelen, qdisc and RPS
  masks are restored for interfaces that still exist, and udev rules are reloaded.
- `x-ui.db` is **not** restored unless you pass `--include-db`: 3x-ui updates
  traffic counters in it continuously, so restoring it means restarting x-ui
  (users reconnect) and losing the traffic stats recorded since the snapshot.
  With `--include-db`, x-ui is stopped around the restore and stale WAL files
  are removed. A module that fails verification adds `--include-db` only when
  that very run had written `x-ui.db`.
- Other affected units get `try-restart`, which only restarts running ones.
  Unit drop-ins (e.g. `LimitNOFILE`) only trigger a `daemon-reload`: no restart.
- A file created after the snapshot is removed only if its name contains `qzop`.
  Files added by packages or admins are listed and kept.
- sshd, firewall rules of others, interfaces and packages are never touched. qzop's own
  nftables tables (MSS clamp, `--anti-flood`) go when the snapshot is from before them;
  a full rollback never switches the limits of `--anti-flood` on. Undoing
  `--anti-flood --revert` with `--rollback` does: they come back as they were.

## Module contract (Phases 2–5)

Modules live in `modules/NN-<id>.sh` and register with
`qz_module_register <id> <phase> <flag> <status> "<title>"`. They implement
`<id>_plan` (read-only, from fresh audit evidence), `<id>_apply`,
`<id>_verify` and `<id>_backup_roots`. The runner in `lib/modules.sh` enforces
root → lock → plan → confirm → snapshot → apply → verify, and rolls back
automatically when apply or verification fails: only what `<id>_backup_roots`
and the optional `<id>_rollback_scope` (sysctl keys, NIC settings) list. A module
that reverted one part itself while the rest is fine (one tunnel of several)
sets `QZ_MOD_PARTIAL` and the run ends "applied in part", rc 1. Every
module gets `--dry-run` (plan only) and `--verify` (read-only closed-loop
check). New files a module creates must contain `qzop` in their name.

## Development

```bash
shellcheck -x -s bash qzop install.sh lib/*.sh modules/*.sh tests/*.sh tools/*.sh
tests/lint_static.sh       # command lines that go wrong on the fleet's systems (sort -t, sysctl --system)
sudo tests/unit_kernel.sh  # pure calculations, boot-order simulation, mocked /proc/sys, udev text
tests/unit_dns.sh          # fake resolvers (Iran poisoning, SERVFAIL, dead), selection, dnsmasq stats, mocked x-ui.db
tests/unit_tunnels.sh      # PMTU search vs a scripted ping, mtu math, TOML patching, planning gates, IDLE-BURNING
sudo tests/unit_disk.sh    # journald cap, swap decision table, logrotate coverage, rendered stanzas (logrotate -d)
sudo tests/unit_guardian.sh  # backoff, rate limit, breaker + half-open, 2-of-3, stall hysteresis, SSH dead-man, JSON trail
sudo tests/unit_compare.sh   # compare verdicts/tolerances, baseline pruning, MSS table (nft -c)
sudo tests/test_update.sh  # updater: staging, corrupt/truncated archives, revert (QZOP_TEST_NETWORK=1 for GitHub)
tests/unit_drift.sh        # re-assert engine, fast path, snapshot pools, sticky keys, /etc/hosts, opt-ins
sudo tests/unit_net.sh      # packet path: fq flow_limit, snapshot formats, opt-in gates (fake tc)
sudo tests/unit_nicq.sh     # RX queues and the ring change: evidence, gates, scripts, who may confirm (fake ethtool)
tests/unit_capture.sh       # tools/qzop-capture.sh: differences, wraps, resets, redaction, summary (gawk and mawk)
sudo tests/test_capture.sh  # the same for real, 15 s captures side by side; strace: what it reads and writes
sudo tests/unit_shield.sh   # connections per address: who counts, who is exempt, the rules, refusals (fake ss and nft)
sudo tests/unit_json.sh     # JSON documents: published schema, hostile values, size and time limits, hung tools, privacy
sudo tests/unit_converge.sh # --converge: one step undone alone, saved values, strict no-op, lock hand-over
sudo tests/test_systemd.sh # test VM / CI only: 125 s network-online.target, x-ui untouched by foreign
                           # rollbacks, two tunnels + leftover units, dead upstreams, start hook with
                           # two tunnels + crash loop, renamed TUN, uninstall, opt-in lock + boot unit,
                           # flow_limit on a real sch_fq, log caps, stale DNS cache, ring change (timer,
                           # SSH sessions, udev, dead NIC at boot, silent driver failures),
                           # --anti-flood against real floods next to tunnels, rtun and SSH,
                           # new install, failing steps, upgrades from v1.0.4 and v2.0.0
sudo tests/smoke.sh        # test VM / CI only: really applies and rolls back Phases 2-5
                           # (fake TUN tunnels + a veth peer in a netns for --tune-tunnels,
                           #  --apply, guardian drift heal / breaker / dead-man / DNS fail-safe)
```

### Releasing

```bash
git tag -a v2.4.3 -m "qzop v2.4.3" && git push origin v2.4.3
```

The `release` workflow re-runs ShellCheck and the unit tests, checks that the
tag equals `QZOP_VERSION`, and publishes `qzop-v2.4.3.tar.gz`, `install.sh` and
`SHA256SUMS` on the GitHub release. A release created in the browser (which creates
the tag as well) keeps its text and gets the same files a few minutes later.

Supported and tested in CI: **Ubuntu 24.04 LTS and Ubuntu 26.04 LTS** (full
smoke on GitHub-hosted VMs with systemd, plus LXC-like containers without
systemd). Requires bash ≥ 4.4 (`--tune-dns` also needs `python3`); other
Debian-family releases may work but are not tested. Without systemd (containers, chroots), qzop reads unit files
directly and drives services through their init scripts.
