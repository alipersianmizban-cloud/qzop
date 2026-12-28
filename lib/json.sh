#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: lib/json.sh  -  the JSON documents of --status and --audit (v2.0)
# ---------------------------------------------------------------------------
# One table (js_fields) describes every field of both documents. It is used
# twice, so the output and the published schema cannot drift apart:
#
#   js_render KIND < records  -> the JSON document
#   js_schema KIND            -> docs/schema/qzop-KIND-1.json (JSON Schema)
#
# A record is one line, "path<TAB>value" ("tunnels.0.config.mtu<TAB>1420").
# Rules the renderer enforces, whatever the collector sends:
#   * the shape never changes: a field without a record is null, a list [];
#   * a value that does not fit its type is null, never a string in its place;
#   * strings are escaped, control characters dropped, invalid UTF-8 removed,
#     long ones cut;
#   * a list longer than its limit is cut and named in "truncated"; so is
#     everything again, with halved limits, until the document is under 64 KiB.
# One awk and one iconv process, no jq, no python3.
#
# Compatibility: 1.x only ever adds fields. Removing one, renaming one or
# changing its type or meaning makes it 2.0.
# ---------------------------------------------------------------------------

[[ -n "${_QZOP_JSON_LOADED:-}" ]] && return 0
_QZOP_JSON_LOADED=1

JS_SCHEMA_VERSION="1.6"
: "${JS_MAX_BYTES:=65536}"

# PATH | TYPE | SCOPE | DESCRIPTION
#   TYPE   str int num bool  a scalar or null ("!": never null)
#          enum:a,b,c        a string of that list, or null
#          str:N int:N       a list of at most N scalars
#          list:N            a list of at most N objects (their fields: PATH[].x)
#   SCOPE  S in both documents, A in the audit only
js_fields() {
	cat <<'TABLE'
schema|str!|S|qzop.status or qzop.audit
schema_version|str!|S|1.x only adds fields; a breaking change makes it 2.0
qzop_version|str!|S|
qzop_commit|str!|S|the installed commit (40 hex digits), unknown for a manual copy
qzop_ref|str!|S|the branch, tag or commit it was installed from
generated_at|str!|S|when the measurement window ended, UTC (RFC 3339)
generated_at_unix|int!|S|the same as Unix time: now minus this is the age of the data
config_hash|str|S|16 hex digits: the same settings give the same hash. Of config.* (without tcp_mem_*, conntrack_max, cache_size and the log_caps reason), tunnels[].config of every unit, and name, mtu and txqueuelen of the uplink. A new qzop_version may change it as well; null = a part of the settings could not be read
source|enum!:live,guardian|S|live = measured for this call; guardian = written by the timer to /run/qzop/status.json
refresh_interval_s|int|S|how often the guardian rewrites the file; null for live
window_s|num|S|the same as live_delta.window_s
duration_ms|int|S|how long collecting took
complete|bool!|S|false = something is missing, see errors
errors|list:32|S|what is missing and why
errors[].section|str!|S|
errors[].code|enum!:deadline,failed,not_root|S|
errors[].detail|str|S|
truncated|str:20|S|lists that were cut to keep the document small, e.g. interfaces[].queues
converge.result|enum!:never,ok,failed|S|the last qzop --converge (also run by install.sh and --update); failed = a step was undone
converge.current|bool!|S|true = result is ok and it was the installed version that ran it
converge.version|str|S|
converge.commit|str|S|the qzop commit that ran it
converge.at_unix|int|S|when it last changed something, or first found nothing to do
converge.failed_steps|str:8|S|
converge.skipped_steps|str:8|S|left out by QZOP_CONVERGE_SKIP or --skip
converge.snapshot|str|S|undo with qzop --rollback ID; null = nothing had to be changed
host.hostname|str|S|
host.boot_id|str|S|changes at every boot: compare counters only between documents with the same boot_id
host.uptime_s|int|S|
host.os|str|S|
host.os_version|str|S|
host.kernel|str|S|
host.arch|str|S|
host.virtualization|str|S|
host.container|bool|S|
host.cpu_model|str|A|
host.vcpus|int|S|
host.effective_cpus|num|S|vcpus, or the cgroup CPU quota when that is lower
host.role|enum:iran-relay,kharej-exit,mixed,unknown|S|
host.role_class|enum:relay,foreign,mixed,unknown|S|relay = role iran-relay, foreign = role kharej-exit
host.role_confidence|enum:high,medium,low,none,override|S|override = set with --role or QZOP_ROLE
health.score|int|S|0 to 100
health.grade|enum:A,B,C,D,F|S|
health.critical|int|S|number of findings
health.warning|int|S|
health.info|int|S|
health.categories|list:8|A|
health.categories[].name|str|A|
health.categories[].score|int|A|
health.categories[].max|int|A|
config.kernel.managed_by_qzop|bool|S|
config.kernel.congestion_control|str|S|
config.kernel.default_qdisc|str|S|
config.kernel.tcp_slow_start_after_idle|bool|S|
config.kernel.tcp_mtu_probing|int|S|
config.kernel.rmem_default_bytes|int|S|receive buffer of a new UDP socket
config.kernel.rmem_max_bytes|int|S|
config.kernel.wmem_max_bytes|int|S|
config.kernel.tcp_max_orphans|int|S|
config.kernel.tcp_mem_pressure_pages|int|S|
config.kernel.tcp_mem_max_pages|int|S|
config.kernel.netdev_max_backlog|int|S|
config.kernel.netdev_budget|int|S|
config.kernel.netdev_budget_usecs|int|S|
config.kernel.conntrack_max|int|S|
config.kernel.swappiness|int|S|
config.opt_ins.udp_rcvbuf|bool|S|--tune-kernel --udp-rcvbuf
config.opt_ins.max_orphans|bool|S|--tune-kernel --max-orphans
config.opt_ins.nic_ring|bool|S|--nic-ring, confirmed
config.opt_ins.rps_tun_interfaces|str:16|S|--tune-kernel --rps-tun
config.opt_ins.anti_flood|bool|S|--anti-flood, limiting or only counting
config.anti_flood.mode|enum:off,observe,enforce|S|observe = counts and drops nothing
config.anti_flood.max_connections|int|S|per outside address, at the same time
config.anti_flood.new_per_second|int|S|new connections per outside address
config.anti_flood.burst|int|S|so many at once before new_per_second counts
config.anti_flood.penalty_s|int|S|0 = none
config.dns.managed_by_qzop|bool|S|
config.dns.resolvers|str:8|S|nameservers in resolv.conf
config.dns.upstreams|str:8|S|servers qzop gave to dnsmasq
config.dns.cache_size|int|S|entries
config.dns.stale_cache_s|int|S|how old an expired answer may be served; 0 = off
config.guardian.installed|bool|S|
config.guardian.interval_s|int|S|
config.guardian.fast_path|bool|S|
config.log_caps.managed|bool|S|size caps for btmp, syslog and kern.log
config.log_caps.reason_code|enum:active,disabled,no_logrotate,no_log_files,already_capped,not_configured|S|
config.log_caps.reason|str|S|the same in words
config.log_caps.files|list:8|S|
config.log_caps.files[].path|str|S|
config.log_caps.files[].cap_bytes|int|S|
state.cpu.load1|num|S|
state.cpu.load5|num|S|
state.cpu.load15|num|S|
state.cpu.load1_per_core|num|S|
state.memory.total_bytes|int|S|
state.memory.available_bytes|int|S|
state.memory.available_pct|num|S|
state.memory.swap_total_bytes|int|S|
state.memory.swap_used_bytes|int|S|
state.disk.root_total_bytes|int|S|
state.disk.root_available_bytes|int|S|
state.disk.root_used_pct|num|S|
state.disk.root_inodes_used_pct|num|S|
state.disk.journald_bytes|int|S|
state.disk.var_log_bytes|int|S|
state.disk.btmp_bytes|int|S|null = the file does not exist
state.kernel.drifted_keys|str:32|S|settings that differ from what qzop saved, as key(live->saved)
state.kernel.ring_change_unconfirmed|bool|S|a --nic-ring change waits for --confirm
state.tcp.established|int|S|
state.tcp.time_wait|int|S|
state.tcp.syn_recv|int|S|half-open: a SYN came in, the handshake is not finished
state.tcp.orphans|int|S|limit: config.kernel.tcp_max_orphans
state.tcp.memory_pages|int|S|limits: config.kernel.tcp_mem_*
state.tcp.rtt_p50_ms|num|S|
state.tcp.rtt_p90_ms|num|S|
state.tcp.abort_cause|enum:none,orphans,tcp_mem,both,unknown|S|what the kernel log blames for boot_cumulative.tcp.abort_on_memory; unknown = aborts counted, no log line left
state.flood.addresses|int|S|outside addresses connected to a port something here listens on; private networks do not count
state.flood.busiest_connections|int|S|what the busiest of them holds; tunnel and SSH ports, tunnel ends and allowed addresses do not count
state.flood.sources|list:5|S|those with very many connections (250, or 100 half-open), most first: finding conn_flood
state.flood.sources[].address|str|S|IPv4, or an IPv6 /64
state.flood.sources[].connections|int|S|half-open ones included
state.flood.sources[].syn_recv|int|S|
state.flood.sources[].port|int|S|the local port with most of them
state.anti_flood.in_kernel|bool|S|the rules are loaded; null = not set up, or nft did not answer
state.anti_flood.passed|int|S|new connections it looked at since the rules were loaded or changed
state.anti_flood.over_max_connections|int|S|... over max_connections: dropped, in mode observe only counted
state.anti_flood.over_rate|int|S|... over new_per_second, the same
state.anti_flood.in_penalty|int|S|... of an address in its penalty, the same
state.anti_flood.limited_addresses|int|S|addresses that went over a limit in the last 24 hours
state.conntrack.loaded|bool|S|
state.conntrack.entries|int|S|
state.conntrack.used_pct|num|S|
state.dns.service_active|bool|S|
state.dns.resolv_conf_ok|bool|S|the first nameserver is the local cache
state.dns.cache_answers|bool|S|a test query to 127.0.0.1 was answered; null = not asked (no python3, --quick)
state.dns.cache_latency_ms|num|S|a name the cache already has
state.dns.upstream|str|S|the server upstream_latency_ms was measured at
state.dns.upstream_answers|bool|S|
state.dns.upstream_latency_ms|num|S|
state.dns.answered_without_waiting_pct|num|S|from cache or stale cache, since dnsmasq started
state.dns.stale_pct|num|S|the stale part of it
state.dns.queries_total|int|S|how many queries these two shares are taken from: all since dnsmasq started (boot_cumulative.dns.service_start_unix)
state.dns.intercepted|bool|S|192.0.2.1, an address no server has, answered a DNS query for one of a few names that are often filtered: the network answers in place of the resolvers, at least for such names, so another upstream does not help. Measured about every 30 min; null = not asked (not an Iran network, no local cache, no python3, --quick)
state.ssh.failed_logins_per_hour|num|S|from btmp, over at most the last 24 hours
state.ssh.failed_logins_sampled|int|S|
state.ssh.sample_hours|num|S|
state.ssh.source_count|int|S|different addresses in the sample
state.guardian.timer_active|bool|S|
state.guardian.last_tick_unix|int|S|
state.guardian.last_tick_status|enum:ok,deadman,busy|S|busy = skipped, another qzop run held the lock
state.guardian.last_tick_duration_ms|int|S|from its start until this document was written
state.guardian.next_tick_unix|int|S|when the timer is due again: refresh_interval_s after the end of the last tick; it may start up to 35 s later. In the past by more than that = the guardian does not run. null = no active timer, or not known after a tick by hand
state.guardian.ssh_deadman|bool|S|true = tripped: every automatic action is frozen
state.guardian.checks|list:8|S|
state.guardian.checks[].name|str|S|
state.guardian.checks[].status|enum:ok,healed,drift,fail,unmanaged|S|
state.guardian.checks[].detail|str|S|
state.guardian.breakers|list:16|S|resources the guardian does not act on right now
state.guardian.breakers[].resource|str|S|
state.guardian.breakers[].state|enum:frozen,half-open,backoff|S|
state.guardian.breakers[].until_unix|int|S|
state.guardian.breakers[].failures|int|S|
state.guardian.breakers[].reason|str|S|
state.guardian.fast_path.repairs_24h|int|S|
state.guardian.fast_path.last_unix|int|S|
state.xray.installed|bool|S|
state.xray.service_active|bool|S|
state.xray.processes|int|S|
state.xray.rss_bytes|int|S|
state.xray.established|int|S|
state.tunnels.live|int|S|
state.tunnels.idle|int|S|
state.tunnels.down|int|S|
state.tunnels.leftover|int|S|
state.tunnels.disabled|int|S|
live_delta.window_s|num|S|seconds between the two readings all counters under live_delta come from, to 0.01 s. For rates over minutes or hours take the difference of two polls of boot_cumulative instead: this window is about 2 s of every refresh_interval_s
live_delta.cpu.user_pct|num|S|
live_delta.cpu.system_pct|num|S|
live_delta.cpu.iowait_pct|num|S|
live_delta.cpu.softirq_pct|num|S|
live_delta.cpu.busiest_softirq_pct|num|S|of the CPU that spends most time in softirq: one full CPU limits the NIC queue it serves
live_delta.cpu.steal_pct|num|S|
live_delta.cpu.idle_pct|num|S|what qzop itself used while it measured counts as idle here: the average of cpus[].live_delta.idle_pct plus qzop_self_pct
live_delta.cpu.qzop_self_pct|num|S|of all CPUs together: used by qzop itself while it measured; contained in idle_pct, not in user_pct and system_pct
live_delta.cpu.busiest_ksoftirqd_pct|num|S|of one core
live_delta.softnet.packets|int|S|
live_delta.softnet.dropped|int|S|
live_delta.softnet.squeezed|int|S|
live_delta.tcp.segments_out|int|S|
live_delta.tcp.retransmits|int|S|
live_delta.tcp.retransmit_pct|num|S|
live_delta.tcp.listen_overflows|int|S|
live_delta.tcp.abort_on_memory|int|S|
live_delta.udp.datagrams_in|int|S|
live_delta.udp.rcvbuf_errors|int|S|
live_delta.ip.out_discards|int|S|
live_delta.xray.cpu_pct|num|S|of one core
live_delta.xray.io_bytes_per_s|int|S|
boot_cumulative.softnet.packets|int|S|
boot_cumulative.softnet.dropped|int|S|
boot_cumulative.softnet.squeezed|int|S|
boot_cumulative.tcp.segments_out|int|S|
boot_cumulative.tcp.retransmits|int|S|
boot_cumulative.tcp.retransmit_pct|num|S|
boot_cumulative.tcp.listen_overflows|int|S|
boot_cumulative.tcp.abort_on_memory|int|S|TCPAbortOnMemory: orphans and tcp_mem together
boot_cumulative.tcp.log_too_many_orphans|int|S|kernel log lines, rate limited by the kernel: at least this many
boot_cumulative.tcp.log_out_of_tcp_mem|int|S|the same for tcp_mem
boot_cumulative.udp.datagrams_in|int|S|
boot_cumulative.udp.rcvbuf_errors|int|S|
boot_cumulative.udp.top_sockets|list:5|S|sockets with the most drops; each counts since it was opened
boot_cumulative.udp.top_sockets[].process|str|S|
boot_cumulative.udp.top_sockets[].port|int|S|
boot_cumulative.udp.top_sockets[].drops|int|S|
boot_cumulative.udp.top_sockets[].rcvbuf_bytes|int|S|
boot_cumulative.ip.out_discards|int|S|
boot_cumulative.conntrack.dropped|int|S|
boot_cumulative.conntrack.early_dropped|int|S|
boot_cumulative.conntrack.insert_failed|int|S|
boot_cumulative.memory.oom_kills|int|S|
boot_cumulative.dns.counted_from|enum:service_start|S|
boot_cumulative.dns.service_start_unix|int|S|dnsmasq's start: another value means the counters began again
boot_cumulative.dns.answered_from_cache|int|S|
boot_cumulative.dns.forwarded|int|S|
boot_cumulative.dns.stale_answers|int|S|
boot_cumulative.dns.stale_answers_at_unix|int|S|when stale_answers was read (at most every 30 minutes)
cpus|list:64|S|
cpus[].cpu|int|S|
cpus[].live_delta.softirq_pct|num|S|
cpus[].live_delta.idle_pct|num|S|as the kernel counts it: what qzop itself used is not idle here
cpus[].live_delta.softnet_packets|int|S|
cpus[].live_delta.softnet_dropped|int|S|
cpus[].live_delta.softnet_squeezed|int|S|
cpus[].boot_cumulative.softnet_packets|int|S|
cpus[].boot_cumulative.softnet_dropped|int|S|
cpus[].boot_cumulative.softnet_squeezed|int|S|
interfaces|list:32|S|the uplink, other physical devices and tunnels
interfaces[].name|str!|S|
interfaces[].role|enum:uplink,physical,tunnel|S|
interfaces[].kind|str|S|ether, tun, gre, ...
interfaces[].driver|str|S|
interfaces[].config.mtu|int|S|
interfaces[].config.txqueuelen|int|S|
interfaces[].config.qdisc|str|S|root qdisc
interfaces[].config.rx_queues|int|S|
interfaces[].config.tx_queues|int|S|
interfaces[].config.rx_ring|int|S|
interfaces[].config.rx_ring_max|int|S|
interfaces[].config.tx_ring|int|S|
interfaces[].config.tx_ring_max|int|S|
interfaces[].state.up|bool|S|
interfaces[].state.rx_queues_active|int|S|vmxnet3 uplink: fewer than config.rx_queues = the driver gave some up for want of memory, until the next reboot
interfaces[].state.rx_loss_cause|enum:none,ring,rps,steal,memory,unknown|S|vmxnet3 uplink, why the worst RX queue lost packets now or in the last 10 hours: ring = bursts, its CPU has time left; rps = its CPU is full; steal = the hypervisor does not run it
interfaces[].state.ifindex|int|S|changes when the interface is created again: its counters restart
interfaces[].live_delta.rx_bytes_per_s|int|S|
interfaces[].live_delta.tx_bytes_per_s|int|S|
interfaces[].live_delta.rx_packets_per_s|int|S|
interfaces[].live_delta.tx_packets_per_s|int|S|
interfaces[].live_delta.rx_packets|int|S|in live_delta.window_s, like rx_dropped
interfaces[].live_delta.tx_packets|int|S|
interfaces[].live_delta.rx_no_descriptor|int|S|vmxnet3 uplink: packets lost because no receive buffer was free, sum of rx_queues[]; not in rx_dropped
interfaces[].live_delta.rx_dropped|int|S|
interfaces[].live_delta.tx_dropped|int|S|
interfaces[].live_delta.rx_errors|int|S|
interfaces[].live_delta.tx_errors|int|S|
interfaces[].live_delta.fq_flows_plimit|int|S|sum over the queues
interfaces[].boot_cumulative.counted_from|enum:interface_creation|S|
interfaces[].boot_cumulative.rx_bytes|int|S|
interfaces[].boot_cumulative.tx_bytes|int|S|
interfaces[].boot_cumulative.rx_packets|int|S|
interfaces[].boot_cumulative.tx_packets|int|S|
interfaces[].boot_cumulative.rx_dropped|int|S|
interfaces[].boot_cumulative.tx_dropped|int|S|
interfaces[].boot_cumulative.rx_errors|int|S|
interfaces[].boot_cumulative.tx_errors|int|S|
interfaces[].boot_cumulative.fq_flows_plimit|int|S|sum over the queues, counted from their creation
interfaces[].boot_cumulative.rx_no_descriptor|int|S|vmxnet3 "pkts rx OOB": no free receive buffer
interfaces[].boot_cumulative.rx_alloc_failed|int|S|vmxnet3
interfaces[].boot_cumulative.tx_ring_full|int|S|vmxnet3
interfaces[].rx_queues|list:32|S|vmxnet3 uplink only: one entry per RX queue the driver runs; one flow (a tunnel's outer packets) always lands on one of them
interfaces[].rx_queues[].queue|int|S|
interfaces[].rx_queues[].cpu|int|S|the CPU of its interrupt
interfaces[].rx_queues[].live_delta.packets_per_s|int|S|
interfaces[].rx_queues[].live_delta.no_descriptor|int|S|packets lost because no receive buffer was free
interfaces[].rx_queues[].live_delta.alloc_failed|int|S|
interfaces[].rx_queues[].live_delta.cpu_softirq_pct|int|S|of that CPU
interfaces[].rx_queues[].live_delta.cpu_idle_pct|int|S|as the kernel counts it: what qzop itself used is not idle here
interfaces[].rx_queues[].live_delta.cpu_steal_pct|int|S|
interfaces[].rx_queues[].recent.seconds|int|S|how far back the next two reach, at most 10 hours (the guardian takes a sample every 30 minutes)
interfaces[].rx_queues[].recent.packets|int|S|
interfaces[].rx_queues[].recent.no_descriptor|int|S|
interfaces[].rx_queues[].boot_cumulative.packets|int|S|
interfaces[].rx_queues[].boot_cumulative.no_descriptor|int|S|
interfaces[].queues|list:64|S|one entry per qdisc; an mq root counts its children again
interfaces[].queues[].queue|int|S|TX queue number; null for the root qdisc: on a single-queue NIC that is the only entry
interfaces[].queues[].kind|str|S|
interfaces[].queues[].handle|str|S|changes when the qdisc is created again: its counters restart
interfaces[].queues[].flow_limit|int|S|fq only
interfaces[].queues[].limit|int|S|
interfaces[].queues[].backlog_packets|int|S|
interfaces[].queues[].live_delta.packets|int|S|
interfaces[].queues[].live_delta.dropped|int|S|
interfaces[].queues[].live_delta.flows_plimit|int|S|
interfaces[].queues[].live_delta.flows_plimit_per_s|num|S|
interfaces[].queues[].boot_cumulative.counted_from|enum:qdisc_creation|S|
interfaces[].queues[].boot_cumulative.packets|int|S|
interfaces[].queues[].boot_cumulative.dropped|int|S|
interfaces[].queues[].boot_cumulative.flows_plimit|int|S|drops because one flow had flow_limit packets queued
tunnels|list:32|S|one entry per Backhaul unit, by its exact systemd name
tunnels[].unit|str!|S|
tunnels[].class|enum:live,idle,burning,down,leftover,disabled|S|leftover = its interface or config belongs to another, running unit
tunnels[].config.enabled|bool|S|
tunnels[].config.mode|enum:server,client,unknown|S|
tunnels[].config.transport|str|S|
tunnels[].config.mtu|int|S|
tunnels[].config.peer|str|S|
tunnels[].config.config_file|str|S|
tunnels[].config.config_found|bool|S|
tunnels[].config.start_hook|bool|S|qzop-reassert@ runs at every start of this unit
tunnels[].state.verdict|enum:LIVE,IDLE,IDLE-BURNING,STALLED,FAILED,CRASH-LOOP,STOPPED,DISABLED,UNKNOWN|S|
tunnels[].state.active_state|str|S|systemd ActiveState
tunnels[].state.sub_state|str|S|systemd SubState
tunnels[].state.main_pid|int|S|
tunnels[].state.active_since_unix|int|S|
tunnels[].state.last_restart_unix|int|S|when it was last started again since the boot, by systemd (Restart=) or by hand; null = not since the boot, or not known
tunnels[].state.last_exit.at_unix|int|S|when its last run ended. All of last_exit is null when none has ended since the boot, or the journal no longer has it
tunnels[].state.last_exit.reason|enum:clean,exit-code,signal,core-dump,oom-kill,watchdog,timeout,start-limit-hit,protocol,resources,other|S|the Result systemd gave it; clean = stopped or restarted on request, or exit code 0
tunnels[].state.last_exit.code|int|S|exit code of the process; null when a signal ended it or it is not known
tunnels[].state.last_exit.signal|str|S|e.g. SIGKILL
tunnels[].state.interfaces|str:8|S|names; their queues are in interfaces[]
tunnels[].state.interface_recreated.last_hour|int|S|how often its interface was created again while the unit kept running, as the guardian's ticks saw it: at least so many times. A restart of the unit begins at 0. null = not known: it does not run, or no tick has seen it before. Finding backhaul_interface_recreated
tunnels[].state.interface_recreated.last_24h|int|S|the same for the last 24 hours
tunnels[].state.interface_recreated.last_unix|int|S|the tick that saw the last one; null = none in the last 24 hours
tunnels[].state.mtu|int|S|of the interface
tunnels[].state.established|int|S|TCP connections of the process
tunnels[].state.rss_bytes|int|S|
tunnels[].state.leftover_of|str|S|
tunnels[].state.mss_clamp.active|bool|S|
tunnels[].state.mss_clamp.ipv4|int|S|null while active = follows the route MTU
tunnels[].state.mss_clamp.ipv6|int|S|
tunnels[].live_delta.rx_bytes_per_s|int|S|
tunnels[].live_delta.tx_bytes_per_s|int|S|
tunnels[].live_delta.rx_packets_per_s|int|S|
tunnels[].live_delta.tx_packets_per_s|int|S|
tunnels[].live_delta.rx_dropped|int|S|
tunnels[].live_delta.tx_dropped|int|S|
tunnels[].live_delta.cpu_pct|num|S|of one core
tunnels[].live_delta.io_bytes_per_s|int|S|
tunnels[].boot_cumulative.counted_from|enum:interface_creation|S|for the byte, packet and drop counters
tunnels[].boot_cumulative.rx_bytes|int|S|
tunnels[].boot_cumulative.tx_bytes|int|S|
tunnels[].boot_cumulative.rx_packets|int|S|
tunnels[].boot_cumulative.tx_packets|int|S|
tunnels[].boot_cumulative.rx_dropped|int|S|
tunnels[].boot_cumulative.tx_dropped|int|S|
tunnels[].boot_cumulative.restarts|int|S|systemd NRestarts
findings|list:48|S|most severe first: what health.critical, .warning and .info count
findings[].id|str|S|this one finding, for as long as it is there: its code, or code:subject where one kind can be there more than once (the unit, the interface, ...)
findings[].code|str|S|short name of the kind of finding; stays the same between versions, the title does not
findings[].since_unix|int|S|when the guardian first saw this id; a gap of up to 15 minutes does not end it. null = no guardian tick has seen it yet
findings[].severity|enum:CRIT,WARN,INFO|S|
findings[].category|str|S|
findings[].points|int|S|taken off the score
findings[].title|str|S|
findings[].recommendation|str|A|
audit.role_signals|str:24|A|
audit.sysctl|list:48|A|
audit.sysctl[].key|str|A|
audit.sysctl[].value|str|A|
audit.dns_benchmark|list:8|A|empty with --quick
audit.dns_benchmark[].resolver|str|A|
audit.dns_benchmark[].system|bool|A|the resolver this host uses
audit.dns_benchmark[].median_ms|num|A|null = no answer
audit.dns_benchmark[].failures|int|A|of 3 queries
audit.path_mtu|list:16|A|empty with --quick or --no-pmtu
audit.path_mtu[].target|str|A|
audit.path_mtu[].result|enum:measured,blocked,unknown|A|blocked = no reply to ping
audit.path_mtu[].mtu|int|A|
audit.largest_logs|list:5|A|
audit.largest_logs[].path|str|A|
audit.largest_logs[].bytes|int|A|
audit.login_sources|list:5|A|failed SSH logins, most first
audit.login_sources[].address|str|A|
audit.login_sources[].failures|int|A|in the sample of state.ssh
audit.processes|list:32|A|xray and Backhaul processes
audit.processes[].name|str|A|
audit.processes[].pid|int|A|
audit.processes[].open_files|int|A|
audit.processes[].open_files_limit|int|A|
audit.xray.freedom_strategy|str|A|
audit.xray.dns_servers|str:8|A|empty = xray uses the OS resolver
audit.xray.log_level|str|A|
audit.xray.inbounds|int|A|
audit.xray.inbound_protocols|str:16|A|
audit.xray.outbound_protocols|str:16|A|
TABLE
}

# js_awk MODE(render|schema) KIND -> records on stdin (render)
_js_awk() {
	LC_ALL=C awk -F'|' -v mode="$1" -v kind="$2" -v maxbytes="$JS_MAX_BYTES" -v ver="$JS_SCHEMA_VERSION" '
	# --- the field table -> a tree -----------------------------------------
	# node "a.b[].c"; kid[node, i] = child node; key[node] = its name
	function add(path, type, desc,   parent, name, p) {
		p = match(path, /[^.]*$/)
		name = substr(path, p)
		parent = (p > 1) ? substr(path, 1, p - 2) : ""
		if (parent != "" && !(parent in T)) {
			# "a.b[]" is the item object of the list "a.b": never a child itself
			if (parent ~ /\[\]$/) T[parent] = "object"
			else add(parent, "object", "")
		}
		T[path] = type; D[path] = desc; key[path] = name
		kid[parent, ++nkid[parent]] = path
	}
	function esc(s) {
		gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s)
		gsub(/[\001-\037\177]/, " ", s)
		return "\"" s "\""
	}
	function inlist(v, l,   n, a, i) {
		n = split(l, a, ",")
		for (i = 1; i <= n; i++) if (a[i] == v) return 1
		return 0
	}
	function scalar(t, v, seen,   s) {
		s = value(t, v, seen)
		if (s != "null" || t !~ /^[a-z]+!/) return s
		# a field documented as never null
		if (t ~ /^int/) return "0"
		if (t ~ /^bool/) return "false"
		if (t ~ /^enum/) { sub(/^enum!:/, "", t); sub(/,.*/, "", t); return esc(t) }
		return "\"\""
	}
	function value(t, v, seen,   s, neg) {
		if (!seen) return "null"
		if (t ~ /^bool/) {
			if (v ~ /^(1|yes|true)$/) return "true"
			if (v ~ /^(0|no|false)$/) return "false"
			return "null"
		}
		if (t ~ /^(int|num)/) {
			if (v !~ /^-?[0-9]+(\.[0-9]+)?$/) return "null"
			neg = ""; if (substr(v, 1, 1) == "-") { neg = "-"; v = substr(v, 2) }
			if (t ~ /^int/) sub(/\..*/, "", v)
			sub(/^0+/, "", v); if (v == "" || v ~ /^\./) v = "0" v
			return (v ~ /^[0.]+$/ ? "" : neg) v
		}
		if (t ~ /^enum/) {
			s = t; sub(/^enum!?:/, "", s)
			return inlist(v, s) ? esc(v) : "null"
		}
		if (v == "" || v == "?") return "null"
		if (length(v) > 240) v = substr(v, 1, 240) "..."
		return esc(v)
	}
	function limit(t,   n) {
		n = t; sub(/^[^:]*:/, "", n)
		n = (t == T["truncated"]) ? n + 0 : int(n / scale)
		return n < 1 ? 1 : n
	}
	function emit(node, d, depth,   t, o, i, n, m, k, item) {
		t = T[node]
		if (t == "object") {
			o = "{"
			for (i = 1; i <= nkid[node]; i++) {
				k = kid[node, i]
				o = o (i > 1 ? "," : "") (depth == 0 ? "\n" : "") esc(key[k]) ":" emit(k, d == "" ? key[k] : d "." key[k], depth + 1)
			}
			return o (depth == 0 ? "\n" : "") "}"
		}
		if (t ~ /^(list|str|int):[0-9]+$/) {
			n = cnt[d] + 0; m = limit(t)
			if (n > m) n = m
			o = "["; item = t; sub(/:.*/, "", item)
			for (i = 0; i < n; i++) {
				if (item == "list") k = (depth == 1 ? "\n " : "") emit(node "[]", d "." i, depth + 1)
				else if ((k = scalar(item, V[d "." i], (d "." i) in V)) == "null") continue
				o = o (o == "[" ? "" : ",") k
			}
			return o "]"
		}
		return scalar(t, V[d], d in V)
	}
	function lists(   d, s, n, cut) { # which lists are too long at this scale
		cnt["truncated"] = 0
		for (d in cnt) {
			if (d == "truncated") continue
			s = d; gsub(/\.[0-9]+\./, "[].", s)
			if (T[s] !~ /^(list|str|int):/ || cnt[d] <= limit(T[s]) || cut[s]++) continue
			n = cnt["truncated"]++
			V["truncated." n] = s
		}
	}
	# --- JSON Schema ---------------------------------------------------------
	function sch(node, ind,   t, o, i, k, req, base, nul) {
		t = T[node]
		if (t == "object") {
			o = "{\"type\": \"object\",\n" ind "  \"required\": ["
			for (i = 1; i <= nkid[node]; i++) o = o (i > 1 ? ", " : "") esc(key[kid[node, i]])
			o = o "],\n" ind "  \"properties\": {"
			for (i = 1; i <= nkid[node]; i++) {
				k = kid[node, i]
				o = o (i > 1 ? "," : "") "\n" ind "    " esc(key[k]) ": " sch(k, ind "    ")
			}
			return o "\n" ind "  }}"
		}
		o = (D[node] != "") ? "\"description\": " esc(D[node]) ", " : ""
		if (t ~ /^(list|str|int):[0-9]+$/) {
			k = t; sub(/^[^:]*:/, "", k); base = t; sub(/:.*/, "", base)
			o = "{" o "\"type\": \"array\", \"maxItems\": " k ", \"items\": "
			if (base == "list") return o sch(node "[]", ind) "}"
			return o "{\"type\": \"" (base == "int" ? "integer" : "string") "\"}}"
		}
		nul = (t !~ /^[a-z]+!/)
		if (t ~ /^enum/) {
			k = t; sub(/^enum!?:/, "", k); n = split(k, E, ",")
			o = "{" o "\"enum\": ["
			for (i = 1; i <= n; i++) o = o (i > 1 ? ", " : "") esc(E[i])
			return o (nul ? ", null" : "") "]}"
		}
		base = t; sub(/!$/, "", base)
		base = (base == "int") ? "integer" : (base == "num") ? "number" : (base == "bool") ? "boolean" : "string"
		return "{" o "\"type\": " (nul ? "[\"" base "\", \"null\"]" : "\"" base "\"") "}"
	}
	BEGIN { T[""] = "object"; scale = 1 }
	FNR == NR {
		if (NF >= 3 && ($3 == "S" || kind == "audit")) add($1, $2, $4)
		next
	}
	mode == "render" {
		p = index($0, "\t"); if (!p) next
		d = substr($0, 1, p - 1); V[d] = substr($0, p + 1)
		# the length of every list this path runs through
		n = split(d, a, "."); pre = a[1]
		for (i = 2; i <= n; i++) {
			if (a[i] ~ /^[0-9]+$/ && a[i] + 1 > cnt[pre] + 0) cnt[pre] = a[i] + 1
			pre = pre "." a[i]
		}
	}
	END {
		if (mode == "schema") {
			s = sch("", "")
			sub(/^\{/, "{\"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"title\": \"qzop." kind " " ver "\",\n  ", s)
			print s
			exit
		}
		for (;;) {
			lists()
			s = emit("", "", 0)
			if (length(s) < maxbytes - 1 || scale >= 64) break
			scale *= 2
		}
		print s
	}' <(js_fields) "${3:-/dev/null}"
}

# js_render KIND < records: one JSON document, always UTF-8. A multi-byte
# character cut in half, or a name in another encoding, is dropped by iconv.
js_render() {
	if have iconv; then
		_js_awk render "$1" /dev/stdin | { iconv -c -f UTF-8 -t UTF-8 2>/dev/null || true; }
	else
		_js_awk render "$1" /dev/stdin | LC_ALL=C tr -d '\200-\377'
	fi
}

js_schema() { _js_awk schema "$1" /dev/null; }
