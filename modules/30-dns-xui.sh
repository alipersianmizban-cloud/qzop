#!/usr/bin/env bash
# shellcheck shell=bash
#
# qzop :: modules/30-dns-xui.sh  —  PHASE 3 (upcoming)
# ---------------------------------------------------------------------------
# Local DNS cache + 3x-ui/xray DNS hygiene. Inputs from the audit:
#   dns/latency/*/median_ms, dns/system_median_ms, dns/best_public
#       -> dnsmasq upstreams ordered by MEASURED latency, cache-size from RAM
#   dns/port53_listener, dns/systemd_resolved
#       -> coexist with or hand over from systemd-resolved (stub listener)
#   xray/dns, xray/freedom_strategy, xray/loglevel
#       -> patch xrayTemplateConfig in x-ui.db (online, transactional) so
#          xray uses the local cache + UseIPv4; panel restart only on change
# Writes ONLY: /etc/dnsmasq.d/qzop.conf, /etc/x-ui/x-ui.db (snapshotted via
#              SQLite backup API), resolv.conf (symlink preserved on rollback)
# ---------------------------------------------------------------------------
qz_module_register dns_xui 3 --tune-dns upcoming "dnsmasq cache + 3x-ui/xray DNS patch"

dns_xui_backup_roots() {
	printf 'auto\t%s\t-\n' /etc/dnsmasq.d/qzop.conf
}
dns_xui_plan() { return 3; }
dns_xui_apply() { return 3; }
dns_xui_verify() { return 3; }
