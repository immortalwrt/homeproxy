#!/bin/sh
# Started in background by the homeproxy init script: wait for sing-box's DNS
# port to be listening, then hand dnsmasq over to it. If sing-box never comes
# up, do nothing so that LAN DNS stays functional.
dns_port="$(uci -q get homeproxy.infra.dns_port || echo 5333)"
for _i in $(seq 1 40); do
	if netstat -lnu 2>/dev/null | grep -q ":${dns_port} "; then
		/etc/init.d/homeproxy dns_hijack >/dev/null 2>&1
		exit 0
	fi
	sleep 1
done
logger -t homeproxy "sing-box DNS port ${dns_port} not ready in 40s; DNS hijack skipped"
exit 0
