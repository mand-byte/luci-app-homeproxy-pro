#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# hp_net_wan_networks (runtime/net.sh): the networks whose coming up reloads the
# service, so that default-dns follows the resolver a reconnect brings.  It used
# to be the literal `wan`; on a router whose uplink has another name the reload
# never came and node names kept going to the previous resolver.
#
# Usage: sh tests/runtime/test_wan_networks.sh <repo-root>

ROOT="$(cd "${1:-.}" && pwd)"
FAILED=0

# The three OpenWrt helpers the function uses, answering from the variables each
# case sets: NET_<name> is a network's proto, ZONES lists the firewall zones and
# ZONE_<name> the networks of one.
uci() {
	case "$3" in
	network.*.proto) name="${3#network.}"; eval "printf '%s\n' \"\${NET_${name%.proto}:-}\"" ;;
	network.*) name="${3#network.}"; eval "[ -z \"\${NET_$name:-}\" ] || echo interface" ;;
	esac
}
config_load() { [ "$1" = "firewall" ]; }
config_foreach() { for zone in $ZONES; do "$1" "$zone" "$3"; done; }
config_get() {
	case "$3" in
	name) eval "$1=\"\$2\"" ;;
	network) eval "$1=\"\${ZONE_$2:-}\"" ;;
	esac
}

. "$ROOT/root/etc/homeproxy/scripts/runtime/net.sh"

expect() {
	got="$(hp_net_wan_networks | tr '\n' ' ')"
	if [ "$got" = "$2 " ]; then
		echo "PASS: $1: $2"
	else
		echo "FAIL: $1: got '$got', want '$2 '"
		FAILED=1
	fi
}

NET_wan=pppoe NET_wan6=dhcpv6 NET_lte=qmi NET_lan=static
ZONES="lan wan" ZONE_lan="lan" ZONE_wan="wan wan6 lte"
expect "a network called wan" "wan"

NET_wan='' NET_telecom=pppoe NET_telecom6=dhcpv6
ZONE_wan="telecom telecom6 lte"
expect "uplinks with other names, without the IPv6 companion" "telecom lte"

ZONE_wan="telecom6"
expect "an IPv6-only uplink" "telecom6"

ZONE_wan=""
expect "nothing to go by" "wan"

exit $FAILED
