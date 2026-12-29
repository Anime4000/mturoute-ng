#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Runs mturoute through real routers in network namespaces, without root:
#
#   a --1500-- r1 --1400-- r2 --1500-- b        b2: like b, but r2 drops the
#                                               "too big" case silently
#
# usage: netns.sh <mturoute>      RUN=<emulator> for a cross build
set -eu
if [ -z "${MTR_IN_NS:-}" ]; then
	BIN=$(realpath "$1")
	export BIN MTR_IN_NS=1
	exec unshare -Urnm sh "$0"
fi

mount -t tmpfs none /run
for n in r1 r2 b; do ip netns add $n; done
link() { # ns1 if1 ns2 if2 mtu
	ip link add "$2" mtu "$5" type veth peer name "$4" mtu "$5"
	for p in "$1 $2" "$3 $4"; do
		set -- $p
		[ "$1" = a ] || ip link set "$2" netns "$1"
	done
}
link a ab r1 r1a 1500
link r1 r1b r2 r2a 1400
link r2 r2b b b0 1500

in_ns() { n=$1; shift; if [ "$n" = a ]; then "$@"; else ip netns exec "$n" "$@"; fi; }
conf() { # ns if v4 v6
	in_ns "$1" ip addr add "$3" dev "$2"
	in_ns "$1" ip addr add "$4" dev "$2" nodad
	in_ns "$1" ip link set "$2" up
}
for n in a r1 r2 b; do
	in_ns $n ip link set lo up
	in_ns $n sh -c '
		echo 1 > /proc/sys/net/ipv4/ip_forward
		echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
		echo 0 > /proc/sys/net/ipv4/icmp_ratelimit
		echo 0 > /proc/sys/net/ipv6/icmp/ratelimit' 2>/dev/null
done
conf a ab 10.0.1.1/24 fd00:1::1/64;   conf r1 r1a 10.0.1.2/24 fd00:1::2/64
conf r1 r1b 10.0.2.1/24 fd00:2::1/64; conf r2 r2a 10.0.2.2/24 fd00:2::2/64
conf r2 r2b 10.0.3.1/24 fd00:3::1/64; conf b b0 10.0.3.2/24 fd00:3::2/64
ip route add default via 10.0.1.2;                 ip -6 route add default via fd00:1::2
in_ns r1 ip route add 10.0.3.0/24 via 10.0.2.2;    in_ns r1 ip -6 route add fd00:3::/64 via fd00:2::2
in_ns r2 ip route add 10.0.1.0/24 via 10.0.2.1;    in_ns r2 ip -6 route add fd00:1::/64 via fd00:2::1
in_ns b ip route add default via 10.0.3.1;         in_ns b ip -6 route add default via fd00:3::1

fails=0
t() { # name, expected (regular expression), arguments
	name=$1 want=$2; shift 2
	out=$(timeout 40 ${RUN:-} "$BIN" "$@" 2>&1) || true
	if printf '%s\n' "$out" | tr '\n' ' ' | grep -Eq -- "$want"; then
		echo "ok    $name"
	else
		echo "FAIL  $name: mturoute $*"; printf '%s\n' "$out" | sed 's/^/      /'
		fails=$((fails + 1))
	fi
}

suite() {
	t "$1 IPv4 path MTU" "Path MTU: 1400 bytes" -i 0 10.0.3.2
	t "$1 IPv6 path MTU" "Path MTU: 1400 bytes" -i 0 fd00:3::2
	t "$1 IPv4 no optimization" "Path MTU: 1400 bytes" -s -i 0 10.0.3.2
	t "$1 IPv6 no optimization" "Path MTU: 1400 bytes" -s -i 0 fd00:3::2
	t "$1 IPv4 first hop" "Path MTU: 1500 bytes" -i 0 10.0.1.2
	t "$1 IPv6 first hop" "Path MTU: 1500 bytes" -i 0 fd00:1::2
	t "$1 IPv4 trace" "10.0.1.2  max: 1500 .*10.0.2.2  max: 1400 .*10.0.3.2  max: 1400 bytes *$" -t -i 0 10.0.3.2
	t "$1 IPv6 trace" "fd00:1::2  max: 1500 .*fd00:2::2  max: 1400 .*fd00:3::2  max: 1400 bytes *$" -t -i 0 fd00:3::2
	t "$1 IPv4 fragments" "Estimated Max: 10028 bytes or higher" -f -i 0 10.0.3.2
	t "$1 IPv6 fragments" "Estimated Max: 10048 bytes or higher" -f -i 0 fd00:3::2
	t "$1 IPv4 largest probe" "Estimated Max: 65308 bytes or higher" -f -s -i 0 -m 65280 -p a5ff 10.0.3.2
	t "$1 IPv4 silent" "not responding to pings" -i 0 -w 200 -r 1 10.0.3.99
	t "$1 IPv6 silent" "not responding to pings" -i 0 -w 200 -r 1 fd00:3::99
}

t "redaction" "\[redacted\].*a\.a\.a\.a .*b\.b\.b\.b .*c\.c\.c\.c" -t -x -i 0 10.0.3.2
t "link-local target" "Path MTU: 1500 bytes" -i 0 "$(in_ns r1 ip -6 -o addr show dev r1a scope link | awk '{sub("/.*","",$4); print $4}')%ab"
suite raw

# Without the capability only the datagram sockets are left, if they are allowed.
if command -v setpriv >/dev/null; then
	OLD=${RUN:-}
	RUN="setpriv --bounding-set -net_raw --inh-caps -net_raw $OLD"
	t "no permission" "cannot open an ICMP socket: Operation not permitted" 10.0.3.2
	echo "0 0" > /proc/sys/net/ipv4/ping_group_range
	suite dgram
	RUN=$OLD
else
	echo "skip  dgram: no setpriv"
fi

# Like the MikroTik default rule "rfc4890 drop hop-limit=1": r1 hides r2 from an
# ICMP traceroute. nft, because ip6tables may have to load a module for this.
hidden() {
	t "$1 IPv4 trace, ICMP with TTL 1 dropped" "10.0.1.2  max: 1500 .*10.0.2.2  max: 1400 .*10.0.3.2  max: 1400 bytes *$" -t -i 0 -w 500 10.0.3.2
	t "$1 IPv6 trace, ICMP with TTL 1 dropped" "fd00:1::2  max: 1500 .*fd00:2::2  max: 1400 .*fd00:3::2  max: 1400 bytes *$" -t -i 0 -w 500 fd00:3::2
}
if ip netns exec r1 nft -f - 2>/dev/null <<'EOF'
table inet hide {
	chain forward {
		type filter hook forward priority 0;
		meta l4proto icmp ip ttl 1 drop
		meta l4proto ipv6-icmp ip6 hoplimit 1 drop
	}
}
EOF
then
	hidden raw
	if command -v setpriv >/dev/null; then
		OLD=${RUN:-}
		RUN="setpriv --bounding-set -net_raw --inh-caps -net_raw $OLD"
		hidden dgram
		RUN=$OLD
	fi
	# UDP rejected as well: the hop stays unknown, but the trace goes on.
	ip netns exec r1 nft add rule inet hide forward meta l4proto udp reject with icmpx type admin-prohibited
	t "hidden hop, UDP rejected" "fd00:1::2 .* 2  No response .* 3 .*fd00:3::2  max: 1400" -t -i 0 -w 200 fd00:3::2
	ip netns exec r1 nft delete table inet hide
else
	echo "skip  hidden hop: nft not usable here"
fi

# A black hole: no "too big" messages arrive, only timeouts.
ip netns exec r1 sh -c 'iptables -A OUTPUT -p icmp --icmp-type 3 -j DROP &&
	ip6tables -A OUTPUT -p icmpv6 --icmpv6-type 2 -j DROP' 2>/dev/null && {
	t "IPv4 black hole" "Path MTU: 1400 bytes" -i 0 -w 200 -r 2 10.0.3.2
	t "IPv6 black hole" "Path MTU: 1400 bytes" -i 0 -w 200 -r 2 fd00:3::2
} || echo "skip  black hole: iptables not usable here"

echo "$fails failed"
[ "$fails" = 0 ]
