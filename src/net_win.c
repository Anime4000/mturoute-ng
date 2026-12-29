/* SPDX-License-Identifier: BSD-2-Clause */
/* ICMP over the IP helper API: Windows Vista and later, no administrator
 * rights necessary. */
#include "net.h"
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ICMPV6_ECHO_REPLY of the Windows SDK; MinGW has no such type. The address
 * part is packed there, so the status is at offset 28. */
#pragma pack(push, 1)
struct reply6 {
	USHORT port;
	ULONG flowinfo;
	UCHAR addr[16];
	ULONG scope_id;
	USHORT pad;
	ULONG status;
	ULONG rtt;
};
#pragma pack(pop)

static HANDLE h4 = INVALID_HANDLE_VALUE, h6 = INVALID_HANDLE_VALUE;
static DWORD last;

const char *net_error(void)
{
	static char buf[64];

	sprintf(buf, "ICMP API error %lu", (unsigned long)last);
	return buf;
}

int net_open(void)
{
	WSADATA w;

	if (WSAStartup(MAKEWORD(2, 2), &w)) {
		last = GetLastError();
		return -1;
	}
	h4 = IcmpCreateFile();
	h6 = Icmp6CreateFile();
	last = GetLastError();
	return h4 == INVALID_HANDLE_VALUE && h6 == INVALID_HANDLE_VALUE ? -1 : 0;
}

int net_have(int family)
{
	return (family == AF_INET ? h4 : family == AF_INET6 ? h6
		: INVALID_HANDLE_VALUE) != INVALID_HANDLE_VALUE;
}

/* The largest IPv6 packet that Windows sends to dst in one piece: the MTU of the
 * interface, or the path MTU if a router has reported a smaller one. 0: unknown.
 *
 * IP_FLAG_DF has no effect on IPv6: Windows fragments larger echo requests
 * itself, and they get through whatever the MTU is. */
static unsigned unfragmented6(const struct sockaddr_in6 *dst)
{
	SOCKADDR_INET to, from;
	MIB_IPFORWARD_ROW2 route;
	MIB_IPINTERFACE_ROW ifc;
	MIB_IPPATH_ROW path;
	unsigned mtu = 0;

	memset(&to, 0, sizeof(to));
	to.Ipv6 = *dst;
	if (GetBestRoute2(NULL, dst->sin6_scope_id, NULL, &to, 0, &route, &from))
		return 0;

	InitializeIpInterfaceEntry(&ifc);
	ifc.Family = AF_INET6;
	ifc.InterfaceLuid = route.InterfaceLuid;
	if (!GetIpInterfaceEntry(&ifc))
		mtu = ifc.NlMtu;

	memset(&path, 0, sizeof(path));
	path.Source = from;
	path.Destination = to;
	path.InterfaceLuid = route.InterfaceLuid;
	if (!GetIpPathEntry(&path) && path.PathMtu && (!mtu || path.PathMtu < mtu))
		mtu = path.PathMtu;
	return mtu;
}

int net_probe(const union addr *dst, int ttl, int df, uint32_t *pkt,
	      unsigned payload, int timeout_ms, struct reply *r)
{
	/* The reply holds the payload, an ICMP error and an IO_STATUS_BLOCK. */
	static unsigned char *buf;
	static DWORD size;
	DWORD need = payload + 512, n;
	IP_OPTION_INFORMATION o;
	void *data = (char *)pkt + ICMP_HDR;
	int st;

	memset(r, 0, sizeof(*r));
	if (size < need) {
		free(buf);
		size = 0;
		buf = malloc(need);
		if (!buf)
			return P_NO_RESOURCES;
		size = need;
	}
	memset(buf, 0, sizeof(struct reply6) + sizeof(ICMP_ECHO_REPLY));
	memset(&o, 0, sizeof(o));
	o.Ttl = (UCHAR)ttl;
	o.Flags = df ? IP_FLAG_DF : 0;

	if (dst->sa.sa_family == AF_INET6) {
		struct sockaddr_in6 any, to = dst->in6;
		struct reply6 *e = (struct reply6 *)buf;

		if (df) {
			unsigned mtu = unfragmented6(&to);

			if (mtu && payload + 40 + ICMP_HDR > mtu) {
				r->mtu = mtu;
				return P_TOO_BIG;
			}
		}
		memset(&any, 0, sizeof(any));
		any.sin6_family = AF_INET6;
		n = Icmp6SendEcho2(h6, NULL, NULL, NULL, &any, &to, data,
				   (WORD)payload, &o, buf, size, (DWORD)timeout_ms);
		if (n) {
			st = (int)e->status;
			r->from.in6.sin6_family = AF_INET6;
			memcpy(&r->from.in6.sin6_addr, e->addr, 16);
			r->from.in6.sin6_scope_id = e->scope_id;
			if (st == P_TOO_BIG)	/* Windows has noted the MTU */
				r->mtu = unfragmented6(&to);
		}
	} else {
		ICMP_ECHO_REPLY *e = (ICMP_ECHO_REPLY *)buf;

		n = IcmpSendEcho(h4, dst->in4.sin_addr.s_addr, data,
				 (WORD)payload, &o, buf, size, (DWORD)timeout_ms);
		if (n) {
			st = (int)e->Status;
			r->from.in4.sin_family = AF_INET;
			r->from.in4.sin_addr.s_addr = e->Address;
		}
	}
	if (!n) {
		last = GetLastError();
		st = (int)last;
	}
	/* The status codes of the API are the P_ codes. */
	if (st == P_OK || (st > 11000 && st <= P_BAD_DESTINATION))
		return st;
	last = (DWORD)st;
	return P_LOCAL_ERROR;
}

/* No administrator rights necessary: if an ICMP error arrives for a UDP socket,
 * recvfrom() fails, but it still stores who sent the error, together with the
 * port the probe went to. */
int net_probe_udp(const union addr *dst, int ttl, const void *data,
		  unsigned payload, int timeout_ms, struct reply *r)
{
	static SOCKET u4 = INVALID_SOCKET, u6 = INVALID_SOCKET;
	static unsigned count;
	int v6 = dst->sa.sa_family == AF_INET6;
	int len = v6 ? sizeof(dst->in6) : sizeof(dst->in4);
	SOCKET *s = v6 ? &u6 : &u4;
	union addr to = *dst;
	DWORD hops = (DWORD)ttl, start;
	u_short port;

	memset(r, 0, sizeof(*r));
	if (*s == INVALID_SOCKET) {
		u_long on = 1;

		*s = socket(dst->sa.sa_family, SOCK_DGRAM, IPPROTO_UDP);
		if (*s == INVALID_SOCKET)
			return P_TIMEOUT;
		ioctlsocket(*s, FIONBIO, &on);
	}
	if (setsockopt(*s, v6 ? IPPROTO_IPV6 : IPPROTO_IP,
		       v6 ? IPV6_UNICAST_HOPS : IP_TTL,
		       (const char *)&hops, sizeof(hops)))
		return P_TIMEOUT;

	/* The ports of traceroute. A new one for each probe, so that a late
	 * answer is not taken for the current one. */
	port = htons((u_short)(33434 + count++ % 100));
	if (v6)
		to.in6.sin6_port = port;
	else
		to.in4.sin_port = port;
	if (sendto(*s, data, (int)payload, 0, &to.sa, len) < 0)
		return P_TIMEOUT;

	start = GetTickCount();
	for (;;) {
		int left = timeout_ms - (int)(GetTickCount() - start);
		union addr from;
		struct timeval tv;
		fd_set fds;
		char in[1];
		int fl = sizeof(from), err;

		if (left < 0)
			left = 0;
		tv.tv_sec = left / 1000;
		tv.tv_usec = left % 1000 * 1000;
		FD_ZERO(&fds);
		FD_SET(*s, &fds);
		if (select(0, &fds, NULL, NULL, &tv) <= 0)
			return P_TIMEOUT;

		memset(&from, 0, sizeof(from));
		if (recvfrom(*s, in, sizeof(in), 0, &from.sa, &fl) >= 0)
			continue;	/* data is not an answer */
		err = WSAGetLastError();
		if (err == WSAEMSGSIZE || from.sa.sa_family != dst->sa.sa_family ||
		    (v6 ? from.in6.sin6_port : from.in4.sin_port) != port)
			continue;	/* data, or the error of an older probe */

		if (v6)
			from.in6.sin6_port = 0;
		else
			from.in4.sin_port = 0;
		r->from = from;
		return err == WSAENETRESET ? P_TTL_EXPIRED
		     : err == WSAECONNRESET ? P_PORT_UNREACH : P_NET_UNREACH;
	}
}

void net_sleep(int seconds)
{
	if (seconds > 0)
		Sleep(1000u * (DWORD)seconds);
}
