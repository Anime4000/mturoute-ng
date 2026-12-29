/* SPDX-License-Identifier: BSD-2-Clause */
/* ICMP over the IP helper API: Windows Vista and later, no administrator
 * rights necessary. */
#include "net.h"
#include <iphlpapi.h>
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

		memset(&any, 0, sizeof(any));
		any.sin6_family = AF_INET6;
		n = Icmp6SendEcho2(h6, NULL, NULL, NULL, &any, &to, data,
				   (WORD)payload, &o, buf, size, (DWORD)timeout_ms);
		if (n) {
			st = (int)e->status;
			r->from.in6.sin6_family = AF_INET6;
			memcpy(&r->from.in6.sin6_addr, e->addr, 16);
			r->from.in6.sin6_scope_id = e->scope_id;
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

void net_sleep(int seconds)
{
	if (seconds > 0)
		Sleep(1000u * (DWORD)seconds);
}
