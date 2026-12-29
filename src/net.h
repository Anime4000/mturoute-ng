/* SPDX-License-Identifier: BSD-2-Clause */
/* One ICMP echo probe, for IPv4 and IPv6. net_posix.c and net_win.c. */
#ifndef MTR_NET_H
#define MTR_NET_H

#include <stdint.h>
#ifdef _WIN32
# ifndef _WIN32_WINNT
#  define _WIN32_WINNT 0x0600
# endif
# include <winsock2.h>
# include <ws2tcpip.h>
#else
# include <sys/types.h>
# include <sys/socket.h>
# include <netinet/in.h>
# include <netdb.h>
#endif

#define ICMP_HDR	8

union addr {
	struct sockaddr sa;
	struct sockaddr_in in4;
	struct sockaddr_in6 in6;
};

/* The numbers are those of ipexport.h, so -d prints the same codes as the
 * Windows versions always did. */
enum {
	P_OK			= 0,
	P_BUF_TOO_SMALL		= 11001,
	P_NET_UNREACH		= 11002,
	P_HOST_UNREACH		= 11003,
	P_PROT_UNREACH		= 11004,
	P_PORT_UNREACH		= 11005,
	P_NO_RESOURCES		= 11006,
	P_BAD_OPTION		= 11007,
	P_HW_ERROR		= 11008,
	P_TOO_BIG		= 11009,
	P_TIMEOUT		= 11010,
	P_BAD_REQ		= 11011,
	P_BAD_ROUTE		= 11012,
	P_TTL_EXPIRED		= 11013,
	P_REASM_EXPIRED		= 11014,
	P_PARAM_PROBLEM		= 11015,
	P_SOURCE_QUENCH		= 11016,
	P_OPTION_TOO_BIG	= 11017,
	P_BAD_DESTINATION	= 11018,
	P_LOCAL_ERROR		= -1	/* could not send; see net_error() */
};

struct reply {
	union addr from;	/* who answered; sa_family 0 if nobody did */
	unsigned mtu;		/* next-hop MTU of a "too big" answer, or 0 */
};

/* Open the ICMP handles. Must run before any privilege is given up.
 * Returns 0 if at least one address family can be used. */
int net_open(void);
int net_have(int family);

/* Send one echo request and wait for the answer. pkt is ICMP_HDR bytes of
 * room for the header and then the payload. Returns a P_ code. */
int net_probe(const union addr *dst, int ttl, int dont_fragment,
	      uint32_t *pkt, unsigned payload, int timeout_ms, struct reply *r);

/* The same with a UDP packet, only to find the router at a TTL. Some firewalls
 * drop ICMP with a TTL of 1 but not UDP: the rule "rfc4890 drop hop-limit=1" of
 * MikroTik hides the hop after it. data is the payload, without a header.
 * If it cannot be sent, that counts as no answer. */
#if defined(__linux__) || defined(_WIN32)
# define NET_UDP	1
int net_probe_udp(const union addr *dst, int ttl, const void *data,
		  unsigned payload, int timeout_ms, struct reply *r);
#else
# define NET_UDP	0	/* no way yet to receive the ICMP errors */
#endif

const char *net_error(void);
void net_sleep(int seconds);

#endif
