/* SPDX-License-Identifier: BSD-2-Clause */
/* ICMP over sockets: Linux, macOS and the BSDs.
 *
 * A raw socket is used when it is allowed (root, CAP_NET_RAW, setuid). Else a
 * datagram ICMP socket: on Linux that depends on net.ipv4.ping_group_range.
 *
 * A raw socket receives the ICMP errors as packets. A Linux datagram socket
 * does not, there they come from the error queue. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
# define _GNU_SOURCE
#endif
#if defined(__APPLE__)
# define __APPLE_USE_RFC_3542
#endif
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "net.h"
#include <netinet/icmp6.h>
#ifdef __linux__
# include <linux/errqueue.h>
/* Old router toolchains lack some of these. */
# ifndef IP_PMTUDISC_PROBE
#  define IP_PMTUDISC_PROBE 3
# endif
# ifndef IPV6_MTU_DISCOVER
#  define IPV6_MTU_DISCOVER 23
# endif
# ifndef IPV6_RECVERR
#  define IPV6_RECVERR 25
# endif
# ifndef IPV6_DONTFRAG
#  define IPV6_DONTFRAG 62
# endif
#endif
#include "cksum.h"

struct sock {
	int fd;
	int dgram;
	int ttl, df;		/* what is set now, -1: nothing */
	uint16_t port;		/* UDP: destination port of the current probe */
};
static struct sock s4 = { -1, 0, -1, -1, 0 }, s6 = { -1, 0, -1, -1, 0 };
static uint16_t ident, seq;
static const char *err_what = "";
static int err_no;

static int fail(const char *what)
{
	err_what = what;
	err_no = errno;
	return P_LOCAL_ERROR;
}

const char *net_error(void)
{
	static char buf[128];
	size_t n = strlen(err_what);

	memcpy(buf, err_what, n);
	memcpy(buf + n, ": ", 3);
	strncat(buf, strerror(err_no), sizeof(buf) - n - 3);
	return buf;
}

static int set(int fd, int level, int opt, int val)
{
	return setsockopt(fd, level, opt, &val, sizeof(val));
}

static void open_one(struct sock *s, int family, int proto)
{
	s->fd = socket(family, SOCK_RAW, proto);
	if (s->fd < 0) {
		int raw_errno = errno;

		s->fd = socket(family, SOCK_DGRAM, proto);
		if (s->fd < 0) {
			/* The reason for the raw socket is the useful one. */
			errno = raw_errno;
			fail("cannot open an ICMP socket");
			return;
		}
		s->dgram = 1;
	}
	/* Room for a 64 KiB probe; BSD defaults to 8 KiB. */
	set(s->fd, SOL_SOCKET, SO_SNDBUF, 256 * 1024);
	set(s->fd, SOL_SOCKET, SO_RCVBUF, 256 * 1024);
#ifdef __linux__
	if (s->dgram) {
		if (family == AF_INET)
			set(s->fd, IPPROTO_IP, IP_RECVERR, 1);
		else
			set(s->fd, IPPROTO_IPV6, IPV6_RECVERR, 1);
	}
#endif
#ifdef ICMP6_FILTER
	if (family == AF_INET6 && !s->dgram) {
		struct icmp6_filter f;	/* no neighbour discovery noise */

		ICMP6_FILTER_SETBLOCKALL(&f);
		ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY, &f);
		ICMP6_FILTER_SETPASS(ICMP6_DST_UNREACH, &f);
		ICMP6_FILTER_SETPASS(ICMP6_PACKET_TOO_BIG, &f);
		ICMP6_FILTER_SETPASS(ICMP6_TIME_EXCEEDED, &f);
		ICMP6_FILTER_SETPASS(ICMP6_PARAM_PROB, &f);
		setsockopt(s->fd, IPPROTO_ICMPV6, ICMP6_FILTER, &f, sizeof(f));
	}
#endif
}

int net_open(void)
{
	ident = (uint16_t)getpid();
	open_one(&s6, AF_INET6, IPPROTO_ICMPV6);
	open_one(&s4, AF_INET, IPPROTO_ICMP);	/* last: its error is reported */
	return s4.fd < 0 && s6.fd < 0 ? -1 : 0;
}

int net_have(int family)
{
	return (family == AF_INET ? s4.fd : family == AF_INET6 ? s6.fd : -1) >= 0;
}

static int set_ttl(struct sock *s, int v6, int ttl)
{
	if (s->ttl == ttl)
		return 0;
	if (v6 ? set(s->fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, ttl)
	       : set(s->fd, IPPROTO_IP, IP_TTL, ttl))
		return -1;
	s->ttl = ttl;
	return 0;
}

/* DF for IPv4, "do not fragment at the source" for IPv6. The path MTU that the
 * kernel has cached must not have an effect: we want to measure it. */
static int set_df(struct sock *s, int v6, int df)
{
	int rc;

	if (s->df == df)
		return 0;
#if defined(__linux__)
	if (v6) {
		rc = set(s->fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER,
			 df ? IP_PMTUDISC_PROBE : IP_PMTUDISC_DONT);
		set(s->fd, IPPROTO_IPV6, IPV6_DONTFRAG, df);
	} else {
		rc = set(s->fd, IPPROTO_IP, IP_MTU_DISCOVER,
			 df ? IP_PMTUDISC_PROBE : IP_PMTUDISC_DONT);
		if (rc && df)		/* before Linux 2.6.22 */
			rc = set(s->fd, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO);
	}
#else
	if (v6) {
# ifdef IPV6_DONTFRAG
		rc = set(s->fd, IPPROTO_IPV6, IPV6_DONTFRAG, df);
# else
		errno = ENOPROTOOPT;
		rc = df ? -1 : 0;
# endif
	} else {
# ifdef IP_DONTFRAG
		rc = set(s->fd, IPPROTO_IP, IP_DONTFRAG, df);
# else
		errno = ENOPROTOOPT;
		rc = df ? -1 : 0;
# endif
	}
#endif
	if (!rc)
		s->df = df;
	return rc;
}

/* Filtering by an access list (codes 9, 10, 13 / ICMPv6 code 1) counts as "net
 * unreachable": the packet did get as far as the filter. */
static int code4(int type, int code)
{
	switch (type) {
	case 3:
		switch (code) {
		case 1: case 7: case 12: return P_HOST_UNREACH;
		case 2: return P_PROT_UNREACH;
		case 3: return P_PORT_UNREACH;
		case 4: return P_TOO_BIG;
		default: return P_NET_UNREACH;
		}
	case 11: return code ? P_REASM_EXPIRED : P_TTL_EXPIRED;
	case 12: return P_PARAM_PROBLEM;
	}
	return -2;
}

static int code6(int type, int code)
{
	switch (type) {
	case ICMP6_DST_UNREACH:
		switch (code) {
		case 2: case 3: return P_HOST_UNREACH;
		case 4: return P_PORT_UNREACH;
		default: return P_NET_UNREACH;
		}
	case ICMP6_PACKET_TOO_BIG: return P_TOO_BIG;
	case ICMP6_TIME_EXCEEDED: return code ? P_REASM_EXPIRED : P_TTL_EXPIRED;
	case ICMP6_PARAM_PROB: return P_PARAM_PROBLEM;
	}
	return -2;
}

static unsigned get16(const uint8_t *p)
{
	return (unsigned)p[0] << 8 | p[1];
}

/* Is this ICMP header our current probe (or its reply)? */
static int is_ours(const struct sock *s, const uint8_t *p, int type)
{
	uint16_t v[2];

	memcpy(v, p + 4, 4);
	/* The kernel selects the identifier of a datagram socket. */
	return p[0] == type && v[1] == htons(seq) &&
	       (s->dgram || v[0] == htons(ident));
}

/* A received packet. Returns a P_ code, or -2 if it is not for us. */
static int parse(const struct sock *s, int v6, const uint8_t *p, int len,
		 struct reply *r)
{
	int st, h;

	/* IPv4 raw sockets (and every macOS one) give the IP header too. No
	 * ICMP type that we want looks like one. */
	if (!v6 && len >= 20 && p[0] >> 4 == 4) {
		h = (p[0] & 15) * 4;
		p += h;
		len -= h;
	}
	if (len < ICMP_HDR)
		return -2;
	if (is_ours(s, p, v6 ? ICMP6_ECHO_REPLY : 0))
		return P_OK;

	st = v6 ? code6(p[0], p[1]) : code4(p[0], p[1]);
	if (st == -2)
		return st;
	if (st == P_TOO_BIG)
		r->mtu = v6 ? get16(p + 4) ? 0 : get16(p + 6) : get16(p + 6);

	/* The packet that caused the error is quoted after the header. */
	p += ICMP_HDR;
	len -= ICMP_HDR;
	if (v6) {
		h = 40;
		if (len < h)
			return -2;
		if (p[6] == 44) {		/* fragment header */
			h += 8;
			if (len < h || p[40] != IPPROTO_ICMPV6)
				return -2;
		} else if (p[6] != IPPROTO_ICMPV6)
			return -2;
	} else {
		if (len < 20 || p[9] != IPPROTO_ICMP)
			return -2;
		h = (p[0] & 15) * 4;
	}
	if (len < h + ICMP_HDR || !is_ours(s, p + h, v6 ? ICMP6_ECHO_REQUEST : 8))
		return -2;
	return st;
}

#ifdef __linux__
/* Take one entry from the error queue. -1: empty, -2: not for us. */
static int read_errqueue(const struct sock *s, int v6, struct reply *r)
{
	union { struct cmsghdr align; char b[256]; } ctl;
	uint8_t data[64];
	union addr to;		/* where the probe went */
	struct iovec iov = { data, sizeof(data) };
	struct msghdr m;
	struct cmsghdr *c;
	ssize_t n;

	memset(&m, 0, sizeof(m));
	memset(&to, 0, sizeof(to));
	m.msg_name = &to;
	m.msg_namelen = sizeof(to);
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = &ctl;
	m.msg_controllen = sizeof(ctl);
	n = recvmsg(s->fd, &m, MSG_ERRQUEUE | MSG_DONTWAIT);
	if (n < 0)
		return -1;
	if (s->port) {
		if ((v6 ? to.in6.sin6_port : to.in4.sin_port) != htons(s->port))
			return -2;
	} else if (n < ICMP_HDR || !is_ours(s, data, v6 ? ICMP6_ECHO_REQUEST : 8))
		return -2;
	for (c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
		struct sock_extended_err e;
		int st;

		if (!(c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVERR) &&
		    !(c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR))
			continue;
		memcpy(&e, CMSG_DATA(c), sizeof(e));
		if (e.ee_origin == SO_EE_ORIGIN_ICMP)
			st = code4(e.ee_type, e.ee_code);
		else if (e.ee_origin == SO_EE_ORIGIN_ICMP6)
			st = code6(e.ee_type, e.ee_code);
		else
			continue;
		if (st == -2)
			continue;
		if (st == P_TOO_BIG)
			r->mtu = e.ee_info;
		/* The address of the sender follows the structure. */
		memcpy(&r->from, CMSG_DATA(c) + sizeof(e),
		       v6 ? sizeof(r->from.in6) : sizeof(r->from.in4));
		return st;
	}
	return -2;
}
#endif

static int32_t now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int32_t)((uint32_t)t.tv_sec * 1000u + (uint32_t)(t.tv_nsec / 1000000));
}

int net_probe(const union addr *dst, int ttl, int df, uint32_t *pkt,
	      unsigned payload, int timeout_ms, struct reply *r)
{
	int v6 = dst->sa.sa_family == AF_INET6;
	struct sock *s = v6 ? &s6 : &s4;
	uint32_t in[512];	/* enough for each header; the rest is cut off */
	uint8_t *h = (uint8_t *)pkt;
	uint16_t v[3];
	uint32_t start;
	socklen_t sl;
	int e;

	memset(r, 0, sizeof(*r));
	if (set_ttl(s, v6, ttl))
		return fail("cannot set the TTL");
	if (set_df(s, v6, df))
		return fail("cannot prohibit fragmentation on this system (try -f)");

	/* An error of an older probe would make sendto() fail. */
#ifdef __linux__
	if (s->dgram)
		while (read_errqueue(s, v6, r) != -1)
			;
	memset(r, 0, sizeof(*r));
#endif
	sl = sizeof(e);
	getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &e, &sl);

	seq++;
	h[0] = v6 ? ICMP6_ECHO_REQUEST : 8;
	h[1] = 0;
	v[0] = 0;
	v[1] = htons(ident);
	v[2] = htons(seq);
	memcpy(h + 2, v, 6);
	if (!v6 && !s->dgram) {		/* else the kernel does it */
		v[0] = mtr_cksum(pkt, ICMP_HDR + payload);
		memcpy(h + 2, v, 2);
	}

	while (sendto(s->fd, pkt, ICMP_HDR + payload, 0, &dst->sa,
		      v6 ? sizeof(dst->in6) : sizeof(dst->in4)) < 0) {
		if (errno == EINTR)
			continue;
		if (errno == EMSGSIZE)	/* larger than the MTU of our interface */
			return P_TOO_BIG;
		if (errno == ENOBUFS || errno == ENOMEM)
			return P_NO_RESOURCES;
		return fail("cannot send");
	}

	start = (uint32_t)now_ms();
	for (;;) {
		struct pollfd pf;
		int left = timeout_ms - (int)((uint32_t)now_ms() - start), st;
		ssize_t n;

		if (left < 0)
			left = 0;
		pf.fd = s->fd;
		pf.events = POLLIN;
		pf.revents = 0;
		st = poll(&pf, 1, left);
		if (st == 0)
			return P_TIMEOUT;
		if (st < 0) {
			if (errno == EINTR)
				continue;
			return fail("poll");
		}
#ifdef __linux__
		if (s->dgram && (pf.revents & POLLERR)) {
			st = read_errqueue(s, v6, r);
			if (st >= 0)
				return st;
		}
#endif
		sl = sizeof(r->from);
		n = recvfrom(s->fd, in, sizeof(in), MSG_DONTWAIT, &r->from.sa, &sl);
		if (n >= 0) {
			st = parse(s, v6, (uint8_t *)in, (int)n, r);
			if (st >= 0)
				return st;
		}
		memset(r, 0, sizeof(*r));
		if (left == 0)		/* a flood of other packets */
			return P_TIMEOUT;
	}
}

#ifdef __linux__
int net_probe_udp(const union addr *dst, int ttl, const void *data,
		  unsigned payload, int timeout_ms, struct reply *r)
{
	static struct sock u4 = { -1, 0, -1, -1, 0 }, u6 = { -1, 0, -1, -1, 0 };
	static unsigned count;
	int v6 = dst->sa.sa_family == AF_INET6, e;
	struct sock *s = v6 ? &u6 : &u4;
	union addr to = *dst;
	uint32_t start;
	socklen_t sl = sizeof(e);

	memset(r, 0, sizeof(*r));
	if (s->fd < 0) {
		s->fd = socket(dst->sa.sa_family, SOCK_DGRAM, 0);
		if (s->fd < 0)
			return P_TIMEOUT;
		if (v6)
			set(s->fd, IPPROTO_IPV6, IPV6_RECVERR, 1);
		else
			set(s->fd, IPPROTO_IP, IP_RECVERR, 1);
	}
	if (set_ttl(s, v6, ttl) || set_df(s, v6, 0))
		return P_TIMEOUT;

	/* The ports of traceroute. A new one for each probe, so that a late
	 * answer is not taken for the current one. */
	s->port = (uint16_t)(33434 + count++ % 100);
	if (v6)
		to.in6.sin6_port = htons(s->port);
	else
		to.in4.sin_port = htons(s->port);

	/* An error of an older probe would make sendto() fail. */
	while (read_errqueue(s, v6, r) != -1)
		;
	memset(r, 0, sizeof(*r));
	getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &e, &sl);

	while (sendto(s->fd, data, payload, 0, &to.sa,
		      v6 ? sizeof(to.in6) : sizeof(to.in4)) < 0)
		if (errno != EINTR)
			return P_TIMEOUT;

	start = (uint32_t)now_ms();
	for (;;) {
		struct pollfd pf;
		int left = timeout_ms - (int)((uint32_t)now_ms() - start), st;
		char in[1];

		if (left < 0)
			left = 0;
		pf.fd = s->fd;
		pf.events = POLLIN;
		pf.revents = 0;
		st = poll(&pf, 1, left);
		if (st == 0 || (st < 0 && errno != EINTR))
			return P_TIMEOUT;
		if (st > 0) {
			st = read_errqueue(s, v6, r);
			if (st >= 0)
				return st;
			/* Data, or the pending error: neither is an answer. */
			recv(s->fd, in, sizeof(in), MSG_DONTWAIT);
		}
		memset(r, 0, sizeof(*r));
		if (left == 0)
			return P_TIMEOUT;
	}
}
#endif

void net_sleep(int seconds)
{
	if (seconds > 0)
		sleep((unsigned)seconds);
}
