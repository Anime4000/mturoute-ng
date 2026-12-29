/* SPDX-License-Identifier: BSD-2-Clause */
/* mturoute - find the path MTU to a host, or to each hop on the way.
 *
 * Original by Eli Fulkerson, June 2005, http://www.elifulkerson.com
 * Fixes by Ivan Pepelnjak, October 2007.
 * Based on ping.c by Francois Gouget. See README.md for the history.
 */
#include "net.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#define VERSION		"3.0.2"

#define MIN_PAYLOAD	92
#define MAX_PAYLOAD	65280
#define PROBE_TTL	64	/* for the MTU probes */
#define TRACE_PAYLOAD	56
#define TRACE_PROBES	3

static int opt_family = AF_UNSPEC;
static int opt_trace, opt_frag, opt_slow, opt_debug, opt_redact, opt_random;
static int opt_interval = 1;		/* seconds between two probes */
static int opt_timeout = 3000;		/* ms */
static int opt_tries = 3;
static int opt_hops = 30;
static int opt_payload = 10000;
static int timing_explicit;		/* -w or -r given: do not speed up */
static unsigned char pattern[16];
static unsigned pattern_len;

static uint32_t *packet;		/* ICMP header + payload */
static int redact_count;

static void die(const char *fmt, ...)
{
	va_list ap;

	fflush(stdout);
	fputs("mturoute: ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(1);
}

static const char *addr_str(const union addr *a)
{
	static char s[NI_MAXHOST];
	int v6 = a->sa.sa_family == AF_INET6;

	/* Each hop gets its own letter, so that output can be published. */
	if (opt_redact) {
		int c = redact_count <= 26 ? 'a' + (redact_count + 25) % 26
					   : 'A' + (redact_count - 27) % 26;

		sprintf(s, v6 ? "%c:%c:%c:%c" : "%c.%c.%c.%c", c, c, c, c);
		return s;
	}
	/* Not inet_ntop(): this one adds the scope of link-local addresses. */
	if (getnameinfo(&a->sa, v6 ? sizeof(a->in6) : sizeof(a->in4),
			s, sizeof(s), NULL, 0, NI_NUMERICHOST))
		strcpy(s, "?");
	return s;
}

static int same_addr(const union addr *a, const union addr *b)
{
	if (a->sa.sa_family != b->sa.sa_family)
		return 0;
	if (a->sa.sa_family == AF_INET6)
		return !memcmp(&a->in6.sin6_addr, &b->in6.sin6_addr, 16);
	return a->in4.sin_addr.s_addr == b->in4.sin_addr.s_addr;
}

/* IP + ICMP header */
static int overhead(const union addr *a)
{
	return (a->sa.sa_family == AF_INET6 ? 40 : 20) + ICMP_HDR;
}

/* The payload is made one time for the largest probe. Smaller probes send the
 * first part of it. */
static void make_payload(void)
{
	unsigned i, n = (unsigned)(opt_payload > TRACE_PAYLOAD ? opt_payload : TRACE_PAYLOAD);
	unsigned char *p;

	packet = malloc(ICMP_HDR + n);
	if (!packet)
		die("out of memory");
	p = (unsigned char *)packet + ICMP_HDR;
	if (opt_random)
		srand((unsigned)time(NULL));
	for (i = 0; i < n; i++)
		p[i] = opt_random ? (unsigned char)(rand() >> 7)
		     : pattern_len ? pattern[i % pattern_len]
		     : (unsigned char)i;
}

static int send_probe(const union addr *dst, int ttl, int df, int size, struct reply *r)
{
	int st;

	fflush(stdout);		/* show the progress marks */
	st = net_probe(dst, ttl, df, packet, (unsigned)size, opt_timeout, r);
	if (st == P_LOCAL_ERROR)
		die("%s", net_error());
	return st;
}

/* Does a payload of this size get through? Returns P_OK or the reason. */
static int check(const union addr *dst, int size, unsigned *mtu)
{
	struct reply r;
	int tries;

	*mtu = 0;
	for (tries = opt_tries; tries > 0; ) {
		int st = send_probe(dst, PROBE_TTL, !opt_frag, size, &r);

		if (opt_debug)
			printf("probe: %d bytes, status %d, next-hop MTU %u\n", size, st, r.mtu);
		if (st == P_TIMEOUT) {
			putchar('.');
			tries--;
			continue;
		}
		if (st == P_NET_UNREACH) {	/* an access list: size is fine */
			putchar('u');
			return P_OK;
		}
		*mtu = r.mtu;
		return st;
	}
	if (!timing_explicit && !opt_slow) {
		if (opt_debug)
			printf("probe: no answer, will wait less from now on\n");
		opt_timeout = 1000;
		opt_tries = 1;
	}
	return P_TIMEOUT;
}

static void show(int st, int verbose, int size)
{
	static const char *const name[] = {
		"IP_BUF_TOO_SMALL", "IP_DEST_NET_UNREACHABLE", "IP_DEST_HOST_UNREACHABLE",
		"IP_DEST_PROT_UNREACHABLE", "IP_DEST_PORT_UNREACHABLE", "IP_NO_RESOURCES",
		"IP_BAD_OPTION", "IP_HW_ERROR", "IP_PACKET_TOO_BIG", "IP_REQ_TIMED_OUT",
		"IP_BAD_REQ", "IP_BAD_ROUTE", "IP_TTL_EXPIRED_TRANSIT",
		"IP_TTL_EXPIRED_REASSEM", "IP_PARAM_PROBLEM", "IP_SOURCE_QUENCH",
		"IP_OPTION_TOO_BIG", "IP_BAD_DESTINATION",
	};

	if (!verbose && !opt_debug)
		putchar(st == P_OK ? '+' : '-');
	else if (st == P_OK)
		printf("+ ICMP payload of %d bytes succeeded.\n", size);
	else if (st == P_TOO_BIG)
		printf("- ICMP payload of %d bytes is too big.\n", size);
	else
		printf("- ICMP payload of %d bytes failed. (%s)\n", size,
		       name[st - P_BUF_TOO_SMALL]);
}

static void show_parameters(void)
{
	printf("* ICMP Fragmentation is %spermitted. *\n", opt_frag ? "" : "not ");
	printf("* Speed optimization is %s. *\n", opt_slow ? "disabled" : "enabled");
	printf("* Maximum payload is %d bytes. *\n", opt_payload);
}

/* Find the largest payload that gets through to dst.
 *
 * hint is a likely answer: 1500 bytes of packet, or the result of the hop
 * before. Returns the payload, or 0 if dst does not answer. */
static int find_payload(const union addr *dst, int verbose, int hint)
{
	int lo = 0;			/* largest size that worked, 0: none yet */
	int hi = opt_payload + 1;	/* smallest size that did not */
	int next = opt_slow ? 0 : hint < opt_payload ? hint : opt_payload;
	int hinted = 0;			/* sizes taken from "too big" answers */

	while (hi - lo > 1) {
		int size, st;
		unsigned mtu;

		if (next > lo && next < hi)
			size = next;
		else if (hi <= MIN_PAYLOAD)
			break;
		else
			size = ((lo ? lo : MIN_PAYLOAD) + hi) / 2;
		next = 0;

		st = check(dst, size, &mtu);
		show(st, verbose, size);
		if (st == P_OK) {
			lo = size;
			/* Is the likely answer the exact one? */
			if (!opt_slow && (size == hint || hinted))
				next = size + 1;
			hinted = 0;
		} else {
			hi = size;
			if (!opt_slow) {
				int s = (int)mtu - overhead(dst);

				if (st == P_TOO_BIG && s >= MIN_PAYLOAD && s < hi) {
					next = s;	/* the router told us */
					hinted = 1;
				} else if (!lo && size > MIN_PAYLOAD) {
					/* No waiting for each size if the host
					 * is silent anyway. */
					next = MIN_PAYLOAD;
				}
			}
		}
		if (hi - lo > 1)
			net_sleep(opt_interval);
	}
	return lo;
}

static void do_single(const union addr *dst)
{
	int over = overhead(dst), size;

	show_parameters();
	size = find_payload(dst, 1, 1500 - over);
	if (!size)
		printf("\nTarget is not responding to pings.\n");
	else if (size == opt_payload)
		printf("Estimated Max: %d bytes or higher.\n", size + over);
	else
		printf("%s: %d bytes.\n", opt_frag ? "Max ping" : "Path MTU", size + over);
}

static int trace_probe(const union addr *dst, int hop, int udp, struct reply *r)
{
#if NET_UDP
	if (udp) {
		fflush(stdout);
		return net_probe_udp(dst, hop, (char *)packet + ICMP_HDR,
				     TRACE_PAYLOAD, opt_timeout, r);
	}
#else
	(void)udp;
#endif
	return send_probe(dst, hop, 0, TRACE_PAYLOAD, r);
}

static void do_trace(const union addr *dst, const char *name)
{
	int hop, over = overhead(dst), hint = 1500 - over;

	printf("mturoute to %s, %d hops max, variable sized packets\n",
	       opt_redact ? "[redacted]" : name, opt_hops);
	show_parameters();

	for (hop = 1; hop <= opt_hops; hop++) {
		union addr gw;
		int i, st, end = 0, udp = 0;

		memset(&gw, 0, sizeof(gw));
		printf("%2d  ", hop);
		for (i = 0; i < TRACE_PROBES; i++) {
			struct reply r;

			/* ICMP and UDP in turn until one gets an answer, then
			 * only that: a firewall may drop one of them. */
			if (!gw.sa.sa_family)
				udp = NET_UDP && i % 2;
			st = trace_probe(dst, hop, udp, &r);
			if (!r.from.sa.sa_family)
				continue;
			/* A filter against UDP says nothing about this hop. */
			if (udp && st != P_TTL_EXPIRED && !same_addr(&r.from, dst))
				continue;
			if (!gw.sa.sa_family) {
				int size;

				gw = r.from;
				redact_count++;
				size = find_payload(&gw, 0, hint);
				if (size) {
					printf("  host: %s  max: %d bytes\n",
					       addr_str(&gw), size + over);
					hint = size;
				} else {
					printf("  host: %s not responding\n", addr_str(&gw));
				}
			} else if (!same_addr(&gw, &r.from)) {
				printf("*%d (An additional device responded for %s)\n",
				       hop, addr_str(&gw));
			}
			/* The target, or a router that has no way to it. */
			if (st != P_TTL_EXPIRED)
				end = 1;
		}
		if (!gw.sa.sa_family)
			printf("No response from traceroute for this TTL.  Tried %d times\n",
			       TRACE_PROBES);
		if (end)
			break;
	}
}

static int resolve(const char *host, union addr *a)
{
	struct addrinfo hints, *res, *p;
	int rc;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = opt_family;
	hints.ai_socktype = SOCK_DGRAM;		/* one result for each address */
	rc = getaddrinfo(host, NULL, &hints, &res);
	if (rc) {
		fprintf(stderr, "mturoute: unknown host %s: %s\n", host, gai_strerror(rc));
		return -1;
	}
	for (p = res; p; p = p->ai_next)
		if (net_have(p->ai_family) && p->ai_addrlen <= sizeof(*a))
			break;
	if (p) {
		memset(a, 0, sizeof(*a));
		memcpy(a, p->ai_addr, p->ai_addrlen);
	}
	freeaddrinfo(res);
	if (!p) {
		fprintf(stderr, "mturoute: no usable address for %s\n", host);
		return -1;
	}
	return 0;
}

static void usage(void)
{
	fputs(
"mturoute " VERSION " - written by Eli Fulkerson, June 2005\n"
"               fixes by Ivan Pepelnjak, October 2007\n"
"\n"
"Usage: mturoute [-4|-6] [-t] [-f] [-m MAX_PAYLOAD_SIZE] host...\n"
"Flags:\n"
"   -4 : Use IPv4 only.\n"
"   -6 : Use IPv6 only.\n"
"   -t : 'traceroute' mode: show the MTU to each hop.\n"
"   -f : Allow fragmentation.  This will return the max ping size that the\n"
"        target host will respond to, but not necessarily the MTU.\n"
"   -w : Set the number of milliseconds to wait for a response (default 3000).\n"
"   -r : Set the maximum number of tries on timeout (default 3).\n"
"   -i : Set the number of seconds between two echo requests (default 1).\n"
"   -d : Debugging output. Reports the ICMP status of each probe.\n"
"   -m : Set the maximum payload size to test, 92 to 65280 (default 10000).\n"
"   -z : Fill ICMP packets with random data.\n"
"   -p : Fill ICMP packets with a pattern, up to 16 bytes in hex.\n"
"   -s : Skip speed optimizations.\n"
"   -x : Redact IP addresses in output.\n"
"   -v : Print version info and exit.\n"
"-h,-? : Print usage information and exit.\n"
"\n"
"Warning:  This utility generates a lot of ICMP traffic.\n", stderr);
	exit(2);
}

static int number(int opt, const char *s, int min, int max)
{
	char *end;
	long v = strtol(s, &end, 10);

	if (end == s || *end || v < min || v > max) {
		fprintf(stderr, "mturoute: -%c must be between %d and %d\n", opt, min, max);
		exit(2);
	}
	return (int)v;
}

static void get_pattern(const char *s)
{
	static const char hex[] = "0123456789abcdef";
	size_t i, n = strlen(s);

	if (!n || n > 2 * sizeof(pattern) || n % 2)
		goto bad;
	for (i = 0; i < n; i++) {
		const char *d = strchr(hex, s[i] >= 'A' && s[i] <= 'F' ? s[i] + 32 : s[i]);

		if (!d)
			goto bad;
		pattern[i / 2] = (unsigned char)(pattern[i / 2] << 4 | (d - hex));
	}
	pattern_len = (unsigned)n / 2;
	return;
bad:
	fputs("mturoute: -p needs 1 to 16 bytes in hex\n", stderr);
	exit(2);
}

/* Options may be before and after the host, as they always could. The hosts are
 * moved to the start of argv. Returns their number. */
static int options(int argc, char **argv)
{
	int i, hosts = 0;

	for (i = 1; i < argc; i++) {
		const char *p = argv[i];

		if (*p != '-') {
			argv[hosts++] = argv[i];
			continue;
		}
		if (!*++p)
			usage();
		for (; *p; p++) {
			const char *val;

			switch (*p) {
			case '4': opt_family = AF_INET; continue;
			case '6': opt_family = AF_INET6; continue;
			case 't': opt_trace = 1; continue;
			case 'f': opt_frag = 1; continue;
			case 's': opt_slow = 1; continue;
			case 'd': opt_debug = 1; continue;
			case 'x': opt_redact = 1; continue;
			case 'z': opt_random = 1; continue;
			case 'q': continue;		/* never had an effect */
			case 'v': puts("mturoute " VERSION); exit(0);
			case 'w': case 'r': case 'i': case 'm': case 'p': break;
			default: usage();
			}
			/* These have a value: "-m 1500" or "-m1500". */
			val = p[1] ? p + 1 : ++i < argc ? argv[i] : NULL;
			if (!val)
				usage();
			switch (*p) {
			case 'w': opt_timeout = number('w', val, 1, 3600000); timing_explicit = 1; break;
			case 'r': opt_tries = number('r', val, 1, 1000); timing_explicit = 1; break;
			case 'i': opt_interval = number('i', val, 0, 3600); break;
			case 'm': opt_payload = number('m', val, MIN_PAYLOAD, MAX_PAYLOAD); break;
			case 'p': get_pattern(val); break;
			}
			break;
		}
	}
	return hosts;
}

int main(int argc, char **argv)
{
	int i, hosts, rc = 0;
	int opened = net_open();

#ifndef _WIN32
	/* For a setuid binary: only the sockets need the privilege. */
	if (setgid(getgid()) || setuid(getuid())) {
		perror("mturoute: setuid");
		return 1;
	}
#endif
	hosts = options(argc, argv);
	if (!hosts)
		usage();
	if (opened) {
		fprintf(stderr, "mturoute: %s\n", net_error());
#ifndef _WIN32
		fputs("Run it as root, or give it the right: setcap cap_net_raw+ep mturoute\n", stderr);
#endif
		return 1;
	}
	make_payload();

	for (i = 0; i < hosts; i++) {
		union addr a;

		if (resolve(argv[i], &a)) {
			rc = 1;
			continue;
		}
		redact_count = 0;
		if (opt_trace)
			do_trace(&a, argv[i]);
		else
			do_single(&a);
	}
	free(packet);
	return rc;
}
