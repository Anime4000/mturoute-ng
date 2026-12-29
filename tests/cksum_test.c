/* SPDX-License-Identifier: BSD-2-Clause */
/* Compare each checksum with a byte-wise reference. "bench" as argument also
 * prints the speed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "cksum.h"

static uint32_t buf[16400];

static uint16_t ref(const unsigned char *p, unsigned len)
{
	uint32_t s = 0;
	unsigned i;
	unsigned char out[2];
	uint16_t r;

	for (i = 0; i < len; i++) {
		s += i & 1 ? p[i] : (uint32_t)p[i] << 8;
		s = (s & 0xffff) + (s >> 16);
	}
	s = ~s;
	out[0] = (unsigned char)(s >> 8);
	out[1] = (unsigned char)s;
	memcpy(&r, out, 2);
	return r;
}

static int fails, count;
static void one(unsigned off, unsigned len)
{
	const uint32_t *p = buf + off;
	uint16_t r = ref((const unsigned char *)p, len);

	count++;
	if (mtr_cksum(p, len) != r || mtr_cksum_c(p, len) != r) {
		if (fails++ < 10)
			printf("FAIL off %u len %u: ref %04x used %04x c %04x\n", off, len,
			       r, mtr_cksum(p, len), mtr_cksum_c(p, len));
	}
}

static double bench(uint16_t (*f)(const uint32_t *, unsigned))
{
	clock_t t = clock();
	volatile uint16_t sink;
	int i;

	for (i = 0; i < 20000; i++)
		sink = f(buf, 10008);
	(void)sink;
	return 20000.0 * 10008 / 1e6 / ((double)(clock() - t) / CLOCKS_PER_SEC);
}

int main(int argc, char **argv)
{
	unsigned char *b = (unsigned char *)buf;
	unsigned i, k, fill;

	/* random data, all ones (most carries), all zero, one bit */
	for (fill = 0; fill < 4; fill++) {
		for (i = 0; i < sizeof(buf); i++)
			b[i] = fill == 0 ? (unsigned char)(rand() >> 5) : fill == 1 ? 0xff
			     : fill == 2 ? 0 : i % 7 == 0;
		for (i = 0; i <= 300; i++)
			for (k = 0; k < 4; k++)
				one(k, i);
		for (i = 1400; i <= 1520; i++)
			one(0, i);
		for (i = 65200; i <= 65288; i += 3)
			one(1, i);
	}
#ifdef MTR_ASM
	printf("cksum: assembler and C, ");
#else
	printf("cksum: C only, ");
#endif
	printf("%d cases, %d failed\n", count, fails);
	if (argc > 1 && !strcmp(argv[1], "bench"))
		printf("used %.0f MB/s, C %.0f MB/s\n", bench(mtr_cksum), bench(mtr_cksum_c));
	return fails != 0;
}
