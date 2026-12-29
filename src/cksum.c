/* SPDX-License-Identifier: BSD-2-Clause */
#include <string.h>
#include "cksum.h"

uint16_t mtr_cksum_c(const uint32_t *p, unsigned len)
{
	uint64_t sum = 0;

	for (; len >= 4; len -= 4)
		sum += *p++;
	if (len) {
		uint32_t tail = 0;	/* zero padding, right in both byte orders */

		memcpy(&tail, p, len);
		sum += tail;
	}
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}
