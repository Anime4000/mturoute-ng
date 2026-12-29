/* SPDX-License-Identifier: BSD-2-Clause */
/* Internet checksum (RFC 1071). */
#ifndef MTR_CKSUM_H
#define MTR_CKSUM_H

/* cksum.S has a version for: MIPS I and up (o32, both byte orders),
 * ARMv4 and up (not Thumb-1-only cores), AArch64. Everything else, and
 * -DMTR_NO_ASM, uses C. */
#if !defined(MTR_NO_ASM) && defined(__ELF__)
# if defined(__mips__) && !defined(__mips64)
#  define MTR_ASM_MIPS 1
# elif defined(__arm__) && (defined(__ARM_ARCH_ISA_ARM) || !defined(__thumb__))
#  define MTR_ASM_ARM 1
# elif defined(__aarch64__) && !defined(__ILP32__)
#  define MTR_ASM_ARM64 1
# endif
#endif
#if defined(MTR_ASM_MIPS) || defined(MTR_ASM_ARM) || defined(MTR_ASM_ARM64)
# define MTR_ASM 1
#endif

#ifndef __ASSEMBLER__
#include <stdint.h>
/* buf must be 32-bit aligned; len is any byte count. The result is in memory
 * order: store it in the packet as it is, without htons(). */
uint16_t mtr_cksum_c(const uint32_t *buf, unsigned len);
#ifdef MTR_ASM
uint16_t mtr_cksum(const uint32_t *buf, unsigned len);
#else
# define mtr_cksum mtr_cksum_c
#endif
#endif
#endif
