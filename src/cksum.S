/* SPDX-License-Identifier: BSD-2-Clause */
/* uint16_t mtr_cksum(const uint32_t *buf, unsigned len) -- see cksum.h
 *
 * The sum is made with 32-bit (AArch64: 64-bit) words and end-around carry,
 * 16 bytes in each pass, and is folded to 16 bits at the end. */
#include "cksum.h"

#ifdef MTR_ASM
	.text
	.globl	mtr_cksum
#endif

#if defined(MTR_ASM_MIPS)
/* MIPS I only, because the Lexra cores (RLX4181, RLX5281) lack parts of the
 * later levels: no mul/clz/teq, no branch-likely. No loaded register is used
 * in the instruction after its load (MIPS I load delay slot). */
	.type	mtr_cksum, @function
	.set	push
	.set	nomips16
#ifdef __mips_micromips
	.set	nomicromips
#endif
	.set	noreorder
	.set	noat
	.align	2
	.ent	mtr_cksum
mtr_cksum:
	.frame	$29, 0, $31
	srl	$15, $5, 4		/* t7 = number of 16-byte blocks */
	beq	$15, $0, 2f
	move	$2, $0			/* v0 = sum */
1:	lw	$8, 0($4)
	lw	$9, 4($4)
	lw	$10, 8($4)
	lw	$11, 12($4)
	addu	$2, $2, $8
	sltu	$12, $2, $8		/* carry out */
	addu	$2, $2, $12
	addu	$2, $2, $9
	sltu	$12, $2, $9
	addu	$2, $2, $12
	addu	$2, $2, $10
	sltu	$12, $2, $10
	addu	$2, $2, $12
	addu	$2, $2, $11
	sltu	$12, $2, $11
	addu	$2, $2, $12
	addiu	$15, $15, -1
	bne	$15, $0, 1b
	addiu	$4, $4, 16

2:	andi	$15, $5, 12		/* 0 to 3 words */
	beq	$15, $0, 4f
	nop
3:	lw	$8, 0($4)
	addiu	$15, $15, -4
	addu	$2, $2, $8
	sltu	$12, $2, $8
	addu	$2, $2, $12
	bne	$15, $0, 3b
	addiu	$4, $4, 4

4:	andi	$15, $5, 2		/* a halfword */
	beq	$15, $0, 5f
	andi	$14, $5, 1
	lhu	$8, 0($4)
	addiu	$4, $4, 2
	addu	$2, $2, $8
	sltu	$12, $2, $8
	addu	$2, $2, $12

5:	beq	$14, $0, 6f		/* a last byte, padded with zero */
	srl	$9, $2, 16
	lbu	$8, 0($4)
	nop
#ifdef __MIPSEB__
	sll	$8, $8, 8
#endif
	addu	$2, $2, $8
	sltu	$12, $2, $8
	addu	$2, $2, $12
	srl	$9, $2, 16

6:	andi	$2, $2, 0xffff
	addu	$2, $2, $9
	srl	$9, $2, 16
	addu	$2, $2, $9
	nor	$2, $2, $0
	jr	$31
	andi	$2, $2, 0xffff
	.end	mtr_cksum
	.size	mtr_cksum, .-mtr_cksum
	.set	pop

#elif defined(MTR_ASM_ARM)
	.syntax	unified
	.arm
	.type	mtr_cksum, %function
	.align	2
mtr_cksum:
	stmfd	sp!, {r4, r5, r6, lr}
	mov	r2, #0			@ sum
	movs	r3, r1, lsr #4		@ number of 16-byte blocks
	beq	2f
1:	ldmia	r0!, {r4, r5, r6, r12}
	adds	r2, r2, r4
	adcs	r2, r2, r5
	adcs	r2, r2, r6
	adcs	r2, r2, r12
	adc	r2, r2, #0
	subs	r3, r3, #1
	bne	1b
2:	ands	r3, r1, #12		@ 0 to 3 words
	beq	4f
3:	ldr	r12, [r0], #4
	adds	r2, r2, r12
	adc	r2, r2, #0
	subs	r3, r3, #4
	bne	3b
4:	tst	r1, #2			@ a halfword
	beq	5f
	ldrh	r12, [r0], #2
	adds	r2, r2, r12
	adc	r2, r2, #0
5:	tst	r1, #1			@ a last byte, padded with zero
	beq	6f
	ldrb	r12, [r0]
#ifdef __ARMEB__
	mov	r12, r12, lsl #8
#endif
	adds	r2, r2, r12
	adc	r2, r2, #0
6:	add	r0, r2, r2, ror #16	@ high half = folded sum
	mvn	r0, r0
	mov	r0, r0, lsr #16
#if defined(__ARM_ARCH_4__)
	ldmfd	sp!, {r4, r5, r6, pc}	@ ARMv4 has no bx
#else
	ldmfd	sp!, {r4, r5, r6, lr}
	bx	lr
#endif
	.size	mtr_cksum, .-mtr_cksum

#elif defined(MTR_ASM_ARM64)
	.type	mtr_cksum, %function
	.align	2
mtr_cksum:
#ifdef __ARM_FEATURE_BTI_DEFAULT
	hint	#34			/* bti c */
#endif
	mov	x2, #0			/* sum */
	lsr	w3, w1, #4		/* number of 16-byte blocks */
	cbz	w3, 2f
1:	ldp	x4, x5, [x0], #16
	adds	x2, x2, x4
	adcs	x2, x2, x5
	adc	x2, x2, xzr
	subs	w3, w3, #1
	b.ne	1b
2:	tbz	w1, #3, 3f
	ldp	w4, w5, [x0], #8	/* buf is only 32-bit aligned */
	adds	x2, x2, x4
	adc	x2, x2, xzr
	adds	x2, x2, x5
	adc	x2, x2, xzr
3:	tbz	w1, #2, 4f
	ldr	w4, [x0], #4
	adds	x2, x2, x4
	adc	x2, x2, xzr
4:	tbz	w1, #1, 5f
	ldrh	w4, [x0], #2
	adds	x2, x2, x4
	adc	x2, x2, xzr
5:	tbz	w1, #0, 6f
	ldrb	w4, [x0]		/* a last byte, padded with zero */
#ifdef __AARCH64EB__
	lsl	w4, w4, #8
#endif
	adds	x2, x2, x4
	adc	x2, x2, xzr
6:	ror	x4, x2, #32		/* high half = folded sum, twice */
	add	x2, x2, x4
	lsr	x2, x2, #32
	ror	w4, w2, #16
	add	w2, w2, w4
	mvn	w2, w2
	lsr	w0, w2, #16
	ret
	.size	mtr_cksum, .-mtr_cksum
#endif

#if defined(__linux__) && defined(__ELF__)
# if defined(__arm__)
	.section .note.GNU-stack,"",%progbits
# else
	.section .note.GNU-stack,"",@progbits
# endif
#endif
