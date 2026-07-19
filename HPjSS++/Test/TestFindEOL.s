	.file	"TestFindEOL.cpp"
	.text
	.def	__ZL11findEOL_SSEPKc;	.scl	3;	.type	32;	.endef
__ZL11findEOL_SSEPKc:
LFB499:
	pushl	%esi
LCFI0:
	pushl	%ebx
LCFI1:
	movdqa	__ZL8newlines, %xmm1
	movl	$-1, %esi
L2:
	movl	%eax, %edx
	andl	$-16, %edx
	movdqa	(%edx), %xmm0
	pcmpeqb	%xmm1, %xmm0
	pmovmskb	%xmm0, %ebx
	movl	%eax, %ecx
	andl	$15, %ecx
	movl	%esi, %eax
	sall	%cl, %eax
	andl	%eax, %ebx
	jne	L3
L8:
	leal	16(%edx), %eax
	movdqa	16(%edx), %xmm0
	pcmpeqb	%xmm1, %xmm0
	pmovmskb	%xmm0, %ebx
	testl	%ebx, %ebx
	jne	L7
	leal	32(%edx), %eax
	movdqa	32(%edx), %xmm0
	pcmpeqb	%xmm1, %xmm0
	pmovmskb	%xmm0, %ebx
	testl	%ebx, %ebx
	jne	L7
	addl	$48, %edx
	movdqa	(%edx), %xmm0
	pcmpeqb	%xmm1, %xmm0
	pmovmskb	%xmm0, %ebx
	testl	%ebx, %ebx
	je	L8
L3:
	movzbl	__ZL13first_bit_set(%ebx), %eax
	leal	(%edx,%eax), %eax
	movzbl	(%eax), %edx
	cmpb	$32, %dl
	je	L5
	cmpb	$9, %dl
	je	L5
	popl	%ebx
LCFI2:
	popl	%esi
LCFI3:
	ret
L5:
LCFI4:
	addl	$1, %eax
	.p2align 4,,4
	jmp	L2
L7:
	movl	%eax, %edx
	.p2align 4,,5
	jmp	L3
LFE499:
	.def	__ZL15findEOL_SSE2_32PKc;	.scl	3;	.type	32;	.endef
__ZL15findEOL_SSE2_32PKc:
LFB500:
	pushl	%esi
LCFI5:
	pushl	%ebx
LCFI6:
	movdqa	__ZL8newlines, %xmm0
	movl	$-1, %esi
L12:
	movl	%eax, %edx
	andl	$-16, %edx
	movdqa	(%edx), %xmm1
	pcmpeqb	%xmm0, %xmm1
	pmovmskb	%xmm1, %ebx
	movl	%eax, %ecx
	andl	$15, %ecx
	movl	%esi, %eax
	sall	%cl, %eax
	andl	%eax, %ebx
	jne	L13
L17:
	movdqa	16(%edx), %xmm2
	leal	32(%edx), %ecx
	movdqa	32(%edx), %xmm1
	pcmpeqb	%xmm0, %xmm2
	pmovmskb	%xmm2, %ebx
	pcmpeqb	%xmm0, %xmm1
	pmovmskb	%xmm1, %eax
	sall	$16, %eax
	orl	%eax, %ebx
	jne	L16
	movdqa	48(%edx), %xmm2
	addl	$64, %edx
	movdqa	(%edx), %xmm1
	pcmpeqb	%xmm0, %xmm2
	pmovmskb	%xmm2, %ebx
	pcmpeqb	%xmm0, %xmm1
	pmovmskb	%xmm1, %eax
	sall	$16, %eax
	orl	%eax, %ebx
	je	L17
L13:
	bsfl	%ebx, %ebx
	leal	-16(%edx,%ebx), %eax
	movzbl	(%eax), %edx
	cmpb	$32, %dl
	je	L15
	cmpb	$9, %dl
	je	L15
	popl	%ebx
LCFI7:
	popl	%esi
LCFI8:
	ret
L15:
LCFI9:
	addl	$1, %eax
	.p2align 4,,4
	jmp	L12
L16:
	movl	%ecx, %edx
	.p2align 4,,5
	jmp	L13
LFE500:
	.def	___main;	.scl	2;	.type	32;	.endef
	.section .rdata,"dr"
LC0:
	.ascii "\12Starting test sequence...\12\0"
LC1:
	.ascii "Functions seem correct\0"
	.align 4
LC2:
	.ascii "Errors in functions! %c %p %p %p\0"
	.align 4
LC3:
	.ascii "\12Plain  : %llu \12SSE    : %llu\12SSE2-32: %llu\12\0"
	.def	___udivdi3;	.scl	2;	.type	32;	.endef
	.align 4
LC4:
	.ascii "\12Per call: Plain  : %u \12SSE    : %u\12SSE2-32: %u\12\0"
	.text
.globl _main
	.def	_main;	.scl	2;	.type	32;	.endef
_main:
LFB496:
	pushl	%ebp
LCFI10:
	movl	%esp, %ebp
LCFI11:
	andl	$-16, %esp
LCFI12:
	pushl	%edi
LCFI13:
	pushl	%esi
LCFI14:
	pushl	%ebx
LCFI15:
	subl	$132, %esp
LCFI16:
	call	___main
	call	___getreent
	movl	12(%eax), %eax
	movl	%eax, 12(%esp)
	movl	$27, 8(%esp)
	movl	$1, 4(%esp)
	movl	$LC0, (%esp)
	call	_fwrite
	movl	$1, %ecx
	movl	$1, %edi
L22:
	movl	%edi, %ebx
	sall	%cl, %ebx
	cmpl	$65535, %ebx
	jg	L20
	movl	%ecx, %esi
	movl	%ebx, %edx
L21:
	movl	%esi, %eax
	movb	%al, __ZL13first_bit_set(%edx)
	addl	%ebx, %edx
	cmpl	$65535, %edx
	jle	L21
L20:
	addl	$1, %ecx
	cmpl	$16, %ecx
	jne	L22
	movl	_testString, %esi
	movl	%esi, %ebx
L23:
	movl	%ebx, %eax
	andl	$3, %eax
	cmpl	$2, %eax
	je	L26
	cmpl	$3, %eax
	je	L27
	subl	$1, %eax
	je	L63
L24:
	cmpb	$10, (%ebx)
	.p2align 4,,2
	je	L28
	movl	(%ebx), %eax
	xorl	%edx, %edx
	addl	$-286331153, %eax
	adcl	$-286331154, %edx
	orl	%edx, %eax
	testl	$-2139062144, %eax
	jne	L29
L52:
	addl	$8, %ebx
	movl	(%ebx), %eax
	xorl	%edx, %edx
	addl	$-286331153, %eax
	adcl	$-286331154, %edx
	orl	%edx, %eax
	testl	$-2139062144, %eax
	je	L52
	cmpb	$10, (%ebx)
	je	L28
L29:
	leal	1(%ebx), %edx
L31:
	movl	%edx, %ebx
	jmp	L23
L28:
	leal	1(%ebx), %edx
	movzbl	1(%ebx), %eax
	cmpb	$32, %al
	je	L31
	cmpb	$9, %al
	je	L31
	movl	%esi, %eax
	call	__ZL11findEOL_SSEPKc
	movl	%eax, %edi
	movl	%esi, %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	%eax, %esi
	cmpl	%ebx, %edi
	jne	L32
	cmpl	%eax, %ebx
	jne	L32
	.p2align 4,,5
	call	___getreent
	movl	12(%eax), %eax
	movl	%eax, 12(%esp)
	movl	$22, 8(%esp)
	movl	$1, 4(%esp)
	movl	$LC1, (%esp)
	call	_fwrite
/APP
 # 129 "../src/defs.h" 1
	rdtsc
 # 0 "" 2
/NO_APP
	movl	%eax, 80(%esp)
	movl	%edx, 84(%esp)
	movl	_testString, %ebx
	movl	$10000000, 124(%esp)
L33:
	movl	%ebx, %edi
	xorl	%esi, %esi
L45:
	movl	%edi, %ecx
	movzbl	(%edi), %edx
L60:
	movl	%ecx, %eax
	andl	$3, %eax
	cmpl	$2, %eax
	je	L37
L65:
	cmpl	$3, %eax
	je	L38
	cmpl	$1, %eax
	je	L64
	cmpb	$10, %dl
	.p2align 4,,2
	je	L39
L66:
	movl	(%ecx), %eax
	xorl	%edx, %edx
	addl	$-286331153, %eax
	adcl	$-286331154, %edx
	orl	%edx, %eax
	testl	$-2139062144, %eax
	jne	L40
L51:
	addl	$8, %ecx
	movl	(%ecx), %eax
	xorl	%edx, %edx
	addl	$-286331153, %eax
	adcl	$-286331154, %edx
	orl	%edx, %eax
	testl	$-2139062144, %eax
	je	L51
	cmpb	$10, (%ecx)
	je	L39
L40:
	addl	$1, %ecx
	movzbl	(%ecx), %edx
	movl	%ecx, %eax
	andl	$3, %eax
	cmpl	$2, %eax
	jne	L65
L37:
	cmpb	$10, %dl
	je	L39
	addl	$1, %ecx
	movzbl	(%ecx), %edx
L38:
	cmpb	$10, %dl
	je	L39
	addl	$1, %ecx
	movzbl	(%ecx), %edx
	cmpb	$10, %dl
	jne	L66
L39:
	addl	$1, %ecx
	movzbl	(%ecx), %eax
	cmpb	$32, %al
	je	L49
	cmpb	$9, %al
	je	L67
	addl	$1, %esi
	addl	$1, %edi
	cmpl	$8, %esi
	jne	L45
	subl	$1, 124(%esp)
	jne	L33
/APP
 # 129 "../src/defs.h" 1
	rdtsc
 # 0 "" 2
/NO_APP
	movl	%eax, 96(%esp)
	movl	%edx, 100(%esp)
/APP
 # 129 "../src/defs.h" 1
	rdtsc
 # 0 "" 2
/NO_APP
	movl	%eax, 72(%esp)
	movl	%edx, 76(%esp)
	leal	1(%ebx), %edi
	leal	2(%ebx), %edx
	movl	%edx, 92(%esp)
	leal	3(%ebx), %ecx
	movl	%ecx, 124(%esp)
	leal	4(%ebx), %eax
	movl	%eax, 116(%esp)
	leal	5(%ebx), %edx
	movl	%edx, 112(%esp)
	leal	6(%ebx), %ecx
	movl	%ecx, 108(%esp)
	leal	7(%ebx), %esi
	movl	$10000000, %edx
	movl	%esi, 120(%esp)
	movl	%ebx, %esi
	movl	%edx, %ebx
L46:
	movl	%esi, %eax
	call	__ZL11findEOL_SSEPKc
	movl	%edi, %eax
	call	__ZL11findEOL_SSEPKc
	movl	92(%esp), %eax
	call	__ZL11findEOL_SSEPKc
	movl	124(%esp), %eax
	call	__ZL11findEOL_SSEPKc
	movl	116(%esp), %eax
	call	__ZL11findEOL_SSEPKc
	movl	112(%esp), %eax
	call	__ZL11findEOL_SSEPKc
	movl	108(%esp), %eax
	call	__ZL11findEOL_SSEPKc
	movl	120(%esp), %eax
	call	__ZL11findEOL_SSEPKc
	subl	$1, %ebx
	jne	L46
/APP
 # 129 "../src/defs.h" 1
	rdtsc
 # 0 "" 2
/NO_APP
	movl	%eax, 64(%esp)
	movl	%edx, 68(%esp)
/APP
 # 129 "../src/defs.h" 1
	rdtsc
 # 0 "" 2
/NO_APP
	movl	%eax, 56(%esp)
	movl	%edx, 60(%esp)
	movl	$10000000, %edx
	movl	%edx, %ebx
L47:
	movl	%esi, %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	%edi, %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	92(%esp), %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	124(%esp), %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	116(%esp), %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	112(%esp), %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	108(%esp), %eax
	call	__ZL15findEOL_SSE2_32PKc
	movl	120(%esp), %eax
	call	__ZL15findEOL_SSE2_32PKc
	subl	$1, %ebx
	jne	L47
/APP
 # 129 "../src/defs.h" 1
	rdtsc
 # 0 "" 2
/NO_APP
	movl	%eax, 40(%esp)
	movl	%edx, 44(%esp)
	movl	56(%esp), %edx
	movl	60(%esp), %ecx
	subl	%edx, 40(%esp)
	sbbl	%ecx, 44(%esp)
	movl	64(%esp), %ebx
	movl	68(%esp), %esi
	subl	72(%esp), %ebx
	sbbl	76(%esp), %esi
	movl	96(%esp), %eax
	movl	100(%esp), %edx
	subl	80(%esp), %eax
	sbbl	84(%esp), %edx
	movl	%eax, 96(%esp)
	movl	%edx, 100(%esp)
	call	___getreent
	movl	40(%esp), %edx
	movl	44(%esp), %ecx
	movl	%edx, 24(%esp)
	movl	%ecx, 28(%esp)
	movl	%ebx, 16(%esp)
	movl	%esi, 20(%esp)
	movl	96(%esp), %edx
	movl	100(%esp), %ecx
	movl	%edx, 8(%esp)
	movl	%ecx, 12(%esp)
	movl	$LC3, 4(%esp)
	movl	12(%eax), %eax
	movl	%eax, (%esp)
	call	_fprintf
	call	___getreent
	movl	%eax, %edi
	movl	$80000000, 8(%esp)
	movl	$0, 12(%esp)
	movl	40(%esp), %eax
	movl	44(%esp), %edx
	movl	%eax, (%esp)
	movl	%edx, 4(%esp)
	call	___udivdi3
	movl	%eax, 16(%esp)
	movl	$80000000, 8(%esp)
	movl	$0, 12(%esp)
	movl	%ebx, (%esp)
	movl	%esi, 4(%esp)
	call	___udivdi3
	movl	%eax, 12(%esp)
	movl	12(%esp), %esi
	movl	$80000000, 8(%esp)
	movl	$0, 12(%esp)
	movl	96(%esp), %edx
	movl	100(%esp), %ecx
	movl	%edx, (%esp)
	movl	%ecx, 4(%esp)
	call	___udivdi3
	movl	%esi, 12(%esp)
	movl	%eax, 8(%esp)
	movl	$LC4, 4(%esp)
	movl	12(%edi), %eax
	movl	%eax, (%esp)
	call	_fprintf
	xorl	%eax, %eax
	addl	$132, %esp
	popl	%ebx
LCFI17:
	popl	%esi
LCFI18:
	popl	%edi
LCFI19:
	movl	%ebp, %esp
LCFI20:
	popl	%ebp
LCFI21:
	ret
L49:
LCFI22:
	movl	$32, %edx
	jmp	L60
L64:
	cmpb	$10, %dl
	je	L39
	addl	$1, %ecx
	movzbl	(%ecx), %edx
	jmp	L37
L67:
	movl	$9, %edx
	jmp	L60
L63:
	cmpb	$10, (%ebx)
	je	L28
	addl	$1, %ebx
L26:
	cmpb	$10, (%ebx)
	je	L28
	addl	$1, %ebx
L27:
	cmpb	$10, (%ebx)
	je	L28
	addl	$1, %ebx
	jmp	L24
L32:
	call	___getreent
	movl	%esi, 20(%esp)
	movl	%edi, 16(%esp)
	movl	%ebx, 12(%esp)
	movl	$10, 8(%esp)
	movl	$LC2, 4(%esp)
	movl	12(%eax), %eax
	movl	%eax, (%esp)
	call	_fprintf
	movl	$-1, (%esp)
	call	_exit
LFE496:
.globl _testString
	.section .rdata,"dr"
	.align 4
LC5:
	.ascii "lkjahfdslkjhasfdlkjhsadflkjhasfduiysaldkjhlsadfkjhlkasjdfhlkasiuy\15\12lkjsdflk\0"
	.data
	.align 16
_testString:
	.long	LC5
.lcomm __ZL13first_bit_set,65536,4096
	.section .rdata,"dr"
	.align 16
__ZL8newlines:
	.long	168430090
	.long	168430090
	.long	168430090
	.long	168430090
	.section	.eh_frame,"w"
Lframe1:
	.long	LECIE1-LSCIE1
LSCIE1:
	.long	0x0
	.byte	0x1
	.ascii "\0"
	.uleb128 0x1
	.sleb128 -4
	.byte	0x8
	.byte	0xc
	.uleb128 0x4
	.uleb128 0x4
	.byte	0x88
	.uleb128 0x1
	.align 4
LECIE1:
LSFDE1:
	.long	LEFDE1-LASFDE1
LASFDE1:
	.long	LASFDE1-Lframe1
	.long	LFB496
	.long	LFE496-LFB496
	.byte	0x4
	.long	LCFI10-LFB496
	.byte	0xe
	.uleb128 0x8
	.byte	0x85
	.uleb128 0x2
	.byte	0x4
	.long	LCFI11-LCFI10
	.byte	0xd
	.uleb128 0x5
	.byte	0x4
	.long	LCFI16-LCFI11
	.byte	0x10
	.byte	0x3
	.uleb128 0x8
	.byte	0x75
	.sleb128 0
	.byte	0x9
	.byte	0xf0
	.byte	0x1a
	.byte	0x9
	.byte	0xf4
	.byte	0x22
	.byte	0x10
	.byte	0x6
	.uleb128 0x8
	.byte	0x75
	.sleb128 0
	.byte	0x9
	.byte	0xf0
	.byte	0x1a
	.byte	0x9
	.byte	0xf8
	.byte	0x22
	.byte	0x10
	.byte	0x7
	.uleb128 0x8
	.byte	0x75
	.sleb128 0
	.byte	0x9
	.byte	0xf0
	.byte	0x1a
	.byte	0x9
	.byte	0xfc
	.byte	0x22
	.byte	0x4
	.long	LCFI17-LCFI16
	.byte	0xa
	.byte	0xc3
	.byte	0x4
	.long	LCFI18-LCFI17
	.byte	0xc6
	.byte	0x4
	.long	LCFI19-LCFI18
	.byte	0xc7
	.byte	0x4
	.long	LCFI20-LCFI19
	.byte	0xd
	.uleb128 0x4
	.byte	0x4
	.long	LCFI21-LCFI20
	.byte	0xc5
	.byte	0xe
	.uleb128 0x4
	.byte	0x4
	.long	LCFI22-LCFI21
	.byte	0xb
	.align 4
LEFDE1:
	.def	_fwrite;	.scl	2;	.type	32;	.endef
	.def	___getreent;	.scl	2;	.type	32;	.endef
	.def	_fprintf;	.scl	2;	.type	32;	.endef
	.def	_exit;	.scl	2;	.type	32;	.endef
