	.file	"486boot.c"
	.text
	.def	_append;	.scl	3;	.type	32;	.endef
_append:
	pushl	%ebp
	movl	%esp, %ebp
	pushl	%ebx
	xorl	%ecx, %ecx
L2:
	movw	(%edx,%ecx), %bx
	testw	%bx, %bx
	je	L6
	movw	%bx, (%eax,%ecx)
	addl	$2, %ecx
	jmp	L2
L6:
	addl	%ecx, %eax
	movw	$0, (%eax)
	popl	%ebx
	popl	%ebp
	ret
	.section .rdata,"dr"
LC0:
	.ascii "\15\12\0"
	.text
	.def	_logline;	.scl	3;	.type	32;	.endef
_logline:
	pushl	%ebp
	movl	%esp, %ebp
	pushl	%edi
	pushl	%esi
	pushl	%ebx
	subl	$76, %esp
	movl	%eax, %esi
	movl	$_logpath, -32(%ebp)
	movl	$_helperlog, -28(%ebp)
	xorl	%edi, %edi
L12:
	xorl	%eax, %eax
	movl	%eax, 24(%esp)
	movl	$128, 20(%esp)
	movl	$4, 16(%esp)
	xorl	%eax, %eax
	movl	%eax, 12(%esp)
	movl	$3, 8(%esp)
	movl	$4, 4(%esp)
	movl	-32(%ebp,%edi,4), %eax
	movl	%eax, (%esp)
	call	*__imp__CreateFileW@28
	subl	$28, %esp
	movl	%eax, %ebx
	xorl	%eax, %eax
	cmpl	$-1, %ebx
	je	L9
L8:
	cmpb	$0, (%esi,%eax)
	je	L20
	incl	%eax
	jmp	L8
L20:
	xorl	%edx, %edx
	movl	%edx, 16(%esp)
	leal	-36(%ebp), %edx
	movl	%edx, 12(%esp)
	movl	%eax, 8(%esp)
	movl	%esi, 4(%esp)
	movl	%ebx, (%esp)
	movl	__imp__WriteFile@20, %ecx
	movl	%ecx, -44(%ebp)
	call	*%ecx
	subl	$20, %esp
	xorl	%ecx, %ecx
	movl	%ecx, 16(%esp)
	leal	-36(%ebp), %edx
	movl	%edx, 12(%esp)
	movl	$2, 8(%esp)
	movl	$LC0, 4(%esp)
	movl	%ebx, (%esp)
	movl	-44(%ebp), %ecx
	call	*%ecx
	subl	$20, %esp
	movl	%ebx, (%esp)
	call	*__imp__FlushFileBuffers@4
	pushl	%eax
	movl	%ebx, (%esp)
	call	*__imp__CloseHandle@4
	pushl	%eax
L9:
	decl	%edi
	je	L7
	movl	$1, %edi
	cmpw	$63, _helperlog
	jne	L12
L7:
	leal	-12(%ebp), %esp
	popl	%ebx
	popl	%esi
	popl	%edi
	popl	%ebp
	ret
	.section .rdata,"dr"
LC1:
	.ascii "0123456789ABCDEF\0"
	.text
	.def	_logcode;	.scl	3;	.type	32;	.endef
_logcode:
	pushl	%ebp
	movl	%esp, %ebp
	pushl	%edi
	pushl	%esi
	pushl	%ebx
	subl	$140, %esp
	movl	%edx, %edi
	xorl	%edx, %edx
L22:
	movb	(%eax,%edx), %cl
	testb	%cl, %cl
	je	L23
	cmpl	$110, %edx
	je	L23
	movb	%cl, -152(%ebp,%edx)
	incl	%edx
	jmp	L22
L23:
	movb	$48, -152(%ebp,%edx)
	movb	$120, -151(%ebp,%edx)
	leal	-152(%ebp), %eax
	addl	%edx, %eax
	movl	$28, %ecx
L25:
	movl	%edi, %ebx
	shrl	%cl, %ebx
	movl	%ebx, %esi
	andl	$15, %esi
	movb	LC1(%esi), %bl
	movb	%bl, 2(%eax)
	subl	$4, %ecx
	incl	%eax
	cmpl	$-4, %ecx
	jne	L25
	movb	$0, -142(%ebp,%edx)
	leal	-152(%ebp), %eax
	call	_logline
	addl	$140, %esp
	popl	%ebx
	popl	%esi
	popl	%edi
	popl	%ebp
	ret
	.section .rdata,"dr"
LC2:
	.ascii "BOOTSTRAP FAILURE \0"
	.align 2
LC3:
	.ascii "S\0e\0r\0v\0e\0r\0 \0"
	.ascii "2\0"
	.ascii "0\0"
	.ascii "0\0"
	.ascii "8\0 \0E\0n\0t\0e\0r\0p\0r\0i\0s\0e\0 \0W\0i\0n\0P\0E\0 \0b\0o\0o\0t\0s\0t\0r\0a\0p\0\0\0"
	.text
	.def	_fail;	.scl	3;	.type	32;	.endef
_fail:
	pushl	%ebp
	movl	%esp, %ebp
	pushl	%esi
	pushl	%ebx
	subl	$16, %esp
	movl	%eax, %esi
	movl	%edx, %ebx
	movl	$LC2, %eax
	call	_logcode
	movl	$16, 12(%esp)
	movl	$LC3, 8(%esp)
	movl	%esi, 4(%esp)
	xorl	%eax, %eax
	movl	%eax, (%esp)
	call	*__imp__MessageBoxW@16
	subl	$16, %esp
	testl	%ebx, %ebx
	jne	L32
	movl	$1, %ebx
L32:
	movl	%ebx, (%esp)
	call	*__imp__ExitProcess@4
	.def	_run;	.scl	3;	.type	32;	.endef
_run:
	pushl	%ebp
	movl	%esp, %ebp
	pushl	%esi
	pushl	%ebx
	subl	$144, %esp
	movl	%eax, %ecx
	xorl	%eax, %eax
	leal	-76(%ebp), %ebx
L36:
	movb	$0, (%eax,%ebx)
	incl	%eax
	cmpl	$68, %eax
	jne	L36
	xorl	%eax, %eax
L37:
	leal	-92(%ebp), %esi
	movb	$0, -92(%ebp,%eax)
	incl	%eax
	cmpl	$16, %eax
	jne	L37
	movl	$68, -76(%ebp)
	movl	%esi, 36(%esp)
	movl	%ebx, 32(%esp)
	xorl	%esi, %esi
	movl	%esi, 28(%esp)
	movl	%esi, 24(%esp)
	movl	$134217728, 20(%esp)
	xorl	%eax, %eax
	movl	%eax, 16(%esp)
	movl	%eax, 12(%esp)
	movl	%eax, 8(%esp)
	movl	%edx, 4(%esp)
	movl	%ecx, (%esp)
	call	*__imp__CreateProcessW@40
	subl	$40, %esp
	testl	%eax, %eax
	jne	L38
	call	*__imp__GetLastError@0
	jmp	L35
L38:
	movl	-88(%ebp), %eax
	movl	%eax, (%esp)
	movl	__imp__CloseHandle@4, %ebx
	call	*%ebx
	pushl	%eax
	movl	$-1, 4(%esp)
	movl	-92(%ebp), %eax
	movl	%eax, (%esp)
	call	*__imp__WaitForSingleObject@8
	pushl	%edx
	pushl	%edx
	movl	$1, -96(%ebp)
	leal	-96(%ebp), %eax
	movl	%eax, 4(%esp)
	movl	-92(%ebp), %eax
	movl	%eax, (%esp)
	call	*__imp__GetExitCodeProcess@8
	pushl	%ecx
	pushl	%ecx
	movl	-92(%ebp), %eax
	movl	%eax, (%esp)
	call	*%ebx
	pushl	%ebx
	movl	-96(%ebp), %eax
L35:
	leal	-8(%ebp), %esp
	popl	%ebx
	popl	%esi
	popl	%ebp
	ret
	.section .rdata,"dr"
LC4:
	.ascii "SERVER 2008 ENTERPRISE BOOTSTRAP r1: standard DVD launcher, searching for marked auxiliary volume\0"
	.align 2
LC6:
	.ascii "M\0o\0r\0e\0 \0t\0h\0a\0n\0 \0o\0n\0e\0 \0m\0a\0r\0k\0e\0d\0 \0a\0u\0x\0i\0l\0i\0a\0r\0y\0 \0v\0o\0l\0u\0m\0e\0 \0w\0a\0s\0 \0f\0o\0u\0n\0d\0.\0 \0S\0e\0t\0u\0p\0 \0w\0a\0s\0 \0n\0o\0t\0 \0s\0t\0a\0r\0t\0e\0d\0.\0\0\0"
LC7:
	.ascii "Marked auxiliary volume found; install target will remain untouched\0"
	.align 2
LC8:
	.ascii "C\0a\0n\0n\0o\0t\0 \0q\0u\0e\0r\0y\0 \0t\0h\0e\0 \0a\0u\0x\0i\0l\0i\0a\0r\0y\0 \0v\0o\0l\0u\0m\0e\0.\0\0\0"
	.align 2
LC10:
	.ascii "T\0h\0e\0 \0m\0a\0r\0k\0e\0d\0 \0a\0u\0x\0i\0l\0i\0a\0r\0y\0 \0v\0o\0l\0u\0m\0e\0 \0h\0a\0s\0 \0a\0n\0 \0u\0n\0e\0x\0p\0e\0c\0t\0e\0d\0 \0s\0i\0z\0e\0 \0o\0r\0 \0i\0n\0s\0u\0f\0f\0i\0c\0i\0e\0n\0t\0 \0s\0p\0a\0c\0e\0.\0 \0S\0e\0t\0u\0p\0 \0w\0a\0s\0 \0n\0o\0t\0 \0s\0t\0a\0r\0t\0e\0d\0.\0\0\0"
	.align 2
LC11:
	.ascii "C\0a\0n\0n\0o\0t\0 \0l\0o\0c\0a\0t\0e\0 \0t\0h\0e\0 \0W\0i\0n\0P\0E\0 \0d\0i\0r\0e\0c\0t\0o\0r\0y\0.\0\0\0"
	.align 2
LC12:
	.ascii "\\\0S\0y\0s\0t\0e\0m\0"
	.ascii "3\0"
	.ascii "2\0\\\0w\0p\0e\0u\0t\0i\0l\0.\0e\0x\0e\0\0\0"
	.align 2
LC13:
	.ascii "\"\0\0\0"
	.align 2
LC14:
	.ascii "\"\0 \0C\0r\0e\0a\0t\0e\0P\0a\0g\0e\0F\0i\0l\0e\0 \0/\0p\0a\0t\0h\0=\0\0\0"
	.align 2
LC15:
	.ascii " \0/\0s\0i\0z\0e\0=\0"
	.ascii "9\0"
	.ascii "6\0\0\0"
LC16:
	.ascii "Creating 96 MiB pagefile on marked auxiliary volume\0"
LC17:
	.ascii "CreatePageFile exit \0"
	.align 2
LC18:
	.ascii "W\0i\0n\0P\0E\0 \0c\0o\0u\0l\0d\0 \0n\0o\0t\0 \0c\0r\0e\0a\0t\0e\0 \0t\0h\0e\0 \0a\0u\0x\0i\0l\0i\0a\0r\0y\0 \0p\0a\0g\0e\0f\0i\0l\0e\0.\0 \0C\0h\0e\0c\0k\0 \0S\0"
	.ascii "0\0"
	.ascii "8\0B\0O\0O\0T\0.\0L\0O\0G\0.\0 \0S\0e\0t\0u\0p\0 \0w\0a\0s\0 \0n\0o\0t\0 \0s\0t\0a\0r\0t\0e\0d\0.\0\0\0"
LC19:
	.ascii "Starting original DVD welcome launcher; optional paging stage finished\0"
	.align 2
LC20:
	.ascii "S\0Y\0S\0T\0E\0M\0D\0R\0I\0V\0E\0\0\0"
	.align 2
LC21:
	.ascii "C\0a\0n\0n\0o\0t\0 \0l\0o\0c\0a\0t\0e\0 \0W\0i\0n\0d\0o\0w\0s\0 \0S\0e\0t\0u\0p\0.\0\0\0"
	.align 2
LC22:
	.ascii "\\\0s\0e\0t\0u\0p\0.\0e\0x\0e\0\0\0"
	.align 2
LC23:
	.ascii "\"\0 \0/\0n\0o\0s\0y\0s\0c\0h\0e\0c\0k\0\0\0"
	.align 2
LC25:
	.ascii "M\0u\0l\0t\0i\0p\0l\0e\0 \0S\0e\0r\0v\0e\0r\0 \0"
	.ascii "2\0"
	.ascii "0\0"
	.ascii "0\0"
	.ascii "8\0 \0m\0e\0d\0i\0a\0 \0f\0o\0u\0n\0d\0.\0\0\0"
	.align 2
LC26:
	.ascii "S\0e\0r\0v\0e\0r\0 \0"
	.ascii "2\0"
	.ascii "0\0"
	.ascii "0\0"
	.ascii "8\0 \0i\0n\0s\0t\0a\0l\0l\0a\0t\0i\0o\0n\0 \0m\0e\0d\0i\0a\0 \0i\0s\0 \0m\0i\0s\0s\0i\0n\0g\0.\0\0\0"
	.align 2
LC28:
	.ascii "S\0e\0r\0v\0e\0r\0 \0"
	.ascii "2\0"
	.ascii "0\0"
	.ascii "0\0"
	.ascii "8\0 \0i\0m\0a\0g\0e\0 \0i\0s\0 \0m\0i\0s\0s\0i\0n\0g\0.\0\0\0"
	.align 2
LC29:
	.ascii " \0/\0i\0n\0s\0t\0a\0l\0l\0f\0r\0o\0m\0:\0\"\0\0\0"
LC30:
	.ascii "Windows Setup exit \0"
	.align 2
LC5:
	.ascii "C\0:\0\\\0O\0"
	.ascii "7\0S\0W\0A\0P\0.\0T\0A\0G\0\0\0"
	.align 2
LC9:
	.ascii "C\0:\0\\\0O\0D\0S\0W\0A\0P\0.\0S\0Y\0S\0\0\0"
	.align 2
LC24:
	.ascii "C\0:\0\\\0S\0"
	.ascii "0\0"
	.ascii "8\0D\0V\0D\0.\0T\0A\0G\0\0\0"
	.align 2
LC27:
	.ascii "C\0:\0\\\0N\0A\0T\0I\0V\0E\0X\0\\\0i\0n\0s\0t\0a\0l\0l\0.\0w\0i\0m\0\0\0"
	.text
	.globl	_entry@0
	.def	_entry@0;	.scl	2;	.type	32;	.endef
_entry@0:
	pushl	%ebp
	movl	%esp, %ebp
	pushl	%edi
	pushl	%esi
	pushl	%ebx
	subl	$1740, %esp
	movl	$32769, (%esp)
	call	*__imp__SetErrorMode@4
	pushl	%edx
	movw	$63, _helperlog
	movl	$LC4, %eax
	call	_logline
	xorl	%ecx, %ecx
	movl	%ecx, -1712(%ebp)
L50:
	call	*__imp__GetLogicalDrives@0
	movl	%eax, -1716(%ebp)
	movl	$2, %edx
	xorl	%ebx, %ebx
L48:
	leal	65(%edx), %eax
	movw	%ax, -1706(%ebp)
	movl	-1716(%ebp), %eax
	btl	%edx, %eax
	jnc	L67
	cmpw	$88, -1706(%ebp)
	je	L67
	movl	%edx, -1720(%ebp)
	leal	-1568(%ebp), %edi
	movl	$LC5, %esi
	movl	$7, %ecx
	rep movsl
	movw	-1706(%ebp), %ax
	movw	%ax, -1568(%ebp)
	xorl	%eax, %eax
	movl	%eax, 24(%esp)
	movl	$128, 20(%esp)
	movl	$3, 16(%esp)
	xorl	%eax, %eax
	movl	%eax, 12(%esp)
	movl	$3, 8(%esp)
	movl	$-2147483648, 4(%esp)
	leal	-1568(%ebp), %eax
	movl	%eax, (%esp)
	call	*__imp__CreateFileW@28
	subl	$28, %esp
	movl	%eax, %esi
	cmpl	$-1, %eax
	movl	-1720(%ebp), %edx
	je	L67
	xorl	%eax, %eax
	movl	%eax, -1616(%ebp)
	movl	%eax, 16(%esp)
	leal	-1616(%ebp), %eax
	movl	%eax, 12(%esp)
	movl	$64, 8(%esp)
	leal	-1048(%ebp), %eax
	movl	%eax, 4(%esp)
	movl	%esi, (%esp)
	call	*__imp__ReadFile@20
	subl	$20, %esp
	movl	%eax, %edi
	movl	%esi, (%esp)
	call	*__imp__CloseHandle@4
	pushl	%eax
	testl	%edi, %edi
	movl	-1720(%ebp), %edx
	je	L67
	xorl	%eax, %eax
	cmpl	$37, -1616(%ebp)
	jne	L67
L45:
	movb	_marker(%eax), %cl
	cmpb	%cl, -1048(%ebp,%eax)
	jne	L67
	incl	%eax
	cmpl	$37, %eax
	jne	L45
	testw	%bx, %bx
	jne	L108
L71:
	movw	-1706(%ebp), %bx
L67:
	incl	%edx
	cmpl	$26, %edx
	jne	L48
	testw	%bx, %bx
	jne	L49
	movl	$1000, (%esp)
	call	*__imp__Sleep@4
	pushl	%eax
L49:
	incl	-1712(%ebp)
	cmpl	$60, -1712(%ebp)
	je	L70
	testw	%bx, %bx
	je	L50
L70:
	testw	%bx, %bx
	je	L52
	movw	%bx, _helperlog
	movl	$LC7, %eax
	call	_logline
	movl	$3801155, -1688(%ebp)
	movl	$92, -1684(%ebp)
	movw	%bx, -1688(%ebp)
	xorl	%edi, %edi
	movl	%edi, 12(%esp)
	leal	-1696(%ebp), %eax
	movl	%eax, 8(%esp)
	leal	-1704(%ebp), %eax
	movl	%eax, 4(%esp)
	leal	-1688(%ebp), %eax
	movl	%eax, (%esp)
	call	*__imp__GetDiskFreeSpaceExW@16
	subl	$16, %esp
	testl	%eax, %eax
	jne	L53
	call	*__imp__GetLastError@0
	movl	%eax, %edx
	movl	$LC8, %eax
L107:
	call	_fail
L53:
	leal	-1680(%ebp), %edi
	movl	$LC9, %esi
	movl	$7, %ecx
	rep movsl
	movw	%bx, -1680(%ebp)
	leal	-1652(%ebp), %eax
	movl	%eax, 8(%esp)
	xorl	%esi, %esi
	movl	%esi, 4(%esp)
	leal	-1680(%ebp), %eax
	movl	%eax, (%esp)
	call	*__imp__GetFileAttributesExW@12
	subl	$12, %esp
	testl	%eax, %eax
	je	L54
	movl	-1620(%ebp), %eax
	movl	-1624(%ebp), %edx
	addl	%eax, -1704(%ebp)
	adcl	%edx, -1700(%ebp)
L54:
	xorl	%eax, %eax
	movl	$314572800, %edx
	cmpl	-1696(%ebp), %edx
	movl	%eax, %ecx
	sbbl	-1692(%ebp), %ecx
	jc	L55
	movl	$209715199, %edx
	cmpl	-1704(%ebp), %edx
	sbbl	-1700(%ebp), %eax
	jc	L56
L55:
	movl	$112, %edx
	movl	$LC10, %eax
	jmp	L107
L56:
	movl	$260, 4(%esp)
	leal	-1568(%ebp), %eax
	movl	%eax, (%esp)
	call	*__imp__GetWindowsDirectoryW@8
	pushl	%ebx
	pushl	%ebx
	leal	-1(%eax), %edx
	cmpl	$227, %edx
	jbe	L57
	movl	$161, %edx
	movl	$LC11, %eax
	jmp	L107
L57:
	addl	%eax, %eax
	leal	-1568(%ebp), %edi
	addl	%edi, %eax
	movl	$LC12, %edx
	call	_append
	movl	$LC13, %edx
	leal	-1048(%ebp), %eax
	call	_append
	movl	%edi, %edx
	call	_append
	movl	$LC14, %edx
	call	_append
	leal	-1680(%ebp), %edx
	call	_append
	movl	$LC15, %edx
	call	_append
	movl	$LC16, %eax
	call	_logline
	leal	-1048(%ebp), %edx
	movl	%edi, %eax
	call	_run
	movl	%eax, %ebx
	movl	%eax, %edx
	movl	$LC17, %eax
	call	_logcode
	testl	%ebx, %ebx
	je	L52
	movl	%ebx, %edx
	movl	$LC18, %eax
	jmp	L107
L52:
	movl	$LC19, %eax
	call	_logline
	movl	$260, 8(%esp)
	leal	-1568(%ebp), %eax
	movl	%eax, 4(%esp)
	movl	$LC20, (%esp)
	call	*__imp__GetEnvironmentVariableW@12
	subl	$12, %esp
	leal	-1(%eax), %edx
	cmpl	$227, %edx
	jbe	L58
	movl	$161, %edx
	movl	$LC21, %eax
	jmp	L107
L58:
	addl	%eax, %eax
	leal	-1568(%ebp), %ecx
	addl	%ecx, %eax
	movl	$LC22, %edx
	call	_append
	movl	$LC13, %edx
	leal	-1048(%ebp), %eax
	call	_append
	leal	-1568(%ebp), %edx
	call	_append
	movl	$LC23, %edx
	call	_append
	call	*__imp__GetLogicalDrives@0
	movl	%eax, -1712(%ebp)
	movl	$2, %edx
	xorl	%ebx, %ebx
L61:
	leal	65(%edx), %eax
	movw	%ax, -1706(%ebp)
	movl	-1712(%ebp), %eax
	btl	%edx, %eax
	jnc	L60
	cmpw	$88, -1706(%ebp)
	je	L60
	movl	%edx, -1716(%ebp)
	leal	-1616(%ebp), %edi
	movl	$LC24, %esi
	movl	$7, %ecx
	rep movsl
	movw	-1706(%ebp), %ax
	movw	%ax, -1616(%ebp)
	leal	-1616(%ebp), %eax
	movl	%eax, (%esp)
	call	*__imp__GetFileAttributesW@4
	pushl	%ecx
	incl	%eax
	movl	-1716(%ebp), %edx
	je	L60
	cmpw	%bx, -1706(%ebp)
	je	L68
	testw	%bx, %bx
	je	L68
	movl	$52, %edx
	movl	$LC25, %eax
	jmp	L107
L68:
	movw	-1706(%ebp), %bx
L60:
	incl	%edx
	cmpl	$26, %edx
	jne	L61
	testw	%bx, %bx
	jne	L62
	movl	$2, %edx
	movl	$LC26, %eax
	jmp	L107
L62:
	leal	-1616(%ebp), %edi
	movl	$LC27, %esi
	movl	$46, %ecx
	rep movsb
	movw	%bx, -1616(%ebp)
	leal	-1616(%ebp), %esi
	movl	%esi, (%esp)
	call	*__imp__GetFileAttributesW@4
	pushl	%edx
	movl	%eax, %edx
	leal	-1048(%ebp), %eax
	movl	%eax, %ebx
	incl	%edx
	jne	L63
	movl	$2, %edx
	movl	$LC28, %eax
	jmp	L107
L63:
	cmpw	$0, (%eax)
	je	L109
	addl	$2, %eax
	jmp	L63
L109:
	movl	$LC29, %edx
	call	_append
	movl	%esi, %edx
	call	_append
	movl	$LC13, %edx
	call	_append
	movl	%ebx, %edx
	leal	-1568(%ebp), %eax
	call	_run
	movl	%eax, %ebx
	movl	%eax, %edx
	movl	$LC30, %eax
	call	_logcode
	movl	%ebx, (%esp)
	call	*__imp__ExitProcess@4
L108:
	cmpw	-1706(%ebp), %bx
	je	L71
	movl	$52, %edx
	movl	$LC6, %eax
	jmp	L107
	.data
	.align 4
_helperlog:
	.ascii "C\0:\0\\\0S\0"
	.ascii "0\0"
	.ascii "8\0B\0O\0O\0T\0.\0L\0O\0G\0\0\0"
	.align 4
_logpath:
	.ascii "X\0:\0\\\0s\0"
	.ascii "0\0"
	.ascii "8\0b\0o\0o\0t\0.\0l\0o\0g\0\0\0"
	.section .rdata,"dr"
	.align 32
_marker:
	.ascii "VISTA-486-SWAP-R13-7C795F9B-6FCE-40E2\0"
	.ident	"GCC: (GNU) 13-win32"
