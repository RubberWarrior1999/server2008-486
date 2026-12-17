.intel_syntax noprefix
.section .text
.global start
.code16
start:
    cli
    xor ax,ax
    mov ds,ax
    mov es,ax
    mov ss,ax
    mov sp,0x7c00
    mov ax,0x0210
    mov bx,0xa000
    mov cx,2
    xor dx,dx
    int 0x13
    jc disk_failure
    cli
    lgdt [gdtr]
    mov eax,1
    mov cr0,eax
    .byte 0xea
    .word protected
    .word 8
disk_failure:
    mov dword ptr [0x500],0x4d383053
    mov dword ptr [0x504],0x34364c55
    mov dword ptr [0x508],2
    mov dword ptr [0x510],-1
    cli
    hlt
    jmp disk_failure
.code32
protected:
    mov ax,16
    mov ds,ax
    mov es,ax
    mov ss,ax
    mov esp,0x9000
    cld
    mov dword ptr [0x500],0x4d383053
    mov dword ptr [0x504],0x34364c55
    mov dword ptr [0x508],0
    mov dword ptr [0x50c],0
    rdtsc
    mov dword ptr [0x520],eax
    mov dword ptr [0x524],edx
    mov dword ptr [0x540],256
repeat_vectors:
    mov esi,0xa000
next_vector:
    xor eax,eax
    mov edi,0x8000
    mov ecx,8
    rep stosd
    xor ebp,ebp
outer_product:
    xor ebx,ebx
    xor ecx,ecx
inner_product:
    mov eax,dword ptr [esi+ebp]
    mul dword ptr [esi+ebx+16]
    lea edi,[ebp+ebx]
    add eax,dword ptr [edi+0x8000]
    adc edx,0
    add eax,ecx
    adc edx,0
    mov dword ptr [edi+0x8000],eax
    mov ecx,edx
    add ebx,4
    cmp ebx,16
    jb inner_product
    mov dword ptr [ebp+0x8010],ecx
    add ebp,4
    cmp ebp,16
    jb outer_product
    xor ebx,ebx
check_product:
    mov eax,dword ptr [ebx+0x8000]
    mov edx,dword ptr [esi+ebx+32]
    cmp eax,edx
    jne arithmetic_failure
    add ebx,4
    cmp ebx,32
    jne check_product
    inc dword ptr [0x50c]
    add esi,64
    cmp esi,0xb000
    jne next_vector
    dec dword ptr [0x540]
    jne repeat_vectors
    rdtsc
    mov dword ptr [0x528],eax
    mov dword ptr [0x52c],edx
    mov dword ptr [0x508],1
    jmp stopped
arithmetic_failure:
    mov dword ptr [0x508],2
    mov ecx,dword ptr [0x50c]
    and ecx,63
    mov dword ptr [0x510],ecx
    mov dword ptr [0x514],ebx
    mov dword ptr [0x518],eax
    mov dword ptr [0x51c],edx
stopped:
    cli
    hlt
    jmp stopped
.balign 8,0
gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff
gdtr:
    .word 23
    .long gdt
.org 510
.word 0xaa55
