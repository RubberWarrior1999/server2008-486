; Standalone architectural regression, no Windows components or hard disks.
; Warm the same code block, then fault CMPXCHG8B on a newly unmapped page.
; EAX and fault EIP must still describe CMPXCHG8B when #PF is dispatched.
bits 16
org 0x7c00
start:
    cli
    xor ax, ax
    mov ds, ax
    mov ss, ax
    mov sp, 0x7c00
    in al, 0x92
    or al, 2
    out 0x92, al
    lgdt [gdtr]
    mov eax, 0x11
    mov cr0, eax
    jmp 8:protected
bits 32
protected:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax
    mov esp, 0x9000
    cld
    mov edi, 0x10000
    xor eax, eax
    mov ecx, 0x1000/4
    rep stosd
    mov edi, 0x18000
    mov ecx, 0x800/4
    rep stosd
    mov edi, 0x20000
    mov ecx, 1024
    mov eax, 3
pt_loop:
    stosd
    add eax, 4096
    loop pt_loop
    mov dword [0x10000], 0x20003
    mov dword [0x20800], 0x300003
    mov word [0x18000+14*8], page_fault
    mov word [0x18000+14*8+2], 8
    mov word [0x18000+14*8+4], 0x8e00
    lidt [idtr]
    mov eax, 0x10000
    mov cr3, eax
    mov eax, 0x80000011
    mov cr0, eax
    jmp short paged
paged:
    mov dword [0x500], 0x43383053
    mov dword [0x504], 0x46503858
    xor eax, eax
    mov edi, 0x508
    mov ecx, 14
    rep stosd
    mov dword [0x538], cmp8b_fault
    mov dword [0x300000], 0x11223344
    mov dword [0x300004], 0x55667788
    mov ebp, 2000
warm:
    call cas_block
    dec ebp
    jnz warm
    mov dword [0x20800], 0
    mov eax, cr3
    mov cr3, eax
    call cas_block
    cmp dword [0x50c], 1
    jne failed
    mov dword [0x508], 1
    jmp stopped
cas_block:
    mov eax, 0x11223344
    mov edx, 0x55667788
    mov ebx, 0x11223344
    mov ecx, 0x55667788
    mov esi, 0x200000
cmp8b_fault:
    lock cmpxchg8b [esi]
    mov eax, 0xdeadbeef
    ret
page_fault:
    pushad
    inc dword [0x50c]
    mov eax, [esp+28]
    mov [0x510], eax
    mov eax, [esp+20]
    mov [0x514], eax
    mov eax, [esp+36]
    mov [0x520], eax
    mov eax, [esp+32]
    mov [0x524], eax
    mov eax, cr2
    mov [0x528], eax
    cmp dword [0x510], 0x11223344
    jne failed
    cmp dword [0x520], cmp8b_fault
    jne failed
    mov dword [0x20800], 0x300003
    mov eax, cr3
    mov cr3, eax
    popad
    add esp, 4
    iretd
failed:
    mov dword [0x508], 2
stopped:
    cli
    hlt
    jmp stopped
align 8, db 0
gdt:
    dq 0, 0x00cf9a000000ffff, 0x00cf92000000ffff
gdtr:
    dw 23
    dd gdt
idtr:
    dw 0x7ff
    dd 0x18000
times 510-($-$$) db 0
dw 0xaa55
