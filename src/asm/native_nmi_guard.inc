NATIVE_GUARD_FROM_ENTRY equ 240h
NATIVE_GUARD_SIGNATURE equ 04B4E48564E475231h
NATIVE_GUARD_HEADER equ 100000140h
NATIVE_GUARD_PHASE equ 30h
NATIVE_GUARD_CANCEL equ 34h

; RAX stays the entry control and RSP stays at the caller's saved frame
NATIVE_GUARD_EVENT macro normal, cancelled, invalid, event
    local idle, idleLoop, idleNext, markCancel
    test rax, rax
    jz invalid
    test al, 7
    jnz invalid
    mov rdx, NATIVE_ENTRY_SIGNATURE
    cmp [rax], rdx
    jne invalid
    mov rdx, NATIVE_ENTRY_HEADER
    cmp [rax + 8], rdx
    jne invalid
    lea r10, [rax + NATIVE_GUARD_FROM_ENTRY]
    mov rdx, NATIVE_GUARD_SIGNATURE
    cmp [r10], rdx
    jne invalid
    mov rdx, NATIVE_GUARD_HEADER
    cmp [r10 + 8], rdx
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_OWNER]
    test rdx, rdx
    jz invalid
    test dl, 7
    jnz invalid
    cmp [r10 + 10h], rdx
    jne invalid
    cmp [rax + 50h], rdx
    jne invalid
    lea rcx, [rax - NATIVE_ENTRY_OFFSET]
    cmp [r10 + 18h], rcx
    jne invalid
    cmp [rax + 58h], rcx
    jne invalid
    mov rdx, NATIVE_ROOT_NMI_SIGNATURE
    cmp [rax + 40h], rdx
    jne invalid
    mov rdx, 100000040h
    cmp [rax + 48h], rdx
    jne invalid
    cmp dword ptr [rax + 60h], 1000h
    jae invalid
    mov ecx, [rax + 60h]
    cmp [r10 + 38h], ecx
    jne invalid
    cmp dword ptr [rax + 64h], 0
    jne invalid
    cmp qword ptr [rax + 68h], 1
    ja invalid
    cmp qword ptr [rax + 78h], 0
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_ORIGINAL]
    test rdx, rdx
    jz invalid
    test edx, 0FFFh
    jnz invalid
    cmp [r10 + 28h], rdx
    jne invalid
    shr rdx, 34h
    jnz invalid
    mov rdx, [r10 + 20h]
    test rdx, rdx
    jz invalid
    test dl, 3Fh
    jnz invalid
    cmp [rax + 0A8h], rdx
    jne invalid
    mov rdx, 04B4E48564E4D4944h
    cmp [rax + 80h], rdx
    jne invalid
    mov rdx, 100000080h
    cmp [rax + 88h], rdx
    jne invalid
    mov rdx, [r10 + 10h]
    cmp [rax + 90h], rdx
    jne invalid
    mov rdx, [r10 + 18h]
    cmp [rax + 98h], rdx
    jne invalid
    mov rdx, [r10 + 28h]
    cmp [rax + 0A0h], rdx
    jne invalid
    mov ecx, [r10 + 38h]
    cmp [rax + 0B0h], ecx
    jne invalid
    mov ecx, [r10 + NATIVE_GUARD_PHASE]
    test ecx, ecx
    jz idle
    cmp ecx, 7
    ja invalid
    cmp dword ptr [r10 + NATIVE_GUARD_CANCEL], 3
    ja invalid
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 0
    jne invalid
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 0
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_ORIGINAL]
    cmp [rax + NATIVE_ENTRY_EXPECTED], rdx
    jne invalid
    cmp ecx, 1
    je markCancel
    cmp ecx, 4
    je markCancel
    cmp qword ptr [r10 + 40h], 0
    je invalid
    cmp qword ptr [r10 + 50h], 0
    je invalid
    mov rdx, [rax + NATIVE_ENTRY_SEQUENCE]
    cmp [r10 + 48h], rdx
    jne invalid
    mov rdx, [r10 + 60h]
    or rdx, [r10 + 68h]
    or rdx, [r10 + 70h]
    or rdx, [r10 + 78h]
    test rdx, -4000h
    jnz invalid
    mov rdx, [r10 + 60h]
    not rdx
    test [r10 + 68h], rdx
    jnz invalid
    test [r10 + 70h], rdx
    jnz invalid
    mov rdx, [r10 + 70h]
    not rdx
    test [r10 + 78h], rdx
    jnz invalid
markCancel:
    lock or dword ptr [r10 + NATIVE_GUARD_CANCEL], event
    cmp ecx, 4
    ja invalid
    jmp cancelled
idle:
    cmp qword ptr [r10 + NATIVE_GUARD_PHASE], 0
    jne invalid
    cmp dword ptr [r10 + 3Ch], 0
    jne invalid
    mov ecx, 40h
idleLoop:
    cmp ecx, 50h
    je idleNext
    cmp qword ptr [r10 + rcx], 0
    jne invalid
idleNext:
    add ecx, 8
    cmp ecx, 140h
    jb idleLoop
    jmp normal
endm

NATIVE_OBSERVE_GUARD_NMI macro normal, cancelled, invalid
    NATIVE_GUARD_EVENT normal, cancelled, invalid, 1
endm

IFNDEF NATIVE_GUARD_LOAD_ENTRY
NATIVE_GUARD_LOAD_ENTRY macro
    sidt fword ptr [rsp]
    mov rax, [rsp + 2]
    add rax, NATIVE_ENTRY_OFFSET
endm
ENDIF

NATIVE_POISON_GUARD_GP macro allowed, blocked
    local safeReturn, unsafeReturn
    push rax
    push rcx
    push rdx
    push r10
    sub rsp, 10h
    NATIVE_GUARD_LOAD_ENTRY
    NATIVE_GUARD_EVENT safeReturn, safeReturn, unsafeReturn, 2
safeReturn:
    add rsp, 10h
    pop r10
    pop rdx
    pop rcx
    pop rax
    jmp allowed
unsafeReturn:
    add rsp, 10h
    pop r10
    pop rdx
    pop rcx
    pop rax
    jmp blocked
endm
