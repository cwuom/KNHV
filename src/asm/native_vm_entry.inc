; the IDT gates occupy the first page and entry control occupies the second
NATIVE_ENTRY_OFFSET equ 1000h
NATIVE_ENTRY_SIGNATURE equ 4B4E4856454E5452h
NATIVE_ENTRY_HEADER equ 100000040h
NATIVE_ENTRY_ACTION equ 10h
NATIVE_ENTRY_PHASE equ 18h
NATIVE_ENTRY_OWNER equ 20h
NATIVE_ENTRY_EXPECTED equ 28h
NATIVE_ENTRY_ORIGINAL equ 30h
NATIVE_ENTRY_SEQUENCE equ 38h

NATIVE_RESTORE_GPRS macro bias:=<0>
    mov rax, [rsp + CTX_RAX + bias]
    mov rcx, [rsp + CTX_RCX + bias]
    mov rdx, [rsp + CTX_RDX + bias]
    mov rbx, [rsp + CTX_RBX + bias]
    mov rbp, [rsp + CTX_RBP + bias]
    mov rsi, [rsp + CTX_RSI + bias]
    mov rdi, [rsp + CTX_RDI + bias]
    mov r8,  [rsp + CTX_R8 + bias]
    mov r9,  [rsp + CTX_R9 + bias]
    mov r10, [rsp + CTX_R10 + bias]
    mov r11, [rsp + CTX_R11 + bias]
    mov r12, [rsp + CTX_R12 + bias]
    mov r13, [rsp + CTX_R13 + bias]
    mov r14, [rsp + CTX_R14 + bias]
    mov r15, [rsp + CTX_R15 + bias]
endm

; RAX identifies control and R8 identifies the actual current VMCS
NATIVE_VALIDATE_ENTRY macro invalid
    mov rdx, NATIVE_ENTRY_SIGNATURE
    cmp [rax], rdx
    jne invalid
    mov rdx, NATIVE_ENTRY_HEADER
    cmp [rax + 8], rdx
    jne invalid
    cmp qword ptr [rax + NATIVE_ENTRY_OWNER], 0
    je invalid
    test byte ptr [rax + NATIVE_ENTRY_OWNER], 7
    jnz invalid
    test r8, r8
    jz invalid
    test r8d, 0FFFh
    jnz invalid
    mov rdx, r8
    shr rdx, 34h
    jnz invalid
    cmp [rax + NATIVE_ENTRY_EXPECTED], r8
    jne invalid
    mov rdx, [rax + NATIVE_ENTRY_ORIGINAL]
    test rdx, rdx
    jz invalid
    test edx, 0FFFh
    jnz invalid
    shr rdx, 34h
    jnz invalid
endm

NATIVE_DISPATCH_ENTRY macro invalid, resume, launch
    LOCAL pending
    NATIVE_VALIDATE_ENTRY invalid
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 0
    jne pending
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 0
    jne invalid
    cmp r8, [rax + NATIVE_ENTRY_ORIGINAL]
    jne invalid
    jmp resume
pending:
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 1
    jne invalid
    cmp qword ptr [rax + NATIVE_ENTRY_SEQUENCE], 0
    je invalid
    cmp r8, [rax + NATIVE_ENTRY_ORIGINAL]
    je invalid
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 1
    je launch
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 2
    je resume
    jmp invalid
endm

NATIVE_DISPATCH_ABORT_PARK macro invalid, park
    NATIVE_VALIDATE_ENTRY invalid
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 2
    jne invalid
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 3
    jne invalid
    cmp qword ptr [rax + NATIVE_ENTRY_SEQUENCE], 0
    je invalid
    cmp r8, [rax + NATIVE_ENTRY_ORIGINAL]
    je invalid
    jmp park
endm
