NATIVE_FIRST_OFFSET equ 1980h
NATIVE_FIRST_FROM_ENTRY equ 980h
NATIVE_FIRST_SIGNATURE equ 4B4E485646535431h
NATIVE_FIRST_HEADER equ 100000180h
NATIVE_FIRST_STATE equ 68h

NATIVE_FIRST_EXIT_SAVE_GPRS macro
    mov [rsp + CTX_RAX], rax
    mov [rsp + CTX_RCX], rcx
    mov [rsp + CTX_RDX], rdx
    mov [rsp + CTX_RBX], rbx
    mov [rsp + CTX_RBP], rbp
    mov [rsp + CTX_RSI], rsi
    mov [rsp + CTX_RDI], rdi
    mov [rsp + CTX_R8], r8
    mov [rsp + CTX_R9], r9
    mov [rsp + CTX_R10], r10
    mov [rsp + CTX_R11], r11
    mov [rsp + CTX_R12], r12
    mov [rsp + CTX_R13], r13
    mov [rsp + CTX_R14], r14
    mov [rsp + CTX_R15], r15
endm

IFNDEF NATIVE_FIRST_LOAD_ENTRY
NATIVE_FIRST_LOAD_ENTRY macro
    sidt fword ptr [rsp + CTX_NATIVE_IDT_BASE]
    mov rax, [rsp + CTX_NATIVE_IDT_BASE + 2]
    add rax, NATIVE_ENTRY_OFFSET
endm
NATIVE_FIRST_CURRENT macro value, invalid, scratch
    vmptrst scratch
    jc invalid
    jz invalid
    mov value, scratch
endm
NATIVE_FIRST_READ macro field, value, invalid
    mov ecx, field
    vmread value, rcx
    jc invalid
    jz invalid
endm
NATIVE_FIRST_WRITE macro field, value, invalid
    mov ecx, field
    vmwrite rcx, value
    jc invalid
    jz invalid
endm
NATIVE_FIRST_CR3 macro value, invalid
    mov value, cr3
endm
NATIVE_FIRST_CR4 macro value, invalid
    mov value, cr4
endm
NATIVE_FIRST_GET_XCR macro invalid
    xgetbv
endm
NATIVE_FIRST_SET_XCR macro invalid
    xsetbv
endm
NATIVE_FIRST_READ_MSR macro invalid
    rdmsr
endm
NATIVE_FIRST_WRITE_MSR macro invalid
    wrmsr
endm
NATIVE_FIRST_GET_DR7 macro value, invalid
    mov value, dr7
endm
NATIVE_FIRST_SET_DR7 macro value, invalid
    mov dr7, value
endm
ENDIF

; RDX is scratch and neither operand may depend on its old value
NATIVE_FIRST_MATCH macro left, right, invalid
    mov rdx, right
    cmp left, rdx
    jne invalid
endm

; fixed bindings remain meaningful after canonical publication and before arm
NATIVE_FIRST_FIXED macro invalid
    local reservedLoop
    test rax, rax
    jz invalid
    test al, 7
    jnz invalid
    NATIVE_FIRST_MATCH qword ptr [rax], NATIVE_ENTRY_SIGNATURE, invalid
    NATIVE_FIRST_MATCH qword ptr [rax + 8], NATIVE_ENTRY_HEADER, invalid
    lea r12, [rax + NATIVE_FIRST_FROM_ENTRY]
    NATIVE_FIRST_MATCH qword ptr [r12], NATIVE_FIRST_SIGNATURE, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 8], NATIVE_FIRST_HEADER, invalid
    mov rdx, [r12 + 10h]
    test rdx, rdx
    jz invalid
    test dl, 7
    jnz invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 10h], qword ptr [rax + 20h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 10h], qword ptr [rax + 50h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 10h], qword ptr [rax + 90h], invalid
    lea rdx, [rax - NATIVE_ENTRY_OFFSET]
    cmp [r12 + 18h], rdx
    jne invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 18h], qword ptr [rax + 58h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 18h], qword ptr [rax + 98h], invalid
    NATIVE_FIRST_MATCH qword ptr [rax + 40h], NATIVE_ROOT_NMI_SIGNATURE, invalid
    NATIVE_FIRST_MATCH qword ptr [rax + 48h], 100000040h, invalid
    NATIVE_FIRST_MATCH qword ptr [rax + 80h], 4B4E48564E4D4944h, invalid
    NATIVE_FIRST_MATCH qword ptr [rax + 88h], 100000080h, invalid
    cmp qword ptr [rax + 68h], 1
    ja invalid
    cmp qword ptr [rax + 78h], 0
    jne invalid
    mov rdx, [r12 + 20h]
    test rdx, rdx
    jz invalid
    test dl, 3Fh
    jnz invalid
    add rdx, 1180h
    jc invalid
    cmp [r12 + 28h], rdx
    jne invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 20h], qword ptr [rax + 0A8h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 30h], qword ptr [rax + 30h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 30h], qword ptr [rax + 0A0h], invalid
    mov rdx, [r12 + 30h]
    test rdx, rdx
    jz invalid
    test edx, 0FFFh
    jnz invalid
    shr rdx, 34h
    jnz invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 60h], qword ptr [rax + 60h], invalid
    cmp qword ptr [r12 + 60h], 40h
    jae invalid
    mov edx, [rax + 0B0h]
    cmp [r12 + 60h], rdx
    jne invalid
    mov rdx, [r12 + NATIVE_FIRST_STATE]
    mov r9, rdx
    shr r9, 21h
    jnz invalid
    cmp edx, 7
    ja invalid
    mov ecx, 0E8h
reservedLoop:
    cmp qword ptr [r12 + rcx], 0
    jne invalid
    add ecx, 8
    cmp ecx, 180h
    jb reservedLoop
endm

; RAX remains entry control and R8 is the freshly checked current VMCS
NATIVE_FIRST_ACTIVE macro invalid, firstRip, normalRip
    cmp qword ptr [rax + NATIVE_ENTRY_PHASE], 0
    jne invalid
    cmp qword ptr [rax + NATIVE_ENTRY_ACTION], 0
    jne invalid
    NATIVE_FIRST_MATCH qword ptr [rax + NATIVE_ENTRY_EXPECTED], r8, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 30h], r8, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 38h], qword ptr [rax + 38h], invalid
    cmp dword ptr [rax + 0B4h], 0
    jne invalid
    cmp qword ptr [rax + 0D0h], 0
    jne invalid
    cmp qword ptr [rax + 0F0h], 0
    jne invalid
    lea rdx, firstRip
    cmp [r12 + 88h], rdx
    jne invalid
    lea rdx, normalRip
    cmp [r12 + 90h], rdx
    jne invalid
    cmp qword ptr [r12 + 40h], 0
    je invalid
    cmp qword ptr [r12 + 48h], 0
    je invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 98h], qword ptr [r12 + 40h], invalid
    cmp qword ptr [r12 + 0C8h], 0
    je invalid
    cmp qword ptr [r12 + 0C8h], 7FFFFFFFh
    ja invalid
    cmp qword ptr [r12 + 0B0h], 7FFFFFFFh
    jae invalid
    mov r9, [r12 + 50h]
    test r9, r9
    jz invalid
    test r9b, 3Fh
    jnz invalid
    mov rdx, r9
    shl rdx, 10h
    sar rdx, 10h
    cmp rdx, r9
    jne invalid
    mov rdx, r9
    add rdx, 12C0h
    jc invalid
    mov rcx, rdx
    shl rcx, 10h
    sar rcx, 10h
    cmp rcx, rdx
    jne invalid
    cmp qword ptr [r9], 2
    jne invalid
    cmp qword ptr [r9 + 0B8h], 0
    jne invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 10h], qword ptr [r9 + 8], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 30h], qword ptr [r9 + 10h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 40h], qword ptr [r9 + 18h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 48h], qword ptr [r9 + 20h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 58h], qword ptr [r9 + 30h], invalid
    lea rdx, [r9 + 140h]
    cmp [r12 + 58h], rdx
    jne invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 10h], qword ptr [r9 + 0C8h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 30h], qword ptr [r9 + 0D0h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 20h], qword ptr [r9 + 0D8h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 40h], qword ptr [r9 + 0E0h], invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 48h], qword ptr [r9 + 0E8h], invalid
    mov edx, [r9 + 0F0h]
    cmp [r12 + 60h], rdx
    jne invalid
    mov edx, [r9 + 0F8h]
    cmp [r12 + 0C8h], rdx
    jne invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 38h], qword ptr [r9 + 100h], invalid
    NATIVE_FIRST_CR3 rdx, invalid
    cmp [r12 + 0D0h], rdx
    jne invalid
    NATIVE_FIRST_CR4 rdx, invalid
    cmp [r12 + 0D8h], rdx
    jne invalid
    and edx, 2020h
    cmp edx, 2020h
    jne invalid
    mov rdx, [r12 + 0E0h]
    test rdx, rdx
    jz invalid
    cmp rdx, [r12 + 20h]
    jae invalid
endm

; compare-exchange always retains an NMI's sticky cancellation bit
NATIVE_FIRST_PHASE macro before, after, invalid
    local retryPhase
retryPhase:
    mov rax, [r12 + NATIVE_FIRST_STATE]
    mov rdx, rax
    shr rdx, 21h
    jnz invalid
    cmp eax, before
    jne invalid
    mov rdx, 100000000h
    and rdx, rax
    or rdx, after
    lock cmpxchg qword ptr [r12 + NATIVE_FIRST_STATE], rdx
    jne retryPhase
endm

NATIVE_FIRST_FAIL macro invalid
    local retryFailure
retryFailure:
    mov rax, [r12 + NATIVE_FIRST_STATE]
    mov rdx, rax
    shr rdx, 21h
    jnz invalid
    cmp eax, 7
    ja invalid
    mov rdx, 100000000h
    and rdx, rax
    or rdx, 7
    lock cmpxchg qword ptr [r12 + NATIVE_FIRST_STATE], rdx
    jne retryFailure
    jmp invalid
endm

NATIVE_CLASSIFY_FIRST_EXIT macro normal, late, invalid, firstRip, normalRip
    local trustedFailure, normalExit, lateExit
    NATIVE_FIRST_LOAD_ENTRY
    NATIVE_FIRST_FIXED invalid
    cmp [r12 + 20h], rsp
    jne invalid
    ; IDTR is already in RAX, so its temporary bytes may now hold current
    NATIVE_FIRST_CURRENT r8, invalid, qword ptr [rsp + CTX_NATIVE_IDT_LIMIT]
    NATIVE_FIRST_ACTIVE invalid, firstRip, normalRip
    NATIVE_FIRST_MATCH qword ptr [r12 + 70h], 0, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 78h], 0, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 80h], 0, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 0A0h], 0, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 0A8h], 0, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 0B8h], 0, invalid
    NATIVE_FIRST_MATCH qword ptr [r12 + 0C0h], 0, invalid
    NATIVE_FIRST_PHASE 1, 2, invalid
    NATIVE_FIRST_READ 4402h, rdx, trustedFailure
    mov r9, rdx
    shr r9, 20h
    jnz trustedFailure
    mov [r12 + 70h], rdx
    mov qword ptr [r12 + 80h], 1
    bt edx, 31
    jnc normalExit
    and edx, 0FFFFh
    cmp edx, 33
    je lateExit
    cmp edx, 34
    jne trustedFailure
lateExit:
    NATIVE_FIRST_READ 6400h, rdx, trustedFailure
    mov [r12 + 78h], rdx
    mov qword ptr [r12 + 80h], 3
    NATIVE_FIRST_PHASE 2, 5, trustedFailure
    jmp late
normalExit:
    mov rdx, [r12 + 90h]
    NATIVE_FIRST_WRITE 6C16h, rdx, trustedFailure
    NATIVE_FIRST_READ 6C16h, rdx, trustedFailure
    cmp [r12 + 90h], rdx
    jne trustedFailure
    mov qword ptr [r12 + 0A8h], 1
    mov rdx, [r12 + 28h]
    NATIVE_FIRST_WRITE 6C14h, rdx, trustedFailure
    NATIVE_FIRST_READ 6C14h, rdx, trustedFailure
    cmp [r12 + 28h], rdx
    jne trustedFailure
    mov qword ptr [r12 + 0A8h], 3
    mov rdx, [r12 + 98h]
    mov [r12 + 0C0h], rdx
    NATIVE_FIRST_PHASE 2, 3, trustedFailure
    jmp normal
trustedFailure:
    NATIVE_FIRST_FAIL invalid
endm

; readiness consumes only sealed host slots and never captures candidate XSTATE
NATIVE_FIRST_EXIT_HOST_READY macro invalid, mode, xsaves
    local masksReady, debugReady, readyFailure, modeReady, supervisorMode
    NATIVE_FIRST_PHASE 5, 5, invalid
    NATIVE_FIRST_CR3 rdx, readyFailure
    cmp [r12 + 0D0h], rdx
    jne readyFailure
    NATIVE_FIRST_CR4 rdx, readyFailure
    cmp [r12 + 0D8h], rdx
    jne readyFailure
    cmp byte ptr [mode], 2
    ja readyFailure
    je supervisorMode
    cmp byte ptr [xsaves], 0
    jne readyFailure
    jmp modeReady
supervisorMode:
    cmp byte ptr [xsaves], 1
    jne readyFailure
modeReady:
    cmp byte ptr [mode], 0
    je masksReady
    mov rax, [rsp + HOST_XCR0_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    xor ecx, ecx
    NATIVE_FIRST_SET_XCR readyFailure
    NATIVE_FIRST_GET_XCR readyFailure
    mov r9d, eax
    shl rdx, 20h
    or r9, rdx
    cmp [rsp + HOST_XCR0_FRAME_SLOT], r9
    jne readyFailure
    cmp byte ptr [xsaves], 0
    je masksReady
    mov rax, [rsp + HOST_XSS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_XSS
    NATIVE_FIRST_WRITE_MSR readyFailure
    NATIVE_FIRST_READ_MSR readyFailure
    mov r9d, eax
    shl rdx, 20h
    or r9, rdx
    cmp [rsp + HOST_XSS_FRAME_SLOT], r9
    jne readyFailure
masksReady:
    mov rdx, [rsp + HOST_DR7_FRAME_SLOT]
    test edx, 2000h
    jnz readyFailure
    NATIVE_FIRST_SET_DR7 rdx, readyFailure
    NATIVE_FIRST_GET_DR7 r9, readyFailure
    cmp [rsp + HOST_DR7_FRAME_SLOT], r9
    jne readyFailure
    mov rax, [rsp + HOST_DEBUGCTL_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_IA32_DEBUGCTL
    NATIVE_FIRST_WRITE_MSR readyFailure
    NATIVE_FIRST_READ_MSR readyFailure
    mov r9d, eax
    shl rdx, 20h
    or r9, rdx
    cmp [rsp + HOST_DEBUGCTL_FRAME_SLOT], r9
    jne readyFailure
    mov rax, [rsp + HOST_KGS_FRAME_SLOT]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, MSR_KERNEL_GS_BASE
    NATIVE_FIRST_WRITE_MSR readyFailure
    NATIVE_FIRST_READ_MSR readyFailure
    mov r9d, eax
    shl rdx, 20h
    or r9, rdx
    cmp [rsp + HOST_KGS_FRAME_SLOT], r9
    jne readyFailure
    cld
    mov qword ptr [r12 + 0B8h], 1
    NATIVE_FIRST_PHASE 5, 6, readyFailure
    jmp debugReady
readyFailure:
    NATIVE_FIRST_FAIL invalid
debugReady:
endm

; published transactions release ordinary NMI ownership only outside the prefix
NATIVE_OBSERVE_FIRST_EXIT_NMI macro normal, handled, invalid, firstRip, forwardEnd, normalRip
    local ordinary, failedHook, phaseActive
    push r12
    NATIVE_FIRST_FIXED failedHook
    mov r10, [r12 + NATIVE_FIRST_STATE]
    test r10d, r10d
    jz ordinary
    cmp r10d, 4
    jne phaseActive
    cmp qword ptr [r12 + 80h], 1
    jne failedHook
    cmp qword ptr [r12 + 78h], 0
    jne failedHook
    cmp qword ptr [r12 + 0B8h], 0
    jne failedHook
    mov rdx, [r12 + 70h]
    shr rdx, 1Fh
    jnz failedHook
    cmp qword ptr [r12 + 0A8h], 3
    jne failedHook
    NATIVE_FIRST_MATCH qword ptr [r12 + 0C0h], qword ptr [r12 + 98h], failedHook
    NATIVE_FIRST_MATCH qword ptr [r12 + 0A0h], qword ptr [r12 + 98h], failedHook
    cmp qword ptr [r12 + 98h], 0
    je failedHook
    NATIVE_FIRST_MATCH qword ptr [r12 + 98h], qword ptr [r12 + 40h], failedHook
    mov rdx, [r13]
    lea rcx, firstRip
    cmp rdx, rcx
    jb ordinary
    lea rcx, forwardEnd
    cmp rdx, rcx
    jae ordinary
phaseActive:
    test byte ptr [r13 + 8], 3
    jnz failedHook
    mov rdx, [r13 + 18h]
    cmp rdx, [r12 + 0E0h]
    jb failedHook
    cmp rdx, [r12 + 20h]
    ja failedHook
    NATIVE_FIRST_CURRENT r8, failedHook, qword ptr [rsp + 8]
    NATIVE_FIRST_ACTIVE failedHook, firstRip, normalRip
    mov rdx, 100000000h
    lock or qword ptr [r12 + NATIVE_FIRST_STATE], rdx
    pop r12
    jmp handled
ordinary:
    pop r12
    jmp normal
failedHook:
    pop r12
    jmp invalid
endm
