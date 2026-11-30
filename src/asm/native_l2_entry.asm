; the fixed payload does not write R15, use xstate, or access the root stack
KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_l2_asm.inc
include native_invalidation.inc
extern g_CetVmcsEnabled:byte

N2_SAVE_MSR macro index, slot
    mov ecx, index
    rdmsr
    shl rdx, 20h
    or rax, rdx
    mov [rsp + slot], rax
endm

N2_RESTORE_MSR macro index, slot
    mov rax, [rsp + slot]
    mov rdx, rax
    shr rdx, 20h
    mov ecx, index
    wrmsr
endm

N2_WRITE_HOST macro field, slot
    mov ecx, field
    mov rdx, [rsp + slot]
    vmwrite rcx, rdx
    pushfq
    pop rax
    mov [r15 + N2_T_FLAGS], rax
    test al, 41h
    jnz nativeL2SetupFailed
endm

N2_READ_EXIT macro field, slot, mask
    mov ecx, field
    vmread rax, rcx
    jc nativeL2ReadFailed
    jz nativeL2ReadFailed
    mov [r15 + slot], rax
    or qword ptr [r15 + N2_T_READS], mask
endm

.code
PUBLIC HvEnterNativeL2
PUBLIC HvNativeL2Vmexit
PUBLIC HvNativeL2RootNmiAbort
PUBLIC HvNativeL2Epilog
PUBLIC HvNativeL2RestoreFault
PUBLIC HvInveptSingleContext
PUBLIC HvInvept

HvEnterNativeL2 proc frame
    pushfq
    .allocstack 8
    sub rsp, 180h
    .allocstack 180h
    mov rax, [rsp + N2_F_UNWIND_R13]
    mov [rsp + N2_F_FLAGS], rax
    mov [rsp + N2_F_UNWIND_R13], r13
    .savereg r13, N2_F_UNWIND_R13
    mov [rsp + N2_F_RBX], rbx
    .savereg rbx, N2_F_RBX
    mov [rsp + N2_F_RBP], rbp
    .savereg rbp, N2_F_RBP
    mov [rsp + N2_F_RSI], rsi
    .savereg rsi, N2_F_RSI
    mov [rsp + N2_F_RDI], rdi
    .savereg rdi, N2_F_RDI
    mov [rsp + N2_F_R12], r12
    .savereg r12, N2_F_R12
    mov [rsp + N2_F_R13], r13
    mov [rsp + N2_F_R14], r14
    .savereg r14, N2_F_R14
    mov [rsp + N2_F_R15], r15
    .savereg r15, N2_F_R15
    lea r13, [rsp + 80h]
    .setframe r13, 80h
    .endprolog
    mov [rsp + N2_F_TRANSITION], rcx
    lea rax, [rsp + N2_FRAME_SIZE]
    mov [rsp + N2_F_RSP], rax
    mov edx, edx
    mov [rsp + N2_F_ENTRY], rdx
    mov r15, rcx
    mov [r15 + N2_T_FRAME], rsp
    mov qword ptr [r15 + N2_T_RESULT], 8
    mov qword ptr [r15 + N2_T_FLAGS], 0
    mov qword ptr [r15 + N2_T_READS], 0
    mov qword ptr [r15 + N2_T_NMI], 0
    cli

    mov rax, cr0
    mov [rsp + N2_F_CR0], rax
    mov rax, cr2
    mov [rsp + N2_F_CR2], rax
    mov rax, cr3
    mov [rsp + N2_F_CR3], rax
    mov rax, cr4
    mov [rsp + N2_F_CR4], rax
    mov rax, dr6
    mov [rsp + N2_F_DR6], rax
    mov rax, dr7
    mov [rsp + N2_F_DR7], rax
    sgdt fword ptr [rsp + N2_F_GDTR]
    sidt fword ptr [rsp + N2_F_IDTR]
    mov ax, cs
    mov [rsp + N2_F_SELECTORS], ax
    mov ax, ss
    mov [rsp + N2_F_SELECTORS + 2], ax
    mov ax, ds
    mov [rsp + N2_F_SELECTORS + 4], ax
    mov ax, es
    mov [rsp + N2_F_SELECTORS + 6], ax
    mov ax, fs
    mov [rsp + N2_F_SELECTORS + 8], ax
    mov ax, gs
    mov [rsp + N2_F_SELECTORS + 10], ax
    sldt word ptr [rsp + N2_F_SELECTORS + 12]
    str word ptr [rsp + N2_F_SELECTORS + 14]
    N2_SAVE_MSR MSR_FS_BASE, N2_F_FS
    N2_SAVE_MSR MSR_GS_BASE, N2_F_GS
    N2_SAVE_MSR MSR_KERNEL_GS_BASE, N2_F_KGS
    N2_SAVE_MSR MSR_IA32_EFER, N2_F_EFER
    N2_SAVE_MSR MSR_IA32_PAT, N2_F_PAT
    N2_SAVE_MSR MSR_IA32_DEBUGCTL, N2_F_DEBUGCTL
    N2_SAVE_MSR MSR_IA32_SYSENTER_CS, N2_F_SYS_CS
    N2_SAVE_MSR MSR_IA32_SYSENTER_ESP, N2_F_SYS_RSP
    N2_SAVE_MSR MSR_IA32_SYSENTER_EIP, N2_F_SYS_RIP
    cmp byte ptr [g_CetVmcsEnabled], 0
    je nativeL2SavedCet
    N2_SAVE_MSR MSR_IA32_S_CET, N2_F_SCET
    N2_SAVE_MSR MSR_IA32_PL0_SSP, N2_F_SSP
    N2_SAVE_MSR MSR_IA32_INTERRUPT_SSP_TABLE, N2_F_INTR_SSP
nativeL2SavedCet:
    ; R15 and the root frame remain valid until the native IDTR is restored
    lidt fword ptr [r15 + N2_T_IDTR]
    vmptrst qword ptr [r15 + N2_T_VMCS]
    jc nativeL2SetupFailed
    jz nativeL2SetupFailed
    mov rax, [r15 + N2_T_VMCS]
    cmp rax, [r15 + N2_T_EXPECTED_VMCS]
    jne nativeL2SetupFailed
    mov ecx, 201Ah
    vmread rax, rcx
    jc nativeL2SetupFailed
    jz nativeL2SetupFailed
    cmp rax, [r15 + N2_T_EXPECTED_EPTP]
    jne nativeL2SetupFailed
    N2_WRITE_HOST 6C00h, N2_F_CR0
    N2_WRITE_HOST 6C02h, N2_F_CR3
    N2_WRITE_HOST 6C04h, N2_F_CR4
    mov ecx, 6C14h
    mov rdx, rsp
    vmwrite rcx, rdx
    pushfq
    pop rax
    mov [r15 + N2_T_FLAGS], rax
    test al, 41h
    jnz nativeL2SetupFailed
    mov ecx, 6C16h
    lea rdx, HvNativeL2Vmexit
    vmwrite rcx, rdx
    pushfq
    pop rax
    mov [r15 + N2_T_FLAGS], rax
    test al, 41h
    jnz nativeL2SetupFailed
    cmp qword ptr [rsp + N2_F_ENTRY], 0
    jne nativeL2Resume
    vmlaunch
    jmp nativeL2Returned
nativeL2Resume:
    cmp qword ptr [rsp + N2_F_ENTRY], 1
    jne nativeL2SetupFailed
    vmresume
nativeL2Returned:
    pushfq
    pop rax
    mov [r15 + N2_T_FLAGS], rax
    test al, 1
    jnz nativeL2Invalid
    test al, 40h
    jz nativeL2Restore
    mov qword ptr [r15 + N2_T_RESULT], 2
    N2_READ_EXIT 4400h, N2_T_ERROR, 400h
    jmp nativeL2Restore
nativeL2Invalid:
    mov qword ptr [r15 + N2_T_RESULT], 1
    jmp nativeL2Restore
nativeL2SetupFailed:
    mov qword ptr [r15 + N2_T_RESULT], 5
    jmp nativeL2Restore

HvNativeL2Vmexit::
    cli
    mov r15, [rsp + N2_F_TRANSITION]
    N2_READ_EXIT 4402h, N2_T_REASON, 1
    test dword ptr [r15 + N2_T_REASON], 80000000h
    jnz nativeL2EntryFailed
    N2_READ_EXIT 4404h, N2_T_INTERRUPTION, 20h
    cmp qword ptr [r15 + N2_T_REASON], 0
    jne nativeL2EventLatched
    mov eax, dword ptr [r15 + N2_T_INTERRUPTION]
    and eax, 80000FFFh
    cmp eax, 80000202h
    jne nativeL2EventLatched
    mov qword ptr [r15 + N2_T_NMI], 1
nativeL2EventLatched:
    vmptrst qword ptr [r15 + N2_T_VMCS]
    jc nativeL2ReadFailed
    jz nativeL2ReadFailed
    or qword ptr [r15 + N2_T_READS], 2
    N2_READ_EXIT 201Ah, N2_T_EPTP, 4
    N2_READ_EXIT 681Eh, N2_T_RIP, 8
    N2_READ_EXIT 440Ch, N2_T_LENGTH, 10h
    N2_READ_EXIT 4408h, N2_T_VECTORING, 40h
    N2_READ_EXIT 681Ch, N2_T_RSP, 100h
    N2_READ_EXIT 6820h, N2_T_RFLAGS, 200h
    rdtsc
    shl rdx, 20h
    or rax, rdx
    mov [r15 + N2_T_TSC], rax
    or qword ptr [r15 + N2_T_READS], 80h
    mov qword ptr [r15 + N2_T_RESULT], 0
    jmp nativeL2Restore
nativeL2EntryFailed:
    mov qword ptr [r15 + N2_T_RESULT], 3
    jmp nativeL2Restore
nativeL2ReadFailed:
    mov [r15 + N2_T_FAILED_FIELD], rcx
    mov qword ptr [r15 + N2_T_RESULT], 6
    jmp nativeL2Restore

HvNativeL2RootNmiAbort::
    cli
    mov qword ptr [r15 + N2_T_NMI], 1
    mov qword ptr [r15 + N2_T_RESULT], 4
    mov rsp, [r15 + N2_T_FRAME]
    ; retaining NMI blocking lets VMCS01 accept the original event once
    jmp nativeL2Restore

nativeL2Restore:
    cli
    mov rsp, [r15 + N2_T_FRAME]
    mov eax, 400h
    mov dr7, rax
    mov rax, [rsp + N2_F_CR2]
    mov cr2, rax
    mov rax, [rsp + N2_F_DR6]
    mov dr6, rax
    N2_RESTORE_MSR MSR_IA32_DEBUGCTL, N2_F_DEBUGCTL
    N2_RESTORE_MSR MSR_IA32_EFER, N2_F_EFER
    N2_RESTORE_MSR MSR_IA32_PAT, N2_F_PAT
    N2_RESTORE_MSR MSR_IA32_SYSENTER_CS, N2_F_SYS_CS
    N2_RESTORE_MSR MSR_IA32_SYSENTER_ESP, N2_F_SYS_RSP
    N2_RESTORE_MSR MSR_IA32_SYSENTER_EIP, N2_F_SYS_RIP
    lgdt fword ptr [rsp + N2_F_GDTR]
    ; both host images establish identical VM-exit segment caches
    ; reloading selectors from the GDT would replace those fixed caches
    N2_RESTORE_MSR MSR_FS_BASE, N2_F_FS
    N2_RESTORE_MSR MSR_GS_BASE, N2_F_GS
    N2_RESTORE_MSR MSR_KERNEL_GS_BASE, N2_F_KGS
    cmp byte ptr [g_CetVmcsEnabled], 0
    je nativeL2RestoredCet
    N2_RESTORE_MSR MSR_IA32_S_CET, N2_F_SCET
    N2_RESTORE_MSR MSR_IA32_PL0_SSP, N2_F_SSP
    N2_RESTORE_MSR MSR_IA32_INTERRUPT_SSP_TABLE, N2_F_INTR_SSP
nativeL2RestoredCet:
    mov rax, cr0
    cmp rax, [rsp + N2_F_CR0]
    jne nativeL2RestoreMismatch
    mov rax, cr3
    cmp rax, [rsp + N2_F_CR3]
    jne nativeL2RestoreMismatch
    mov rax, cr4
    cmp rax, [rsp + N2_F_CR4]
    je nativeL2RestoredControl
nativeL2RestoreMismatch:
    mov qword ptr [r15 + N2_T_RESULT], 7
HvNativeL2RestoreFault::
    ; preserve the private IDT and owned pages when the root context is uncertain
    cli
    hlt
    jmp HvNativeL2RestoreFault
nativeL2RestoredControl:
    mov rax, [rsp + N2_F_DR7]
    mov dr7, rax
    lidt fword ptr [rsp + N2_F_IDTR]
    mov rax, [rsp + N2_F_FLAGS]
    push rax
    popfq
    mov rax, [r15 + N2_T_RESULT]
    mov rbx, [rsp + N2_F_RBX]
    mov rbp, [rsp + N2_F_RBP]
    mov rsi, [rsp + N2_F_RSI]
    mov rdi, [rsp + N2_F_RDI]
    mov r12, [rsp + N2_F_R12]
    mov r14, [rsp + N2_F_R14]
    mov r15, [rsp + N2_F_R15]
HvNativeL2Epilog::
    lea rsp, [r13 + 100h]
    pop r13
    ret
HvEnterNativeL2 endp

HvInveptSingleContext proc
    mov rdx, rcx
    mov ecx, 1
    NATIVE_INVEPT_CHECKED
    ret
HvInveptSingleContext endp

HvInvept proc
    NATIVE_INVEPT_CHECKED
    ret
HvInvept endp

END
