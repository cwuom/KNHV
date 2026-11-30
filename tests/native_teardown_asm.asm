KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_teardown.inc
include native_handoff.inc
include native_cet_handoff.inc

; capture the architectural WRMSR halves without executing a privileged instruction
CET_TEST_WRITE_MSR macro
    local supervisor, pl0, interruptTable, recordWrite, overflow, done
    cmp ecx, MSR_IA32_S_CET
    je supervisor
    cmp ecx, MSR_IA32_PL0_SSP
    je pl0
    cmp ecx, MSR_IA32_INTERRUPT_SSP_TABLE
    je interruptTable
    inc dword ptr [r9 + 1Ch]
    jmp recordWrite
supervisor:
    mov dword ptr [r9], eax
    mov dword ptr [r9 + 4], edx
    jmp recordWrite
pl0:
    mov dword ptr [r9 + 8], eax
    mov dword ptr [r9 + 0Ch], edx
    jmp recordWrite
interruptTable:
    mov dword ptr [r9 + 10h], eax
    mov dword ptr [r9 + 14h], edx
recordWrite:
    mov r11d, [r9 + 18h]
    cmp r11d, 3
    jae overflow
    mov dword ptr [r9 + r11 * 4 + 20h], ecx
    jmp done
overflow:
    inc dword ptr [r9 + 2Ch]
done:
    inc dword ptr [r9 + 18h]
endm

.code
PUBLIC HvTestNativeCetHandoff
HvTestNativeCetHandoff proc
    mov r10, rcx
    mov r9, rdx
    NATIVE_RESTORE_CET_MSRS r10, r8b, CET_TEST_WRITE_MSR
    ret
HvTestNativeCetHandoff endp

PUBLIC HvTestTeardownDecision
HvTestTeardownDecision proc
    mov rax, rcx
    NATIVE_DISPATCH_TEARDOWN_MARKER invalidMarker, proceedMarker, deferMarker
invalidMarker:
    xor eax, eax
    ret
proceedMarker:
    mov eax, 1
    ret
deferMarker:
    mov eax, 2
    ret
HvTestTeardownDecision endp

PUBLIC HvTestTeardownStack
HvTestTeardownStack proc frame
    push rbx
    .pushreg rbx
    push rbp
    .pushreg rbp
    sub rsp, 40h
    .allocstack 40h
    .endprolog
    mov rbp, rsp
    lea rbx, [rsp + 20h]
    mov r8, rcx
    NATIVE_RESTORE_DEFERRED_STACK
    mov [r8], rsp
    mov [r8 + 8], rbx
    mov rsp, rbp
    add rsp, 40h
    pop rbp
    pop rbx
    ret
HvTestTeardownStack endp
PUBLIC HvTestNativeHandoffLoad
HvTestNativeHandoffLoad proc
    mov r10, rcx
    mov r9, rdx
    NATIVE_LOAD_SEALED_HANDOFF r10, r11, r9, badHandoffLoad
    mov [r8], rax
    mov [r8 + 8], r11
    mov eax, 1
    ret
badHandoffLoad:
    xor eax, eax
    ret
HvTestNativeHandoffLoad endp

PUBLIC HvTestNativeHandoffOff
HvTestNativeHandoffOff proc
    mov r10, rcx
    mov r11, rdx
    pushfq
    pop rax
    and rax, -66
    and r8, 41h
    or rax, r8
    push rax
    popfq
    NATIVE_RECORD_VMXOFF r10, r11, mockVmxoffFailed, badHandoffReceipt
    mov eax, 1
    ret
mockVmxoffFailed:
    xor eax, eax
    ret
badHandoffReceipt:
    NATIVE_FAIL_HANDOFF r10
    mov eax, 2
    ret
HvTestNativeHandoffOff endp
PUBLIC HvTestNativeHandoffCr4
HvTestNativeHandoffCr4 proc
    mov r10, rcx
    mov r11, rdx
    NATIVE_RECORD_CR4_RESTORE r10, r11, r8, r9, badHandoffCr4
    mov eax, 1
    ret
badHandoffCr4:
    NATIVE_FAIL_HANDOFF r10
    mov eax, 2
    ret
HvTestNativeHandoffCr4 endp
END
