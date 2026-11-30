include native_teardown.inc
include native_handoff.inc
.code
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
