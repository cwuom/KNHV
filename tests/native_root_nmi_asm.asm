KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_vm_entry.inc

NATIVE_NMI_READ macro field, value, invalid
    local primaryRead, readComplete
    inc dword ptr [r14 + 10h]
    mov edx, [r14 + 10h]
    cmp edx, [r14 + 14h]
    je invalid
    cmp field, 4002h
    je primaryRead
    mov value, [r14]
    jmp readComplete
primaryRead:
    mov value, [r14 + 08h]
readComplete:
    mov r9d, [r14 + 10h]
    cmp r9d, [r14 + 18h]
    jne @F
    xor value, 1
@@:
endm
NATIVE_NMI_WRITE macro field, value, invalid
    inc dword ptr [r14 + 10h]
    mov r9d, [r14 + 10h]
    cmp r9d, [r14 + 14h]
    je invalid
    mov [r14 + 08h], value
endm
include native_root_nmi.inc

.code
PUBLIC HvTestRootNmiLatch

; exercise the production latch without SIDT, IRET or VMX instructions
HvTestRootNmiLatch proc
    mov r10, rdx
    mov rax, rcx
    mov rcx, 0123456789ABCDEFh
    mov [r10 + 18h], rsp
    NATIVE_LATCH_ROOT_NMI rejectedProbe, acceptedProbe
acceptedProbe:
    mov [r10], rax
    mov [r10 + 08h], rcx
    mov [r10 + 10h], rsp
    mov eax, 1
    ret
rejectedProbe:
    mov [r10], rax
    mov [r10 + 08h], rcx
    mov [r10 + 10h], rsp
    xor eax, eax
    ret
HvTestRootNmiLatch endp

PUBLIC HvTestRootNmiArm
HvTestRootNmiArm proc frame
    push r12
    .pushreg r12
    push r14
    .pushreg r14
    .endprolog
    mov r14, r9
    mov r12, r8
    mov r8, rdx
    mov rax, rcx
    mov [r14 + 30h], rsp
    NATIVE_ARM_ROOT_NMI rejectedArm, acceptedArm, r12
acceptedArm:
    mov [r14 + 20h], rax
    mov [r14 + 28h], r8
    mov [r14 + 38h], rsp
    mov eax, 1
    jmp returnArm
rejectedArm:
    mov [r14 + 20h], rax
    mov [r14 + 28h], r8
    mov [r14 + 38h], rsp
    xor eax, eax
returnArm:
    pop r14
    pop r12
    ret
HvTestRootNmiArm endp

PUBLIC HvTestRootNmiRegisters
HvTestRootNmiRegisters proc frame
    sub rsp, 108h
    .allocstack 108h
    mov [rsp + 0C0h], rbx
    .savereg rbx, 0C0h
    mov [rsp + 0C8h], rbp
    .savereg rbp, 0C8h
    mov [rsp + 0D0h], rsi
    .savereg rsi, 0D0h
    mov [rsp + 0D8h], rdi
    .savereg rdi, 0D8h
    mov [rsp + 0E0h], r12
    .savereg r12, 0E0h
    mov [rsp + 0E8h], r13
    .savereg r13, 0E8h
    mov [rsp + 0F0h], r14
    .savereg r14, 0F0h
    mov [rsp + 0F8h], r15
    .savereg r15, 0F8h
    .endprolog
    mov [rsp + 80h], rcx
    mov [rsp + 88h], rdx
    mov [rsp + 90h], r8
    mov [rsp + 98h], r9
    mov r10, [rsp + 130h]
    mov rax, [rsp + 138h]
    mov [rsp + 0A8h], rax
    xor ecx, ecx
copyNmiInput:
    mov rax, [r10 + rcx * 8]
    mov [rsp + rcx * 8], rax
    inc ecx
    cmp ecx, 15
    jne copyNmiInput
    NATIVE_RESTORE_GPRS -1000h
    NATIVE_SAVE_ROOT_NMI_GPRS
    sub rsp, 10h
    mov rax, [rsp + 108h]
    mov r8, [rsp + 110h]
    mov r12, [rsp + 118h]
    mov r14, [rsp + 120h]
    NATIVE_ARM_ROOT_NMI rejectedRegisters, acceptedRegisters, r12
acceptedRegisters:
    mov qword ptr [rsp + 138h], 1
    jmp restoreNmiRegisters
rejectedRegisters:
    mov qword ptr [rsp + 138h], 0
restoreNmiRegisters:
    add rsp, 10h
    NATIVE_RESTORE_ROOT_NMI_GPRS
    mov [rsp + 00h], rax
    mov [rsp + 08h], rcx
    mov [rsp + 10h], rdx
    mov [rsp + 18h], rbx
    mov [rsp + 20h], rbp
    mov [rsp + 28h], rsi
    mov [rsp + 30h], rdi
    mov [rsp + 38h], r8
    mov [rsp + 40h], r9
    mov [rsp + 48h], r10
    mov [rsp + 50h], r11
    mov [rsp + 58h], r12
    mov [rsp + 60h], r13
    mov [rsp + 68h], r14
    mov [rsp + 70h], r15
    mov r10, [rsp + 0A8h]
    xor ecx, ecx
copyNmiOutput:
    mov rax, [rsp + rcx * 8]
    mov [r10 + rcx * 8], rax
    inc ecx
    cmp ecx, 15
    jne copyNmiOutput
    mov rax, [rsp + 0B0h]
    mov rbx, [rsp + 0C0h]
    mov rbp, [rsp + 0C8h]
    mov rsi, [rsp + 0D0h]
    mov rdi, [rsp + 0D8h]
    mov r12, [rsp + 0E0h]
    mov r13, [rsp + 0E8h]
    mov r14, [rsp + 0F0h]
    mov r15, [rsp + 0F8h]
    add rsp, 108h
    ret
HvTestRootNmiRegisters endp

PUBLIC HvTestRootNmiLateFrame
HvTestRootNmiLateFrame proc frame
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    .endprolog
    mov rax, rcx
    mov r13, rdx
    mov r10, r8
    xor r12d, r12d
    NATIVE_CHECK_LATE_NMI outsideFrame, invalidFrame, testDispatchBegin, testDispatchEnd, testResumeBegin, testResumeEnd, testLaunchBegin, testLaunchEnd
    mov eax, 1
    jmp returnFrame
outsideFrame:
    xor eax, eax
    jmp returnFrame
invalidFrame:
    mov eax, 2
returnFrame:
    mov [r10], r12
    pop r13
    pop r12
    ret
HvTestRootNmiLateFrame endp

PUBLIC HvTestRootNmiRanges
HvTestRootNmiRanges proc
    lea rax, testDispatchBegin
    mov [rcx], rax
    lea rax, testDispatchEnd
    mov [rcx + 08h], rax
    lea rax, testResumeBegin
    mov [rcx + 10h], rax
    lea rax, testResumeEnd
    mov [rcx + 18h], rax
    lea rax, testLaunchBegin
    mov [rcx + 20h], rax
    lea rax, testLaunchEnd
    mov [rcx + 28h], rax
    ret
HvTestRootNmiRanges endp
testDispatchBegin:
    nop
    nop
testDispatchEnd:
    nop
testResumeBegin:
    nop
    nop
testResumeEnd:
    nop
testLaunchBegin:
    nop
    nop
testLaunchEnd:
    ret
end
