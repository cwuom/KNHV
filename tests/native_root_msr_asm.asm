include native_root_msr.inc
extern HvRootReadMsrValue:proc

.code
PUBLIC HvTestRootMsrFixup
PUBLIC HvTestRootMsrValue
PUBLIC HvTestRootMsrFailure

; supply the architectural RDMSR halves to the production publication tail
HvTestRootMsrValue proc
    mov eax, ecx
    mov edx, edx
    jmp HvRootReadMsrValue
HvTestRootMsrValue endp

HvTestRootMsrFailure proc
    mov r8, rcx
    mov rax, 0BADFEED012345678h
    mov rdx, 0FEDCBA9876543210h
    jmp HvRootReadMsrFailure
HvTestRootMsrFailure endp

; run the production fixup against a synthetic frame without executing IRETQ
HvTestRootMsrFixup proc frame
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
    mov [rsp + 0A8h], rcx
    mov [rsp + 0B0h], r8
    mov r10, rdx
    mov r11, rcx
    xor ecx, ecx
copyFaultFrame:
    mov rax, [r11 + rcx * 8]
    mov [rsp + rcx * 8], rax
    inc ecx
    cmp ecx, 6
    jne copyFaultFrame
    xor ecx, ecx
copyInputRegisters:
    mov rax, [r10 + rcx * 8]
    mov [rsp + 30h + rcx * 8], rax
    inc ecx
    cmp ecx, 15
    jne copyInputRegisters
    mov rax, [rsp + 30h]
    mov rcx, [rsp + 38h]
    mov rdx, [rsp + 40h]
    mov rbx, [rsp + 48h]
    mov rbp, [rsp + 50h]
    mov rsi, [rsp + 58h]
    mov rdi, [rsp + 60h]
    mov r8, [rsp + 68h]
    mov r9, [rsp + 70h]
    mov r10, [rsp + 78h]
    mov r11, [rsp + 80h]
    mov r12, [rsp + 88h]
    mov r13, [rsp + 90h]
    mov r14, [rsp + 98h]
    mov r15, [rsp + 0A0h]
    NATIVE_RECOVER_ROOT_RDMSR auxProbe, recoveredProbe
auxProbe:
    NATIVE_RECOVER_ROOT_TSC_AUX rejectedProbe, recoveredProbe
rejectedProbe:
    mov qword ptr [rsp + 0B8h], 0
    jmp captureRegisters
recoveredProbe:
    mov qword ptr [rsp + 0B8h], 1
captureRegisters:
    mov [rsp + 30h], rax
    mov [rsp + 38h], rcx
    mov [rsp + 40h], rdx
    mov [rsp + 48h], rbx
    mov [rsp + 50h], rbp
    mov [rsp + 58h], rsi
    mov [rsp + 60h], rdi
    mov [rsp + 68h], r8
    mov [rsp + 70h], r9
    mov [rsp + 78h], r10
    mov [rsp + 80h], r11
    mov [rsp + 88h], r12
    mov [rsp + 90h], r13
    mov [rsp + 98h], r14
    mov [rsp + 0A0h], r15
    mov r10, [rsp + 0A8h]
    xor ecx, ecx
copyFrameOutput:
    mov rax, [rsp + rcx * 8]
    mov [r10 + rcx * 8], rax
    inc ecx
    cmp ecx, 6
    jne copyFrameOutput
    mov r10, [rsp + 0B0h]
    xor ecx, ecx
copyRegisterOutput:
    mov rax, [rsp + 30h + rcx * 8]
    mov [r10 + rcx * 8], rax
    inc ecx
    cmp ecx, 15
    jne copyRegisterOutput
    mov rax, [rsp + 0B8h]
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
HvTestRootMsrFixup endp
END
