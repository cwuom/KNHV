KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_vm_entry.inc

.code
PUBLIC HvTestNativeVmEntry

; exercise the production guard and GPR commit without a privileged instruction
HvTestNativeVmEntry proc frame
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
    mov [rsp + 80h], r9
    mov [rsp + 88h], rcx
    mov [rsp + 90h], rdx
    mov r10, r8
    xor ecx, ecx
copyInput:
    mov rax, [r10 + rcx * 8]
    mov [rsp + rcx * 8], rax
    inc ecx
    cmp ecx, 15
    jne copyInput
    mov rax, [rsp + 88h]
    mov r8, [rsp + 90h]
    NATIVE_DISPATCH_ENTRY invalidControl, resumeGuest, launchGuest
resumeGuest:
    mov qword ptr [rsp + 98h], 0
    NATIVE_RESTORE_GPRS -1000h
    jmp captureGuest
launchGuest:
    mov qword ptr [rsp + 98h], 1
    NATIVE_RESTORE_GPRS -1000h
captureGuest:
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
    jmp copyResult
invalidControl:
    mov qword ptr [rsp + 98h], 2
copyResult:
    mov r10, [rsp + 80h]
    xor ecx, ecx
copyOutput:
    mov rax, [rsp + rcx * 8]
    mov [r10 + rcx * 8], rax
    inc ecx
    cmp ecx, 15
    jne copyOutput
    mov rax, [rsp + 98h]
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
HvTestNativeVmEntry endp

PUBLIC HvTestNativeAbortControl
HvTestNativeAbortControl proc
    mov rax, rcx
    mov r8, rdx
    NATIVE_DISPATCH_ABORT_PARK invalidAbort, parkedAbort
parkedAbort:
    mov eax, 1
    ret
invalidAbort:
    xor eax, eax
    ret
HvTestNativeAbortControl endp
END
