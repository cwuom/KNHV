KNHV_ASM_NO_RUNTIME_EXTERNS equ 1
include vmx_asm.inc
include native_vm_entry.inc

; run the same shared entry macro again at the interrupted VMCS operation
NMI_KICK_TEST_INTERRUPT macro
    local noInterrupt
    mov r9d, [r14 + 30h]
    cmp r9d, [r14 + 3Ch]
    jne noInterrupt
    mov dword ptr [r14 + 3Ch], 0
    mov r9, [r14 + 70h]
    lock or qword ptr [r9 + 28h], 1
    lock inc qword ptr [r9 + 30h]
    sub rsp, 68h
    mov [rsp + 20h], rax
    mov [rsp + 28h], rcx
    mov [rsp + 30h], rdx
    mov [rsp + 38h], r8
    mov [rsp + 40h], r9
    mov [rsp + 48h], r10
    mov [rsp + 50h], r11
    mov r9, [r14 + 60h]
    mov [rsp + 58h], r9
    inc dword ptr [r14 + 90h]
    call HvTestNestedNmiReenter
    test eax, eax
    jnz @F
    inc dword ptr [r14 + 94h]
@@:
    mov r9, [rsp + 58h]
    mov [r14 + 60h], r9
    mov rax, [rsp + 20h]
    mov rcx, [rsp + 28h]
    mov rdx, [rsp + 30h]
    mov r8, [rsp + 38h]
    mov r9, [rsp + 40h]
    mov r10, [rsp + 48h]
    mov r11, [rsp + 50h]
    add rsp, 68h
noInterrupt:
endm

NATIVE_NMI_READ macro field, value, invalid
    local pinField, primaryField, exitField, blockingField, activityField, timerField, entryField, valueReady, readFailed, readDone
    mov [r14 + 60h], r9
    inc dword ptr [r14 + 30h]
    mov r9d, [r14 + 30h]
    cmp r9d, [r14 + 34h]
    je readFailed
    cmp field, 4000h
    je pinField
    cmp field, 4002h
    je primaryField
    cmp field, 400Ch
    je exitField
    cmp field, 4824h
    je blockingField
    cmp field, 4826h
    je activityField
    cmp field, 482Eh
    je timerField
    cmp field, 4016h
    je entryField
    jmp readFailed
pinField:
    mov value, [r14]
    jmp valueReady
primaryField:
    mov value, [r14 + 08h]
    jmp valueReady
exitField:
    mov value, [r14 + 10h]
    jmp valueReady
blockingField:
    mov value, [r14 + 18h]
    jmp valueReady
activityField:
    mov value, [r14 + 20h]
    jmp valueReady
timerField:
    inc dword ptr [r14 + 88h]
    mov value, [r14 + 28h]
    jmp valueReady
entryField:
    mov value, [r14 + 78h]
valueReady:
    cmp r9d, [r14 + 38h]
    jne @F
    xor value, 1
@@:
    NMI_KICK_TEST_INTERRUPT
    mov r9, [r14 + 60h]
    jmp readDone
readFailed:
    mov r9, [r14 + 60h]
    jmp invalid
readDone:
endm

NATIVE_NMI_WRITE macro field, value, invalid
    local pinField, primaryField, entryField, valueReady, writeFailed, writeDone
    mov [r14 + 60h], r9
    inc dword ptr [r14 + 30h]
    mov r9d, [r14 + 30h]
    cmp r9d, [r14 + 34h]
    je writeFailed
    cmp field, 4000h
    je pinField
    cmp field, 4002h
    je primaryField
    cmp field, 4016h
    je entryField
    cmp field, 482Eh
    jne writeFailed
    inc dword ptr [r14 + 8Ch]
    mov [r14 + 28h], value
    jmp valueReady
pinField:
    mov [r14], value
    jmp valueReady
primaryField:
    mov [r14 + 08h], value
    jmp valueReady
entryField:
    mov [r14 + 78h], value
valueReady:
    NMI_KICK_TEST_INTERRUPT
    mov r9, [r14 + 60h]
    jmp writeDone
writeFailed:
    mov r9, [r14 + 60h]
    jmp invalid
writeDone:
endm
include native_root_nmi.inc
include native_nmi_kick.inc

.code
HvTestNestedNmiReenter proc
    NATIVE_ARM_NMI_ENTRY rejectedReentry, acceptedReentry, r12
acceptedReentry:
    mov eax, 1
    ret
rejectedReentry:
    xor eax, eax
    ret
HvTestNestedNmiReenter endp

PUBLIC HvTestNestedNmiArm
HvTestNestedNmiArm proc frame
    push r12
    .pushreg r12
    push r14
    .pushreg r14
    .endprolog
    mov r14, r9
    mov r12, r8
    mov r8, rdx
    mov rax, rcx
    mov [r14 + 50h], rsp
    NATIVE_ARM_NMI_ENTRY rejectedArm, acceptedArm, r12
acceptedArm:
    mov [r14 + 40h], rax
    mov [r14 + 48h], r8
    mov [r14 + 58h], rsp
    mov eax, 1
    jmp returnArm
rejectedArm:
    mov [r14 + 40h], rax
    mov [r14 + 48h], r8
    mov [r14 + 58h], rsp
    xor eax, eax
returnArm:
    pop r14
    pop r12
    ret
HvTestNestedNmiArm endp

PUBLIC HvTestNestedNmiRegisters
HvTestNestedNmiRegisters proc frame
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
    NATIVE_ARM_NMI_ENTRY rejectedRegisters, acceptedRegisters, r12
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
HvTestNestedNmiRegisters endp
end
